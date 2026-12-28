import logging
from typing import Any, Dict

from redis.exceptions import LockError

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.base import PlatformTask
from app.models.db import Platform, TaskExecution
from app.services.microsoft import assigned
from app.workers.base_task import BaseTask
from app.workers.task_log import log_event

logger = logging.getLogger(__name__)
LOCK_SECONDS = 3600  # renewed with every progress update


class AWSPollTask(PlatformTask):
    name = "app.integrations.aws.tasks.full_poll.AWSPollTask"
    label = "AWS inventory and access"
    description = "Read accounts, identities, policies and resources, and work out who has access"
    estimated_duration_seconds = 3600
    renderer_key = "aws_poll_status"
    requires_credential = False  # resolved in run(); the base helper is Microsoft-only
    accepted_credential_types = ["aws_access_key"]
    before_start = BaseTask.before_start

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        # Imported here: the definition module itself imports this task.
        from app.integrations.aws.collect import Cancelled, Collector, CoverageStore
        from app.integrations.aws.definition import AWSConfig
        from app.integrations.aws.services.client import Connection
        from app.integrations.azure.temporary import cache

        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            if not platform or not platform.enabled or platform.platform_type != "aws":
                raise ValueError("Invalid AWS platform")
            config = AWSConfig(**(platform.config or {}))
            credential = assigned(db, platform_id, self.name)
            db.expunge(platform)
        redis, job = cache(), self.request.id
        lock = redis.lock(f"aws-poll:{platform_id}", timeout=LOCK_SECONDS, blocking=False)
        if not lock.acquire():
            raise ValueError("This platform is already being read")

        def check():
            if redis.exists(f"cancel:{job}"):
                raise Cancelled("Collection cancelled")

        def progress(stage, percent, message):
            lock.reacquire()
            self.update_progress(job, stage, percent, message)

        connection = None
        try:
            progress("connecting", 1, "Connecting to AWS")
            connection = Connection(credential, config.regions[0] if config.regions else None)
            report = Collector(
                get_neo4j(), platform, config, connection, CoverageStore(SessionLocal, platform_id), progress, check).run()
        finally:
            if connection:
                connection.close()
            try:
                lock.release()
            except LockError:
                pass
        self._remember(platform_id, job, report)
        log_event(logger, f"{report['accounts']:,} accounts read, {report['accounts_failed']:,} could not be opened, "
                          f"{report['objects']:,} objects, {report['units_with_gaps']:,} parts with gaps")
        return report

    @staticmethod
    def _remember(platform_id: int, job: str, report: Dict[str, Any]) -> None:
        """Pin the account and organization, so another key can't silently replace the data."""
        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            found = {k: report[k] for k in ("account_id", "organization_id") if report.get(k)}
            platform.config = {**(platform.config or {}), **found}
            execution = db.query(TaskExecution).filter_by(celery_task_id=job).first()
            if execution:
                execution.details = {**(execution.details or {}), "report": report}
            db.commit()
