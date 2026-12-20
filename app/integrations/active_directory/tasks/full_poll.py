import logging
import uuid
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
LOCK_SECONDS = 1800  # renewed with every progress update


class ActiveDirectoryPollTask(PlatformTask):
    name = "app.integrations.active_directory.tasks.full_poll.ActiveDirectoryPollTask"
    label = "Active Directory inventory and permissions"
    description = "Read accounts, groups, computers, policies and the permissions between them"
    estimated_duration_seconds = 7200
    renderer_key = "active_directory_poll_status"
    requires_credential = False  # resolved in run(); the base helper is Microsoft-only
    before_start = BaseTask.before_start

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        # Imported here: the definition module itself imports this task.
        from app.integrations.active_directory.definition import ActiveDirectoryConfig
        from app.integrations.azure.temporary import cache

        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            if not platform or not platform.enabled or platform.platform_type != "active_directory":
                raise ValueError("Invalid Active Directory platform")
            config = ActiveDirectoryConfig(**(platform.config or {}))
            credential = assigned(db, platform_id, self.name)
            if credential["kind"] != "username_password":
                raise ValueError("Active Directory needs a username and password credential")
            db.expunge(platform)
        lock = cache().lock(f"active-directory-poll:{platform_id}", timeout=LOCK_SECONDS, blocking=False)
        if not lock.acquire():
            raise ValueError("This domain is already being read")
        try:
            return self._poll(platform, config, credential, lock)
        finally:
            try:
                lock.release()
            except LockError:
                pass

    def _poll(self, platform, config, credential, lock) -> Dict[str, Any]:
        from app.integrations.active_directory.collect import Collector
        from app.integrations.active_directory.graph import Graph
        from app.integrations.active_directory.services.client import Directory

        job = self.request.id

        def progress(stage, percent, message):
            lock.reacquire()
            self.update_progress(job, stage, percent, message)

        progress("connecting", 1, "Connecting to the domain controller")
        conn = get_neo4j()
        directory = Directory(config.url, credential["username"], credential["password"], config.verify_certificate)
        try:
            report = Collector(directory, config, progress).run(
                lambda domain: Graph(conn, platform, domain, str(uuid.uuid4())))
        finally:
            directory.close()
        log_event(logger, ", ".join(f"{count:,} {name}" for name, count in report["counts"].items()))
        log_event(logger, f"Removed {report['removed']['objects']:,} objects that no longer exist")
        with SessionLocal() as db:
            execution = db.query(TaskExecution).filter_by(celery_task_id=job).first()
            if execution:
                execution.details = {**(execution.details or {}), "report": report}
                db.commit()
        return report
