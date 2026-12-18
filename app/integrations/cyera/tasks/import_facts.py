import uuid
from typing import Any, Dict

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.base import PlatformTask
from app.integrations.cyera.client import Cyera
from app.integrations.cyera.collect import collect
from app.integrations.cyera.facts import CYERA
from app.integrations.cyera.report import summarize
from app.models.db import Platform, TaskExecution
from app.services.blast_radius import accounts, rules, store
from app.services.blast_radius.calculate import calculate
from app.services.microsoft import assigned
from app.workers.base_task import BaseTask

LOCK_SECONDS = 1800  # renewed after every few pages


class CyeraImportTask(PlatformTask):
    name = "app.integrations.cyera.tasks.import_facts.CyeraImportTask"
    label = "Cyera data access"
    description = "Read which users can reach the most sensitive data and calculate their Data Blast Radius"
    estimated_duration_seconds = 1200
    renderer_key = "cyera_import_status"
    requires_credential = False  # resolved in run(); the base helper is Microsoft-only
    before_start = BaseTask.before_start
    # The base class would queue a full risk evaluation, which this data never affects.
    on_success = BaseTask.on_success

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        from app.integrations.azure.temporary import cache

        with SessionLocal() as db:
            platform = db.get(Platform, platform_id)
            if not platform or not platform.enabled or platform.platform_type != "cyera":
                raise ValueError("Invalid Cyera platform")
            # Imported here: the definition module itself imports this task.
            from app.integrations.cyera.definition import CyeraConfig

            config = CyeraConfig(**(platform.config or {}))
            credential = assigned(db, platform_id, self.name)
            if credential["kind"] != "client_secret":
                raise ValueError("Cyera needs a client ID and secret credential")

        lock = cache().lock(f"cyera-import:{platform_id}", timeout=LOCK_SECONDS, blocking=False)
        if not lock.acquire():
            raise ValueError("A Cyera import is already running")
        api = Cyera(credential["client_id"], credential["client_secret"], config.region)
        try:
            return self._import(platform_id, config, api, lock)
        finally:
            api.close()
            if lock.owned():
                lock.release()

    def _import(self, platform_id, config, api, lock) -> Dict[str, Any]:
        job = self.request.id

        def progress(read, message):
            lock.reacquire()
            self.update_progress(job, "reading", min(85, 5 + read / 250), message)

        self.update_progress(job, "reading", 2, "Connecting to Cyera")
        collected = collect(api, config.min_records, progress)
        self.update_progress(job, "matching", 88, "Matching users")
        neo4j = get_neo4j()
        matches = accounts.match(neo4j, collected.references)
        with SessionLocal() as db:
            report = summarize(collected, matches, rules.load(db))
            report["saved"] = not config.report_only
            if not config.report_only:
                if not matches.accounts:
                    # Zero matches means a wrong tenant or a broken API, not a safe company.
                    raise ValueError("No Cyera user matched an account; nothing was saved")
                self.update_progress(job, "saving", 92, "Saving facts and calculating")
                store.save(
                    neo4j, CYERA, platform_id, str(uuid.uuid4()),
                    {element_id: collected.facts[uid] for uid, element_id in matches.accounts.items()},
                )
                calculate(neo4j, db)
            execution = db.query(TaskExecution).filter_by(celery_task_id=job).first()
            if execution:
                execution.details = {**(execution.details or {}), "report": report}
                db.commit()
        return {"levels": report["levels"], "matched": report["matched"], "saved": report["saved"]}
