"""Workers: who is online, what they run, and forgetting the ones that are gone.

A worker is ephemeral. Every restart or new pod is a new process, so:

- a worker that stops cleanly removes itself (`worker_monitor`);
- a worker that starts replaces earlier records with the same node name;
- a worker that vanished is shown as offline, then removed after
  `WORKER_OFFLINE_RETENTION_MINUTES` together with a failure mark on any run it
  left behind. Without that mark the run would block its task forever.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.models.db.platform import Platform
from app.models.db.task import Task
from app.models.db.task_execution import TaskExecution
from app.models.db.worker import Worker, WorkerSetting
from sqlalchemy import func
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Heartbeats arrive every 30 seconds.
OFFLINE_AFTER = timedelta(minutes=2)
SETTING_RETENTION = timedelta(days=30)


class WorkerService:
    """Service for worker operations."""

    def __init__(self, db: Session):
        self.db = db

    def list_workers(
        self,
        skip: int = 0,
        limit: int = 50,
        status: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Workers with their current runs and lifetime counts, and the total."""
        self.prune()
        query = self.db.query(Worker)
        if status:
            query = query.filter(Worker.status == status)
        if hostname:
            query = query.filter(Worker.hostname.ilike(f"%{hostname}%"))
        total = query.count()
        workers = (
            query.order_by(Worker.status.desc(), Worker.registered_at.desc()).offset(skip).limit(limit).all()
        )
        return self._describe(workers), total

    def set_concurrency(self, name: str, concurrency: int) -> str:
        """Kept for the worker's group: every worker of it applies it within seconds, replacements too.

        Returns the group."""
        worker = self.db.query(Worker).filter(Worker.name == name).first()
        if not worker:
            raise LookupError(name)
        group = worker.worker_group or "default"
        setting = self.db.get(WorkerSetting, group)
        if setting:
            setting.concurrency = concurrency
        else:
            self.db.add(WorkerSetting(name=group, concurrency=concurrency))
        self.db.commit()
        return group

    def prune_settings(self, now: Optional[datetime] = None) -> int:
        """Forget the parallelism of groups no worker has used for SETTING_RETENTION."""
        now = now or datetime.now(timezone.utc)
        used = {g for (g,) in self.db.query(Worker.worker_group).distinct() if g}
        if used:
            # Still in use: keep it fresh, at most once a day.
            self.db.query(WorkerSetting).filter(
                WorkerSetting.name.in_(used), WorkerSetting.updated_at < now - timedelta(days=1)
            ).update({"updated_at": now}, synchronize_session=False)
        stale = self.db.query(WorkerSetting).filter(WorkerSetting.updated_at < now - SETTING_RETENTION)
        if used:
            stale = stale.filter(WorkerSetting.name.notin_(used))
        removed = stale.delete(synchronize_session=False)
        self.db.commit()
        return removed

    def prune(self, now: Optional[datetime] = None) -> int:
        """Mark silent workers offline and remove those gone past the retention time."""
        from app.services.task_execution_service import TaskExecutionService

        now = now or datetime.now(timezone.utc)
        self.prune_settings(now)
        self.db.query(Worker).filter(
            Worker.status != "offline", Worker.last_heartbeat < now - OFFLINE_AFTER
        ).update({"status": "offline"}, synchronize_session=False)
        expired = (
            self.db.query(Worker)
            .filter(
                Worker.status == "offline",
                Worker.last_heartbeat < now - timedelta(minutes=settings.WORKER_OFFLINE_RETENTION_MINUTES),
            )
            .all()
        )
        if not expired:
            self.db.commit()
            return 0
        names = {w.name for w in expired if w.name}
        # A bulk delete, because every worker prunes and may get here first.
        self.db.query(Worker).filter(
            Worker.worker_id.in_([w.worker_id for w in expired])
        ).delete(synchronize_session=False)
        self.db.commit()
        for name in names:
            if not self.db.query(Worker).filter(Worker.name == name).first():
                TaskExecutionService.reap_orphaned(name, self.db, "Worker was lost before the task finished")
        return len(expired)

    def _describe(self, workers: List[Worker]) -> List[Dict[str, Any]]:
        names = [w.name for w in workers if w.name]
        counts: Dict[str, Dict[str, int]] = {}
        for name, state, count in (
            self.db.query(TaskExecution.worker_id, TaskExecution.state, func.count())
            .filter(TaskExecution.worker_id.in_(names))
            .group_by(TaskExecution.worker_id, TaskExecution.state)
        ):
            counts.setdefault(name, {})[state] = count
        groups = {w.worker_group or "default" for w in workers}
        wanted = {s.name: s.concurrency for s in self.db.query(WorkerSetting).filter(WorkerSetting.name.in_(groups))}
        running: Dict[str, List[Dict[str, Any]]] = {}
        for run, task, platform in (
            self.db.query(TaskExecution, Task, Platform)
            .join(Task, Task.id == TaskExecution.task_id)
            .join(Platform, Platform.id == Task.platform_id)
            .filter(TaskExecution.worker_id.in_(names), TaskExecution.state == "STARTED")
            .order_by(TaskExecution.id)
        ):
            details = run.details or {}
            running.setdefault(run.worker_id, []).append({
                "id": run.id,
                "task_id": task.id,
                "task_definition_name": task.task_definition_name,
                "platform_name": platform.display_name,
                "started_at": run.started_at,
                "progress": details.get("progress"),
            })
        return [
            {
                **{c.name: getattr(w, c.name) for c in Worker.__table__.columns},
                "total_tasks_executed": sum(
                    n for state, n in counts.get(w.name, {}).items() if state != "STARTED"
                ),
                "total_tasks_failed": counts.get(w.name, {}).get("FAILURE", 0)
                + counts.get(w.name, {}).get("TIMEOUT", 0),
                "running": running.get(w.name, []),
                "wanted_concurrency": wanted.get(w.worker_group or "default"),
                "free": max(w.concurrency - (w.busy or 0), 0),
            }
            for w in workers
        ]
