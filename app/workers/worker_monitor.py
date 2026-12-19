"""Worker lifecycle management and heartbeat monitoring."""

import logging
import os
import socket
from datetime import datetime, timezone

from app.db.postgres import SessionLocal
from app.models.db.task_execution import TaskExecution
from app.models.db.worker import Worker
from celery import bootsteps

logger = logging.getLogger(__name__)


def consumed_queues(worker) -> list:
    """The queues this worker reads, which `--queues` may have narrowed."""
    return sorted(worker.app.amqp.queues.consume_from)


class WorkerHeartbeat(bootsteps.StartStopStep):
    """Register the worker on startup, send heartbeats, and remove it on shutdown."""

    requires = {"celery.worker.components:Timer"}

    def __init__(self, worker, **kwargs):
        self.worker_id = f"{socket.gethostname()}@{os.getpid()}"
        self.tref = None

    def register(self, worker):
        now = datetime.now(timezone.utc)
        db = SessionLocal()
        try:
            # Node names are unique among live workers, so an earlier record
            # with this name is a previous life of this worker.
            db.query(Worker).filter(
                Worker.name == worker.hostname, Worker.worker_id != self.worker_id
            ).delete(synchronize_session=False)
            db.merge(Worker(
                worker_id=self.worker_id,
                name=worker.hostname,
                hostname=socket.gethostname(),
                pid=os.getpid(),
                queues=consumed_queues(worker),
                concurrency=worker.concurrency,
                status="online",
                registered_at=now,
                last_heartbeat=now,
                last_seen_at=now,
            ))
            db.commit()
            logger.info("Worker %s registered", self.worker_id)
        except Exception as e:
            logger.error("Failed to register worker %s: %s", self.worker_id, e)
            db.rollback()
        finally:
            db.close()

    def start(self, worker):
        self.register(worker)
        self.tref = worker.timer.call_repeatedly(30.0, self.send_heartbeat, (worker,))

    def send_heartbeat(self, worker):
        from app.services.worker_service import WorkerService

        db = SessionLocal()
        try:
            record = db.get(Worker, self.worker_id)
            if record:
                record.last_heartbeat = record.last_seen_at = datetime.now(timezone.utc)
                record.status = "online"
                db.commit()
            else:
                self.register(worker)
            WorkerService(db).prune()
        except Exception as e:
            logger.error("Failed to send heartbeat for %s: %s", self.worker_id, e)
            db.rollback()
        finally:
            db.close()
        from app.services.scheduler_service import launch_if_needed, deliver_queued
        try:
            launch_if_needed()
            deliver_queued()
        except Exception as exc:
            logger.error("Scheduler recovery failed: %s", exc)

    def stop(self, worker):
        """Leave the list, unless a run was cut off and still has to be explained."""
        if self.tref:
            self.tref.cancel()

        db = SessionLocal()
        try:
            record = db.get(Worker, self.worker_id)
            if record:
                unfinished = db.query(TaskExecution.id).filter(
                    TaskExecution.worker_id == record.name, TaskExecution.state == "STARTED"
                ).first()
                if unfinished:
                    record.status = "offline"
                else:
                    db.delete(record)
                db.commit()
        except Exception as e:
            logger.error("Failed to unregister worker %s: %s", self.worker_id, e)
            db.rollback()
        finally:
            db.close()
