"""Worker lifecycle management and heartbeat monitoring."""

import logging
import os
import socket
from datetime import datetime, timezone

from app.db.postgres import SessionLocal
from app.models.db.task_execution import TaskExecution
from app.models.db.worker import Worker, WorkerSetting
from celery import bootsteps

logger = logging.getLogger(__name__)


SLOT_SECONDS = 5  # how often busy slots are counted and a new parallelism is applied
MAX_CONCURRENCY = 32


def consumed_queues(worker) -> list:
    """The queues this worker reads, which `--queues` may have narrowed."""
    return sorted(worker.app.amqp.queues.consume_from)


def slots(worker):
    """Processes in the pool, how many run a task, and whether one of them is the scheduler."""
    from celery.worker import state

    from app.services.scheduler_service import SCHEDULER_NAME

    running = list(state.active_requests)
    return worker.pool.num_processes, len(running), any(r.name == SCHEDULER_NAME for r in running)


def resize(worker, want: int) -> int:
    """Grow or shrink the pool towards `want`; a busy process is never stopped. Returns the size."""
    pool, consumer = worker.pool, worker.consumer
    have = pool.num_processes
    if getattr(worker, "autoscaler", None) or not 1 <= want <= MAX_CONCURRENCY or want == have:
        return have
    if want > have:
        pool.grow(want - have)
        consumer._update_prefetch_count(want - have)
    else:
        stopped = 0
        for _ in range(have - want):
            try:
                pool.shrink(1)  # an idle process; the rest go when their tasks end, on a later round
            except ValueError:
                break
            stopped += 1
        if stopped:
            consumer._update_prefetch_count(-stopped)
    logger.info("Worker pool resized from %s to %s (wanted %s)", have, pool.num_processes, want)
    return pool.num_processes


class WorkerHeartbeat(bootsteps.StartStopStep):
    """Register the worker on startup, send heartbeats, and remove it on shutdown."""

    requires = {"celery.worker.components:Timer"}

    def __init__(self, worker, **kwargs):
        self.worker_id = f"{socket.gethostname()}@{os.getpid()}"
        self.tref = self.sref = None
        self.reported = None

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
            self.reported = None  # a fresh row: report the slots again
            logger.info("Worker %s registered", self.worker_id)
        except Exception as e:
            logger.error("Failed to register worker %s: %s", self.worker_id, e)
            db.rollback()
        finally:
            db.close()

    def start(self, worker):
        self.register(worker)
        self.tref = worker.timer.call_repeatedly(30.0, self.send_heartbeat, (worker,))
        self.sref = worker.timer.call_repeatedly(SLOT_SECONDS, self.update_slots, (worker,))

    def update_slots(self, worker):
        """Apply the parallelism set on the Workers page, and report what is busy."""
        db = SessionLocal()
        try:
            setting = db.get(WorkerSetting, worker.hostname)
            if setting:
                resize(worker, setting.concurrency)
            size, busy, scheduler = slots(worker)
            if self.reported != (size, busy, scheduler):
                record = db.get(Worker, self.worker_id)
                if record:
                    record.concurrency, record.busy, record.runs_scheduler = size, busy, scheduler
                    db.commit()
                    self.reported = (size, busy, scheduler)
        except Exception as e:
            logger.error("Failed to update slots for %s: %s", self.worker_id, e)
            db.rollback()
        finally:
            db.close()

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
        for tref in (self.tref, self.sref):
            if tref:
                tref.cancel()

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
