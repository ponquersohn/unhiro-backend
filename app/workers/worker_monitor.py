"""Worker lifecycle management and heartbeat monitoring."""

import logging
import os
import socket
import threading
from datetime import datetime, timezone

from app.core.config import settings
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
    """Processes in the pool and how many run a task."""
    from celery.worker import state

    return worker.pool.num_processes, len(state.active_requests)


class SchedulerThread:
    """Starts scheduled runs from the worker's main process, outside the pool.

    Every worker runs one; the lease (scheduler_service.claim) lets one of them schedule.
    A thread cannot run twice in a process and does not hold a slot."""

    def __init__(self, owner: str):
        self.owner = owner
        self.active = False  # holds the lease
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="unhiro-scheduler", daemon=True)

    def start(self):
        self._thread.start()

    def _loop(self):
        from app.services.scheduler_service import TICK_SECONDS, tick

        while not self._stop.is_set():
            try:
                self.active = tick(self.owner)
            except Exception as e:
                self.active = False
                logger.error("Scheduler tick failed: %s", e)
            self._stop.wait(TICK_SECONDS)

    def stop(self):
        from app.services.scheduler_service import release

        self._stop.set()
        if self._thread.is_alive():  # a worker can stop before its scheduler started
            self._thread.join(timeout=15)
        try:
            release(self.owner)
        except Exception as e:
            logger.error("Could not release the scheduler lease: %s", e)
        self.active = False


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
        self.scheduler = SchedulerThread(self.worker_id)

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
                worker_group=settings.UNHIRO_WORKER_GROUP,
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
        self.scheduler.start()

    def update_slots(self, worker):
        """Apply the parallelism set on the Workers page, and report what is busy."""
        db = SessionLocal()
        try:
            setting = db.get(WorkerSetting, settings.UNHIRO_WORKER_GROUP)
            if setting:
                resize(worker, setting.concurrency)
            size, busy = slots(worker)
            scheduler = self.scheduler.active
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
        from app.services.scheduler_service import deliver_queued
        try:
            deliver_queued()  # runs started by hand while the scheduler is stopped
        except Exception as exc:
            logger.error("Delivering queued runs failed: %s", exc)

    def stop(self, worker):
        """Leave the list, unless a run was cut off and still has to be explained."""
        for tref in (self.tref, self.sref):
            if tref:
                tref.cancel()
        self.scheduler.stop()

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
