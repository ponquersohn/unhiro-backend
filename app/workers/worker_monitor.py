"""Worker lifecycle management and heartbeat monitoring."""

import os
import socket
from datetime import datetime

from app.db.postgres import SessionLocal
from app.models.db.worker import Worker
from celery import bootsteps


class WorkerHeartbeat(bootsteps.StartStopStep):
    """
    Worker lifecycle management and heartbeat.

    This bootstep registers workers on startup, sends periodic heartbeats,
    and marks workers as offline on shutdown.
    """

    requires = {"celery.worker.components:Timer"}

    def __init__(self, worker, **kwargs):
        self.worker_id = f"{socket.gethostname()}@{os.getpid()}"
        self.tref = None

    def start(self, worker):
        """Register worker on startup."""
        db = SessionLocal()
        try:
            # Get queue names from worker configuration
            queues = []
            if hasattr(worker.app.conf, "task_queues") and worker.app.conf.task_queues:
                queues = [q.name for q in worker.app.conf.task_queues]

            worker_record = Worker(
                worker_id=self.worker_id,
                hostname=socket.gethostname(),
                pid=os.getpid(),
                queues=queues,
                concurrency=worker.concurrency,
                status="online",
                registered_at=datetime.utcnow(),
                last_heartbeat=datetime.utcnow(),
                last_seen_at=datetime.utcnow(),
            )

            # Use merge to insert or update
            db.merge(worker_record)
            db.commit()

            print(
                f"✓ Worker {self.worker_id} registered (queues: {queues}, concurrency: {worker.concurrency})"
            )

        except Exception as e:
            print(f"✗ Failed to register worker {self.worker_id}: {e}")
            db.rollback()
        finally:
            db.close()

        # Schedule periodic heartbeat
        self.tref = worker.timer.call_repeatedly(
            30.0,  # Every 30 seconds
            self.send_heartbeat,
            (worker,),
        )

    def send_heartbeat(self, worker):
        """Send heartbeat update."""
        db = SessionLocal()
        try:
            worker_record = (
                db.query(Worker).filter(Worker.worker_id == self.worker_id).first()
            )

            if worker_record:
                worker_record.last_heartbeat = datetime.utcnow()
                worker_record.last_seen_at = datetime.utcnow()
                worker_record.status = "online"
                db.commit()
            else:
                # Worker was somehow deleted, re-register
                print(
                    f"⚠ Worker {self.worker_id} not found in database, re-registering..."
                )
                self.start(worker)

        except Exception as e:
            print(f"✗ Failed to send heartbeat for {self.worker_id}: {e}")
            db.rollback()
        finally:
            db.close()
        from app.services.scheduler_service import launch_if_needed, deliver_queued
        try:
            launch_if_needed()
            deliver_queued()
        except Exception as exc:
            print(f"Scheduler recovery failed: {exc}")

    def stop(self, worker):
        """Unregister worker on shutdown."""
        if self.tref:
            self.tref.cancel()

        db = SessionLocal()
        try:
            worker_record = (
                db.query(Worker).filter(Worker.worker_id == self.worker_id).first()
            )

            if worker_record:
                worker_record.status = "offline"
                worker_record.last_seen_at = datetime.utcnow()
                db.commit()
                print(f"✓ Worker {self.worker_id} gracefully shutdown")

        except Exception as e:
            print(f"✗ Failed to unregister worker {self.worker_id}: {e}")
            db.rollback()
        finally:
            db.close()
