"""Retired: the scheduler used to run as this task and keep a worker slot.

It now runs as a thread in each worker (worker_monitor.SchedulerThread). The task stays
registered so messages queued by an older version end at once instead of taking a slot."""

from app.services.scheduler_service import SCHEDULER_NAME
from app.workers.worker_config import app


@app.task(name=SCHEDULER_NAME, ignore_result=True)
def run_scheduler(*args, **kwargs):
    return None
