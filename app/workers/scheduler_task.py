"""Long-lived scheduler occupying one Celery worker slot."""

import time

from app.services.scheduler_service import deliver_queued, renew, schedule_due, SCHEDULER_NAME
from app.workers.worker_config import app


@app.task(name=SCHEDULER_NAME, ignore_result=True)
def run_scheduler(platform_id, owner):
    while renew(owner):
        schedule_due()
        deliver_queued()
        time.sleep(10)
