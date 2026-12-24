"""Postgres-backed scheduling and durable execution dispatch."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from croniter import croniter
from sqlalchemy.exc import IntegrityError

from app.db.postgres import SessionLocal
from app.models.db.platform import Platform
from app.models.db.task import Task
from app.models.db.task_execution import TaskExecution

SCHEDULER_NAME = "app.integrations.system.tasks.SchedulerTask"
# The scheduler is a thread in every worker's main process (worker_monitor.SchedulerThread),
# not a task: it never takes a slot. The lease picks the one worker that schedules.
LEASE = timedelta(seconds=90)
TICK_SECONDS = 10
# Send a queued run again only when its message was probably lost.
REDELIVER_AFTER = timedelta(minutes=10)


def next_occurrence(schedule: str, after: datetime) -> datetime:
    fields = schedule.split()
    if len(fields) != 5 or not croniter.is_valid(schedule):
        raise ValueError("Schedule must be a valid five-field UTC cron expression")
    return croniter(schedule, after.astimezone(timezone.utc)).get_next(datetime).astimezone(timezone.utc)


def queue_run(db, task: Task, scheduled_for=None):
    """The partial unique index makes this safe against concurrent manual and cron starts."""
    run = TaskExecution(task_id=task.id, state="QUEUED", celery_task_id=str(uuid4()),
                        scheduled_for=scheduled_for, details={})
    try:
        with db.begin_nested():
            db.add(run)
            db.flush()
    except IntegrityError:
        return None
    db.commit()
    return run


def deliver_queued():
    from app.integrations.registry import PlatformRegistry
    from app.workers.worker_config import app
    db = SessionLocal()
    try:
        stale = datetime.now(timezone.utc) - REDELIVER_AFTER
        runs = db.query(TaskExecution).filter(
            TaskExecution.state == "QUEUED",
            TaskExecution.dispatched_at.is_(None) | (TaskExecution.dispatched_at < stale),
        ).order_by(TaskExecution.id).limit(100).all()
        registry = PlatformRegistry()
        for run in runs:
            task = db.get(Task, run.task_id)
            if not task or task.task_definition_name == SCHEDULER_NAME:
                continue
            _, definition = registry.find_task_by_name(task.task_definition_name)
            if not definition:
                continue
            try:
                app.send_task(definition.name, task_id=run.celery_task_id,
                              args=[task.platform_id], kwargs={"task_config": task.config, "execution_id": run.id})
                run.dispatched_at = datetime.now(timezone.utc)
                db.commit()
            except Exception:
                db.rollback()  # A later heartbeat retries the persisted run.
    finally:
        db.close()


def schedule_due(now=None):
    now = now or datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        # Runs of a disabled platform would only fail.
        active = db.query(Platform.id).filter(Platform.enabled.is_(True))
        tasks = db.query(Task).filter(Task.enabled.is_(True), Task.schedule.isnot(None), Task.platform_id.in_(active),
                                      (Task.next_run_at <= now) | (Task.next_run_at.is_(None))).with_for_update(skip_locked=True).all()
        for task in tasks:
            if task.task_definition_name == SCHEDULER_NAME:
                continue
            due = task.next_run_at
            # One overdue run is enough, even after a long outage.
            task.next_run_at = next_occurrence(task.schedule, now)
            db.flush()
            if due is not None:
                queue_run(db, task, due)
        db.commit()
    finally:
        db.close()


def claim(owner: str) -> bool:
    """Take or keep the scheduler lease for `owner`, a worker process.

    False when the scheduler is stopped or another live worker holds the lease. Never waits
    on a row lock: a busy row is simply tried again on the next tick."""
    db = SessionLocal()
    try:
        task = (db.query(Task).filter(Task.task_definition_name == SCHEDULER_NAME)
                .with_for_update(skip_locked=True).first())
        now = datetime.now(timezone.utc)
        if not task or not task.desired_running:
            db.rollback()
            return False
        if task.lease_owner != owner and task.lease_expires_at and task.lease_expires_at > now:
            db.rollback()
            return False
        task.lease_owner = owner
        task.lease_expires_at = now + LEASE
        db.commit()
        return True
    finally:
        db.close()


def release(owner: str) -> None:
    """Give the lease up at shutdown, so another worker takes over at once."""
    db = SessionLocal()
    try:
        task = db.query(Task).filter(Task.task_definition_name == SCHEDULER_NAME).with_for_update().first()
        if task and task.lease_owner == owner:
            task.lease_expires_at = None
            db.commit()
    finally:
        db.close()


def tick(owner: str) -> bool:
    """One round of the scheduler thread. True while this worker is the scheduler."""
    if not claim(owner):
        return False
    schedule_due()
    deliver_queued()
    return True
