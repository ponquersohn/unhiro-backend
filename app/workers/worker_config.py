"""Celery worker configuration."""

import logging

from app.core.config import settings
from app.integrations.registry import PlatformRegistry
from app.workers.worker_monitor import WorkerHeartbeat
from celery import Celery
from celery.signals import worker_process_init, worker_ready
from kombu import Queue

logger = logging.getLogger(__name__)

app = Celery("default")

app.conf.update(
    broker_url=settings.REDIS_URL,
    result_backend=settings.REDIS_URL,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    beat_scheduler="celery.beat:Scheduler",
    task_default_queue="default",
    task_routes={
        "app.integrations.entraid.tasks.full_poll.FullEntraPollTask": {"queue": "default"},
        "app.integrations.system.tasks.TestTask": {"queue": "default"},
        "app.integrations.system.tasks.TestFailingTask": {"queue": "default"},
        "app.integrations.risk.tasks.risk_evaluation.evaluate_risk": {"queue": "default"},
        "app.integrations.risk.tasks.tagging.apply_tags": {"queue": "default"},
    },
    task_queues=(
        Queue("high_priority", routing_key="high"),
        Queue("default", routing_key="default"),
        Queue("low_priority", routing_key="low"),
    ),
    task_acks_late=True,
    # With acks_late, Redis re-delivers any message unacked after
    # visibility_timeout (default 1h) — a full tenant scan outlives that and
    # was being started a second time. Keep this above the longest task
    # (FullEntraPollTask.estimated_duration_seconds = 7200).
    broker_transport_options={"visibility_timeout": 4 * 3600},
    task_reject_on_worker_lost=True,
    task_default_retry_delay=60,
    task_max_retries=3,
    result_expires=86400,
    result_extended=True,
    worker_prefetch_multiplier=2,
    worker_max_tasks_per_child=100,
    worker_send_task_events=True,
    task_send_sent_event=True,
    imports=[
        "app.integrations.system.tasks",
        "app.integrations.entraid.tasks",
        "app.integrations.risk.tasks.risk_evaluation",
        "app.integrations.risk.tasks.tagging",
        "app.workers.scheduler_task",
    ],
)

if settings.UNHIRO_WORKER_CONCURRENCY:
    # A --concurrency on the command line still wins.
    app.conf.worker_concurrency = settings.UNHIRO_WORKER_CONCURRENCY

app.steps["worker"].add(WorkerHeartbeat)


@worker_process_init.connect
def _reset_db_pool_after_fork(**kwargs):
    """Drop pooled Postgres connections inherited from the parent process.

    Prefork children otherwise share the parent's sockets; two children using
    one concurrently corrupts the protocol stream (PGRES_TUPLES_OK / "no
    message from the libpq"). close=False leaves the parent's sockets intact.
    """
    from app.db.postgres import engine

    engine.dispose(close=False)


def register_platform_tasks(**kwargs):
    """Register all platform tasks with Celery from the registry."""
    try:
        registry: PlatformRegistry = PlatformRegistry()
        for platform_type, platform_definition in registry.iterate_platforms():
            for task_instance in platform_definition.available_tasks:
                try:
                    task_class = task_instance.__class__
                    task_name = f"{task_class.__module__}.{task_class.__name__}"
                    task_type = getattr(task_instance, "task_type", "unknown")
                    app.register_task(task_instance)
                    task_instance.name = task_name
                    logger.info(f"Registered task: {task_name} ({platform_type}/{task_type})")
                except Exception as task_error:
                    logger.error(f"Failed to register task from {platform_type}: {task_error}", exc_info=True)
    except Exception as e:
        logger.error(f"Failed to register platform tasks: {e}", exc_info=True)


app.on_after_finalize.connect(register_platform_tasks)


@worker_ready.connect
def _reap_orphaned_executions(sender=None, **kwargs):
    """Fail executions this worker was running when it last stopped.

    A restart (watchmedo, deploy) kills tasks without on_failure, leaving
    them STARTED forever. Scoped to this worker's hostname so executions on
    other workers are never touched.
    """
    from app.services.task_execution_service import TaskExecutionService

    hostname = getattr(sender, "hostname", None)
    if hostname:
        TaskExecutionService.reap_orphaned(hostname)
    from app.services.scheduler_service import deliver_queued
    deliver_queued()
from app.security import operations  # noqa: F401
