"""Base task class with automatic task execution tracking in PostgreSQL."""

import logging
import traceback
from typing import Any, Optional

from app.services.task_execution_service import TaskExecutionService
from app.workers.task_log import log_event
from celery import Task as CeleryTask
from celery.exceptions import Ignore

logger = logging.getLogger(__name__)


class NoExcecutionIdError(Exception):
    """Raised if there's no execution id present.

    This is to catch it in on_failure potentially.
    """



class BaseTask(CeleryTask):
    """
    Base task with automatic task execution tracking in PostgreSQL.

    All tasks inheriting from this class will automatically:
    - Create a task execution record when the task starts
    - Update task execution status on success/failure
    - Track error messages and tracebacks
    - Support progress tracking via update_progress()

    """

    # Metadata for the task
    @property
    def task_type(self) -> str:
        """Return the full class path as task type (derived from name property)."""
        return self.name

    label: str  # e.g., "Full Scan"
    description: str  # Detailed description
    estimated_duration_seconds: int  # For UI display
    max_retries = 0

    def before_start(self, task_id: str, args: tuple, kwargs: dict) -> None:
        """Called before task execution begins."""
        execution_id = kwargs.get("execution_id")
        if not execution_id:
            raise ValueError("Need to pass execution_id.")
        worker_id = self.request.hostname if hasattr(self.request, "hostname") else None

        # Get the execution record and update with celery_task_id and worker_id
        execution = TaskExecutionService.get_execution_by_id(execution_id)
        if not execution:
            raise NoExcecutionIdError(f"Unable to find execution id: {execution_id}")

        if not TaskExecutionService.claim_execution(execution_id, task_id, worker_id):
            raise Ignore("Execution already claimed or completed")
        self.execution = execution
        log_event(logger, f"Started on {worker_id}")

    def on_success(self, retval: Any, task_id: str, args: tuple, kwargs: dict) -> None:
        """Called on successful task completion."""
        try:
            TaskExecutionService.update_execution_status(
                celery_task_id=task_id,
                state="SUCCESS",
                effect=str(retval) if retval else None,
            )
        except Exception as e:
            logger.error(f"Failed to update task execution success for {task_id}: {e}")

    def on_failure(self, exc: Exception, task_id: str, args: tuple, kwargs: dict, einfo) -> None:
        """Called on task failure."""
        try:
            if isinstance(exc, Ignore):
                return
            stack_trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            execution = TaskExecutionService.record_error(
                celery_task_id=task_id,
                error_message=str(exc),
                stack_trace=stack_trace,
            )
            stage = (execution.details or {}).get("stage") if execution else None
            # The text of the error can name people; it stays on the run itself.
            log_event(logger, f"{type(exc).__name__}" + (f" in stage {stage}" if stage else ""), logging.ERROR)
        except Exception as e:
            logger.error(f"Failed to update task execution failure for {task_id}: {e}")

    def on_retry(self, exc: Exception, task_id: str, args: tuple, kwargs: dict, einfo) -> None:
        """Called when task is retried."""
        try:
            stack_trace = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            TaskExecutionService.update_execution_status(
                celery_task_id=task_id,
                state="STARTED",
                error=str(exc),
            )
        except Exception as e:
            logger.error(f"Failed to update task execution retry for {task_id}: {e}")

    def update_progress(self, task_id: str, stage: str, progress: float, message: Optional[str] = None) -> None:
        """
        Update task execution progress.

        Args:
            task_id: The Celery task ID
            stage: Name of the current stage (e.g., 'collecting', 'processing')
            progress: Progress percentage (0-100)
            message: Optional human-readable message. It is stored in the task
                log, so write fixed words and counts, never names or errors.

        Also updates the Celery state for real-time monitoring.
        """
        try:
            log_event(logger, f"{message or stage} ({float(progress):.0f}%)")
            # Update task execution record with progress
            TaskExecutionService.update_execution_status(
                celery_task_id=task_id,
                state="STARTED",
                stage=stage,
                progress=progress,
                message=message,
            )
            # Also update the Celery state (for real-time monitoring)
            self.update_state(
                task_id=task_id,
                state="PROGRESS",
                meta={
                    "stage": stage,
                    "progress": progress,
                    "message": message,
                },
            )
        except Exception as e:
            logger.error(f"Failed to update progress for {task_id}: {e}")
