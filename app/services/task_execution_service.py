"""Service for task execution management and tracking."""

import logging
from datetime import datetime, timezone
from typing import Optional

from app.db.postgres import SessionLocal
from app.models.db.task_execution import TaskExecution
from sqlalchemy.orm import Session, attributes

logger = logging.getLogger(__name__)


class TaskExecutionService:
    """Service for managing task executions."""

    def __init__(self, db: Session):
        self.db = db

    @staticmethod
    def claim_execution(execution_id: int, celery_task_id: str, worker_id: str) -> bool:
        db = SessionLocal()
        try:
            execution = db.query(TaskExecution).filter(TaskExecution.id == execution_id).with_for_update().first()
            if not execution or execution.state != "QUEUED" or execution.celery_task_id != celery_task_id:
                return False
            execution.state = "STARTED"
            execution.worker_id = worker_id
            execution.started_at = datetime.now(timezone.utc)
            db.commit()
            return True
        finally:
            db.close()

    @staticmethod
    def create_execution(
        task_id: int,
        celery_task_id: Optional[str] = None,
        worker_id: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> TaskExecution:
        """
        Create a new task execution record.

        Args:
            task_id: Database ID of the task
            celery_task_id: Optional Celery task ID for tracking (can be added later)
            worker_id: Optional worker ID
            details: Initial details, such as what triggered the run

        Returns:
            Created TaskExecution record
        """
        db = SessionLocal()
        try:
            execution = TaskExecution(
                task_id=task_id,
                state="QUEUED",
                celery_task_id=celery_task_id,
                worker_id=worker_id,
                # The caller sends it with its own arguments; without this mark
                # the scheduler would send it again without them.
                dispatched_at=datetime.now(timezone.utc),
                details=details or {},
            )
            db.add(execution)
            db.commit()
            db.refresh(execution)
            logger.info(f"Created task execution {execution.id} for task {task_id}")
            return execution
        except Exception as e:
            logger.error(f"Failed to create task execution for task {task_id}: {e}")
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def update_task_execution(execution: TaskExecution) -> TaskExecution:
        """
        Update a task execution record.

        Args:
            execution: TaskExecution model with updated fields

        Returns:
            Updated TaskExecution record
        """
        db = SessionLocal()
        try:
            # merge() returns the persistent instance attached to THIS session;
            # the passed-in `execution` is detached, so refresh the merged one.
            current = db.get(TaskExecution, execution.id, with_for_update=True)
            if current and current.state in ("FAILURE","CANCELLED","SUCCESS","TIMEOUT","SKIPPED"):
                return current
            merged = db.merge(execution)
            db.commit()
            db.refresh(merged)
            logger.info(f"Updated task execution {merged.id}")
            return merged
        except Exception as e:
            logger.error(f"Failed to update task execution {execution.id}: {e}")
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def update_execution_status(
        celery_task_id: str,
        state: str,
        stage: Optional[str] = None,
        effect: Optional[str] = None,
        error: Optional[str] = None,
        worker_id: Optional[str] = None,
        progress: Optional[float] = None,
        message: Optional[str] = None,
    ) -> Optional[TaskExecution]:
        """
        Update task execution status.

        Args:
            celery_task_id: Celery task ID
            state: New state (QUEUED, STARTED, SUCCESS, FAILURE, CANCELLED, TIMEOUT, SKIPPED)
            stage: Current processing stage
            effect: What changed (e.g., "created 100 apps")
            error: Error message if failed
            worker_id: Worker executing the task
            progress: Overall progress (0-100)
            message: What the task is doing, for people

        Returns:
            Updated TaskExecution or None if not found
        """
        import time

        db = SessionLocal()
        try:
            # Try to find execution with retries (for timing issues with record creation)
            execution = None
            for attempt in range(3):
                execution = db.query(TaskExecution).filter(
                    TaskExecution.celery_task_id == celery_task_id
                ).with_for_update().first()
                if execution:
                    break
                if attempt < 2:
                    time.sleep(0.1)  # Small delay before retry

            if not execution:
                logger.debug(f"Task execution not found for celery_task_id: {celery_task_id} (after retries)")
                return None

            if execution.state in ("FAILURE","CANCELLED","SUCCESS","TIMEOUT","SKIPPED"):
                return execution
            # Update state and dedicated fields
            execution.state = state
            if worker_id:
                execution.worker_id = worker_id

            if not execution.details:
                execution.details = {}

            # Aggregate repeated dataset stages across Azure subscriptions.
            if stage or state in ("SUCCESS", "FAILURE", "CANCELLED", "TIMEOUT", "SKIPPED"):
                now = datetime.now(timezone.utc)
                previous = execution.details.get("stage", "queue_and_startup")
                since = execution.details.pop("stage_started_at", None)
                started = datetime.fromisoformat(since) if since else execution.created_at
                durations = execution.details.setdefault("stage_seconds", {})
                elapsed = (now - started).total_seconds()
                durations[previous] = round(durations.get(previous, 0) + max(0, elapsed), 3)
                attributes.flag_modified(execution, "details")
            if stage:
                execution.details["stage_started_at"] = now.isoformat()
                execution.details["stage"] = stage
            if progress is not None:
                execution.details["progress"] = round(float(progress), 1)
            if message:
                execution.details["message"] = message
            if effect:
                execution.details["effect"] = effect
            if error:
                execution.details["error"] = error

            # Mark the JSON field as modified for SQLAlchemy
            if any([stage, effect, error, message]) or progress is not None:
                attributes.flag_modified(execution, "details")

            # Set completion timestamp if task is done
            if state in ["SUCCESS", "FAILURE", "CANCELLED", "TIMEOUT", "SKIPPED"]:
                execution.completed_at = datetime.now(timezone.utc)

            db.commit()
            db.refresh(execution)
            logger.info(f"Updated task execution {execution.id} state to {state}")
            return execution
        except Exception as e:
            logger.error(f"Failed to update task execution for celery_task_id {celery_task_id}: {e}")
            db.rollback()
            return None
        finally:
            db.close()

    @staticmethod
    def get_execution_by_celery_id(celery_task_id: str) -> Optional[TaskExecution]:
        """Get task execution by Celery task ID."""
        db = SessionLocal()
        try:
            execution = db.query(TaskExecution).filter(
                TaskExecution.celery_task_id == celery_task_id
            ).first()
            return execution
        finally:
            db.close()

    @staticmethod
    def get_execution_by_id(execution_id: int) -> Optional[TaskExecution]:
        """Get task execution by execution ID."""
        db = SessionLocal()
        try:
            execution = db.query(TaskExecution).filter(TaskExecution.id == execution_id).first()
            return execution
        finally:
            db.close()

    @staticmethod
    def reap_orphaned(
        hostname: str, db: Optional[Session] = None,
        reason: str = "Worker restarted before the task finished",
    ) -> list[int]:
        """Fail executions a restarted or lost worker left behind.

        Called when the worker named `hostname` starts, or is removed after being
        offline for too long: nothing can still be running under that name, so any STARTED execution recorded for it was
        killed (watchmedo restart, deploy, OOM) before it could report. Azure
        polls also leave coverage rows in Running; those become Partial, as
        the poll's own interruption path does.
        """
        from app.models.db import Coverage, Task

        own = db is None
        db = db or SessionLocal()
        try:
            orphans = (
                db.query(TaskExecution)
                .filter(TaskExecution.state == "STARTED", TaskExecution.worker_id == hostname)
                .all()
            )
            now = datetime.now(timezone.utc)
            for execution in orphans:
                from app.models.db.task_execution_log import TaskExecutionLog
                db.add(TaskExecutionLog(task_execution_id=execution.id,level="ERROR",message=reason))
                execution.state = "FAILURE"
                execution.completed_at = now
                execution.details = {
                    **(execution.details or {}),
                    "error": reason,
                }
                task = db.get(Task, execution.task_id)
                if task and task.task_definition_name.endswith("FullAzurePollTask"):
                    db.query(Coverage).filter_by(
                        platform_id=task.platform_id, state="Running"
                    ).update({"state": "Partial"})
            db.commit()
            if orphans:
                logger.warning(f"Marked orphaned executions as failed: {[e.id for e in orphans]}")
            return [e.id for e in orphans]
        except Exception as e:
            logger.error(f"Failed to reap orphaned executions for {hostname}: {e}")
            db.rollback()
            return []
        finally:
            if own:
                db.close()

    @staticmethod
    def record_error(
        celery_task_id: str,
        error_message: str,
        stack_trace: Optional[str] = None,
    ) -> Optional[TaskExecution]:
        """
        Record error for a failed task execution.

        Args:
            celery_task_id: Celery task ID
            error_message: Human-readable error message
            stack_trace: Full stack trace

        Returns:
            Updated TaskExecution or None if not found
        """
        import time

        db = SessionLocal()
        try:
            # Try to find execution with retries (for timing issues with record creation)
            execution = None
            for attempt in range(3):
                execution = db.query(TaskExecution).filter(
                    TaskExecution.celery_task_id == celery_task_id
                ).first()
                if execution:
                    break
                if attempt < 2:
                    time.sleep(0.1)  # Small delay before retry

            if not execution:
                logger.debug(f"Task execution not found for celery_task_id: {celery_task_id} (after retries)")
                return None

            db.refresh(execution, with_for_update=True)
            if execution.state in ("CANCELLED","SUCCESS","TIMEOUT","SKIPPED","FAILURE"):
                return execution
            if not execution.details:
                execution.details = {}

            execution.details["error"] = error_message
            if stack_trace:
                execution.details["stack_trace"] = stack_trace

            # Mark the JSON field as modified for SQLAlchemy
            attributes.flag_modified(execution, "details")

            execution.state = "FAILURE"
            execution.completed_at = datetime.now(timezone.utc)

            db.commit()
            db.refresh(execution)
            logger.info(f"Recorded error for task execution {execution.id}")
            return execution
        except Exception as e:
            logger.error(f"Failed to record error for celery_task_id {celery_task_id}: {e}")
            db.rollback()
            return None
        finally:
            db.close()
