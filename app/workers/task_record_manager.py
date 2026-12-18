"""
Centralized manager for task record modifications.

This module handles all modifications to task records in PostgreSQL.
In the future, this can be replaced with API calls for remote worker scenarios.

Key Methods:
- create_task_record(): Called when task starts
- update_task_status(): Called on success/failure/retry
- update_progress(): Called during task execution for progress tracking

Design: All database operations go through these methods, so remote workers
can eventually call backend API endpoints instead of direct DB access.
"""

import logging
from datetime import datetime
from typing import Any, Optional

from app.db.postgres import SessionLocal
from app.models.db.task import Task

logger = logging.getLogger(__name__)


class TaskRecordManager:
    """Manages all task record operations in PostgreSQL."""

    @staticmethod
    def create_task_record(
        task_id: str,
        task_name: Optional[str] = None,
        args: Optional[list] = None,
        kwargs: Optional[dict] = None,
        worker_id: Optional[str] = None,
        queue_name: Optional[str] = None,
    ) -> None:
        """
        Create a new task execution record.

        Called when task starts (before_start hook).

        Args:
            task_id: Celery task ID
            task_name: Name of the task (optional, can be None)
            args: Task arguments
            kwargs: Task keyword arguments
            worker_id: ID of the worker executing the task
            queue_name: Name of the queue the task was routed to
        """
        db = SessionLocal()
        try:
            task_record = Task(
                task_id=task_id,
                task_name=task_name,
                status="STARTED",
                args=args,
                kwargs=kwargs,
                started_at=datetime.utcnow(),
                worker_id=worker_id,
                queue_name=queue_name,
            )
            db.add(task_record)
            db.commit()
            logger.info(f"Created task record for {task_id}")
        except Exception as e:
            logger.error(f"Failed to create task execution record for {task_id}: {e}")
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def update_task_status(
        task_id: str,
        status: str,
        result: Optional[Any] = None,
        error_message: Optional[str] = None,
        traceback: Optional[str] = None,
        retry_count: int = 0,
    ) -> None:
        """
        Update task execution status.

        Called on task completion (success/failure/retry).

        Args:
            task_id: Celery task ID
            status: New status (SUCCESS, FAILURE, RETRY)
            result: Task result (for SUCCESS)
            error_message: Error message (for FAILURE/RETRY)
            traceback: Full traceback (for FAILURE/RETRY)
            retry_count: Number of retries
        """
        db = SessionLocal()
        try:
            task_record = db.query(Task).filter(Task.task_id == task_id).first()
            if task_record:
                task_record.status = status
                task_record.completed_at = datetime.utcnow() if status in ["SUCCESS", "FAILURE"] else None
                if result is not None:
                    task_record.result = (
                        result if isinstance(result, (dict, list, str, int, float, bool, type(None))) else str(result)
                    )
                if error_message is not None:
                    task_record.error_message = error_message
                if traceback is not None:
                    task_record.traceback = traceback
                if retry_count > 0:
                    task_record.retry_count = retry_count

                db.commit()
                logger.info(f"Updated task {task_id} status to {status}")
            else:
                logger.warning(f"Task record not found for {task_id}")
        except Exception as e:
            logger.error(f"Failed to update task status for {task_id}: {e}")
            db.rollback()
            raise
        finally:
            db.close()
