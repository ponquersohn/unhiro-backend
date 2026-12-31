"""Service for task management operations."""

import logging
from typing import List, Optional, Tuple

from app.api.schemas.tasks import AllTasks, AnyTask
from app.core.config import settings
from app.models.db.platform import Platform
from app.models.db.task import Task
from app.services.run_service import recent_by_task
from app.services.linking import LINK_TASK
from app.services.scheduler_service import SCHEDULER_NAME, next_occurrence
from datetime import datetime, timezone
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class TaskService:
    """Service for task operations."""

    def __init__(self, db: Session):
        self.db = db

    # ========================================================================
    # Task Configuration Schema Conversion Methods
    # ========================================================================

    def task_to_db_task(self, task: AnyTask) -> Task:
        """Convert a Pydantic task schema to a database Task model."""
        db_task = Task(
            platform_id=task.platform_id,
            task_definition_name=task.task_definition_name,
            enabled=task.enabled,
            schedule=task.schedule,
            credential_id=task.credential_id,
            config=task.config or {},
            created_at=task.created_at,
            updated_at=task.updated_at,
            created_by=task.created_by,
            updated_by=task.updated_by,
        )
        if hasattr(task, "id") and task.id:
            db_task.id = task.id

        return db_task

    def task_from_db_task(self, db_task: Task) -> AnyTask:
        """Convert a database Task model to a Pydantic task schema."""
        task_class = AllTasks.get(db_task.task_definition_name)  # type: ignore

        if not task_class:
            raise ValueError(f"Unknown task type: {db_task.task_definition_name}")

        # Create task instance with metadata fields
        task = task_class(
            id=db_task.id,
            platform_id=db_task.platform_id,
            enabled=db_task.enabled,
            schedule=db_task.schedule,
            next_run_at=db_task.next_run_at,
            desired_running=db_task.desired_running,
            lease_expires_at=db_task.lease_expires_at,
            credential_id=db_task.credential_id,
            config=db_task.config,
            created_at=db_task.created_at,
            updated_at=db_task.updated_at,
            created_by=db_task.created_by,
            updated_by=db_task.updated_by,
        )

        return task

    # ========================================================================
    # Task Configuration CRUD Operations
    # ========================================================================

    def _validate_platform_not_system(self, platform_id: int) -> None:
        """
        Validate that the platform is not a system platform.

        Args:
            platform_id: Platform ID to check

        Raises:
            ValueError: If platform is a system platform
        """
        platform = self.db.query(Platform).filter(Platform.id == platform_id).first()
        if not platform or platform.platform_type == "anthropic":
            raise ValueError(f"Platform {platform_id} not found")

        if platform.platform_type == "system" and not settings.SHOW_SYSTEM_DATA:
            raise ValueError(
                "Cannot manage tasks for system platform. " "System platform is built-in and not user-configurable."
            )

    def list_tasks(
        self,
        platform_id: Optional[int] = None,
        skip: int = 0,
        limit: int = 50,
        enabled_only: bool = False,
    ) -> Tuple[List[AnyTask], int]:
        """
        List configured tasks with optional filtering.

        Args:
            platform_id: Filter by platform ID
            skip: Number of records to skip (for pagination)
            limit: Maximum number of records to return
            enabled_only: If True, return only enabled tasks

        Returns:
            Tuple of (tasks, total_count) where tasks are AnyTask objects
        """
        query = self.db.query(Task).join(Platform)

        if platform_id is not None:
            query = query.filter(Task.platform_id == platform_id)

        if enabled_only:
            query = query.filter(Task.enabled.is_(True))

        # Exclude system platform tasks if SHOW_SYSTEM_DATA is disabled
        if not settings.SHOW_SYSTEM_DATA:
            query = query.filter((Platform.is_system.is_(False)) | Task.task_definition_name.in_((SCHEDULER_NAME, LINK_TASK)))

        total = query.count()
        db_tasks = query.order_by(Platform.display_name, Task.id).offset(skip).limit(limit).all()
        tasks = [self.task_from_db_task(t) for t in db_tasks]
        recent = recent_by_task(self.db, [t.id for t in tasks])
        for task in tasks:
            task.recent_runs = recent.get(task.id, [])

        return tasks, total

    def get_task(self, task_id: int) -> Optional[AnyTask]:
        """Get a specific task by ID."""
        db_task = self.db.query(Task).filter(Task.id == task_id).first()
        if not db_task:
            return None
        return self.task_from_db_task(db_task)

    def _validate_schedule(self, task):
        if task.schedule:
            next_occurrence(task.schedule, datetime.now(timezone.utc))
        if not task.schedule or not task.task_definition_name.endswith(
            ("FullAzurePollTask", "FullEntraPollTask")
        ):
            return
        from app.models.db import Credential

        cred = self.db.get(Credential, task.credential_id) if task.credential_id else None
        if (
            not cred
            or not cred.enabled
            or cred.credential_type
            not in {"client_secret", "certificate", "msi", "azure_cli", "workload_identity"}
        ):
            raise ValueError("Scheduled polling requires a renewable Microsoft credential")

    def create_task(self, task_data: AnyTask) -> AnyTask:
        """
        Create a new task configuration.

        Args:
            task_data: Task configuration data

        Returns:
            Created AnyTask object

        Raises:
            ValueError: If platform is a system platform or not found
        """
        if task_data.task_definition_name == SCHEDULER_NAME:
            raise ValueError("Scheduler is a built-in task")
        # Validate platform is not system platform
        self._validate_platform_not_system(task_data.platform_id)

        self._validate_schedule(task_data)
        db_task = self.task_to_db_task(task_data)
        db_task.next_run_at = next_occurrence(task_data.schedule, datetime.now(timezone.utc)) if task_data.enabled and task_data.schedule else None
        self.db.add(db_task)
        self.db.commit()
        self.db.refresh(db_task)
        return self.task_from_db_task(db_task)

    def update_task(
        self,
        task_id: int,
        task_data: AnyTask,
    ) -> Optional[AnyTask]:
        """
        Update an existing task configuration.

        Args:
            task_id: Task ID to update
            task_data: Updated task configuration data

        Returns:
            Updated AnyTask object or None if not found

        Raises:
            ValueError: If platform is a system platform
        """
        db_task = self.db.query(Task).filter(Task.id == task_id).first()
        if not db_task:
            return None
        if db_task.task_definition_name == SCHEDULER_NAME:
            raise ValueError("Scheduler is managed with start and stop controls")

        # Validate platform is not system platform
        self._validate_platform_not_system(db_task.platform_id)

        self._validate_schedule(task_data)
        # Update fields
        db_task.enabled = task_data.enabled
        db_task.schedule = task_data.schedule
        db_task.next_run_at = next_occurrence(task_data.schedule, datetime.now(timezone.utc)) if task_data.enabled and task_data.schedule else None
        db_task.credential_id = task_data.credential_id
        db_task.config = task_data.config

        self.db.commit()
        self.db.refresh(db_task)
        return self.task_from_db_task(db_task)

    def delete_task(self, task_id: int) -> bool:
        """
        Delete a task configuration.

        Args:
            task_id: Task ID to delete

        Returns:
            True if deleted, False if not found

        Raises:
            ValueError: If platform is a system platform
        """
        db_task = self.db.query(Task).filter(Task.id == task_id).first()
        if not db_task:
            return False
        if db_task.task_definition_name == SCHEDULER_NAME:
            raise ValueError("Scheduler cannot be deleted")

        # Validate platform is not system platform
        self._validate_platform_not_system(db_task.platform_id)

        self.db.delete(db_task)
        self.db.commit()
        return True
