"""API Routes for Task Configuration Management

Endpoints for managing task configurations (/settings/tasks/*) - CRUD operations
for configuring tasks on platforms.
"""

import logging
from datetime import datetime, timezone
from typing import Optional

from app.api.common import PaginatedResponse, PaginationParams
from app.api.schemas.tasks import AnyTask, TaskRequest
from app.db.postgres import get_db
from app.integrations.registry import PlatformRegistry
from app.models.db.task_execution import TaskExecution
from app.services.task_execution_service import TaskExecutionService
from app.services.task_service import TaskService
from app.services.scheduler_service import SCHEDULER_NAME, queue_run, deliver_queued
from app.models.db.platform import Platform
from app.models.db.task import Task
from app.models.db.task_execution_log import TaskExecutionLog
from app.workers.worker_config import app as celery_app
from fastapi import Request, APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/settings/tasks/{task_id}/executions")
def execution_history(task_id: int, db=Depends(get_db), pagination: PaginationParams = Depends()):
    if not db.get(Task, task_id):
        raise HTTPException(404, "Task not found")
    query = db.query(TaskExecution).filter(TaskExecution.task_id == task_id)
    total = query.count()
    runs = query.order_by(TaskExecution.created_at.desc(), TaskExecution.id.desc()).offset(pagination.skip).limit(pagination.page_size).all()
    return PaginatedResponse.create(items=[{"id": run.id, "state": run.state,
        "created_at": run.created_at.isoformat(), "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "scheduled_for": run.scheduled_for.isoformat() if run.scheduled_for else None,
        "details": run.details} for run in runs], total=total, page=pagination.page, page_size=pagination.page_size)


@router.get("/settings/tasks", response_model=PaginatedResponse[AnyTask])
def list_tasks(
    db=Depends(get_db),
    pagination: PaginationParams = Depends(),
    platform_id: Optional[int] = Query(None, description="Filter by platform ID"),
    enabled_only: bool = False,
):
    """
    List all configured tasks with pagination.

    **Parameters:**
    - `page`: Page number (starting from 1, default: 1)
    - `page_size`: Items per page (max 100, default: 50)
    - `platform_id`: Filter by platform ID (optional)
    - `enabled_only`: If true, return only enabled tasks

    **Returns:**
    Paginated list of task configurations.
    """
    service = TaskService(db)
    tasks, total = service.list_tasks(
        platform_id=platform_id,
        skip=pagination.skip,
        limit=pagination.limit,
        enabled_only=enabled_only,
    )
    return PaginatedResponse.create(items=tasks, total=total, page=pagination.page, page_size=pagination.page_size)


@router.post("/settings/tasks", status_code=201, response_model=AnyTask)
def create_task(
    request: TaskRequest,
    db=Depends(get_db),
):
    """
    Create a new task configuration.

    **Request Body:**
    - Discriminated union supporting task types by `task_definition_name`:
      - `full_entraid_data_poll`: Full EntraID data poll task

    **Parameters:**
    - `platform_id`: ID of the platform this task belongs to
    - `enabled`: Whether the task is enabled (default: true)
    - `schedule`: Cron schedule (optional, e.g., '0 */6 * * *' for every 6 hours)
    - `credential_id`: ID of credential to use for this task (optional)
    - `config`: Task-specific configuration (optional)

    **Returns:** 201 Created with the saved task configuration.
    """
    try:
        service = TaskService(db)
        task = service.create_task(request.task)
        return task
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create task: {e}")
        raise HTTPException(status_code=500, detail="Failed to create task")


@router.get("/settings/tasks/{task_id}", response_model=AnyTask)
def get_task(
    task_id: int,
    db=Depends(get_db),
):
    """
    Get a specific task configuration by ID.

    **Returns:** Task configuration with all fields.
    """
    service = TaskService(db)
    task = service.get_task(task_id)

    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    return task


@router.put("/settings/tasks/{task_id}", response_model=AnyTask)
def update_task(
    task_id: int,
    request: TaskRequest,
    db=Depends(get_db),
):
    """
    Update an existing task configuration.

    **Parameters:**
    - `enabled`: Enable/disable task (optional)
    - `schedule`: Update cron schedule (optional)
    - `credential_id`: Update credential assignment (optional)
    - `config`: Update task-specific configuration (optional)

    **Note:** Task definition type cannot be changed after creation.

    **Returns:** Updated task configuration.
    """
    try:
        service = TaskService(db)

        # Verify task exists
        existing = service.get_task(task_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Task not found")

        # Ensure task definition type matches (cannot change type)
        if request.task.task_definition_name != existing.task_definition_name:
            raise HTTPException(
                status_code=400,
                detail="Cannot change task definition type",
            )

        task = service.update_task(task_id, request.task)

        if not task:
            raise HTTPException(status_code=404, detail="Task not found")

        return task
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update task {task_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update task")


@router.delete("/settings/tasks/{task_id}", status_code=204)
def delete_task(
    task_id: int,
    db=Depends(get_db),
):
    """Delete a task configuration."""
    try:
        service = TaskService(db)
        success = service.delete_task(task_id)

        if not success:
            raise HTTPException(status_code=404, detail="Task not found")
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to delete task {task_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete task")


class TaskExecutionResponse(BaseModel):
    """Response schema for task execution."""

    execution_id: int
    task_id: int
    celery_task_id: str
    state: str
    created_at: str
    message: str


@router.post("/settings/tasks/{task_id}/start", response_model=TaskExecutionResponse, status_code=202)
def start_task(
    request: Request,
    task_id: int,
    db=Depends(get_db),
):
    """
    Start execution of a configured task.

    **Parameters:**
    - `task_id`: ID of the task configuration to execute

    **Returns:** 202 Accepted with execution tracking details.
    Task progress can be tracked via execution_id.

    **Execution Flow:**
    1. Task configuration is queued in Celery
    2. TaskExecution record is created to track progress
    3. Worker processes the task and updates status automatically
    """
    try:
        service = TaskService(db)
        task = service.get_task(task_id)

        if not task:
            raise HTTPException(status_code=404, detail="Task not found")

        if not task.enabled:
            raise HTTPException(status_code=400, detail="Task is disabled. Enable it before running.")

        if task.task_definition_name == SCHEDULER_NAME:
            record = db.get(Task, task_id)
            record.desired_running = True
            db.commit()  # a worker's scheduler thread takes the lease within seconds
            return TaskExecutionResponse(execution_id=0, task_id=task_id, celery_task_id="", state="STARTED", created_at=datetime.now(timezone.utc).isoformat(), message="Scheduler requested")

        if not db.get(Platform, task.platform_id).enabled:
            raise HTTPException(status_code=400, detail="The platform is disabled. Enable it before running.")

        # Reject if an execution is already active for this task
        active_execution = (
            db.query(TaskExecution)
            .filter(TaskExecution.task_id == task_id)
            .filter(TaskExecution.state.in_(["QUEUED", "STARTED"]))
            .first()
        )
        if active_execution:
            raise HTTPException(
                status_code=409,
                detail=f"Task already has an active execution (id={active_execution.id}, state={active_execution.state})",
            )

        # Find the platform task from registry
        registry = PlatformRegistry()
        platform_type, integration_task = registry.find_task_by_name(task.task_definition_name)

        if not integration_task:
            logger.error(f"Task definition '{task.task_definition_name}' not found in registry")
            raise HTTPException(status_code=400, detail=f"Task definition '{task.task_definition_name}' not found")

        required = {"azure_devops":"azure_devops.collection.execute","entraid":"entraid.collection.execute","azure":"azure.collection.execute","cyera":"cyera.import.execute","active_directory":"active_directory.collection.execute","aws":"aws.collection.execute","system":"risk.evaluate"}.get(platform_type)
        if required not in request.state.user["capabilities"]:
            raise HTTPException(403)

        execution = queue_run(db, db.get(Task, task_id))
        if not execution:
            raise HTTPException(status_code=409, detail="Task already has an active execution")
        deliver_queued()
        celery_task_id = execution.celery_task_id

        return TaskExecutionResponse(
            execution_id=execution.id,
            task_id=task_id,
            celery_task_id=celery_task_id,
            state=execution.state,
            created_at=execution.created_at.isoformat(),
            message=f"Task queued successfully. Execution ID: {execution.id}",
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to start task {task_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to start task")


@router.post("/settings/tasks/{task_id}/cancel", response_model=TaskExecutionResponse, status_code=200)
def cancel_task(
    task_id: int,
    db=Depends(get_db),
):
    """
    Cancel a running task execution.

    **Parameters:**
    - `task_id`: ID of the task configuration

    **Returns:** Updated task execution status.

    **Behavior:**
    - Finds the most recent running execution for this task
    - Sends cancellation signal to Celery worker
    - Updates execution state to CANCELLED
    """
    try:
        service = TaskService(db)
        task = service.get_task(task_id)

        if not task:
            raise HTTPException(status_code=404, detail="Task not found")
        if task.task_definition_name == SCHEDULER_NAME:
            record = db.get(Task, task_id)
            record.desired_running = False
            record.lease_expires_at = None
            db.commit()
            return TaskExecutionResponse(execution_id=0, task_id=task_id, celery_task_id="", state="STOPPED", created_at=datetime.now(timezone.utc).isoformat(), message="Scheduler stopped")

        # Find the most recent active execution
        execution = (
            db.query(TaskExecution)
            .filter(TaskExecution.task_id == task_id)
            .filter(TaskExecution.state.in_(["QUEUED", "STARTED"]))
            .order_by(TaskExecution.created_at.desc())
            .first()
        )

        if not execution:
            raise HTTPException(status_code=404, detail="No active execution found for this task")

        celery_task_id = execution.celery_task_id
        if not celery_task_id:
            raise HTTPException(status_code=400, detail="Cannot find Celery task ID for execution")

        # Revoke the Celery task
        try:
            from app.integrations.azure.temporary import cancel

            cancel(celery_task_id)
            celery_app.control.revoke(
                celery_task_id, terminate=not task.task_definition_name.endswith("FullAzurePollTask")
            )
        except Exception as e:
            logger.error(f"Failed to revoke Celery task {celery_task_id}: {e}")
            raise HTTPException(status_code=500, detail=f"Failed to cancel task: {str(e)}")

        # Update execution state
        TaskExecutionService.update_execution_status(
            celery_task_id=celery_task_id,
            state="CANCELLED",
        )
        # The worker process is stopped, so it cannot write this itself.
        db.add(TaskExecutionLog(task_execution_id=execution.id, level="WARNING", message="Cancelled by a user"))
        db.commit()

        # Get updated execution
        execution = TaskExecutionService.get_execution_by_celery_id(celery_task_id)

        return TaskExecutionResponse(
            execution_id=execution.id,
            task_id=task_id,
            celery_task_id=celery_task_id,
            state=execution.state,
            created_at=execution.created_at.isoformat(),
            message="Task cancellation requested",
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to cancel task {task_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to cancel task")
