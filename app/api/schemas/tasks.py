"""Pydantic schemas for Celery task execution tracking and task configuration."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union, get_args

from app.api.schemas.base import AuditableSchema
from pydantic import BaseModel, Field


class TaskStageResponse(BaseModel):
    """Response schema for task execution stage progress."""

    id: int
    task_id: str
    stage_name: str
    progress_percent: float = Field(
        ..., ge=0, le=100, description="Progress percentage (0-100)"
    )
    message: Optional[str] = None
    timestamp: datetime

    class Config:
        from_attributes = True


class TaskResponse(BaseModel):
    """Response schema for task execution listing."""

    task_id: str
    task_name: str
    status: str = Field(
        ..., description="PENDING, STARTED, SUCCESS, FAILURE, RETRY, REVOKED"
    )
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    retry_count: int = 0
    worker_id: Optional[str] = None
    queue_name: Optional[str] = None

    class Config:
        from_attributes = True


class TaskDetailResponse(BaseModel):
    """Detailed response schema for a single task execution including stages."""

    task_id: str
    task_name: str
    status: str
    args: Optional[List[Any]] = None
    kwargs: Optional[dict] = None
    result: Optional[Any] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    traceback: Optional[str] = None
    retry_count: int = 0
    worker_id: Optional[str] = None
    queue_name: Optional[str] = None
    stages: List[TaskStageResponse] = []

    class Config:
        from_attributes = True


class WorkerResponse(BaseModel):
    """Response schema for worker information."""

    worker_id: str
    name: Optional[str] = Field(None, description="Node name that runs refer to")
    hostname: str
    pid: Optional[int] = None
    queues: List[str]
    worker_group: Optional[str] = Field(None, description="UNHIRO_WORKER_GROUP; the parallelism set on the Workers page applies to the whole group")
    concurrency: int
    status: str = Field(..., description="online, offline, draining")
    last_heartbeat: datetime
    total_tasks_executed: int = 0
    total_tasks_failed: int = 0
    registered_at: datetime
    last_seen_at: datetime
    running: List[Dict[str, Any]] = Field([], description="Runs in progress on this worker")
    busy: int = Field(0, description="Slots running a task now")
    free: int = Field(0, description="Slots ready for another task")
    runs_scheduler: bool = Field(False, description="This worker runs the scheduler now (a thread beside the pool; it takes no slot)")
    wanted_concurrency: Optional[int] = Field(None, description="Parallelism set on the Workers page for this worker's group, if any")

    class Config:
        from_attributes = True


class WorkerConcurrencyRequest(BaseModel):
    """Tasks a worker runs at once. Kept for the worker's group, so its replacements and peers get it too."""

    name: str = Field(..., min_length=1, max_length=255, description="Node name of a worker in the group")
    concurrency: int = Field(..., ge=1, le=32)


class TaskStatsResponse(BaseModel):
    """Response schema for task execution statistics."""

    by_status: dict[str, int] = Field(..., description="Count of task executions by status")
    total_tasks: int
    active_workers: int


class TaskSubmitResponse(BaseModel):
    """Response schema for task submission."""

    task_id: str
    task_name: str
    status: str = "PENDING"
    message: str = "Task submitted successfully"


class TaskStageInfo(BaseModel):
    """Task execution stage progress information."""

    stage_name: str
    progress_percent: float = Field(
        ..., ge=0, le=100, description="Progress percentage (0-100)"
    )
    message: Optional[str] = None
    timestamp: datetime


class TaskProgress(BaseModel):
    """Task execution progress tracking information."""

    current_stage: str
    stage_progress: float = Field(
        ..., ge=0, le=100, description="Current stage progress (0-100)"
    )
    overall_progress: float = Field(
        ..., ge=0, le=100, description="Overall task progress (0-100)"
    )
    message: Optional[str] = None
    stages: List[TaskStageInfo] = []


class TaskResultMetadata(BaseModel):
    """Task execution result metadata."""

    status: Optional[str] = None
    message: Optional[str] = None
    details: Optional[dict] = None

    class Config:
        extra = "allow"  # Allow additional fields for flexibility


# ============================================================================
# Task Configuration Schemas (for task settings management)
# ============================================================================


class TaskBase(AuditableSchema):
    """Base task configuration model with common fields."""

    id: Optional[int] = Field(None, description="Task ID (set by database)")
    platform_id: int = Field(..., description="Platform ID this task belongs to")
    enabled: bool = Field(True, description="Whether the task is enabled")
    schedule: Optional[str] = Field(None, description="Cron schedule or interval (e.g., '0 */6 * * *')")
    next_run_at: Optional[datetime] = None
    desired_running: bool = False
    lease_expires_at: Optional[datetime] = None
    credential_id: Optional[int] = Field(None, description="Credential ID to use for this task")
    config: Optional[Dict[str, Any]] = Field(None, description="Task-specific configuration")
    recent_runs: List[Dict[str, Any]] = Field([], description="Read-only: latest runs, newest first")


class FullEntraPollTaskConfig(TaskBase):
    """Full EntraID data poll task configuration."""

    task_definition_name: Literal["app.integrations.entraid.tasks.full_poll.FullEntraPollTask"] = Field(
        "app.integrations.entraid.tasks.full_poll.FullEntraPollTask",
        description="Task definition identifier (full class path)"
    )

    class Config:
        from_attributes = True


class SystemTestTaskConfig(TaskBase):
    """System test task configuration."""

    task_definition_name: Literal["app.integrations.system.tasks.TestTask"] = Field(
        "app.integrations.system.tasks.TestTask",
        description="Task definition identifier (full class path)"
    )

    class Config:
        from_attributes = True


class SystemTestFailingTaskConfig(TaskBase):
    """System test failing task configuration."""

    task_definition_name: Literal["app.integrations.system.tasks.TestFailingTask"] = Field(
        "app.integrations.system.tasks.TestFailingTask",
        description="Task definition identifier (full class path)"
    )

    class Config:
        from_attributes = True


class DevOpsPollTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.azure_devops.tasks.DevOpsPollTask"] = (
        "app.integrations.azure_devops.tasks.DevOpsPollTask"
    )


class FullAzurePollTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.azure.tasks.full_poll.FullAzurePollTask"] = (
        "app.integrations.azure.tasks.full_poll.FullAzurePollTask"
    )


class CyeraImportTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.cyera.tasks.import_facts.CyeraImportTask"] = (
        "app.integrations.cyera.tasks.import_facts.CyeraImportTask"
    )


class ActiveDirectoryPollTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.active_directory.tasks.full_poll.ActiveDirectoryPollTask"] = (
        "app.integrations.active_directory.tasks.full_poll.ActiveDirectoryPollTask"
    )


class AWSPollTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.aws.tasks.full_poll.AWSPollTask"] = (
        "app.integrations.aws.tasks.full_poll.AWSPollTask"
    )


class LinkTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.system.tasks.LinkTask"] = "app.integrations.system.tasks.LinkTask"


class SchedulerTaskConfig(TaskBase):
    task_definition_name: Literal["app.integrations.system.tasks.SchedulerTask"] = "app.integrations.system.tasks.SchedulerTask"


AnyTask = Union[
    FullEntraPollTaskConfig,
    DevOpsPollTaskConfig,
    FullAzurePollTaskConfig,
    CyeraImportTaskConfig,
    AWSPollTaskConfig,
    ActiveDirectoryPollTaskConfig,
    LinkTaskConfig,
    SystemTestTaskConfig,
    SystemTestFailingTaskConfig,
    SchedulerTaskConfig,
]

AllTasks = {cls.model_fields["task_definition_name"].default: cls for cls in get_args(AnyTask)}


class TaskRequest(BaseModel):
    """Request schema for creating or updating a task."""

    task: AnyTask = Field(..., description="Task data with type-specific fields")
