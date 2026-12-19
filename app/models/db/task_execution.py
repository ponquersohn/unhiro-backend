"""TaskExecution model - execution records for tasks."""

from app.db.postgres import Base
from app.models.db.table_names import TABLE_TASK_EXECUTIONS, TABLE_TASKS
from sqlalchemy import (JSON, Column, DateTime, ForeignKey, Index, Integer,
                        String)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func


class TaskExecution(Base):
    """Execution record for a Task."""

    __tablename__ = TABLE_TASK_EXECUTIONS

    id = Column(Integer, primary_key=True, index=True)

    # References
    task_id = Column(
        Integer,
        ForeignKey(f"{TABLE_TASKS}.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Execution status
    state = Column(String(50), nullable=False)
    # Values: QUEUED, STARTED, SUCCESS, FAILURE, CANCELLED, TIMEOUT, SKIPPED

    # Worker and Celery correlation
    celery_task_id = Column(String(255), nullable=True)
    worker_id = Column(String(255), nullable=True)
    scheduled_for = Column(DateTime(timezone=True), nullable=True)
    dispatched_at = Column(DateTime(timezone=True), nullable=True)

    # Flexible JSON for platform/task-specific data
    details = Column(JSON, nullable=False, default={})
    # Contains:
    # {
    #   "trigger": "connection_test",         -- Only when not a manual or scheduled run
    #   "stage": "data_collection",           -- Current/completed stage
    #   "progress": 40, "message": "...",     -- Last reported progress
    #   "effect": "created 100 apps",         -- What changed
    #   "summary": {                          -- Last successful run info
    #     "last_successful_run": "2025-11-27T10:30:00",
    #     "duration_seconds": 450,
    #     "items_processed": 100
    #   },
    #   "error": "Connection timeout",        -- Error message if failed
    #   ... (platform/task specific fields)
    # }

    # Timing
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True, index=True)

    # Relationships
    task = relationship("Task", back_populates="executions")
    logs = relationship("TaskExecutionLog", back_populates="task_execution", cascade="all, delete-orphan")

    # Indexes
    __table_args__ = (
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_task", "task_id"),
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_state", "state"),
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_celery_task_id", "celery_task_id"),
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_worker_id", "worker_id"),
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_created", "created_at"),
        Index(f"ix_{TABLE_TASK_EXECUTIONS}_completed", "completed_at"),
    )

    def __repr__(self):
        return f"<TaskExecution(id={self.id}, task_id={self.task_id}, state={self.state})>"
