"""TaskExecutionLog model - execution logs for task executions."""

from app.db.postgres import Base
from app.models.db.table_names import (TABLE_TASK_EXECUTION_LOGS,
                                       TABLE_TASK_EXECUTIONS)
from sqlalchemy import (Column, DateTime, ForeignKey, Index, Integer, String,
                        Text)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func


class TaskExecutionLog(Base):
    """Log entries for a TaskExecution."""

    __tablename__ = TABLE_TASK_EXECUTION_LOGS

    id = Column(Integer, primary_key=True, index=True)

    # References
    task_execution_id = Column(
        Integer,
        ForeignKey(f"{TABLE_TASK_EXECUTIONS}.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Log level
    level = Column(String(20), nullable=False)
    # Values: DEBUG, INFO, WARNING, ERROR, CRITICAL

    # Log message
    message = Column(Text, nullable=False)

    # Optional context for debugging
    context = Column(Text, nullable=True)

    # Timing
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    # Relationships
    task_execution = relationship("TaskExecution", back_populates="logs")

    # Indexes
    __table_args__ = (
        Index(f"ix_{TABLE_TASK_EXECUTION_LOGS}_execution", "task_execution_id"),
        Index(f"ix_{TABLE_TASK_EXECUTION_LOGS}_level", "level"),
        Index(f"ix_{TABLE_TASK_EXECUTION_LOGS}_created", "created_at"),
        Index(f"ix_{TABLE_TASK_EXECUTION_LOGS}_execution_level", "task_execution_id", "level"),
    )

    def __repr__(self):
        return f"<TaskExecutionLog(id={self.id}, task_execution_id={self.task_execution_id}, level={self.level})>"
