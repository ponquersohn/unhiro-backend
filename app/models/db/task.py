"""Task model - configured tasks for a platform."""

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import (TABLE_CREDENTIALS, TABLE_PLATFORMS,
                                       TABLE_TASKS)
from sqlalchemy import (JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer,
                        String, text)
from sqlalchemy.orm import relationship


class Task(Base, Auditable):
    """Configured task instance for a Platform."""

    __tablename__ = TABLE_TASKS

    id = Column(Integer, primary_key=True, index=True)

    # References
    platform_id = Column(
        Integer,
        ForeignKey(f"{TABLE_PLATFORMS}.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Task identification (from PlatformDefinition)
    task_definition_name = Column(String(500), nullable=False, index=True)
    # Example: 'app.integrations.entraid.tasks.full_poll'

    # Configuration
    enabled = Column(Boolean, nullable=False, default=True, index=True)

    # Schedule (cron or interval, nullable if task doesn't support scheduling)
    schedule = Column(String(100), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    desired_running = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    lease_owner = Column(String(255), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    # Example: '0 */6 * * *' (every 6 hours)

    # Task-specific configuration (JSON)
    config = Column(JSON, nullable=True)

    # Credential assignment
    credential_id = Column(
        Integer,
        ForeignKey(f"{TABLE_CREDENTIALS}.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # Audit trail

    # Relationships
    platform = relationship("Platform", back_populates="tasks")
    credential = relationship("Credential", back_populates="tasks")
    executions = relationship("TaskExecution", back_populates="task", cascade="all, delete-orphan")

    # Indexes
    __table_args__ = (
        Index(f"ix_{TABLE_TASKS}_platform", "platform_id"),
        Index(f"ix_{TABLE_TASKS}_definition", "task_definition_name"),
        Index(f"ix_{TABLE_TASKS}_credential", "credential_id"),
        Index(f"ix_{TABLE_TASKS}_platform_definition", "platform_id", "task_definition_name", unique=True),
    )

    def __repr__(self):
        return f"<Task(id={self.id}, platform_id={self.platform_id}, task_definition_name={self.task_definition_name})>"
