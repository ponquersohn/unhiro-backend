"""Worker model - worker registration and monitoring."""

from app.db.postgres import Base
from app.models.db.table_names import TABLE_WORKER_SETTINGS, TABLE_WORKERS
from sqlalchemy import JSON, Boolean, Column, DateTime, Index, Integer, String
from sqlalchemy.sql import func


class Worker(Base):
    """Celery worker registration and health monitoring."""

    __tablename__ = TABLE_WORKERS

    worker_id = Column(String(255), primary_key=True)  # hostname@pid
    # Celery node name. Runs store it as their worker_id.
    name = Column(String(255), nullable=True, index=True)
    hostname = Column(String(255), nullable=False)
    pid = Column(Integer, nullable=True)

    # Worker configuration
    queues = Column(JSON, nullable=False)  # List of queue names this worker consumes
    concurrency = Column(Integer, nullable=False)  # Processes in the pool: tasks it can run at once
    busy = Column(Integer, nullable=False, default=0, server_default="0")  # Of those, running a task now
    # The scheduler loops for as long as it runs, so it keeps one of them.
    runs_scheduler = Column(Boolean, nullable=False, default=False, server_default="false")

    # Status
    status = Column(
        String(50), nullable=False, default="online"
    )  # online, offline, draining
    last_heartbeat = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

    # Statistics
    total_tasks_executed = Column(Integer, default=0)
    total_tasks_failed = Column(Integer, default=0)

    # Lifecycle
    registered_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    # Indexes
    __table_args__ = (Index(f"ix_{TABLE_WORKERS}_status_heartbeat", "status", "last_heartbeat"),)

    def __repr__(self):
        return f"<Worker(worker_id={self.worker_id}, status={self.status}, queues={self.queues})>"


class WorkerSetting(Base):
    """Settings kept for a worker's node name, which survives restarts."""

    __tablename__ = TABLE_WORKER_SETTINGS

    name = Column(String(255), primary_key=True)
    concurrency = Column(Integer, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
