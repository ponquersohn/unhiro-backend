"""Service for worker management and monitoring operations."""

import logging
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from app.models.db.worker import Worker
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class WorkerService:
    """Service for worker operations."""

    def __init__(self, db: Session):
        self.db = db

    def list_workers(
        self,
        skip: int = 0,
        limit: int = 50,
        status: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> Tuple[List[Worker], int]:
        """
        List workers with optional filtering and pagination.

        Args:
            skip: Number of records to skip (for pagination)
            limit: Maximum number of records to return
            status: Filter by worker status (online, offline, draining)
            hostname: Filter by hostname (partial match)

        Returns:
            Tuple of (workers list, total count)
        """
        query = self.db.query(Worker)

        # Apply filters
        if status:
            query = query.filter(Worker.status == status)

        if hostname:
            query = query.filter(Worker.hostname.ilike(f"%{hostname}%"))

        # Mark workers offline if no heartbeat in last 2 minutes
        self._update_offline_status()

        # Count total before pagination
        total = query.count()

        # Apply pagination and ordering
        workers = query.order_by(Worker.last_heartbeat.desc()).offset(skip).limit(limit).all()

        return workers, total

    def get_worker(self, worker_id: str) -> Optional[Worker]:
        """
        Get a specific worker by ID.

        Args:
            worker_id: Worker ID (hostname@pid format)

        Returns:
            Worker object or None if not found
        """
        return self.db.query(Worker).filter(Worker.worker_id == worker_id).first()

    def _update_offline_status(self) -> None:
        """
        Update worker status to offline if no heartbeat in last 2 minutes.

        This is called on every list operation to keep status current.
        """
        now = datetime.now(timezone.utc)
        # Get all non-offline workers and check their heartbeat in Python
        workers = self.db.query(Worker).filter(Worker.status != "offline").all()

        updated = False
        for worker in workers:
            if (now - worker.last_heartbeat).total_seconds() > 120:
                worker.status = "offline"
                updated = True

        if updated:
            self.db.commit()
