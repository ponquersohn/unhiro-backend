"""API endpoints for worker management and monitoring."""

import logging
from typing import Optional

from app.api.common import PaginatedResponse, PaginationParams
from app.api.schemas.tasks import TaskStatsResponse, WorkerConcurrencyRequest, WorkerResponse
from app.db.postgres import get_db
from app.models.db.task_execution import TaskExecution
from app.models.db.worker import Worker
from app.services.worker_service import WorkerService
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/settings/workers", response_model=PaginatedResponse[WorkerResponse])
def list_workers(
    db: Session = Depends(get_db),
    pagination: PaginationParams = Depends(),
    status: Optional[str] = Query(None, description="Filter by worker status (online, offline, draining)"),
    hostname: Optional[str] = Query(None, description="Filter by hostname (partial match)"),
):
    """
    List all registered workers with their status and pagination.

    **Parameters:**
    - `page`: Page number (starting from 1, default: 1)
    - `page_size`: Items per page (max 100, default: 50)
    - `status`: Filter by worker status (online, offline, draining)
    - `hostname`: Filter by hostname (partial match)

    **Returns:**
    Paginated list of workers with status, queue info, and statistics.
    """
    try:
        service = WorkerService(db)
        workers, total = service.list_workers(
            skip=pagination.skip,
            limit=pagination.limit,
            status=status,
            hostname=hostname,
        )
        return PaginatedResponse.create(
            items=workers, total=total, page=pagination.page, page_size=pagination.page_size
        )
    except Exception as e:
        logger.error(f"Failed to list workers: {e}")
        raise HTTPException(status_code=500, detail="Failed to list workers")


@router.get("/settings/workers/stats", response_model=TaskStatsResponse)
def get_worker_stats(db: Session = Depends(get_db)):
    """
    Get task and worker statistics summary.

    Returns counts of task executions by status, total task execution count, and active worker count.
    """
    try:
        stats = (
            db.query(TaskExecution.state, func.count(TaskExecution.id))
            .group_by(TaskExecution.state)
            .all()
        )

        return {
            "by_status": {status: count for status, count in stats},
            "total_tasks": db.query(TaskExecution).count(),
            "active_workers": db.query(Worker).filter(Worker.status == "online").count(),
        }
    except Exception as e:
        logger.error(f"Failed to get worker stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get worker statistics")


@router.put("/settings/workers/concurrency", response_model=WorkerResponse)
def set_worker_concurrency(request: WorkerConcurrencyRequest, db: Session = Depends(get_db)):
    """Set how many tasks a worker runs at once. The worker grows its pool within seconds; it
    shrinks as processes become idle, never stopping a running task."""
    service = WorkerService(db)
    try:
        service.set_concurrency(request.name, request.concurrency)
    except LookupError:
        raise HTTPException(status_code=404, detail="No worker with this name")
    worker = db.query(Worker).filter(Worker.name == request.name).order_by(Worker.registered_at.desc()).first()
    return service._describe([worker])[0]
