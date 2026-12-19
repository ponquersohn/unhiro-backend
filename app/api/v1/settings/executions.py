"""Task runs and their logs. Lists carry their total in the X-Total-Count header."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.db.postgres import get_db
from app.services import run_service as runs
from app.services.scheduler_service import next_occurrence

router = APIRouter()


@router.get("/settings/executions")
def executions(
    response: Response, db=Depends(get_db),
    state: str = Query("", description="One state or several separated by commas"),
    task_id: int = 0, platform_id: int = 0, search: str = "",
    hours: int = Query(0, ge=0, le=24 * 366), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500),
):
    items, total = runs.list_runs(db, state.split(","), task_id, platform_id, search, hours, offset, limit)
    response.headers["X-Total-Count"] = str(total)
    return items


@router.get("/settings/executions/summary")
def summary(db=Depends(get_db)):
    return runs.totals(db)


@router.get("/settings/executions/{id}")
def execution(request: Request, id: int, db=Depends(get_db)):
    run = runs.get_run(db, id, stack_trace="executions.logs.view" in request.state.user["capabilities"])
    if not run:
        raise HTTPException(404, "Run not found")
    return run


@router.get("/settings/executions/{id}/logs")
def logs(
    id: int, db=Depends(get_db), cursor: int = 0, level: str = "", search: str = "",
    limit: int = Query(500, ge=1, le=1000),
):
    try:
        return runs.run_log(db, id, cursor, level, search, limit)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None


@router.get("/settings/execution-logs")
def all_logs(
    db=Depends(get_db), before: int = 0, level: str = "", search: str = "", task_id: int = 0, platform_id: int = 0,
    hours: int = Query(0, ge=0, le=24 * 31), limit: int = Query(200, ge=1, le=500),
):
    try:
        return runs.search_logs(db, before, level, search, task_id, platform_id, hours, limit)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None


@router.get("/settings/schedule-preview")
def schedule_preview(schedule: str):
    """The next three runs of a cron expression, so a typo shows before saving."""
    after = datetime.now(timezone.utc)
    upcoming = []
    try:
        for _ in range(3):
            after = next_occurrence(schedule, after)
            upcoming.append(after)
    except (ValueError, KeyError) as e:
        raise HTTPException(400, str(e)) from None
    return {"next": upcoming}
