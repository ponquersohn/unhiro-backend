"""Read side of task runs: the list, one run, its log, and search across logs."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import String, case, cast, func, or_
from sqlalchemy.orm import Session

from app.models.db.platform import Platform
from app.models.db.task import Task
from app.models.db.task_execution import TaskExecution
from app.models.db.task_execution_log import TaskExecutionLog

LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
FAILED = ("FAILURE", "TIMEOUT")
# Detail keys that only the page of one run needs.
DETAIL_KEYS = ("effect", "report", "stage_seconds", "dataset_seconds")


def contains(column, text: str):
    """Case-insensitive match of the literal text; % and _ are not wildcards."""
    return column.ilike("%" + text.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%", escape="\\")


def levels_from(level: str) -> Optional[Tuple[str, ...]]:
    """The levels at or above `level`; None when the filter is off."""
    if not level:
        return None
    level = level.upper()
    if level not in LEVELS:
        raise ValueError("Unknown log level")
    return LEVELS[LEVELS.index(level):]


def trigger(run: TaskExecution) -> str:
    return (run.details or {}).get("trigger") or ("schedule" if run.scheduled_for else "manual")


def summary(run: TaskExecution) -> Dict[str, Any]:
    details = run.details or {}
    return {
        "id": run.id,
        "task_id": run.task_id,
        "state": run.state,
        "worker_id": run.worker_id,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "scheduled_for": run.scheduled_for,
        "trigger": trigger(run),
        "stage": details.get("stage"),
        "progress": details.get("progress"),
        "message": details.get("message"),
        "error": details.get("error"),
    }


def row(run: TaskExecution, task: Task, platform: Platform) -> Dict[str, Any]:
    return {
        **summary(run),
        "task_definition_name": task.task_definition_name,
        "platform_id": platform.id,
        "platform_name": platform.display_name,
    }


def _runs(db: Session):
    return (
        db.query(TaskExecution, Task, Platform)
        .join(Task, Task.id == TaskExecution.task_id)
        .join(Platform, Platform.id == Task.platform_id)
    )


def list_runs(
    db: Session, states: Iterable[str] = (), task_id: int = 0, platform_id: int = 0,
    search: str = "", hours: int = 0, offset: int = 0, limit: int = 100,
) -> Tuple[List[Dict[str, Any]], int]:
    query = _runs(db)
    states = [s.strip().upper() for s in states if s.strip()]
    if states:
        query = query.filter(TaskExecution.state.in_(states))
    if task_id:
        query = query.filter(TaskExecution.task_id == task_id)
    if platform_id:
        query = query.filter(Task.platform_id == platform_id)
    if hours:
        query = query.filter(TaskExecution.created_at >= datetime.now(timezone.utc) - timedelta(hours=hours))
    if search.strip():
        text = search.strip()
        query = query.filter(or_(
            contains(TaskExecution.details["error"].as_string(), text),
            contains(TaskExecution.details["stage"].as_string(), text),
            contains(Platform.display_name, text),
            contains(Task.task_definition_name, text),
            contains(TaskExecution.worker_id, text),
            cast(TaskExecution.id, String) == text.lstrip("#"),
        ))
    total = query.count()
    rows = query.order_by(TaskExecution.id.desc()).offset(offset).limit(limit).all()
    return [row(*r) for r in rows], total


def get_run(db: Session, run_id: int, stack_trace: bool) -> Optional[Dict[str, Any]]:
    found = _runs(db).filter(TaskExecution.id == run_id).first()
    if not found:
        return None
    details = found[0].details or {}
    data = {**row(*found), **{k: details.get(k) for k in DETAIL_KEYS}}
    data["stage_started_at"] = details.get("stage_started_at")
    data["stack_trace"] = details.get("stack_trace") if stack_trace else None
    return data


def run_log(
    db: Session, run_id: int, cursor: int = 0, level: str = "", search: str = "", limit: int = 500,
) -> List[Dict[str, Any]]:
    """Lines after `cursor`, oldest first."""
    query = db.query(TaskExecutionLog).filter(
        TaskExecutionLog.task_execution_id == run_id, TaskExecutionLog.id > cursor
    )
    return [_line(entry) for entry in _filter(query, level, search).order_by(TaskExecutionLog.id).limit(limit)]


def search_logs(
    db: Session, before: int = 0, level: str = "", search: str = "", task_id: int = 0, platform_id: int = 0,
    hours: int = 0, limit: int = 200,
) -> List[Dict[str, Any]]:
    """Lines of all runs, newest first; `before` is the last id of the previous page."""
    query = (
        db.query(TaskExecutionLog, TaskExecution.id, Task, Platform)
        .join(TaskExecution, TaskExecution.id == TaskExecutionLog.task_execution_id)
        .join(Task, Task.id == TaskExecution.task_id)
        .join(Platform, Platform.id == Task.platform_id)
    )
    if before:
        query = query.filter(TaskExecutionLog.id < before)
    if task_id:
        query = query.filter(Task.id == task_id)
    if platform_id:
        query = query.filter(Platform.id == platform_id)
    if hours:
        query = query.filter(TaskExecutionLog.created_at >= datetime.now(timezone.utc) - timedelta(hours=hours))
    query = _filter(query, level, search).order_by(TaskExecutionLog.id.desc()).limit(limit)
    return [
        {**_line(entry), "execution_id": run_id, "task_definition_name": task.task_definition_name,
         "platform_id": platform.id, "platform_name": platform.display_name}
        for entry, run_id, task, platform in query
    ]


def _filter(query, level: str, search: str):
    levels = levels_from(level)
    if levels:
        query = query.filter(TaskExecutionLog.level.in_(levels))
    if search.strip():
        query = query.filter(or_(
            contains(TaskExecutionLog.message, search.strip()), contains(TaskExecutionLog.context, search.strip())
        ))
    return query


def _line(entry: TaskExecutionLog) -> Dict[str, Any]:
    return {
        "id": entry.id, "level": entry.level, "message": entry.message,
        "source": entry.context, "created_at": entry.created_at,
    }


def totals(db: Session) -> Dict[str, int]:
    """What is happening now, and how the last 24 hours went."""
    day = datetime.now(timezone.utc) - timedelta(hours=24)
    state, done = TaskExecution.state, TaskExecution.completed_at

    def count(condition):
        return func.count(case((condition, 1)))

    values = db.query(
        count(state == "STARTED"), count(state == "QUEUED"),
        count((state == "SUCCESS") & (done >= day)), count(state.in_(FAILED) & (done >= day)),
    ).one()
    return dict(zip(("running", "queued", "succeeded_24h", "failed_24h"), values))


def recent_by_task(db: Session, task_ids: List[int], count: int = 10) -> Dict[int, List[Dict[str, Any]]]:
    """The latest runs of each task, newest first."""
    if not task_ids:
        return {}
    rank = func.row_number().over(partition_by=TaskExecution.task_id, order_by=TaskExecution.id.desc())
    ranked = (
        db.query(TaskExecution.id.label("id"), rank.label("rank"))
        .filter(TaskExecution.task_id.in_(task_ids)).subquery()
    )
    recent: Dict[int, List[Dict[str, Any]]] = {}
    for run in (
        db.query(TaskExecution).join(ranked, ranked.c.id == TaskExecution.id)
        .filter(ranked.c.rank <= count).order_by(TaskExecution.id.desc())
    ):
        recent.setdefault(run.task_id, []).append(summary(run))
    return recent
