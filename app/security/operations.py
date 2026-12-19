"""Persist only controlled event text and source locations, never formatted arguments."""

import logging
import queue
import socket
import threading
import time
from contextvars import ContextVar
from functools import partial

from celery import signals

from .service import HTTPException, actor, audit, cache, engine, router, text

execution = ContextVar("execution", default=0)
host = socket.gethostname()


def worth_keeping(event):
    """Whether a line belongs in the log of a run.

    A line without safe text is only a code location. That helps when it marks
    a problem; otherwise it hides the lines that say what happened. Celery
    repeats a failure the task already logged.
    """
    if event["message"] != event["context"]:
        return True
    return event["level"] not in ("DEBUG", "INFO") and not event["context"].startswith("celery.")


class Handler(logging.Handler):
    def __init__(self, source):
        super().__init__(logging.INFO)
        self.source = source
        self.pending = queue.Queue(4096)
        self.dropped = 0
        threading.Thread(target=self.flush_records, daemon=True).start()

    def emit(self, r):
        if not r.name.startswith(("app.", "uvicorn", "celery")):
            return
        try:
            self.pending.put_nowait(
                dict(
                    source=self.source,
                    worker=host,
                    execution_id=execution.get() or 0,
                    request_id=actor.get()[2],
                    level=r.levelname,
                    message=getattr(
                        r, "security_event", f"{r.name}.{r.funcName}:{r.lineno}"
                    ),
                    dropped=self.dropped,
                    context=f"{r.name}.{r.funcName}:{r.lineno}",
                    created=r.created,
                )
            )
        except queue.Full:
            self.dropped += 1

    def flush_records(self):
        cleanup = 0
        while True:
            batch = [self.pending.get()]
            while len(batch) < 100:
                try:
                    batch.append(self.pending.get_nowait())
                except queue.Empty:
                    break
            try:
                with cache.pipeline() as pipe:
                    for event in batch:
                        pipe.xadd("operations", event, maxlen=100000, approximate=False)
                    pipe.xtrim(
                        "operations",
                        minid=str(int((time.time() - 86400) * 1000)),
                        approximate=False,
                    )
                    pipe.execute()
            except Exception:
                self.dropped += len(batch)
            try:
                tasks = [e for e in batch if e["execution_id"] and worth_keeping(e)]
                if tasks or time.time() > cleanup:
                    with engine.begin() as db:
                        if tasks:
                            db.execute(
                                text(
                                    "INSERT INTO task_execution_logs(task_execution_id,level,message,context,created_at) VALUES(:execution_id,:level,:message,:context,to_timestamp(:created))"
                                ),
                                tasks,
                            )
                        if time.time() > cleanup:
                            db.execute(
                                text(
                                    "DELETE FROM task_execution_logs WHERE created_at<now()-interval '30 days'"
                                )
                            )
                            cleanup = time.time() + 3600
            except Exception:
                self.dropped += len(batch)


def install(source):
    root = logging.getLogger()
    # Celery may replace the root handlers on startup.
    if not any(isinstance(h, Handler) and h.source == source for h in root.handlers):
        root.addHandler(Handler(source))


@signals.before_task_publish.connect
def publish(headers=None, **kw):
    if headers is not None:
        headers["unhiro_actor"] = actor.get()


@signals.task_prerun.connect
def start(task, kwargs, **kw):
    install("workers")
    actor.set(
        tuple((task.request.headers or {}).get("unhiro_actor", (0, "system", "")))
    )
    execution.set(kwargs.get("execution_id"))
    # A run logs its start once it is claimed: the same message can arrive twice.
    if not execution.get():
        logging.getLogger(__name__).info(
            "Started", extra={"security_event": "Task started"}
        )


@signals.task_postrun.connect
def finish(state, **kw):
    try:
        if state != "IGNORED":
            logging.getLogger(__name__).info(
                "Finished", extra={"security_event": "Task " + str(state)}
            )
        audit(
            "task-complete",
            str(state).lower(),
            resource=str(execution.get() or kw.get("task_id")),
        )
    finally:
        actor.set((0, "system", ""))
        execution.set(0)


def fetch(
    source,
    cursor: str = "",
    tail: int = 100,
    level: str = "",
    worker: str = "",
    request_id: str = "",
    execution_id: int = 0,
    search: str = "",
    since: str = "",
    until: str = "",
):
    from datetime import datetime

    def stamp(v):
        if not v:
            return None
        if v[-1] in "smhd":
            return int(
                (time.time() - int(v[:-1]) * dict(s=1, m=60, h=3600, d=86400)[v[-1]])
                * 1000
            )
        return int(datetime.fromisoformat(v).timestamp() * 1000)

    try:
        low = str(stamp(since) or 0)
        high = str(stamp(until) or "+")
        first = cache.xrange("operations", count=1)
        expired = bool(
            cursor
            and first
            and int(cursor.split("-")[0]) < int(first[0][0].split("-")[0])
        )
        data = (
            cache.xrange("operations", "(" + cursor, high, count=1000)
            if cursor
            else list(
                reversed(
                    cache.xrevrange(
                        "operations", high, low, count=min(10000, max(1, tail))
                    )
                )
            )
        )
    except (ValueError, TypeError):
        raise HTTPException(400)
    items = [
        dict(e, cursor=k)
        for k, e in data
        if source in ("all", e["source"])
        and (not worker or worker == e["worker"])
        and (not execution_id or str(execution_id) == e["execution_id"])
        and (not request_id or request_id == e["request_id"])
        and search.lower() in e["message"].lower()
        and getattr(logging, e["level"], 0)
        >= logging.getLevelNamesMapping().get(level.upper(), 0)
    ]
    return dict(items=items, cursor=data[-1][0] if data else cursor, expired=expired)


for source in ("api", "workers", "all"):
    router.add_api_route(
        "/settings/logs/" + source, partial(fetch, source), methods=["GET"], name=source
    )
