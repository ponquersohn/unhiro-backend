"""Runs, their logs, ephemeral workers and the platform settings form."""

import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

from app.api.schemas.platforms import AllPlatformRequests, EntraIDPlatformRequest, config_schema
from app.services.run_service import levels_from, trigger

database = pytest.mark.skipif(
    os.getenv("UNHIRO_TEST_DISPOSABLE_DB") != "yes", reason="Requires isolated PostgreSQL and Redis"
)


def test_level_filter_includes_more_severe_levels():
    assert levels_from("") is None
    assert levels_from("warning") == ("WARNING", "ERROR", "CRITICAL")
    with pytest.raises(ValueError):
        levels_from("loud")


def test_trigger():
    assert trigger(NS(details={}, scheduled_for=None)) == "manual"
    assert trigger(NS(details=None, scheduled_for=datetime.now(timezone.utc))) == "schedule"
    assert trigger(NS(details={"trigger": "connection_test"}, scheduled_for=None)) == "connection_test"


@pytest.mark.parametrize("platform_type", AllPlatformRequests)
def test_every_platform_setting_can_be_shown_in_the_form(platform_type):
    """The form is built from this schema, so an unlabelled setting would be unusable."""
    properties = config_schema(platform_type).get("properties", {})
    fields = AllPlatformRequests[platform_type].model_fields["config"].annotation.model_fields
    for name, spec in properties.items():
        assert fields[name].title, name
        ui = spec.get("ui", {})
        assert ui.keys() <= {"section", "required", "immutable", "hidden", "when", "platform_type", "labels"}, name
        assert "labels" not in ui or ui["labels"].keys() == set(spec["enum"]), name
        assert ui.get("when", {}).keys() <= properties.keys(), name


def test_log_event_is_stored_as_written_and_other_lines_are_not(monkeypatch):
    import logging
    from queue import Queue

    from app.security.operations import Handler, worth_keeping
    from app.workers.task_log import log_event

    handler = Handler.__new__(Handler)
    logging.Handler.__init__(handler)
    handler.pending, handler.source, handler.dropped = Queue(), "workers", 0
    log = logging.getLogger("app.test_task_log")
    log.setLevel(logging.INFO)
    log.addHandler(handler)
    try:
        log_event(log, "Users read: 5 (100%)")
        log.info("secret for %s", "jane")
        log.warning("cannot read %s", "jane")
    finally:
        log.removeHandler(handler)
    event, plain, warning = (handler.pending.get_nowait() for _ in range(3))
    assert event["message"] == "Users read: 5 (100%)"
    assert "test_log_event_is_stored" in event["context"]  # the caller, not the helper
    assert "secret" not in str(plain) and "jane" not in str(plain) + str(warning)
    assert [worth_keeping(e) for e in (event, plain, warning)] == [True, False, True]


@pytest.fixture
def db():
    from app.db.postgres import SessionLocal
    from app.db.setup import setup_db
    from app.models.db import Platform, Task
    from app.models.db.task_execution import TaskExecution
    from app.models.db.worker import Worker

    setup_db()
    with SessionLocal() as session:
        for model in (TaskExecution, Task, Worker):
            session.query(model).filter(
                *([Task.task_definition_name.notlike("%system%")] if model is Task else [])
            ).delete(synchronize_session=False)
        session.query(Platform).filter(Platform.is_system.is_(False)).delete()
        session.commit()
        yield session


@pytest.fixture
def task(db):
    from app.models.db import Platform, Task

    platform = Platform(name="t", display_name="Contoso", platform_type="entraid", config={"tenant_id": "t1"},
                        credential_assignment_mode="basic", enabled=True, created_by=0, updated_by=0)
    db.add(platform)
    db.flush()
    item = Task(platform_id=platform.id, task_definition_name="app.integrations.entraid.tasks.full_poll.FullEntraPollTask",
                enabled=True, config={}, created_by=0, updated_by=0)
    db.add(item)
    db.commit()
    return item


def add_run(db, task, state="SUCCESS", lines=(), **values):
    from app.models.db.task_execution import TaskExecution
    from app.models.db.task_execution_log import TaskExecutionLog

    run = TaskExecution(task_id=task.id, state=state, **{"details": {}, **values})
    db.add(run)
    db.flush()
    db.add_all(TaskExecutionLog(task_execution_id=run.id, level=level, message=text) for level, text in lines)
    db.commit()
    return run


@database
def test_runs_and_logs_can_be_searched(db, task):
    from app.services import run_service as runs

    add_run(db, task, lines=[("INFO", "Users read: 5"), ("WARNING", "100% odd_case")])
    failed = add_run(db, task, "FAILURE", [("ERROR", "RuntimeError in stage saving")],
                     details={"error": "Token expired", "stack_trace": "Traceback"},
                     completed_at=datetime.now(timezone.utc))
    found, total = runs.list_runs(db, search="token EXP")
    assert total == 1 and found[0]["id"] == failed.id and found[0]["platform_name"] == "Contoso"
    assert runs.list_runs(db, states=["failure", "timeout"])[1] == 1
    assert runs.list_runs(db, limit=1)[1] == 2
    assert runs.get_run(db, failed.id, stack_trace=False)["stack_trace"] is None
    assert runs.get_run(db, failed.id, stack_trace=True)["stack_trace"] == "Traceback"
    assert [r["level"] for r in runs.search_logs(db, level="warning")] == ["ERROR", "WARNING"]
    # % and _ are text here, not wildcards.
    assert [r["message"] for r in runs.search_logs(db, search="0% odd_")] == ["100% odd_case"]
    assert not runs.search_logs(db, search="odd%case")
    assert runs.totals(db)["failed_24h"] == 1
    assert [r["id"] for r in runs.recent_by_task(db, [task.id], 1)[task.id]] == [failed.id]


@database
def test_gone_workers_are_removed_with_the_run_they_left(db, task):
    from app.models.db.worker import Worker
    from app.services.worker_service import WorkerService

    now = datetime.now(timezone.utc)
    for name, minutes in (("live", 0), ("silent", 5), ("gone", 600)):
        db.add(Worker(worker_id=name + "@1", name=name, hostname=name, queues=[], concurrency=2, status="online",
                      last_heartbeat=now - timedelta(minutes=minutes)))
    db.commit()
    left = add_run(db, task, "STARTED", worker_id="gone")
    workers, total = WorkerService(db).list_workers()
    assert {w["name"]: w["status"] for w in workers} == {"live": "online", "silent": "offline"} and total == 2
    db.refresh(left)
    assert left.state == "FAILURE" and "lost" in left.details["error"]


@database
def test_worker_row_is_replaced_on_restart_and_removed_on_stop(db):
    from app.models.db.worker import Worker
    from app.workers.worker_monitor import WorkerHeartbeat

    node = NS(hostname="dev@host", concurrency=2, app=NS(amqp=NS(queues=NS(consume_from={"default": 1}))))
    first, second = WorkerHeartbeat(node), WorkerHeartbeat(node)
    second.worker_id = "other@2"
    first.register(node)
    second.register(node)
    assert [(w.worker_id, w.queues) for w in db.query(Worker)] == [("other@2", ["default"])]
    second.stop(node)
    db.expire_all()
    assert db.query(Worker).count() == 0


@database
def test_queued_run_is_not_sent_twice(db, task, monkeypatch):
    from app.services import scheduler_service as scheduler
    from app.workers.worker_config import app

    sent = []
    monkeypatch.setattr(app, "send_task", lambda *a, **k: sent.append(k["task_id"]))
    run = scheduler.queue_run(db, task)
    scheduler.deliver_queued()
    scheduler.deliver_queued()
    assert sent == [run.celery_task_id]
    run.dispatched_at = datetime.now(timezone.utc) - timedelta(hours=1)
    db.commit()
    scheduler.deliver_queued()
    assert len(sent) == 2


@database
def test_disabled_platform_is_not_scheduled(db, task):
    from app.models.db.task_execution import TaskExecution
    from app.services.scheduler_service import schedule_due

    task.schedule, task.next_run_at = "0 6 * * *", datetime.now(timezone.utc) - timedelta(hours=1)
    task.platform.enabled = False
    db.commit()
    schedule_due()
    assert db.query(TaskExecution).filter_by(task_id=task.id).count() == 0
    task.platform.enabled = True
    db.commit()
    schedule_due()
    assert db.query(TaskExecution).filter_by(task_id=task.id).count() == 1


@database
def test_platform_update_keeps_what_the_request_leaves_out(db, task):
    from app.services.platform_service import PlatformService

    platform, service = task.platform, PlatformService(db)
    platform.enabled, platform.credential_assignment_mode = False, "advanced"
    db.commit()
    service.update_platform(platform.id, EntraIDPlatformRequest(display_name="Renamed"))
    db.refresh(platform)
    assert platform.display_name == "Renamed" and platform.config == {"tenant_id": "t1"}
    assert platform.enabled is False and platform.credential_assignment_mode == "advanced"


@database
def test_platform_credential(db, task):
    from app.models.db import Credential
    from app.services.platform_service import PlatformService

    good, token = (Credential(name=n, credential_type=n, public="", secret="", enabled=True, created_by=0, updated_by=0)
                   for n in ("client_secret", "token"))
    db.query(Credential).filter(Credential.name.in_(["client_secret", "token"])).delete()
    db.add_all([good, token])
    db.commit()
    task.schedule = "0 6 * * *"
    db.commit()
    service = PlatformService(db)

    def update(credential_id):
        service.update_platform(task.platform_id, EntraIDPlatformRequest(display_name="x", credential_id=credential_id))
        db.refresh(task)
        return task.credential_id

    assert update(good.id) == good.id
    assert update(None) == good.id  # the CLI sends null when it has nothing to change
    with pytest.raises(ValueError, match="renewable"):
        update(token.id)


def test_platform_errors_name_only_the_type_that_was_sent():
    from pydantic import TypeAdapter, ValidationError

    from app.api.schemas.platforms import AnyPlatformRequest

    with pytest.raises(ValidationError) as caught:
        TypeAdapter(AnyPlatformRequest).validate_python(
            {"platform_type": "azure", "display_name": "x", "config": {"linked_platform_id": 1, "subscriptions": ["no"]}})
    assert len(caught.value.errors()) == 1


class FakePool:
    def __init__(self, size, busy):
        self.num_processes, self.busy = size, busy

    def grow(self, n):
        self.num_processes += n

    def shrink(self, n):
        if self.num_processes - n < self.busy:
            raise ValueError("Can't shrink pool. All processes busy!")
        self.num_processes -= n


def fake_worker(size, busy):
    pool = FakePool(size, busy)
    changes = []
    return NS(pool=pool, autoscaler=None, consumer=NS(_update_prefetch_count=changes.append)), changes


def test_pool_grows_at_once_and_shrinks_only_idle_processes():
    from app.workers.worker_monitor import resize

    worker, changes = fake_worker(2, busy=2)
    assert resize(worker, 4) == 4 and changes == [2]
    assert resize(worker, 1) == 2 and changes == [2, -2]  # two idle ones go, the two running stay
    worker.pool.busy = 1
    assert resize(worker, 1) == 1 and changes == [2, -2, -1]
    assert resize(worker, 0) == 1 and resize(worker, 99) == 1  # outside 1..32 is ignored


def test_busy_slots_are_tasks_only(monkeypatch):
    from celery.worker import state

    from app.workers.worker_monitor import slots

    monkeypatch.setattr(state, "active_requests", [NS(name="app.integrations.azure.tasks.full_poll.AzurePollTask")])
    assert slots(NS(pool=NS(num_processes=2))) == (2, 1)


def test_the_scheduler_thread_survives_errors_and_gives_the_lease_back(monkeypatch):
    import threading

    from app.services import scheduler_service
    from app.workers.worker_monitor import SchedulerThread

    calls, ticked, released = [], threading.Event(), []

    def tick(owner):
        calls.append(owner)
        if len(calls) == 1:
            raise RuntimeError("database away")
        ticked.set()
        return True

    monkeypatch.setattr(scheduler_service, "TICK_SECONDS", 0.01)
    monkeypatch.setattr(scheduler_service, "tick", tick)
    monkeypatch.setattr(scheduler_service, "release", released.append)
    thread = SchedulerThread("w@1")
    thread.start()
    assert ticked.wait(5) and thread.active
    thread.stop()
    assert released == ["w@1"] and not thread.active and set(calls) == {"w@1"}


@database
def test_one_worker_holds_the_scheduler_lease(db):
    from app.models.db import Task
    from app.services.scheduler_service import SCHEDULER_NAME, claim, release

    task = db.query(Task).filter_by(task_definition_name=SCHEDULER_NAME).one()
    task.desired_running, task.lease_owner, task.lease_expires_at = True, None, None
    db.commit()
    try:
        assert claim("a@1") and claim("a@1")  # takes it, then keeps it
        assert not claim("b@2")  # held by a live worker
        release("a@1")
        assert claim("b@2") and not claim("a@1")  # given up: the next worker takes it at once
        db.expire_all()
        task = db.query(Task).filter_by(task_definition_name=SCHEDULER_NAME).one()
        task.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
        assert claim("a@1")  # an expired lease is taken over
        task.desired_running = False
        db.commit()
        assert not claim("a@1")  # stopped
    finally:
        db.expire_all()
        task = db.query(Task).filter_by(task_definition_name=SCHEDULER_NAME).one()
        task.desired_running, task.lease_owner, task.lease_expires_at = False, None, None
        db.commit()


@database
def test_parallelism_is_kept_for_the_group(db):
    from app.models.db.worker import Worker, WorkerSetting
    from app.services.worker_service import WorkerService

    db.add(Worker(worker_id="w@1", name="celery@pod-a", hostname="pod-a", worker_group="pullers", queues=[],
                  concurrency=2, busy=2, status="online", last_heartbeat=datetime.now(timezone.utc)))
    db.commit()
    service = WorkerService(db)
    service.set_concurrency("celery@pod-a", 4)
    assert service.set_concurrency("celery@pod-a", 3) == "pullers"
    assert db.get(WorkerSetting, "pullers").concurrency == 3
    with pytest.raises(LookupError):
        service.set_concurrency("nobody", 2)
    [worker], _ = service.list_workers()
    assert (worker["wanted_concurrency"], worker["busy"], worker["free"], worker["worker_group"]) == (3, 2, 0, "pullers")
    # The pod is replaced: a new name in the same group gets the same setting.
    db.query(Worker).delete()
    db.add(Worker(worker_id="w@2", name="celery@pod-b", hostname="pod-b", worker_group="pullers", queues=[],
                  concurrency=2, status="online", last_heartbeat=datetime.now(timezone.utc)))
    db.commit()
    [worker], _ = service.list_workers()
    assert worker["wanted_concurrency"] == 3


@database
def test_settings_of_groups_gone_for_a_month_are_forgotten(db):
    from app.models.db.worker import Worker, WorkerSetting
    from app.services.worker_service import WorkerService

    old = datetime.now(timezone.utc) - timedelta(days=40)
    db.query(WorkerSetting).delete()
    db.add_all([WorkerSetting(name="pullers", concurrency=3, updated_at=old),
                WorkerSetting(name="gone", concurrency=5, updated_at=old),
                WorkerSetting(name="recent", concurrency=2)])
    db.add(Worker(worker_id="w@1", name="celery@pod-a", hostname="pod-a", worker_group="pullers", queues=[],
                  concurrency=2, status="online", last_heartbeat=datetime.now(timezone.utc)))
    db.commit()
    assert WorkerService(db).prune_settings() == 1
    db.expire_all()
    assert {s.name for s in db.query(WorkerSetting)} == {"pullers", "recent"}
    db.query(WorkerSetting).delete()
    db.commit()


def test_worker_settings_are_checked():
    from pydantic import ValidationError

    from app.core.config import Settings

    assert Settings(UNHIRO_WORKER_CONCURRENCY=4, UNHIRO_WORKER_GROUP="pullers").UNHIRO_WORKER_GROUP == "pullers"
    for bad in ({"UNHIRO_WORKER_CONCURRENCY": 0}, {"UNHIRO_WORKER_CONCURRENCY": 33}, {"UNHIRO_WORKER_GROUP": "celery@pod"}):
        with pytest.raises(ValidationError):
            Settings(**bad)
