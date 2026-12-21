import os

import pytest

from app.security.registry import (
    SecurityContribution,
    build,
    caps,
    integration,
    resolve,
)


def test_policies():
    from app.main import app, gate

    gate.validate(app)
    assert set(resolve(["admin"])) == set(caps)
    reader = set(resolve(["readonly", "unmapped"]))
    assert {
        "reports.view",
        "inventory.refresh",
        "live_details.refresh",
        "cyera.live_details.view",
        "entraid.live_details.view",
    } <= reader
    assert not reader.intersection(
        {
            "tasks.execute",
            "workbench.execute",
            "access.view",
            "credentials.view",
            "risk.evaluate",
        }
    )
    assert not resolve(["missing"])


def test_extensions():
    contribution = integration("demo", "inventory.view")
    with pytest.raises(ValueError):
        build([contribution, contribution])
    with pytest.raises(ValueError):
        build(
            [
                (
                    "demo",
                    SecurityContribution(role_grants={"readonly": {"tasks.execute"}}),
                )
            ]
        )


@pytest.mark.skipif(
    os.getenv("UNHIRO_TEST_DISPOSABLE_DB") != "yes",
    reason="Requires isolated PostgreSQL and Redis",
)
def test_protected(monkeypatch):
    from fastapi.testclient import TestClient

    from app.db.migrations import run_migrations
    from app.db.postgres import SessionLocal
    from app.main import app
    from app.main import service as svc
    from app.models.db.audit import AuditLog

    AuditLog.__table__.create(svc.engine, checkfirst=True)
    with SessionLocal() as db:
        run_migrations(db)
        run_migrations(db)
    monkeypatch.setattr(svc.s, "UNHIRO_ADMIN_PASSWORD", "initial")
    svc.password(bootstrap=True)
    svc.password("initial")
    client = TestClient(app, base_url="https://localhost")
    assert client.get("/docs").status_code == 401
    assert client.get("/api/v1/health").status_code == 200

    def login(p):
        return client.post(
            "/api/v1/auth/login", json=dict(username="admin", password=p)
        )

    assert login("wrong").status_code == 401
    assert login("initial").status_code == 204
    me = client.get("/api/v1/auth/me").json()
    assert me["id"] == 1
    assert client.post("/api/v1/auth/logout").status_code == 403
    assert client.get("/api/v1/access/roles").status_code == 200
    assert client.get("/api/v1/settings/logs/api").status_code == 200
    assert (
        client.post(
            "/api/v1/auth/change-password",
            json=dict(current_password="initial", new_password="changed"),
            headers={"X-CSRF-Token": me["csrf"]},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me").status_code == 401
    svc.password(bootstrap=True)
    assert login("changed").status_code == 204
    assert client.get("/api/v1/audit").status_code == 200


def test_reader_gate(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app, gate

    monkeypatch.setattr(
        gate,
        "authenticate",
        lambda request: dict(id=2, method="oidc", capabilities=resolve(["readonly"])),
    )
    monkeypatch.setattr(gate, "audit", lambda *args: None)
    client = TestClient(app)
    for url in (
        "/docs",
        "/api/v1/settings/tasks",
        "/api/v1/settings/platforms",
        "/api/v1/audit",
    ):
        assert client.get(url).status_code == 403
    for url in (
        "workbench/execute",
        "settings/tasks/1/start",
        "risk/evaluate",
        "risk/rules",
    ):
        assert client.post("/api/v1/" + url).status_code == 403
    assert client.get("/api/v1/auth/me").status_code == 200
    monkeypatch.setattr(gate, "dev", True)
    assert (
        client.get("/api/v1/auth/me", headers={"X-Unhiro-Tunnel": "1"}).status_code
        == 403
    )


def test_sensitive_logs():
    import logging
    from queue import Queue

    from app.security.operations import Handler, execution

    handler = Handler.__new__(Handler)
    handler.pending = Queue()
    handler.source = "workers"
    handler.dropped = 0
    for id in (12, 13):
        token = execution.set(id)
        try:
            handler.emit(
                logging.LogRecord(
                    "app.task", 20, "file", 1, "secret %s", ("sensitive",), None
                )
            )
        finally:
            execution.reset(token)
    for id in (12, 13):
        row = handler.pending.get_nowait()
        assert row["execution_id"] == id
        assert "secret" not in str(row) and "sensitive" not in str(row)


def test_celery_execution_arguments(monkeypatch):
    from app.integrations.system.tasks import TestTask
    from app.workers.base_task import BaseTask

    values = []
    monkeypatch.setattr(
        BaseTask,
        "before_start",
        lambda self, task_id, args, kwargs: values.append(kwargs["execution_id"]),
    )
    TestTask().before_start("job", [1], {"execution_id": 22})
    assert values == [22]


@pytest.mark.skipif(
    os.getenv("UNHIRO_TEST_DISPOSABLE_DB") != "yes",
    reason="Requires isolated PostgreSQL",
)
def test_signed_entra(monkeypatch):
    import time
    from types import SimpleNamespace

    import jwt
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
    from fastapi import HTTPException

    from app.security import oidc

    key = generate_private_key(65537, 2048)
    monkeypatch.setattr(oidc, "tenant", "tenant")
    monkeypatch.setattr(oidc, "client", "client")
    monkeypatch.setattr(
        oidc.keys,
        "get_signing_key_from_jwt",
        lambda token: SimpleNamespace(key=key.public_key()),
    )
    claims = dict(
        iss=oidc.authority + "/v2.0",
        aud="client",
        exp=time.time() + 180,
        tid="tenant",
        sub="sub",
        oid="abc",
        name="admin",
        roles=["Unhiro.Reader"],
        scp="access_as_user",
    )

    def validate(**changes):
        return oidc.validate_access_token(
            jwt.encode(dict(claims, **changes), key, algorithm="RS256")
        )

    user = validate()
    assert user["id"] > 1
    state = lambda: tuple(  # noqa: E731
        oidc.engine.connect().execute(
            oidc.text("SELECT active,roles FROM auth_principals WHERE id=:id"), user
        ).one()
    )
    with pytest.raises(oidc.NoAccess):
        validate(roles=[])
    assert state() == (False, [])
    assert validate()["id"] == user["id"] and state() == (True, ["readonly"])
    with oidc.engine.begin() as db:
        db.execute(oidc.text("UPDATE auth_principals SET active=false WHERE id=:id"), user)
    with pytest.raises(oidc.NoAccess):  # switched off by an administrator
        validate()
    with pytest.raises(oidc.NoAccess):
        validate(oid="newcomer", roles=[])
    with oidc.engine.connect() as db:
        assert not db.scalar(
            oidc.text("SELECT count(*) FROM auth_principals WHERE username LIKE '%newcomer'")
        )
    for changes in [dict(tid="other"), dict(aud="other"), dict(exp=0), dict(scp="")]:
        with pytest.raises(HTTPException):
            validate(**changes)
