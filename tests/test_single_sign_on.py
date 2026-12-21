"""Single sign-on configuration, and what a sign-in that fails leads to."""
import json
import logging
from types import SimpleNamespace

import jwt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.security import gate, oidc, service

CALLBACK = "/api/v1/auth/callback/entra"


def test_sign_in_button_text_is_configurable(monkeypatch):
    monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_LABEL", "Company sign-in")
    assert service.providers()["entra_label"] == "Company sign-in"
    monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_LABEL", "  ")
    assert service.providers()["entra_label"] == "Sign in with Microsoft"


def test_entra_is_the_default_only_when_configured(monkeypatch):
    monkeypatch.setattr(service, "dev", False)
    monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_DEFAULT", True)
    for key in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_" + key, "")
    assert service.providers()["entra_default"] is False
    for key in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_" + key, "x")
    assert service.providers()["entra_default"] is True
    monkeypatch.setattr(service.s, "UNHIRO_AUTH_ENTRA_DEFAULT", False)
    assert service.providers()["entra_default"] is False


class Cache:
    def __init__(self, flow):
        self.flow = flow

    def getdel(self, key):
        return self.flow


class Msal:
    """Answers the code exchange with a result, or raises it."""

    def __init__(self, result):
        self.result = result

    def acquire_token_by_auth_code_flow(self, flow, params):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def initiate_auth_code_flow(self, *args, **kwargs):
        raise self.result


@pytest.fixture
def sign_in(monkeypatch):
    audits, sessions = [], []
    monkeypatch.setattr(gate, "dev", False)
    monkeypatch.setattr(gate, "audit", lambda *args: audits.append((gate.actor.get()[0], *args)))
    monkeypatch.setattr(
        oidc, "session", lambda request, response, user: sessions.append(user) or response
    )

    def attempt(result=None, user=None, flow=True, path=CALLBACK):
        audits.clear()
        sessions.clear()
        monkeypatch.setattr(oidc, "cache", Cache(json.dumps({"state": "s"}) if flow else None))
        monkeypatch.setattr(oidc, "application", lambda: Msal(result))

        def external(token):
            if isinstance(user, Exception):
                raise user
            return dict(user)

        monkeypatch.setattr(oidc, "external", external)
        response = TestClient(app).get(path, follow_redirects=False)
        assert response.status_code == 307
        return response.headers["location"], list(audits), list(sessions)

    return attempt


NOT_ASSIGNED = {"error": "access_denied", "error_description": "AADSTS50105: not assigned"}
INVALID = HTTPException(401)
INVALID.__cause__ = jwt.ExpiredSignatureError()


@pytest.mark.parametrize(
    "reason,cause,case",
    [
        ("expired", "flow_missing", dict(flow=False)),
        ("expired", "state_mismatch", dict(result=ValueError("state"))),
        ("cancelled", "token_error: access_denied", dict(result={"error": "access_denied"})),
        ("no_access", "token_error: AADSTS50105 access_denied", dict(result=NOT_ASSIGNED)),
        ("no_access", "no role: oid", dict(result={"id_token": "t"}, user=oidc.NoAccess("oid"))),
        ("failed", "token_error: invalid_client", dict(result={"error": "invalid_client"})),
        ("failed", "token_error: ConnectionError", dict(result=ConnectionError())),
        ("failed", "token_invalid: ExpiredSignatureError", dict(result={"id_token": "t"}, user=INVALID)),
        ("failed", "unavailable: ValueError", dict(result=ValueError(), path="/api/v1/auth/login/entra")),
    ],
)
def test_failed_sign_in_returns_to_the_sign_in_page(sign_in, caplog, reason, cause, case):
    location, audits, sessions = sign_in(**case)
    assert location == "/?login_error=" + reason
    assert sessions == []
    ((_, _, outcome, _, resource),) = audits
    assert outcome == ("denied" if reason == "no_access" else "failure")
    assert resource == f"{reason}: {cause}"
    assert f"{reason} ({cause})" in caplog.text


def test_user_with_a_role_is_signed_in(sign_in):
    user = dict(id=7, method="oidc", sync=0)
    location, audits, sessions = sign_in(result={"id_token": "t", "refresh_token": "r"}, user=user)
    assert location == "/" and audits[0][2] == "success"
    assert sessions == [dict(id=7, method="oidc", sync=0, refresh="r")]


def test_losing_every_role_ends_the_session_and_the_cli_access(monkeypatch):
    audits, deleted = [], []

    def external(token, **kwargs):
        raise oidc.NoAccess("oid")

    monkeypatch.setattr(oidc, "external", external)
    monkeypatch.setattr(oidc, "audit", lambda *args, **kwargs: audits.append((*args, kwargs["resource"])))
    monkeypatch.setattr(oidc, "cache", SimpleNamespace(delete=deleted.append))
    refresh = SimpleNamespace(acquire_token_by_refresh_token=lambda *args: {"id_token": "t"})
    monkeypatch.setattr(oidc, "application", lambda: refresh)
    with pytest.raises(HTTPException) as ended:
        oidc.refresh_identity(dict(id=7, refresh="r"), "session:x")
    assert ended.value.status_code == 401 and deleted == ["session:x"]
    with pytest.raises(HTTPException) as refused:
        oidc.validate_access_token("t")
    assert refused.value.status_code == 403 and "no access" in refused.value.detail
    assert audits == [("login-denied", "denied", "no role: oid")] * 2


def test_access_log_hides_the_authorization_code(caplog):
    log = logging.getLogger("uvicorn.access")
    with caplog.at_level(logging.INFO, "uvicorn.access"):
        before = log.propagate
        log.propagate = True
        try:
            for path in (CALLBACK + "?code=secret&state=s", "/api/v1/x?page=2"):
                log.info('%s - "%s %s HTTP/%s" %d', "1.2.3.4:5", "GET", path, "1.1", 200)
        finally:
            log.propagate = before
    assert "secret" not in caplog.text and CALLBACK + "?[hidden]" in caplog.text
    assert "/api/v1/x?page=2" in caplog.text
