import json
import logging
import re
import secrets
import time

import jwt
import msal
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from .service import actor, audit, cache, engine, providers, router, s, session, text

logger = logging.getLogger(__name__)
# What MSAL raises for a bad tenant, a tampered response or an unreachable Microsoft.
UNAVAILABLE = (ValueError, RuntimeError, OSError)
tenant = s.UNHIRO_AUTH_ENTRA_TENANT_ID
client = s.UNHIRO_AUTH_ENTRA_CLIENT_ID
NO_ACCESS = "Your account has no access to Unhiro. Ask an administrator to give you a role."
authority = "https://login.microsoftonline.com/" + tenant
keys = jwt.PyJWKClient(authority + "/discovery/v2.0/keys", timeout=5)


class NoAccess(HTTPException):
    """A valid Microsoft account that no Unhiro role is assigned to."""

    def __init__(self, subject):
        super().__init__(403, NO_ACCESS)
        self.subject = subject


# MSAL validates the hashed nonce, state and PKCE verifier on code exchange.
def application():
    if not providers()["entra"]:
        raise HTTPException(404)
    return msal.ConfidentialClientApplication(
        client,
        authority=authority,
        client_credential=s.UNHIRO_AUTH_ENTRA_CLIENT_SECRET,
        timeout=8,
    )


def external(token, bearer=False, expected=None):
    try:
        claims = jwt.decode(
            token,
            keys.get_signing_key_from_jwt(token).key,
            algorithms=["RS256"],
            issuer=authority + "/v2.0",
            audience=client,
            options={"require": ["exp", "sub", "tid", "oid"]},
        )
    except jwt.exceptions.PyJWKClientConnectionError:
        raise HTTPException(503)
    except jwt.PyJWTError as exc:
        raise HTTPException(401) from exc
    if (
        claims["tid"] != tenant
        or bearer
        and "access_as_user" not in claims.get("scp", "").split()
    ):
        raise HTTPException(401)
    subject = claims["oid"]
    mapped = sorted(
        {r for k in claims.get("roles", []) for r in s.ENTRA_ROLES.get(k, [])}
    )
    params = dict(
        name=f"entra:{tenant}:{subject}",
        display=claims.get("name", subject),
        roles=json.dumps(mapped),
        issuer=authority,
        subject=subject,
    )
    if not mapped:
        deactivate(params)
        raise NoAccess(subject)
    with engine.begin() as db:
        prior = db.scalar(
            text("SELECT roles FROM auth_principals WHERE username=:name"), params
        )
        # An account that lost every role comes back with one; any other inactive one stays so.
        uid, active = db.execute(
            text("""INSERT INTO auth_principals(username,display_name,principal_type,roles)
 VALUES(:name,:display,'entra',cast(:roles as jsonb)) ON CONFLICT(username) DO UPDATE SET
 active=auth_principals.active OR auth_principals.roles='[]'::jsonb,
 roles=excluded.roles,display_name=excluded.display_name RETURNING id,active"""),
            params,
        ).one()
        if expected and uid != expected:
            raise HTTPException(401)
        db.execute(
            text(
                "INSERT INTO auth_identities(principal_id,provider,issuer,subject) VALUES(:uid,'entra',:issuer,:subject) ON CONFLICT DO NOTHING"
            ),
            dict(params, uid=uid),
        )
        if prior != mapped:
            audit("role-sync", resource=str(uid), connection=db)
    if not active:
        raise NoAccess(subject)
    return dict(id=uid, method="oidc", sync=time.time())


def deactivate(params):
    """End the access of an existing account without a role. Never creates one."""
    with engine.begin() as db:
        uid = db.scalar(
            text("""UPDATE auth_principals SET active=false,roles='[]'::jsonb
 WHERE username=:name AND (active OR roles<>'[]'::jsonb) RETURNING id"""),
            params,
        )
        if uid:
            audit("role-sync", resource=str(uid), connection=db)


def rejected(request, reason, cause):
    """Back to the sign-in page, which explains the reason. The gate audits it with its cause."""
    request.state.login_error = reason
    request.state.login_cause = cause
    logger.warning(
        "Single sign-on did not complete: %s (%s), request %s", reason, cause, actor.get()[2]
    )
    response = RedirectResponse("/?login_error=" + reason)
    response.delete_cookie("flow")
    return response


@router.get("/auth/login/entra")
def begin_login(request: Request):
    try:
        flow = application().initiate_auth_code_flow(
            ["User.Read"],
            redirect_uri=s.PUBLIC_ORIGIN + s.API_PREFIX + "/auth/callback/entra",
        )
    except UNAVAILABLE as exc:
        return rejected(request, "failed", "unavailable: " + type(exc).__name__)
    key = secrets.token_urlsafe()
    cache.setex("flow:" + key, 300, json.dumps(flow))
    response = RedirectResponse(flow["auth_uri"])
    response.set_cookie(
        "flow",
        key,
        httponly=True,
        secure=s.PUBLIC_ORIGIN.startswith("https:"),
        samesite="lax",
        max_age=300,
    )
    return response


@router.get("/auth/callback/entra")
def complete_login(request: Request):
    flow = json.loads(cache.getdel("flow:" + request.cookies.get("flow", "")) or "null")
    if not flow:
        return rejected(request, "expired", "flow_missing")
    try:
        microsoft = application()
    except UNAVAILABLE as exc:
        return rejected(request, "failed", "unavailable: " + type(exc).__name__)
    try:
        result = microsoft.acquire_token_by_auth_code_flow(
            flow, dict(request.query_params)
        )
    except ValueError:
        # Usually a second sign-in started in another tab, which replaced this one.
        return rejected(request, "expired", "state_mismatch")
    except UNAVAILABLE as exc:
        return rejected(request, "failed", "token_error: " + type(exc).__name__)
    if "id_token" not in result:
        return rejected(request, *refusal(result))
    try:
        u = external(result["id_token"])
    except NoAccess as exc:
        return rejected(request, "no_access", "no role: " + exc.subject)
    except HTTPException as exc:
        cause = type(exc.__cause__).__name__ if exc.__cause__ else str(exc.status_code)
        return rejected(request, "failed", "token_invalid: " + cause)
    u["refresh"] = result.get("refresh_token")
    return session(request, RedirectResponse("/"), u)


def refusal(result):
    """Why Microsoft returned no token: the reason shown, and the cause logged."""
    error = str(result.get("error"))
    code = re.search(r"AADSTS\d+", result.get("error_description") or "")
    cause = "token_error: " + (code[0] + " " if code else "") + re.sub(r"\W", "", error)[:40]
    if code and code[0] == "AADSTS50105":
        return "no_access", cause  # the user is not assigned to the application
    return "cancelled" if error == "access_denied" else "failed", cause


def refresh_identity(u, key):
    if not u.get("refresh"):
        raise HTTPException(401)
    result = application().acquire_token_by_refresh_token(u["refresh"], ["User.Read"])
    if "id_token" not in result:
        raise HTTPException(401)
    try:
        fresh = external(result["id_token"], expected=u["id"])
    except NoAccess as exc:
        audit("login-denied", "denied", resource="no role: " + exc.subject)
        cache.delete(key)
        raise HTTPException(401)
    u.update(fresh, refresh=result.get("refresh_token", u["refresh"]))
    if not cache.set(key, json.dumps(u), xx=True, keepttl=True):
        raise HTTPException(401)


def validate_access_token(token):
    try:
        return external(token, bearer=True)
    except NoAccess as exc:
        audit("login-denied", "denied", resource="no role: " + exc.subject)
        raise


def logout(key):
    cache.delete(key)
