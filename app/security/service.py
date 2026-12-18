import json
import re
import secrets
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, HTTPException, Request, Response
from redis import Redis
from sqlalchemy import text

from app.core.auth import actor
from app.core.config import settings as s
from app.db.postgres import engine

from .registry import caps, resolve, roles

router = APIRouter()
cache = Redis.from_url(s.REDIS_URL, decode_responses=True, socket_timeout=3)
hasher = PasswordHasher()
dev = s.AUTH_MODE == "dev"
if (
    s.AUTH_MODE not in ("protected", "dev")
    or dev
    and s.APP_ENVIRONMENT != "development"
):
    raise RuntimeError("Invalid authentication mode")


def audit(action, outcome="success", cap="", resource=None, connection=None):
    uid, method, rid = actor.get()
    params = dict(
        uid=uid,
        method=method,
        rid=rid,
        action=action[:50],
        outcome=outcome,
        cap=cap,
        resource=resource,
    )
    sql = text("""INSERT INTO audit_logs(event_type,action,actor_id,authentication_method,request_id,outcome,capability,entity_id)
 VALUES ('security',:action,:uid,:method,:rid,:outcome,:cap,:resource)""")
    if connection is not None:
        connection.execute(sql, params)
    else:
        with engine.begin() as db:
            db.execute(sql, params)


def password(new=None, current=None, bootstrap=False):
    if dev:
        if bootstrap:
            return
        raise HTTPException(403)
    with engine.begin() as db:
        db.execute(
            text("SELECT id FROM auth_principals WHERE id=1 FOR UPDATE")
        ).scalar_one()
        old = db.scalar(
            text(
                "SELECT password_hash FROM auth_local_credentials WHERE principal_id=1"
            )
        )
        if bootstrap:
            if old:
                return
            new = (
                Path(s.UNHIRO_ADMIN_PASSWORD_FILE).read_text().rstrip("\r\n")
                if s.UNHIRO_ADMIN_PASSWORD_FILE
                else s.UNHIRO_ADMIN_PASSWORD
            )
        if not new:
            raise ValueError("Administrator password required")
        if current is not None:
            verify(old, current)
        db.execute(
            text("""INSERT INTO auth_local_credentials(principal_id,password_hash) VALUES(1,:hash)
 ON CONFLICT(principal_id) DO UPDATE SET password_hash=excluded.password_hash,password_changed_at=now(),
 credential_version=auth_local_credentials.credential_version+1"""),
            dict(hash=hasher.hash(new)),
        )
        audit(
            "initialize"
            if bootstrap
            else "change-password"
            if current is not None
            else "recover",
            resource="1",
            connection=db,
        )


def verify(h, p):
    try:
        hasher.verify(h, p)
    except VerificationError:
        raise HTTPException(401, "Authentication failed") from None


def limit(key, n):
    count, _ = cache.pipeline().incr(key).expire(key, 60, nx=True).execute()
    if count > n:
        raise HTTPException(429)


def session(request, response, user):
    sid = secrets.token_urlsafe(32)
    user.update(csrf=secrets.token_urlsafe(), expires=int(time.time()) + 28800)
    cache.setex("session:" + sid, 28800, json.dumps(user))
    response.set_cookie(
        "unhiro",
        sid,
        max_age=28800,
        httponly=True,
        secure=s.PUBLIC_ORIGIN.startswith("https:"),
        samesite="lax",
    )
    with engine.begin() as db:
        db.execute(
            text("UPDATE auth_principals SET last_login_at=now() WHERE id=:id"), user
        )
    request.state.authenticated = (user["id"], user["method"], actor.get()[2])
    return response


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/auth/providers")
def providers():
    return dict(
        development=dev,
        entra=bool(
            not dev
            and s.UNHIRO_AUTH_ENTRA_CLIENT_ID
            and s.UNHIRO_AUTH_ENTRA_TENANT_ID
            and s.UNHIRO_AUTH_ENTRA_CLIENT_SECRET
        ),
        tenant=s.UNHIRO_AUTH_ENTRA_TENANT_ID,
        client=s.ENTRA_CLI_ID,
        audience=s.UNHIRO_AUTH_ENTRA_CLIENT_ID,
    )


@router.post("/auth/login")
def login(request: Request, response: Response, body: dict[str, str]):
    if dev:
        raise HTTPException(403)
    limit("login:" + request.client.host, 10)
    with engine.connect() as db:
        h, v = db.execute(
            text(
                "SELECT password_hash,credential_version FROM auth_local_credentials WHERE principal_id=1"
            )
        ).one()
    verify(h, body.get("password", ""))
    if body.get("username") != "admin":
        raise HTTPException(401, "Authentication failed")
    response.status_code = 204
    return session(request, response, dict(id=1, method="local", version=v))


@router.post("/auth/change-password")
def change(request: Request, body: dict[str, str]):
    if request.state.user["method"] != "local":
        raise HTTPException(403)
    limit("change:1", 10)
    if not body.get("new_password"):
        raise HTTPException(400)
    password(body["new_password"], body.get("current_password", ""))
    return {"changed": True}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    from .providers import entra

    key = "session:" + request.cookies.get("unhiro", "")
    if request.state.user["method"] == "oidc":
        entra().logout(key)
    else:
        cache.delete(key)
    response.delete_cookie("unhiro")
    return {"signed_out": True}


@router.get("/auth/me")
def me(request: Request):
    return request.state.user


def authenticate(request):
    from .providers import entra

    sid = "session:" + request.cookies.get("unhiro", "")
    if dev:
        u = dict(id=1, method="development")
    elif request.headers.get("authorization"):
        scheme, _, token = request.headers["authorization"].partition(" ")
        if scheme.lower() != "bearer" or not providers()["entra"]:
            raise HTTPException(401)
        u = entra().validate_access_token(token)
    else:
        raw = cache.get(sid)
        if not raw:
            if request.cookies.get("unhiro"):
                audit("session-expired", "denied")
            raise HTTPException(401)
        u = json.loads(raw)
        if (
            request.method not in ("GET", "HEAD")
            and request.headers.get("x-csrf-token") != u["csrf"]
        ):
            raise HTTPException(403)
        if u["method"] == "oidc" and time.time() - u["sync"] >= 900:
            entra().refresh_identity(u, sid)
    with engine.connect() as db:
        row = (
            db.execute(
                text("""SELECT id,username,display_name,roles,credential_version FROM auth_principals
 LEFT JOIN auth_local_credentials ON principal_id=id WHERE id=:id AND active"""),
                u,
            )
            .mappings()
            .one_or_none()
        )
    if not row or u["method"] == "local" and row.credential_version != u["version"]:
        raise HTTPException(401)
    actor.set((row.id, u["method"], actor.get()[2]))
    return dict(
        id=row.id,
        username=row.username,
        display_name=row.display_name,
        roles=row.roles,
        capabilities=resolve(row.roles),
        method=u["method"],
        csrf=u.get("csrf"),
    )


@router.get("/access/roles")
def catalog():
    return list(roles.values())


@router.get("/access/roles/{key}")
def role(key: str):
    if key not in roles:
        raise HTTPException(404)
    return roles[key]


@router.get("/access/capabilities")
def capabilities():
    return list(caps.values())


def rows(sql, **params):
    with engine.connect() as db:
        return [dict(r) for r in db.execute(text(sql), params).mappings()]


def one(data):
    if not data:
        raise HTTPException(404)
    return data[0]


@router.get("/access/users")
def users():
    return rows("SELECT * FROM auth_principals ORDER BY id")


@router.get("/access/users/{id}")
def user(id: int):
    return one(rows("SELECT * FROM auth_principals WHERE id=:id", id=id))


@router.get("/inventory/sources")
def sources():
    items = rows(
        """SELECT id,name,display_name,platform_type,enabled,
                  CASE WHEN platform_type = 'azure' THEN json_build_object(
                      'subscriptions', COALESCE(config->'subscriptions', '[]'::json),
                      'linked_platform_id', config->'linked_platform_id'
                  ) ELSE '{}'::json END AS config
           FROM platforms WHERE platform_type IN ('azure','entraid') ORDER BY id"""
    )
    return dict(items=items, total=len(items))


AUDIT_SINCE = re.compile(r"\d{1,6}\s*(s|m|h|d|seconds?|minutes?|hours?|days?)", re.IGNORECASE)


@router.get("/audit")
def events(outcome: str = "", user: str = "", offset: int = 0, since: str = ""):
    if offset < 0 or since and not AUDIT_SINCE.fullmatch(since.strip()):
        raise HTTPException(400)
    return rows(
        """SELECT a.*,p.username FROM audit_logs a LEFT JOIN auth_principals p ON p.id=a.actor_id
 WHERE (:outcome='' OR outcome=:outcome) AND (:user='' OR username=:user)
 AND (:since='' OR timestamp>=now()-cast(nullif(:since,'') as interval)) ORDER BY a.id DESC LIMIT 100 OFFSET :offset""",
        outcome=outcome,
        user=user,
        offset=offset,
        since=since,
    )


@router.get("/audit/{id}")
def event(id: int):
    return one(rows("SELECT * FROM audit_logs WHERE id=:id", id=id))


execution_sql = (
    "SELECT id,task_id,state,worker_id,created_at,completed_at FROM task_executions"
)


@router.get("/settings/executions")
def executions(state: str = "", task_id: int = 0, offset: int = 0):
    return rows(
        execution_sql
        + " WHERE (:state='' OR state=:state) AND (:task=0 OR task_id=:task) ORDER BY id DESC LIMIT 100 OFFSET :offset",
        task=task_id,
        state=state.upper(),
        offset=offset,
    )


@router.get("/settings/executions/{id}")
def execution(id: int):
    return one(rows(execution_sql + " WHERE id=:id", id=id))


@router.get("/settings/executions/{id}/logs")
def logs(id: int, cursor: int = 0):
    return rows(
        "SELECT id,level,message,created_at FROM task_execution_logs WHERE task_execution_id=:id AND id>:cursor ORDER BY id LIMIT 500",
        id=id,
        cursor=cursor,
    )
