import json
import secrets
import time

import jwt
import msal
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from .service import audit, cache, engine, providers, router, s, session, text

tenant = s.UNHIRO_AUTH_ENTRA_TENANT_ID
client = s.UNHIRO_AUTH_ENTRA_CLIENT_ID
authority = "https://login.microsoftonline.com/" + tenant
keys = jwt.PyJWKClient(authority + "/discovery/v2.0/keys", timeout=5)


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
    except jwt.PyJWTError:
        raise HTTPException(401)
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
    with engine.begin() as db:
        prior = db.scalar(
            text("SELECT roles FROM auth_principals WHERE username=:name"), params
        )
        uid = db.scalar(
            text("""INSERT INTO auth_principals(username,display_name,principal_type,roles)
 VALUES(:name,:display,'entra',cast(:roles as jsonb)) ON CONFLICT(username) DO UPDATE SET
 roles=excluded.roles,display_name=excluded.display_name RETURNING id"""),
            params,
        )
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
    return dict(id=uid, method="oidc", sync=time.time())


@router.get("/auth/login/entra")
def begin_login():
    flow = application().initiate_auth_code_flow(
        ["User.Read"],
        redirect_uri=s.PUBLIC_ORIGIN + s.API_PREFIX + "/auth/callback/entra",
    )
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
        raise HTTPException(401)
    try:
        result = application().acquire_token_by_auth_code_flow(
            flow, dict(request.query_params)
        )
    except ValueError:
        raise HTTPException(401)
    if "id_token" not in result:
        raise HTTPException(401)
    u = external(result["id_token"])
    u["refresh"] = result.get("refresh_token")
    return session(request, RedirectResponse("/"), u)


def refresh_identity(u, key):
    if not u.get("refresh"):
        raise HTTPException(401)
    result = application().acquire_token_by_refresh_token(u["refresh"], ["User.Read"])
    if "id_token" not in result:
        raise HTTPException(401)
    u.update(
        external(result["id_token"], expected=u["id"]),
        refresh=result.get("refresh_token", u["refresh"]),
    )
    if not cache.set(key, json.dumps(u), xx=True, keepttl=True):
        raise HTTPException(401)


def validate_access_token(token):
    return external(token, bearer=True)


def logout(key):
    cache.delete(key)
