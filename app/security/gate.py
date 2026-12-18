import logging
import uuid

from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.routing import Match

from .policy import POLICY
from .service import (
    HTTPException,
    Request,
    actor,
    audit,
    authenticate,
    caps,
    dev,
    limit,
    s,
)


def policy(method, path):
    return POLICY[method + " " + path.removeprefix(s.API_PREFIX)]


def validate(app):
    for route in app.routes:
        for m in route.methods:
            rule = policy(m, route.path)
            if rule != "public" and set(rule.split()) - caps.keys():
                raise ValueError(route.path)


def require_all_capabilities(*keys):
    def check(request: Request):
        if not set(keys) <= set(request.state.user["capabilities"]):
            raise HTTPException(403)

    return check


require_capability = require_all_capabilities


def require_any_capability(*keys):
    def check(request: Request):
        if not set(keys).intersection(request.state.user["capabilities"]):
            raise HTTPException(403)

    return check


async def gate(request, call_next):
    rid = uuid.uuid4().hex
    token = actor.set((0, "anonymous", rid))
    try:
        if dev and "x-unhiro-tunnel" in request.headers:
            return JSONResponse({}, 403)
        for route in request.app.routes:
            match, scope = route.matches(request.scope)
            if match == Match.FULL:
                break
        else:
            return JSONResponse({}, 404)
        rule = policy(request.method, route.path)
        params = scope["path_params"]
        action = request.method + " " + route.path.removeprefix(s.API_PREFIX)
        try:
            if (
                request.method not in ("GET", "HEAD")
                and request.headers.get("origin") not in (None, s.PUBLIC_ORIGIN)
                and not dev
            ):
                raise HTTPException(403)
            if rule != "public":
                u = await run_in_threadpool(authenticate, request)
                actor.set((u["id"], u["method"], rid))
                request.state.user = u
                required = set(rule.split())
                if params.get("slug") == "data-blast-radius":
                    required.add("blast_radius.view")
                if "refresh" in request.query_params:
                    if "live_details.view" in required:
                        required.add("live_details.refresh")
                    if "inventory.view" in required:
                        required.add("inventory.refresh")
                if "source" in params:
                    from app.services.live_details import sources

                    source = sources().get(params["source"])
                    if not source:
                        raise HTTPException(404)
                    required.update(source.required_capabilities)
                    await run_in_threadpool(limit, "live:" + str(u["id"]), 60)
                if not required <= set(u["capabilities"]):
                    raise HTTPException(403)
            response = await call_next(request)
        except HTTPException as e:
            response = JSONResponse({"detail": e.detail}, e.status_code)
        if hasattr(request.state, "authenticated"):
            actor.set(request.state.authenticated)
        code = response.status_code

        if "/logs" not in action:
            logging.getLogger(__name__).info(
                "Request complete", extra={"security_event": f"{action} {code}"}
            )
        if (
            code >= 400
            or request.method == "POST"
            or request.method in ("PUT", "DELETE", "PATCH")
            or any(k in action for k in ("live-details", "/logs", "/callback"))
        ):
            resource = ",".join(str(v) for v in params.values())[:100]
            await run_in_threadpool(
                audit,
                action,
                "denied"
                if code in (401, 403)
                else "failure"
                if code >= 400
                else "success",
                rule,
                resource,
            )
        response.headers["X-Request-ID"] = rid
        if dev:
            response.headers["X-Unhiro-Mode"] = "development"
        response.headers["Cache-Control"] = "no-store"
        return response
    except (RedisError, SQLAlchemyError):
        return JSONResponse({"detail": "Authentication unavailable"}, 503)
    finally:
        actor.reset(token)
