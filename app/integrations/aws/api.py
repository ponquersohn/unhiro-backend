"""AWS inventory, access answers, coverage and setup."""

import re
import secrets
from collections import defaultdict
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func

from app.api.common import FilterParams, PaginatedResponse, PaginationParams
from app.api.inventory_query import InventoryGridParams
from app.api.schemas.credentials import AWSAccessKeyCredential
from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.integrations.entraid.services.entity_details import serial
from app.models.db import AWSCoverage, Platform
from app.services import overview as overviews

from .access import reach_of, who_can
from .definition import ROLE, AWSConfig
from .graph import LABELS
from .resources import TYPES
from .services import overview as _builder  # noqa: F401  (registers the builder)

router = APIRouter()

TEXT = (
    "name", "arn", "account_id", "region", "path", "description", "role_kind", "policy_type", "protocol", "user_name", "email",
    "status", "created_at", "last_used", "last_used_service", "last_used_region", "password_last_used", "root_last_used", "risk_level",
    "updated_in_aws", "valid_until",
)
BOOLEAN = (
    "is_admin", "can_escalate", "password_enabled", "mfa_enabled", "active", "aws_managed", "trusts_anyone", "open_to_anyone",
    "management", "root_mfa_enabled", "present", "collected", "limits_known",
)
NUMBER = ("root_active_keys",)
CAPABILITIES = [c.key for t in TYPES.values() for c in t.capabilities]
FIELDS = {
    **{k: (f"n.{k}", "text") for k in TEXT},
    **{k: (f"n.{k}", "boolean") for k in BOOLEAN},
    **{k: (f"n.{k}", "number") for k in NUMBER},
    **{c.field: (f"n.{c.field}", c.kind if c.kind in ("boolean", "number") else "text") for t in TYPES.values() for c in t.columns},
    **{f"{c}_{suffix}": (f"n.{c}_{suffix}", "number")
       for c in CAPABILITIES for suffix in ("count", "potential", "identities", "identities_potential")},
    "unhiro_tags": ("n.unhiro_tags", "tags"),
}
COLUMNS = ", ".join(f".{name}" for name in (*FIELDS, "object_id", "object_type", "source_platform_id", "outside_accounts",
                                            *(f"{c}_all" for c in CAPABILITIES)))
SEARCH = ("name", "arn", "email")
Kind = Literal[tuple(k for k in LABELS if k != "aws_policy")]


def _platform(db, platform_id: int) -> Platform:
    platform = db.get(Platform, platform_id)
    if not platform or platform.platform_type != "aws":
        raise HTTPException(404, "AWS platform not found")
    return platform


@router.get("/types")
def types():
    """The resource types Unhiro reads. The interface builds its tabs and columns from this."""
    return [{
        "key": t.key, "title": t.title, "singular": t.singular, "icon": t.icon, "regional": t.regional,
        "columns": [{"field": c.field, "title": c.title, "kind": c.kind} for c in t.columns],
        "capabilities": [{"key": c.key, "title": c.title, "action": c.action} for c in t.capabilities],
    } for t in TYPES.values()]


@router.get("/overview")
def overview(platform_id: Optional[int] = None, refresh: bool = False, db=Depends(get_db), graph=Depends(get_neo4j)):
    if platform_id is not None:
        _platform(db, platform_id)
    return overviews.get(graph, "aws", overviews.ALL if platform_id is None else platform_id, refresh)


@router.get("/scopes")
def scopes(platform_id: Optional[int] = None, graph=Depends(get_neo4j)):
    """Accounts and OUs to filter by."""
    rows = graph.execute_query("""MATCH (n:AWSAccount) WHERE ($p IS NULL OR n.source_platform_id = $p) AND coalesce(n.collected, false)
        RETURN n.account_id AS id, n.name AS name, 'account' AS kind, n.path AS path ORDER BY toLower(n.name), id
        UNION MATCH (n:AWSOrganizationalUnit) WHERE $p IS NULL OR n.source_platform_id = $p
        RETURN n.ou_id AS id, n.name AS name, 'ou' AS kind, n.path AS path ORDER BY path""", {"p": platform_id})
    return [dict(r) for r in rows]


@router.get("/objects", response_model=PaginatedResponse[dict])
def objects(
    type: Kind = Query(...),
    platform_id: Optional[int] = None,
    scope: Optional[str] = Query(None, max_length=80, description="An account ID or OU ID"),
    grid: InventoryGridParams = Depends(),
    pagination: PaginationParams = Depends(),
    filters: FilterParams = Depends(),
    graph=Depends(get_neo4j),
):
    where, params = [], {}
    if type == "account":
        where.append("coalesce(n.collected, false)")
    if platform_id is not None:
        where.append("n.source_platform_id = $platform_id")
        params["platform_id"] = platform_id
    if scope and type not in ("organization", "ou"):
        if re.fullmatch(r"\d{12}", scope):
            params["accounts"] = [scope]
        else:
            params["accounts"] = [r["id"] for r in graph.execute_query(
                "MATCH (a:AWSAccount) WHERE a.path CONTAINS $ou RETURN a.account_id AS id", {"ou": f"/{scope}/"})]
        where.append("n.account_id IN $accounts")
    else:
        # Every object has a name and ARN. The inventory index is only used when the query names all its fields.
        where.append("n.name >= '' AND n.arn >= ''")
    search = (filters.search or "").strip().lower()
    if search:
        where.append("any(v IN [" + ", ".join(f"n.{f}" for f in SEARCH) + "] WHERE toLower(v) CONTAINS $search)")
        params["search"] = search
    order = grid.apply(FIELDS, where, params, "ORDER BY n.name ASC, n.arn ASC")
    match = f"MATCH (n:{LABELS[type].split(':')[1 if type in TYPES else 0]}) WHERE " + " AND ".join(where)
    rows = graph.execute_query(
        f"{match} WITH n {order} SKIP {pagination.skip} LIMIT {pagination.limit} "
        f"OPTIONAL MATCH (a:AWSAccount {{source_platform_id: n.source_platform_id, account_id: n.account_id}}) "
        f"RETURN n {{{COLUMNS}, account_name: a.name}} AS item {order}", params)
    if len(rows) < pagination.limit and (rows or not pagination.skip):
        total = pagination.skip + len(rows)  # this is the last page
    else:
        total = graph.execute_query(f"{match} RETURN count(n) AS count", params)[0]["count"]
    return PaginatedResponse.create(
        items=[serial(r["item"]) for r in rows], total=total, page=pagination.page, page_size=pagination.page_size)


@router.get("/objects/{object_id}/access")
def object_access(
    object_id: str,
    platform_id: int,
    capability: Optional[str] = Query(None, description="For a resource: which of its capabilities"),
    graph=Depends(get_neo4j),
):
    """For a resource, who can use it. For a user or role, what it can reach."""
    rows = graph.execute_query(
        "MATCH (n:AWSObject {object_id: $id, source_platform_id: $p}) RETURN properties(n) AS n", {"id": object_id, "p": platform_id})
    if not rows:
        raise HTTPException(404, "This object was not found")
    node = rows[0]["n"]
    kind = node["object_type"]
    if kind in TYPES:
        available = {c.key: c for c in TYPES[kind].capabilities}
        if capability and capability not in available:
            raise HTTPException(422, f"Choose one of: {', '.join(available)}")
        if not available:
            raise HTTPException(422, "Access to this type is not evaluated")
        return {"view": "who_can", **who_can(graph, platform_id, node, capability or next(iter(available)))}
    if kind in ("user", "role") and node.get("account_id"):
        return {"view": "reach_of", **reach_of(graph, platform_id, node)}
    raise HTTPException(422, "Access is worked out for resources, users and roles")


@router.get("/coverage")
def coverage(platform_id: int, db=Depends(get_db)):
    """What was read, and what stood in the way, grouped by cause."""
    _platform(db, platform_id)
    rows = db.query(AWSCoverage).filter(AWSCoverage.platform_id == platform_id, AWSCoverage.account_id != "*",
                                        AWSCoverage.state != "Available").all()
    groups = defaultdict(lambda: {"accounts": set(), "regions": set(), "parts": 0, "refused": 0})
    for row in rows:
        group = groups[row.state, row.dataset, row.missing]
        group["accounts"].add(row.account_id)
        group["regions"].add(row.region)
        group["parts"] += 1
        group["refused"] += sum((row.issues or {}).values())
    order = {"Denied": 0, "Failed": 1, "Partial": 2, "Left": 3}
    totals = dict(db.query(AWSCoverage.state, func.count()).filter(
        AWSCoverage.platform_id == platform_id, AWSCoverage.account_id != "*").group_by(AWSCoverage.state).all())
    run = db.get(AWSCoverage, (platform_id, "*", "global", "run"))
    return {
        "state": run.state if run else None, "updated_at": run.updated_at if run else None, "totals": totals,
        "accounts": db.query(func.count(func.distinct(AWSCoverage.account_id))).filter(
            AWSCoverage.platform_id == platform_id, AWSCoverage.account_id != "*").scalar(),
        "problems": [{
            "state": state, "dataset": dataset, "missing": missing, "parts": g["parts"], "refused": g["refused"],
            "account_count": len(g["accounts"]), "accounts": sorted(g["accounts"])[:50], "regions": sorted(g["regions"]),
        } for (state, dataset, missing), g in sorted(
            groups.items(), key=lambda x: (order.get(x[0][0], 9), -len(x[1]["accounts"]), x[0][1]))],
    }


class SetupRequest(BaseModel):
    accounts: Literal["one", "list", "organization"] = "one"
    role_name: str = ""
    external_id: Optional[str] = None


@router.post("/setup")
def setup(request: SetupRequest):
    """What to create in AWS for this configuration. Nothing is stored."""
    from .setup import steps

    role = request.role_name.strip().strip("/") or ("" if request.accounts == "one" else ROLE)
    external_id = secrets.token_urlsafe(24) if request.external_id is None else request.external_id
    try:  # the same checks as when it is saved: these values end up in commands to paste
        AWSConfig(accounts=request.accounts, role_name=role, external_id=external_id, account_ids=["0" * 12])
    except ValueError as error:
        raise HTTPException(422, _messages(error))
    return {"role_name": role, "external_id": external_id, "steps": steps(request.accounts, role, external_id)}


class ProbeRequest(BaseModel):
    """A new key, or the ID of a saved one."""

    config: AWSConfig
    credential: Optional[AWSAccessKeyCredential] = None
    credential_id: Optional[int] = None


def _messages(error: ValueError) -> str:
    found = getattr(error, "errors", None)
    return "; ".join(e["msg"].removeprefix("Value error, ") for e in found()) if found else str(error)


@router.post("/test-connection")
def test_connection(request: ProbeRequest, db=Depends(get_db)):
    from app.services.credential_service import CredentialManager

    from .probe import probe
    from .services.client import BotoCoreError, ClientError, Connection, code_of

    if request.credential:
        secret = request.credential.model_dump()
        secret = {k: v.get_secret_value() if hasattr(v, "get_secret_value") else v for k, v in secret.items()}
    elif request.credential_id is not None:
        manager = CredentialManager(db)
        try:
            secret = {**manager.get_decrypted_config(request.credential_id), **manager.get_decrypted_credentials(request.credential_id)}
        except ValueError:
            raise HTTPException(404, "Credential not found") from None
    else:
        raise HTTPException(422, "Enter an access key or select a credential")
    if not secret.get("access_key_id") or not secret.get("secret_access_key"):
        raise HTTPException(422, "This is not an AWS access key")
    connection = None
    try:
        regions = request.config.regions
        connection = Connection({**secret, "kind": "aws_access_key"}, regions[0] if regions else None)
        return probe(connection, request.config)
    except ValueError as error:
        raise HTTPException(400, str(error)) from None
    except (ClientError, BotoCoreError) as error:
        raise HTTPException(502, f"AWS answered {code_of(error)}") from None
    finally:
        if connection:
            connection.close()
