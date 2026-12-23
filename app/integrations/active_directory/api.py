"""Active Directory inventory."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.common import FilterParams, PaginatedResponse, PaginationParams
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.integrations.entraid.services.entity_details import serial
from app.models.db import Platform
from app.services import overview as overviews

from .graph import LABELS
from .services import overview as _builder  # noqa: F401  (registers the builder)

router = APIRouter()

TEXT = (
    "display_name", "sam_account_name", "user_principal_name", "mail", "employee_id", "distinguished_name", "description", "sid",
    "job_title", "department", "dns_host_name", "operating_system", "group_scope", "risk_level",
    "password_last_set", "last_logon", "created_datetime",
)
BOOLEAN = (
    "account_enabled", "admin_count", "has_spn", "preauth_not_required", "unconstrained_delegation",
    "password_never_expires", "password_not_required", "is_domain_controller", "has_laps", "security_enabled",
    "enrollee_supplies_subject", "requires_manager_approval", "blocks_policy_inheritance", "acl_protected",
)
FIELDS = {
    **{k: (f"n.{k}", "text") for k in TEXT},
    **{k: (f"n.{k}", "boolean") for k in BOOLEAN},
    "unhiro_tags": ("n.unhiro_tags", "tags"),
}
COLUMNS = ", ".join(f".{name}" for name in (*FIELDS, "object_id", "object_type", "source_platform_id"))
SEARCH = ("display_name", "sam_account_name", "user_principal_name", "mail", "employee_id", "dns_host_name", "sid")

Kind = Literal[tuple(LABELS)]


@router.get("/overview")
def overview(
    platform_id: Optional[int] = Query(None, description="Active Directory platform; omit for every domain"),
    refresh: bool = False,
    db=Depends(get_db),
    graph=Depends(get_neo4j),
):
    if platform_id is not None:
        platform = db.get(Platform, platform_id)
        if not platform or platform.platform_type != "active_directory":
            raise HTTPException(404, "Active Directory platform not found")
    return overviews.get(graph, "active_directory", overviews.ALL if platform_id is None else platform_id, refresh)


@router.get("/objects", response_model=PaginatedResponse[dict])
def objects(
    type: Kind = Query(...),
    grid: InventoryGridParams = Depends(),
    pagination: PaginationParams = Depends(),
    filters: FilterParams = Depends(),
    platform_id: Optional[int] = Query(None),
):
    label = LABELS[type].split(":")[0]
    # Every object has a name; saying so lets the inventory index supply the order.
    where, params = ["n.display_name >= ''", "n.object_id IS NOT NULL"], {}
    if type in ("container", "builtin"):  # these share a label
        where.append("n.object_type = $type")
        params["type"] = type
    neo4j = get_neo4j()
    search = (filters.search or "").strip().lower()
    # A complete employee ID is indexed; searching for text reads every object.
    if type == "user" and search.isdigit() and neo4j.execute_query(
        "MATCH (n:ADUser {employee_id: $search}) RETURN 1 LIMIT 1", {"search": search}
    ):
        where.append("n.employee_id = $search")
        params["search"] = search
    elif search:
        where.append("any(v IN [" + ", ".join(f"n.{f}" for f in SEARCH) + "] WHERE toLower(v) CONTAINS $search)")
        params["search"] = search
    if platform_id is not None:
        where.append("n.source_platform_id = $platform_id")
        params["platform_id"] = platform_id
    order = grid.apply(FIELDS, where, params, "ORDER BY n.display_name ASC, n.object_id ASC")
    match = f"MATCH (n:{label}) WHERE " + " AND ".join(where)
    rows = neo4j.execute_query(
        f"{match} WITH n {order} SKIP {pagination.skip} LIMIT {pagination.limit} RETURN n {{{COLUMNS}}} AS item", params)
    total = neo4j.execute_query(f"{match} RETURN count(n) AS count", params)[0]["count"]
    return PaginatedResponse.create(
        items=[serial(r["item"]) for r in rows], total=total, page=pagination.page, page_size=pagination.page_size)
