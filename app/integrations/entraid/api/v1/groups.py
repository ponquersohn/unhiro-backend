"""Group resource endpoints."""

from app.api.common import FilterParams, PaginatedResponse, PaginationParams
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.api.schemas.resources import AppRegistrationSummary, GroupDetail, GroupSummary
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.integrations.entraid.services.attributes import stored

router = APIRouter()

GRID_FIELDS = {
    "unhiro_tags": ("g.unhiro_tags", "tags"),
    "direct_risk_level": ("g.direct_risk_level", "text"),
    "inherited_risk_level": ("g.inherited_risk_level", "text"),
    "exposure_risk_level": ("g.exposure_risk_level", "text"),
    "risk_coverage": ("g.risk_coverage", "text"),
    "risk_level": ("g.risk_level", "text"),
    "display_name": ("g.display_name", "text"),
    "mail": ("g.mail", "text"),
    "object_id": ("g.object_id", "text"),
}


@router.get("/groups", response_model=PaginatedResponse[GroupSummary])
def list_groups(
    grid: InventoryGridParams = Depends(),
    pagination: PaginationParams = Depends(),
    filters: FilterParams = Depends(),
    platform_id: Optional[int] = Query(None, description="Filter by source platform ID (multi-tenant)"),
):
    """
    List all groups with basic search.

    **Filters:**
    - search: Search by display_name or mail
    """
    neo4j = get_neo4j()

    where_clauses = []
    query_params = {}

    if filters.search:
        where_clauses.append(
            "(toLower(g.display_name) CONTAINS toLower($search) OR toLower(g.mail) CONTAINS toLower($search))"
        )
        query_params["search"] = filters.search

    if platform_id is not None:
        where_clauses.append("g.source_platform_id = $platform_id")
        query_params["platform_id"] = platform_id

    grid_order = grid.apply(GRID_FIELDS, where_clauses, query_params, "ORDER BY g.display_name ASC, g.object_id ASC")

    where_clause = "WHERE " + " AND ".join(where_clauses) if where_clauses else ""

    # The composite index supplies the default order. Nameless objects
    # sort last in ascending order, so retry a short page with all names.
    indexed = not grid.sort and not where_clauses
    name_filter = "WHERE g.display_name >= '' AND g.object_id IS NOT NULL" if indexed else ""

    data_query = f"""
    MATCH (g:EntraIDGroup)
    {where_clause}{name_filter}
    RETURN g.object_id as object_id,
           g.display_name as display_name,
           g.mail as mail,
           g.direct_risk_level as direct_risk_level,
           g.inherited_risk_level as inherited_risk_level,
           g.exposure_risk_level as exposure_risk_level,
           g.risk_coverage as risk_coverage,
           g.risk_level as risk_level,
           g.unhiro_tags as unhiro_tags,
           g.source_platform_id as source_platform_id
    {grid_order}
    SKIP {pagination.skip} LIMIT {pagination.limit}
    """

    count_query = f"""
    MATCH (g:EntraIDGroup)
    {where_clause}
    RETURN COUNT(*) as count
    """

    results = neo4j.execute_query(data_query, query_params)
    if indexed and len(results) < pagination.limit:
        results = neo4j.execute_query(data_query.replace(name_filter, ""), query_params)
    count_result = neo4j.execute_query(count_query, query_params)
    total = count_result[0]["count"] if count_result else 0

    groups = [
        GroupSummary(
            object_id=r["object_id"],
            display_name=r["display_name"],
            mail=r.get("mail"),
            source_platform_id=r.get("source_platform_id"),
            unhiro_tags=r.get("unhiro_tags") or [],
            direct_risk_level=r.get("direct_risk_level"),
            inherited_risk_level=r.get("inherited_risk_level"),
            exposure_risk_level=r.get("exposure_risk_level"),
            risk_coverage=r.get("risk_coverage"),
            risk_level=r.get("risk_level"),
        )
        for r in results
    ]

    return PaginatedResponse.create(items=groups, total=total, page=pagination.page, page_size=pagination.page_size)


@router.get("/groups/{object_id}", response_model=GroupDetail)
def get_group(object_id: str, platform_id: Optional[int] = None):
    """Get detailed information about a specific group including owned apps."""
    neo4j = get_neo4j()

    query = """
    MATCH (g:EntraIDGroup {object_id: $object_id})
    WHERE $platform IS NULL OR g.source_platform_id=$platform
    OPTIONAL MATCH (persona:Persona {kind: 'workload'})-[:OWNED_BY]->(g)
    OPTIONAL MATCH (persona)-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)
    WHERE a.source_platform_id=g.source_platform_id
    WITH g, COUNT(DISTINCT a) as owned_apps_count,
         COLLECT(DISTINCT {
             app_id: a.app_id,
             object_id: a.application_object_id,
             display_name: a.display_name,
             risk_score: a.risk_score,
             risk_level: a.risk_level
         }) as owned_apps
    RETURN g.direct_risk_level AS direct_risk_level,
           g.inherited_risk_level AS inherited_risk_level,
           g.exposure_risk_level AS exposure_risk_level,
           g.risk_coverage AS risk_coverage,
           g.risk_level AS risk_level,
           g.hygiene_risk_level AS hygiene_risk_level,
           g.source_platform_id AS source_platform_id,
           g.object_id as object_id,
           g.display_name as display_name,
           g.mail as mail,
           g.mail_enabled as mail_enabled,
           g.security_enabled as security_enabled,
           g.created_at as created_at,
           g.updated_at as updated_at,
           g.last_seen_at as last_seen_at,
           owned_apps_count,
           owned_apps
    """

    results = neo4j.execute_query(query, {"object_id": object_id, "platform":platform_id})

    if not results:
        raise HTTPException(status_code=404, detail=f"Group {object_id} not found")

    r = results[0]

    owned_apps = [
        AppRegistrationSummary(
            app_id=app["app_id"],
            object_id=app["object_id"],
            display_name=app["display_name"],
            risk_score=app.get("risk_score"),
            risk_level=app.get("risk_level"),
        )
        for app in r["owned_apps"]
        if app.get("app_id")
    ]

    return GroupDetail(
        attributes=stored(neo4j, "EntraIDGroup", "object_id", r["object_id"], r.get("source_platform_id")),
        direct_risk_level=r.get("direct_risk_level"),
        inherited_risk_level=r.get("inherited_risk_level"),
        exposure_risk_level=r.get("exposure_risk_level"),
        risk_coverage=r.get("risk_coverage"),
        risk_level=r.get("risk_level"),
        hygiene_risk_level=r.get("hygiene_risk_level"),
        source_platform_id=r.get("source_platform_id"),
        object_id=r["object_id"],
        display_name=r["display_name"],
        mail=r.get("mail"),
        mail_enabled=r.get("mail_enabled"),
        security_enabled=r.get("security_enabled"),
        created_at=r.get("created_at"),
        updated_at=r.get("updated_at"),
        last_seen_at=r.get("last_seen_at"),
        owned_apps_count=r["owned_apps_count"],
        owned_apps=owned_apps,
    )
