"""User resource endpoints."""

from app.api.common import FilterParams, PaginatedResponse, PaginationParams
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.api.schemas.resources import AppRegistrationSummary, UserDetail, UserSummary
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.integrations.entraid.services.attributes import stored

router = APIRouter()

GRID_FIELDS = {
    "unhiro_tags": ("u.unhiro_tags", "tags"),
    "direct_risk_level": ("u.direct_risk_level", "text"),
    "inherited_risk_level": ("u.inherited_risk_level", "text"),
    "exposure_risk_level": ("u.exposure_risk_level", "text"),
    "risk_coverage": ("u.risk_coverage", "text"),
    "risk_level": ("u.risk_level", "text"),
    "display_name": ("u.display_name", "text"),
    "user_principal_name": ("u.user_principal_name", "text"),
    "mail": ("u.mail", "text"),
    "user_type": ("u.user_type", "text"),
    "account_enabled": ("u.account_enabled", "boolean"),
    "department": ("u.department", "text"),
    "job_title": ("u.job_title", "text"),
    "created_datetime": ("u.created_datetime", "text"),
    "last_password_change_datetime": ("u.last_password_change_datetime", "text"),
    "on_premises_sync_enabled": ("u.on_premises_sync_enabled", "boolean"),
    "data_blast_radius_level": ("u.data_blast_radius_level", "text"),
}

EXTRA_FIELDS = (
    "user_type",
    "account_enabled",
    "department",
    "job_title",
    "created_datetime",
    "last_password_change_datetime",
    "on_premises_sync_enabled",
    "data_blast_radius_level",
)
EXTRA_COLUMNS = ", ".join(f"u.{name} AS {name}" for name in EXTRA_FIELDS)


@router.get("/users", response_model=PaginatedResponse[UserSummary])
def list_users(
    grid: InventoryGridParams = Depends(),
    pagination: PaginationParams = Depends(),
    filters: FilterParams = Depends(),
    platform_id: Optional[int] = Query(None, description="Filter by source platform ID (multi-tenant)"),
):
    """
    List all users with basic search.

    **Filters:**
    - search: Search by display_name, user_principal_name, or mail
    """
    neo4j = get_neo4j()

    where_clauses = []
    query_params = {}

    if filters.search:
        where_clauses.append(
            "(toLower(u.display_name) CONTAINS toLower($search) OR toLower(u.user_principal_name) CONTAINS toLower($search) OR toLower(u.mail) CONTAINS toLower($search))"
        )
        query_params["search"] = filters.search

    if platform_id is not None:
        where_clauses.append("u.source_platform_id = $platform_id")
        query_params["platform_id"] = platform_id

    grid_order = grid.apply(GRID_FIELDS, where_clauses, query_params, "ORDER BY u.display_name ASC, u.object_id ASC")

    where_clause = "WHERE " + " AND ".join(where_clauses) if where_clauses else ""

    # The composite index supplies the default order. Nameless objects
    # sort last in ascending order, so retry a short page with all names.
    indexed = not grid.sort and not where_clauses
    name_filter = "WHERE u.display_name >= '' AND u.object_id IS NOT NULL" if indexed else ""

    data_query = f"""
    MATCH (u:EntraIDUser)
    {where_clause}{name_filter}
    RETURN u.object_id as object_id,
           u.user_principal_name as user_principal_name,
           u.display_name as display_name,
           u.mail as mail,
           {EXTRA_COLUMNS},
           u.direct_risk_level as direct_risk_level,
           u.inherited_risk_level as inherited_risk_level,
           u.exposure_risk_level as exposure_risk_level,
           u.risk_coverage as risk_coverage,
           u.risk_level as risk_level,
           u.unhiro_tags as unhiro_tags,
           u.source_platform_id as source_platform_id
    {grid_order}
    SKIP {pagination.skip} LIMIT {pagination.limit}
    """

    count_query = f"""
    MATCH (u:EntraIDUser)
    {where_clause}
    RETURN COUNT(*) as count
    """

    results = neo4j.execute_query(data_query, query_params)
    if indexed and len(results) < pagination.limit:
        results = neo4j.execute_query(data_query.replace(name_filter, ""), query_params)
    count_result = neo4j.execute_query(count_query, query_params)
    total = count_result[0]["count"] if count_result else 0

    users = [
        UserSummary(
            object_id=r["object_id"],
            user_principal_name=r.get("user_principal_name"),
            display_name=r["display_name"],
            mail=r.get("mail"),
            source_platform_id=r.get("source_platform_id"),
            unhiro_tags=r.get("unhiro_tags") or [],
            direct_risk_level=r.get("direct_risk_level"),
            inherited_risk_level=r.get("inherited_risk_level"),
            exposure_risk_level=r.get("exposure_risk_level"),
            risk_coverage=r.get("risk_coverage"),
            risk_level=r.get("risk_level"),
            **{name: r.get(name) for name in EXTRA_FIELDS},
        )
        for r in results
    ]

    return PaginatedResponse.create(items=users, total=total, page=pagination.page, page_size=pagination.page_size)


@router.get("/users/{object_id}", response_model=UserDetail)
def get_user(object_id: str, platform_id: Optional[int] = None):
    """Get detailed information about a specific user including owned apps."""
    neo4j = get_neo4j()

    query = """
    MATCH (u:EntraIDUser {object_id: $object_id})
    WHERE $platform IS NULL OR u.source_platform_id=$platform
    OPTIONAL MATCH (persona:Persona {kind: 'workload'})-[:OWNED_BY]->(u)
    OPTIONAL MATCH (persona)-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)
    WHERE a.source_platform_id=u.source_platform_id
    WITH u, COUNT(DISTINCT a) as owned_apps_count,
         COLLECT(DISTINCT {
             app_id: a.app_id,
             object_id: a.application_object_id,
             display_name: a.display_name,
             risk_score: a.risk_score,
             risk_level: a.risk_level
         }) as owned_apps
    RETURN """ + EXTRA_COLUMNS + """,
           u.data_blast_radius_reasons AS data_blast_radius_reasons,
           u.data_blast_radius_evaluated_at AS data_blast_radius_evaluated_at,
           COUNT { (u)-[:MEMBER_OF]->(:EntraIDGroup) } AS group_count,
           COUNT { (u)-[:HAS_DIRECTORY_ROLE]->() } AS directory_role_count,
           COUNT { (u)-[:HAS_AZURE_ASSIGNMENT]->() } AS azure_assignment_count,
           u.direct_risk_level AS direct_risk_level,
           u.inherited_risk_level AS inherited_risk_level,
           u.exposure_risk_level AS exposure_risk_level,
           u.risk_coverage AS risk_coverage,
           u.risk_level AS risk_level,
           u.hygiene_risk_level AS hygiene_risk_level,
           u.source_platform_id AS source_platform_id,
           u.object_id as object_id,
           u.user_principal_name as user_principal_name,
           u.display_name as display_name,
           u.mail as mail,
           u.created_at as created_at,
           u.updated_at as updated_at,
           u.last_seen_at as last_seen_at,
           owned_apps_count,
           owned_apps
    """

    results = neo4j.execute_query(query, {"object_id": object_id, "platform":platform_id})

    if not results:
        raise HTTPException(status_code=404, detail=f"User {object_id} not found")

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

    return UserDetail(
        attributes=stored(neo4j, "EntraIDUser", "object_id", r["object_id"], r.get("source_platform_id")),
        direct_risk_level=r.get("direct_risk_level"),
        inherited_risk_level=r.get("inherited_risk_level"),
        exposure_risk_level=r.get("exposure_risk_level"),
        risk_coverage=r.get("risk_coverage"),
        risk_level=r.get("risk_level"),
        hygiene_risk_level=r.get("hygiene_risk_level"),
        source_platform_id=r.get("source_platform_id"),
        object_id=r["object_id"],
        user_principal_name=r.get("user_principal_name"),
        display_name=r["display_name"],
        mail=r.get("mail"),
        **{name: r.get(name) for name in EXTRA_FIELDS},
        data_blast_radius_reasons=r.get("data_blast_radius_reasons"),
        data_blast_radius_evaluated_at=r.get("data_blast_radius_evaluated_at"),
        group_count=r["group_count"],
        directory_role_count=r["directory_role_count"],
        azure_assignment_count=r["azure_assignment_count"],
        created_at=r.get("created_at"),
        updated_at=r.get("updated_at"),
        last_seen_at=r.get("last_seen_at"),
        owned_apps_count=r["owned_apps_count"],
        owned_apps=owned_apps,
    )
