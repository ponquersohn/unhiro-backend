"""Service Principal resource endpoints."""

from typing import Optional

from app.api.common import FilterParams, PaginatedResponse
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.api.schemas.resources import (
    AppRegistrationSummary,
    ServicePrincipalDetail,
    ServicePrincipalSummary,
)
from fastapi import APIRouter, Depends, HTTPException, Query

from app.integrations.entraid.services.attributes import stored

router = APIRouter()

# Where the application is defined. Entra gives only the owner's tenant ID, and
# none at all for identities that are created in this tenant by nature.
MICROSOFT_TENANTS = ("f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47")
ORIGIN = f"""CASE
    WHEN sp.app_owner_organization_id = sp.source_tenant_id THEN 'This tenant'
    WHEN sp.app_owner_organization_id IN {list(MICROSOFT_TENANTS)} THEN 'Microsoft'
    WHEN sp.app_owner_organization_id IS NOT NULL THEN 'External'
    WHEN sp.service_principal_type IN ['ManagedIdentity', 'Legacy'] THEN 'This tenant' END"""
# The identity groups the app registration with its accounts, so its risk can be
# higher than the service principal's own.
IDENTITY_RISK = "head([(sp)<-[:HAS_IDENTITY]-(identity:Persona) | identity.risk_level])"

# Counts read the stored relationship degree, so sorting the whole tenant stays fast.
COMPUTED_FIELDS = {
    "origin": (ORIGIN, "text"),
    "identity_risk_level": (IDENTITY_RISK, "text"),
    "app_permission_count": ("COUNT { (sp)-[:GRANTED_APP_ROLE]->() }", "number"),
    "delegated_permission_count": ("COUNT { (sp)-[:GRANTED_SCOPE]->() }", "number"),
    "azure_access_count": ("(COUNT { (sp)-[:HAS_AZURE_ASSIGNMENT]->() } + COUNT { (sp)<-[:GRANTS_TO]-() })", "number"),
}
COMPUTED_COLUMNS = ", ".join(f"{expression} AS {name}" for name, (expression, _) in COMPUTED_FIELDS.items())

GRID_FIELDS = {
    "unhiro_tags": ("sp.unhiro_tags", "tags"),
    **COMPUTED_FIELDS,
    "direct_risk_level": ("sp.direct_risk_level", "text"),
    "inherited_risk_level": ("sp.inherited_risk_level", "text"),
    "exposure_risk_level": ("sp.exposure_risk_level", "text"),
    "risk_coverage": ("sp.risk_coverage", "text"),
    "risk_level": ("sp.risk_level", "text"),
    "display_name": ("sp.display_name", "text"),
    "app_id": ("sp.app_id", "text"),
    "service_principal_type": ("sp.service_principal_type", "text"),
    "account_enabled": ("sp.account_enabled", "boolean"),
}


@router.get("/service-principals")
def list_service_principals(
    grid: InventoryGridParams = Depends(),
    search: Optional[str] = Query(None, description="Search by display_name or app_id"),
    type: Optional[str] = Query(
        None,
        description="Filter by service principal type (Application, ManagedIdentity, Legacy, SocialIdp)",
    ),
    page: Optional[int] = Query(None, ge=1, description="Page number (starting from 1). Omit for all results."),
    page_size: Optional[int] = Query(None, ge=1, description="Items per page. Omit for all results."),
    count_only: bool = Query(False, description="Return only the count of matching items"),
    platform_id: Optional[int] = Query(None, description="Filter by source platform ID (multi-tenant)"),
):
    """
    List all service principals with basic search.

    Pagination: Optional. If page and page_size are omitted, all results are returned.
    If provided, pagination is applied with the specified page size.

    **Filters:**
    - search: Search by display_name or app_id
    - type: Filter by service principal type (Application, ManagedIdentity, Legacy, SocialIdp)

    **Count Only:**
    - count_only: When true, returns only {"count": N} instead of paginated results
    """
    neo4j = get_neo4j()

    # Build query
    where_clauses = []
    query_params = {}

    if search:
        where_clauses.append(
            "(toLower(sp.display_name) CONTAINS toLower($search) OR toLower(sp.app_id) CONTAINS toLower($search))"
        )
        query_params["search"] = search

    if type:
        where_clauses.append("sp.service_principal_type = $type")
        query_params["type"] = type

    if platform_id is not None:
        where_clauses.append("sp.source_platform_id = $platform_id")
        query_params["platform_id"] = platform_id

    grid_order = grid.apply(GRID_FIELDS, where_clauses, query_params, "ORDER BY sp.display_name ASC, sp.object_id ASC")

    where_clause = "WHERE " + " AND ".join(where_clauses) if where_clauses else ""

    # Page before reading the counts, so they are only read for the rows shown.
    page_clause = f"SKIP {(page - 1) * page_size} LIMIT {page_size}" if page is not None and page_size is not None else ""

    # Build base query
    base_query = f"""
    MATCH (sp:EntraIDServicePrincipal)
    {where_clause}
    WITH sp {grid_order} {page_clause}
    RETURN sp.object_id as object_id,
           sp.app_id as app_id,
           sp.display_name as display_name,
           sp.account_enabled as account_enabled,
           sp.service_principal_type as service_principal_type,
           sp.app_role_assignment_required as app_role_assignment_required,
           sp.direct_risk_level as direct_risk_level,
           sp.inherited_risk_level as inherited_risk_level,
           sp.exposure_risk_level as exposure_risk_level,
           sp.risk_coverage as risk_coverage,
           sp.risk_level as risk_level,
           sp.unhiro_tags as unhiro_tags,
           sp.source_platform_id as source_platform_id,
           {COMPUTED_COLUMNS}
    {grid_order}
    """

    # Get total count
    count_query = f"""
    MATCH (sp:EntraIDServicePrincipal)
    {where_clause}
    RETURN COUNT(*) as count
    """
    count_result = neo4j.execute_query(count_query, query_params)
    total = count_result[0]["count"] if count_result else 0

    # If only count is requested, return early
    if count_only:
        return {"count": total}

    # Apply pagination if requested
    if page is None or page_size is None:
        page = 1
        page_size = total

    results = neo4j.execute_query(base_query, query_params)

    sps = [
        ServicePrincipalSummary(
            object_id=r["object_id"],
            app_id=r.get("app_id"),
            display_name=r["display_name"],
            account_enabled=r.get("account_enabled"),
            service_principal_type=r.get("service_principal_type"),
            app_role_assignment_required=r.get("app_role_assignment_required"),
            source_platform_id=r.get("source_platform_id"),
            unhiro_tags=r.get("unhiro_tags") or [],
            direct_risk_level=r.get("direct_risk_level"),
            inherited_risk_level=r.get("inherited_risk_level"),
            exposure_risk_level=r.get("exposure_risk_level"),
            risk_coverage=r.get("risk_coverage"),
            risk_level=r.get("risk_level"),
            **{name: r.get(name) for name in COMPUTED_FIELDS},
        )
        for r in results
    ]

    total_pages = max(1, (total + page_size - 1) // page_size) if page_size > 0 else 1

    return PaginatedResponse(items=sps, total=total, page=page, page_size=page_size, total_pages=total_pages)


RANK = "CASE {level} WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
SHOWN = 8


def service_principal_context(neo4j, element_id: str, app_element_id: Optional[str]) -> dict:
    """What explains this service principal: findings, permissions, owners, credentials and use."""
    params = {"sp": element_id, "app": app_element_id, "limit": SHOWN}
    findings = neo4j.execute_query(
        f"""
        MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WHERE elementId(n) IN [$sp, $app]
        RETURN coalesce(f.rule_display, f.rule_name) AS name, f.risk_level AS risk_level,
               f.risk_category AS category, elementId(n) <> $sp AS from_app
        ORDER BY {RANK.format(level='f.risk_level')}, name LIMIT $limit
        """,
        params,
    )
    permissions = neo4j.execute_query(
        f"""
        MATCH (n)-[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p) WHERE elementId(n) = $sp
        RETURN p.permission_name AS name, p.api_name AS api_name, grant.effective_risk_level AS risk_level,
               CASE type(grant) WHEN 'GRANTED_APP_ROLE' THEN 'Application' ELSE 'Delegated' END AS grant_type
        ORDER BY {RANK.format(level='grant.effective_risk_level')}, grant_type, name LIMIT $limit
        """,
        params,
    )
    rest = neo4j.execute_query(
        """
        MATCH (sp) WHERE elementId(sp) = $sp
        OPTIONAL MATCH (sp)<-[:HAS_IDENTITY]-(identity:Persona)
        WITH sp, head(collect(identity)) AS identity
        RETURN identity.id AS identity_id,
               [(identity)-[:OWNED_BY]->(o) WHERE o.source_platform_id = sp.source_platform_id | {
                   object_id: o.object_id, display_name: o.display_name, user: o:EntraIDUser,
                   account_enabled: o.account_enabled}] AS owners,
               COUNT { (sp)<-[:USES_MANAGED_IDENTITY]-() } AS used_by_count,
               COUNT { MATCH (a)-[:HAS_CREDENTIAL]->() WHERE elementId(a) = $app } AS credential_count,
               COUNT { MATCH (a)-[:HAS_CREDENTIAL]->(c) WHERE elementId(a) = $app
                       AND datetime(toString(coalesce(c.end_datetime, c.expires_at))) < datetime() } AS expired_credential_count
        """,
        params,
    )[0]
    owners = sorted(rest["owners"], key=lambda o: (o["display_name"] or "").lower())
    return {
        "findings": findings,
        "top_permissions": permissions,
        "identity_id": rest["identity_id"],
        "owners": owners[:SHOWN],
        "owner_count": len(owners),
        "used_by_count": rest["used_by_count"],
        "credential_count": rest["credential_count"],
        "expired_credential_count": rest["expired_credential_count"],
    }


@router.get("/service-principals/{object_id}", response_model=ServicePrincipalDetail)
def get_service_principal(object_id: str, platform_id: Optional[int] = None):
    """Get detailed information about a specific service principal."""
    neo4j = get_neo4j()

    query = """
    MATCH (sp:EntraIDServicePrincipal {object_id: $object_id})
    WHERE $platform IS NULL OR sp.source_platform_id=$platform
    OPTIONAL MATCH (sp)-[:REALIZES]->(a:EntraIDAppRegistration)
    WHERE a.source_platform_id=sp.source_platform_id
    RETURN """ + COMPUTED_COLUMNS + """,
           elementId(sp) AS element_id,
           elementId(a) AS app_element_id,
           sp.app_owner_organization_id AS app_owner_organization_id,
           sp.direct_risk_level AS direct_risk_level,
           sp.inherited_risk_level AS inherited_risk_level,
           sp.exposure_risk_level AS exposure_risk_level,
           sp.risk_coverage AS risk_coverage,
           sp.risk_level AS risk_level,
           sp.hygiene_risk_level AS hygiene_risk_level,
           sp.source_platform_id AS source_platform_id,
           sp.object_id as object_id,
           sp.app_id as app_id,
           sp.display_name as display_name,
           sp.service_principal_type as service_principal_type,
           sp.account_enabled as account_enabled,
           sp.app_role_assignment_required as app_role_assignment_required,
           sp.created_at as created_at,
           sp.updated_at as updated_at,
           sp.last_seen_at as last_seen_at,
           a.app_id as app_app_id,
           a.application_object_id as app_object_id,
           a.display_name as app_display_name,
           a.risk_score as app_risk_score,
           a.risk_level as app_risk_level
    """

    results = neo4j.execute_query(query, {"object_id": object_id, "platform":platform_id})

    if not results:
        raise HTTPException(status_code=404, detail=f"Service principal {object_id} not found")

    r = results[0]

    app = None
    if r.get("app_app_id"):
        app = AppRegistrationSummary(
            app_id=r["app_app_id"],
            object_id=r["app_object_id"],
            display_name=r["app_display_name"],
            risk_score=r.get("app_risk_score"),
            risk_level=r.get("app_risk_level"),
        )

    return ServicePrincipalDetail(
        attributes=stored(neo4j, "EntraIDServicePrincipal", "object_id", r["object_id"], r.get("source_platform_id")),
        direct_risk_level=r.get("direct_risk_level"),
        inherited_risk_level=r.get("inherited_risk_level"),
        exposure_risk_level=r.get("exposure_risk_level"),
        risk_coverage=r.get("risk_coverage"),
        risk_level=r.get("risk_level"),
        hygiene_risk_level=r.get("hygiene_risk_level"),
        source_platform_id=r.get("source_platform_id"),
        object_id=r["object_id"],
        app_id=r.get("app_id"),
        display_name=r["display_name"],
        service_principal_type=r.get("service_principal_type"),
        account_enabled=r.get("account_enabled"),
        app_role_assignment_required=r.get("app_role_assignment_required"),
        created_at=r.get("created_at"),
        updated_at=r.get("updated_at"),
        last_seen_at=r.get("last_seen_at"),
        app=app,
        app_owner_organization_id=r.get("app_owner_organization_id"),
        **{name: r.get(name) for name in COMPUTED_FIELDS},
        **service_principal_context(neo4j, r["element_id"], r.get("app_element_id")),
    )
