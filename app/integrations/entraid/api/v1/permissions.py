"""Permission resource endpoints."""

from typing import Any, Optional
from urllib.parse import unquote

from app.api.common import (
    FilterParams,
    PaginatedResponse,
    PaginationParams,
    SortParams,
    build_count_query,
    build_cypher_query,
)
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.api.schemas.resources import AppRegistrationSummary, PermissionDetail, PermissionSummary
from fastapi import APIRouter, Depends, HTTPException, Query

router = APIRouter()

GRID_FIELDS = {
    "permission_name": ("p.permission_name", "text"),
    "api_name": ("p.api_name", "text"),
    "permission_type": ("p.permission_type", "text"),
    "risk_level": ("p.risk_level", "text"),
    "app_count": ("app_count", "number"),
    "risk_score": ("p.risk_score", "number"),
    "unclassified_edge_count": ("coalesce(p.unclassified_edge_count, 0)", "number"),
}


def serialize_datetime(value: Any) -> Optional[str]:
    """Convert Neo4j DateTime to ISO format string."""
    if value is None:
        return None
    # Neo4j DateTime objects have iso_format() method
    if hasattr(value, "iso_format"):
        return value.iso_format()
    # Already a string
    if isinstance(value, str):
        return value
    # Python datetime
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


@router.get("/permissions")
def list_permissions(
    grid: InventoryGridParams = Depends(),
    sort: SortParams = Depends(),
    filters: FilterParams = Depends(),
    permission_type: Optional[str] = Query(None, regex="^(Application|Delegated)$", description="Filter by type"),
    api_name: Optional[str] = Query(None, description="Filter by API name"),
    admin_consent_required: Optional[bool] = Query(None, description="Filter by admin consent required"),
    admin_consent_granted: Optional[bool] = Query(None, description="Filter by consent granted (checks relationships)"),
    unclassified: Optional[bool] = Query(None, description="Only permissions held by at least one grant/request that no risk statement matches"),
    api_app_id: Optional[str] = Query(None, description="Filter by API app id"),
    platform_id: Optional[int] = Query(
        None,
        description="Only permissions requested or held in this source platform; app_count is scoped to it",
    ),
    count_only: bool = Query(False, description="Return only the count of matching items"),
    page: Optional[int] = Query(None, ge=1, description="Page number (starting from 1). Omit for all results."),
    page_size: Optional[int] = Query(None, ge=1, le=1000, description="Items per page. Omit for all results."),
):
    """
    List all permissions with filtering, sorting, and pagination.

    **Filters:**
    - search: Search by permission_name or api_name (case-insensitive)
    - risk_level: Filter by risk level
    - permission_type: Filter by Application or Delegated
    - api_name: Filter by specific API
    - admin_consent_required: Filter by whether admin consent is required
    - admin_consent_granted: Filter by whether consent is granted in relationships

    **Sorting:**
    - Supported fields: app_count, risk_score, permission_name
    - Default: app_count DESC (most used permissions first)

    **Pagination:**
    - page, page_size: Optional pagination parameters
    - If omitted, all results are returned (unpaginated)
    - If provided, standard pagination is applied

    **Count Only:**
    - count_only: When true, returns only {"count": N} instead of paginated results
    """
    neo4j = get_neo4j()

    # Build WHERE clauses first
    where_clauses = filters.build_cypher_where_clauses(node_alias="p", search_fields=["permission_name", "api_name"])

    # Add permission type filter
    if permission_type:
        where_clauses.append("p.permission_type = $permission_type")

    # Add API name filter
    if api_name:
        where_clauses.append("p.api_name = $api_name")

    if unclassified:
        where_clauses.append("coalesce(p.unclassified_edge_count, 0) > 0")
    if api_app_id:
        where_clauses.append("p.api_app_id = $api_app_id")

    # Add admin consent required filter (permission attribute)
    if admin_consent_required is not None:
        where_clauses.append("p.admin_consent_required = $admin_consent_required")

    # The permission catalog is global (no source_platform_id). A permission
    # belongs to a platform when an app registration there requests it or a
    # service principal there holds it (GRANTED_SCOPE is the per-SP rollup of
    # delegated grants, so the far larger GRANTS_SCOPE fan-out isn't needed).
    app_scope = ""
    if platform_id is not None:
        app_scope = " WHERE a.source_platform_id = $platform_id"
        where_clauses.append(
            "EXISTS { MATCH (x)-[:REQUESTS_PERMISSION|GRANTED_APP_ROLE|GRANTED_SCOPE]->(p) "
            "WHERE x.source_platform_id = $platform_id }"
        )

    # The permission catalog is split into two labels — app roles (application)
    # and OAuth scopes (delegated). app_count = apps that REQUEST the permission.
    if admin_consent_granted is not None:
        match_clause = """
        MATCH (p:EntraIDAppRole|EntraIDOAuthScope)
        OPTIONAL MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p)""" + app_scope + """
        """

        if admin_consent_granted:
            match_clause += """
            WITH p, COUNT(DISTINCT a) as app_count,
                 ANY(r IN COLLECT(r) WHERE r.consent_granted = true) as has_granted
            """
            where_clauses.insert(0, "has_granted = true")
        else:
            match_clause += """
            WITH p, COUNT(DISTINCT a) as app_count,
                 ANY(r IN COLLECT(r) WHERE r.consent_granted = false) as has_not_granted
            """
            where_clauses.insert(0, "has_not_granted = true")
    else:
        match_clause = """
        MATCH (p:EntraIDAppRole|EntraIDOAuthScope)
        OPTIONAL MATCH (a:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p)""" + app_scope + """
        WITH p, COUNT(DISTINCT a) as app_count
        """

    return_clause = """
    RETURN p.permission_id as permission_id,
           p.api_name as api_name,
           p.permission_name as permission_name,
           p.permission_type as permission_type,
           p.description as description,
           p.risk_score as risk_score,
           p.risk_level as risk_level,
           p.admin_consent_required as admin_consent_required,
           p.api_app_id as api_app_id,
           coalesce(p.unclassified_edge_count, 0) as unclassified_edge_count,
           app_count
    """

    # Default sort by app_count
    if not sort.sort:
        sort.sort = "app_count"
        sort.sort_order = "desc"

    sort_mapping = {
        "app_count": "app_count",
        "risk_score": "p.risk_score",
        "permission_name": "p.permission_name",
        "unclassified_edge_count": "coalesce(p.unclassified_edge_count, 0)",
    }

    sort_field = sort_mapping.get(sort.sort, "app_count")
    order_clause = f"ORDER BY {sort_field} {sort.sort_order.upper()}"

    # Get parameters
    query_params = filters.get_cypher_parameters()
    if permission_type:
        query_params["permission_type"] = permission_type
    if api_name:
        query_params["api_name"] = api_name
    if api_app_id:
        query_params["api_app_id"] = api_app_id
    if platform_id is not None:
        query_params["platform_id"] = platform_id
    if admin_consent_required is not None:
        query_params["admin_consent_required"] = admin_consent_required

    # Build count query
    order_clause = grid.apply(GRID_FIELDS, where_clauses, query_params, order_clause + ", p.permission_id ASC")

    count_query = build_count_query(match_clause=match_clause, where_clauses=where_clauses)

    # Execute count query
    count_result = neo4j.execute_query(count_query, query_params)
    total = count_result[0]["count"] if count_result else 0

    # If only count is requested, return early
    if count_only:
        return {"count": total}

    # Determine pagination
    if page is not None and page_size is not None:
        # Paginated request
        skip = (page - 1) * page_size
        limit = page_size
        current_page = page
        current_page_size = page_size
    else:
        # No pagination - return all results
        skip = 0
        limit = total if total > 0 else 10000  # Use a high limit
        current_page = 1
        current_page_size = total

    # Build data query with determined pagination
    data_query = build_cypher_query(
        match_clause=match_clause,
        where_clauses=where_clauses,
        return_clause=return_clause,
        order_clause=order_clause,
        skip=skip,
        limit=limit,
    )

    # Execute data query
    results = neo4j.execute_query(data_query, query_params)

    permissions = [
        PermissionSummary(
            api_name=r["api_name"],
            permission_name=r["permission_name"],
            permission_type=r["permission_type"],
            permission_id=r.get("permission_id"),
            description=r.get("description"),
            risk_score=r.get("risk_score"),
            risk_level=r.get("risk_level"),
            admin_consent_required=r.get("admin_consent_required"),
            app_count=r.get("app_count"),
            api_app_id=r.get("api_app_id"),
            unclassified_edge_count=r.get("unclassified_edge_count"),
        )
        for r in results
    ]

    return PaginatedResponse.create(items=permissions, total=total, page=current_page, page_size=current_page_size)


@router.get("/permissions/{permission_id}", response_model=PermissionDetail)
def get_permission(permission_id: str):
    """
    Get detailed information about a specific permission.

    Permission ID format can be either:
    1. {api_name}:{uuid}:{permission_type} (e.g., Microsoft Graph:df021288-bdef-4463-88db-98f22de89214:Application)
    2. {api_name}:{permission_name}:{permission_type} (e.g., Microsoft Graph:User.Read:Delegated) - fallback

    **Note:** Use URL encoding for the permission_id if it contains special characters.
    """
    # Decode URL-encoded permission_id
    permission_id = unquote(permission_id)

    # Parse composite ID - format: api_name:identifier:type
    try:
        parts = permission_id.split(":")
        if len(parts) < 3:
            raise ValueError("Invalid format")
        # Handle case where api_name might contain colons (e.g., "API:00000003-0000-0ff1-ce00-000000000000")
        # Last part is type, second-to-last is identifier (UUID or name), everything else is API name
        permission_type = parts[-1]
        identifier = parts[-2]
        api_name = ":".join(parts[:-2])
    except (ValueError, IndexError):
        raise HTTPException(
            status_code=400,
            detail="Invalid permission_id format. Expected: {api_name}:{identifier}:{permission_type}",
        )

    neo4j = get_neo4j()

    # Try to match by permission_id (UUID) first, then fall back to permission_name
    query = """
    MATCH (p:EntraIDAppRole|EntraIDOAuthScope {api_name: $api_name, permission_type: $permission_type})
    WHERE p.permission_id = $identifier OR p.permission_name = $identifier
    OPTIONAL MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p)
    WITH p, COUNT(DISTINCT a) as app_count,
         COUNT(DISTINCT a.source_platform_id) as tenant_count,
         COLLECT(DISTINCT {
             app_id: a.app_id,
             object_id: a.application_object_id,
             display_name: a.display_name,
             risk_score: a.risk_score,
             risk_level: a.risk_level,
             source_platform_id: a.source_platform_id,
             source_platform_name: a.source_platform_name,
             admin_consent_granted: r.consent_granted
         }) as apps
    RETURN p.permission_id as permission_id,
           p.api_name as api_name,
           p.api_app_id as api_app_id,
           p.permission_name as permission_name,
           p.permission_type as permission_type,
           p.description as description,
           p.admin_consent_required as admin_consent_required,
           p.risk_score as risk_score,
           p.risk_level as risk_level,
           p.category as category,
           p.created_at as created_at,
           p.updated_at as updated_at,
           app_count,
           tenant_count,
           apps
    """

    results = neo4j.execute_query(
        query,
        {
            "api_name": api_name,
            "identifier": identifier,
            "permission_type": permission_type,
        },
    )

    if not results:
        raise HTTPException(status_code=404, detail=f"Permission {permission_id} not found")

    r = results[0]

    # Filter out null apps
    apps_using = [
        AppRegistrationSummary(
            app_id=app["app_id"],
            object_id=app["object_id"],
            display_name=app["display_name"],
            risk_score=app.get("risk_score"),
            risk_level=app.get("risk_level"),
            admin_consent_granted=app.get("admin_consent_granted"),
        )
        for app in r["apps"]
        if app.get("app_id")
    ]

    return PermissionDetail(
        permission_id=r["permission_id"],
        api_name=r["api_name"],
        api_app_id=r.get("api_app_id"),
        permission_name=r["permission_name"],
        permission_type=r["permission_type"],
        description=r.get("description"),
        admin_consent_required=r.get("admin_consent_required"),
        risk_score=r.get("risk_score"),
        risk_level=r.get("risk_level"),
        category=r.get("category"),
        created_at=serialize_datetime(r.get("created_at")),
        updated_at=serialize_datetime(r.get("updated_at")),
        app_count=r["app_count"],
        apps_using=apps_using,
    )
