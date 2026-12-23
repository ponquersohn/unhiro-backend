"""App Registration resource endpoints."""

from typing import Optional

from app.api.common import FilterParams, PaginatedResponse, SortParams, build_count_query, build_cypher_query
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.api.schemas.resources import (
    AppRegistrationDetail,
    AppRegistrationSummary,
    CredentialSummary,
    OwnerSummary,
    PermissionSummary,
    ServicePrincipalSummary,
)
from fastapi import APIRouter, Depends, HTTPException, Query

from app.integrations.entraid.services.attributes import stored

router = APIRouter()

GRID_FIELDS = {
    "unhiro_tags": ("a.unhiro_tags", "tags"),
    "direct_risk_level": ("a.direct_risk_level", "text"),
    "inherited_risk_level": ("a.inherited_risk_level", "text"),
    "exposure_risk_level": ("a.exposure_risk_level", "text"),
    "risk_coverage": ("a.risk_coverage", "text"),
    "display_name": ("a.display_name", "text"),
    "risk_level": ("a.risk_level", "text"),
    "hygiene_risk_level": ("a.hygiene_risk_level", "text"),
    "unclassified_permission_count": ("a.unclassified_permission_count", "number"),
    "permission_count": ("permission_count", "number"),
    "owner_count": ("owner_count", "number"),
    "active_credential_count": ("active_credential_count", "number"),
    "expired_credential_count": ("expired_credential_count", "number"),
    "risk_score": ("coalesce(a.risk_score, -1)", "number"),
    "created_datetime": ("a.created_datetime", "text"),
    "last_seen_at": ("a.last_seen_at", "text"),
}


@router.get("/apps")
def list_apps(
    grid: InventoryGridParams = Depends(),
    sort: SortParams = Depends(),
    filters: FilterParams = Depends(),
    platform_id: Optional[int] = Query(None, description="Filter by platform ID (multi-tenant)"),
    has_owners: Optional[bool] = Query(None, description="Filter by ownership: true (has owners) or false (no owners)"),
    has_active_credentials: Optional[bool] = Query(
        None,
        description="Filter by active credentials: true (has active credentials) or false (no active credentials)",
    ),
    has_expired_credentials: Optional[bool] = Query(
        None,
        description="Filter by expired credentials: true (has expired credentials) or false (no expired credentials)",
    ),
    count_only: bool = Query(False, description="Return only the count of matching items"),
    page: Optional[int] = Query(None, ge=1, description="Page number (starting from 1). Omit for all results."),
    page_size: Optional[int] = Query(None, ge=1, le=1000, description="Items per page. Omit for all results."),
):
    """
    List all app registrations with filtering, sorting, and pagination.

    **Filters:**
    - search: Search by display_name or app_id (case-insensitive)
    - risk_level: Filter by risk level (critical, high, medium, low)
    - risk_score_min/max: Filter by risk score range
    - has_owners: Filter by ownership status
    - has_active_credentials: Filter by active credentials status
    - has_expired_credentials: Filter by expired credentials status

    **Sorting:**
    - Supported fields: risk_score, display_name, created_datetime,
       last_seen_at, active_credential_count, expired_credential_count
    - Default: risk_score DESC

    **Pagination:**
    - page, page_size: Optional pagination parameters
    - If omitted, all results are returned (unpaginated)
    - If provided, standard pagination is applied

    **Count Only:**
    - count_only: When true, returns only {"count": N} instead of paginated results
    """
    neo4j = get_neo4j()

    # Build base match clause with counts. Apps are the AppRegistration
    # *definitions*; ownership lives on the workload Persona (reached via
    # HAS_REGISTRATION); the service principal links back via REALIZES;
    # credentials hang off the AppRegistration via HAS_CREDENTIAL.
    base = "MATCH (a:EntraIDAppRegistration)"
    # Independent subqueries avoid multiplying permissions by owners and credentials.
    counts = """
    WITH a,
         COUNT { MATCH (a)-[:REQUESTS_PERMISSION]->(p) RETURN DISTINCT p } AS permission_count,
         COUNT { MATCH (persona:Persona {kind:'workload'})-[:HAS_REGISTRATION]->(a)
                 MATCH (persona)-[:OWNED_BY]->(owner) WHERE owner.source_platform_id=a.source_platform_id RETURN DISTINCT owner } AS owner_count,
         EXISTS { (a)<-[:REALIZES]-(:EntraIDServicePrincipal) } AS has_service_principal,
         COUNT { MATCH (a)-[:HAS_CREDENTIAL]->(c:Credential)
                 WHERE c.key_id IS NOT NULL AND datetime(c.expires_at) < datetime()
                 RETURN DISTINCT c.key_id } AS expired_credential_count,
         COUNT { MATCH (a)-[:HAS_CREDENTIAL]->(c:Credential)
                 WHERE c.key_id IS NOT NULL AND datetime(c.expires_at) >= datetime()
                 RETURN DISTINCT c.key_id } AS active_credential_count
    """

    # Build WHERE clauses
    where_clauses = filters.build_cypher_where_clauses(node_alias="a", search_fields=["display_name", "app_id"])

    # Multi-tenant filter: AppRegistration is tenant-scoped via source_platform_id.
    if platform_id is not None:
        where_clauses.append("a.source_platform_id = $filter_platform_id")

    # Add ownership filter
    if has_owners is not None:
        if has_owners:
            where_clauses.append("owner_count > 0")
        else:
            where_clauses.append("owner_count = 0")

    # Add active credentials filter
    if has_active_credentials is not None:
        if has_active_credentials:
            where_clauses.append("active_credential_count > 0")
        else:
            where_clauses.append("active_credential_count = 0")

    # Add expired credentials filter
    if has_expired_credentials is not None:
        if has_expired_credentials:
            where_clauses.append("expired_credential_count > 0")
        else:
            where_clauses.append("expired_credential_count = 0")

    # Build return clause — app properties live on the EntraIDAppRegistration node;
    # source_tenant_id is the registration's home_tenant_id.
    return_clause = """
    RETURN a.app_id as app_id,
           a.application_object_id as object_id,
           a.display_name as display_name,
           a.risk_score as risk_score,
           a.risk_level as risk_level,
           a.hygiene_risk_level as hygiene_risk_level,
           a.hygiene_risk_score as hygiene_risk_score,
           a.hygiene_finding_count as hygiene_finding_count,
           a.unclassified_permission_count as unclassified_permission_count,
           permission_count,
           owner_count,
           has_service_principal,
           active_credential_count,
           expired_credential_count,
           a.last_seen_at as last_seen_at,
           a.home_tenant_id as source_tenant_id,
           a.direct_risk_level as direct_risk_level,
           a.inherited_risk_level as inherited_risk_level,
           a.exposure_risk_level as exposure_risk_level,
           a.risk_coverage as risk_coverage,
           a.unhiro_tags as unhiro_tags,
           a.source_platform_id as source_platform_id
    """

    # Build ORDER BY clause
    if not sort.sort:
        sort.sort = "risk_score"  # Default sort
        sort.sort_order = "desc"

    # Map sort field to aggregation context
    sort_mapping = {
        "risk_score": "coalesce(a.risk_score, -1)",
        "display_name": "a.display_name",
        "created_datetime": "a.created_datetime",
        "last_seen_at": "a.last_seen_at",
        "permission_count": "permission_count",
        "owner_count": "owner_count",
        "active_credential_count": "active_credential_count",
        "expired_credential_count": "expired_credential_count",
    }

    sort_field = sort_mapping.get(sort.sort, "a.risk_score")
    order_clause = f"ORDER BY {sort_field} {sort.sort_order.upper()}"

    # Get parameters
    query_params = filters.get_cypher_parameters()
    if platform_id is not None:
        query_params["filter_platform_id"] = platform_id

    order_clause = grid.apply(GRID_FIELDS, where_clauses, query_params, order_clause + ", a.app_id ASC")

    order_clause += ", elementId(a)"
    metrics = {"owner_count", "permission_count", "active_credential_count", "expired_credential_count"}
    filter_counts = bool(metrics.intersection(grid.model)) or any(
        flag is not None for flag in (has_owners, has_active_credentials, has_expired_credentials)
    )
    match_clause = base + counts if filter_counts else base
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

    # Only aggregate the requested page unless a computed value determines membership or order.
    if filter_counts or sort.sort in metrics or grid.sort in metrics:
        data_query = build_cypher_query(base + counts, where_clauses, return_clause, order_clause, skip, limit)
    else:
        page_query = build_cypher_query(base, where_clauses, "WITH a", order_clause, skip, limit)
        data_query = page_query + counts + return_clause

    # Execute data query
    results = neo4j.execute_query(data_query, query_params)

    # Map to response models
    apps = [
        AppRegistrationSummary(
            app_id=r["app_id"],
            object_id=r["object_id"],
            display_name=r["display_name"],
            risk_score=r.get("risk_score"),
            risk_level=r.get("risk_level"),
            hygiene_risk_level=r.get("hygiene_risk_level"),
            hygiene_risk_score=r.get("hygiene_risk_score"),
            hygiene_finding_count=r.get("hygiene_finding_count"),
            unclassified_permission_count=r.get("unclassified_permission_count"),
            permission_count=r.get("permission_count"),
            owner_count=r.get("owner_count"),
            has_service_principal=r.get("has_service_principal"),
            active_credential_count=r.get("active_credential_count"),
            expired_credential_count=r.get("expired_credential_count"),
            last_seen_at=r.get("last_seen_at"),
            source_tenant_id=r.get("source_tenant_id"),
            source_platform_id=r.get("source_platform_id"),
            unhiro_tags=r.get("unhiro_tags") or [],
            direct_risk_level=r.get("direct_risk_level"),
            inherited_risk_level=r.get("inherited_risk_level"),
            exposure_risk_level=r.get("exposure_risk_level"),
            risk_coverage=r.get("risk_coverage"),
        )
        for r in results
    ]

    return PaginatedResponse.create(items=apps, total=total, page=current_page, page_size=current_page_size)


@router.get("/apps/{app_id}", response_model=AppRegistrationDetail)
def get_app(app_id: str, platform_id: Optional[int] = None):
    """
    Get detailed information about a specific app registration.

    Includes:
    - Basic app information
    - All permissions (with consent-aware risk scores)
    - All owners
    - Service principal (if exists)

    Requested permissions carry the per-app consent flag (`consent_granted`
    on the REQUESTS_PERMISSION edge), surfaced as `admin_consent_granted`.
    """
    neo4j = get_neo4j()

    query = """
    MATCH (a:EntraIDAppRegistration {app_id: $app_id})
    WHERE $platform IS NULL OR a.source_platform_id=$platform
    OPTIONAL MATCH (persona:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a)
    OPTIONAL MATCH (a)-[r:REQUESTS_PERMISSION]->(p)
    OPTIONAL MATCH (persona)-[:OWNED_BY]->(owner) WHERE owner.source_platform_id=a.source_platform_id
    OPTIONAL MATCH (a)-[:HAS_CREDENTIAL]->(cred:Credential)
    OPTIONAL MATCH (a)<-[:REALIZES]-(sp:EntraIDServicePrincipal)
    OPTIONAL MATCH (sp)-[consented:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)
    WITH a, r, p, owner, cred, sp, consented,
         CASE
             WHEN cred.expires_at IS NOT NULL
             THEN duration.inDays(datetime(), cred.expires_at).days
             ELSE null
         END as days_until_expiration,
         CASE
             WHEN cred.expires_at IS NOT NULL
             THEN duration.inDays(datetime(), cred.expires_at).days < 0
             ELSE false
         END as is_expired,
         CASE
             WHEN 'EntraIDCertificate' IN LABELS(cred) THEN 'Certificate'
             WHEN 'EntraIDClientSecret' IN LABELS(cred) THEN 'ClientSecret'
             ELSE null
         END as credential_type
    RETURN a.source_platform_id AS source_platform_id,
           a.direct_risk_level AS direct_risk_level,
           a.inherited_risk_level AS inherited_risk_level,
           a.exposure_risk_level AS exposure_risk_level,
           a.risk_coverage AS risk_coverage,
           a.app_id as app_id,
           a.application_object_id as object_id,
           a.display_name as display_name,
           a.risk_score as risk_score,
           a.risk_level as risk_level,
           a.hygiene_risk_level as hygiene_risk_level,
           a.hygiene_risk_score as hygiene_risk_score,
           a.hygiene_finding_count as hygiene_finding_count,
           a.unclassified_permission_count as unclassified_permission_count,
           a.created_datetime as created_datetime,
           a.publisher_domain as publisher_domain,
           a.sign_in_audience as sign_in_audience,
           a.description as description,
           a.created_at as created_at,
           a.updated_at as updated_at,
           a.last_seen_at as last_seen_at,
           a.home_tenant_id as source_tenant_id,
           COLLECT(DISTINCT {
               permission_id: p.permission_id,
               api_name: p.api_name,
               permission_name: p.permission_name,
               permission_type: p.permission_type,
               risk_level: p.risk_level,
               effective_risk_level: CASE WHEN consented IS NULL THEN 'low'
                   ELSE coalesce(consented.effective_risk_level,'unknown') END,
               requested_risk_level: r.effective_risk_level,
               risk_reasons: CASE WHEN consented IS NULL
                   THEN ['Requested but not granted — counts as low'] + coalesce(r.risk_reasons, [])
                   ELSE coalesce(consented.risk_reasons, []) END,
               risk_score: p.risk_score,
               admin_consent_required: p.admin_consent_required,
               admin_consent_granted: consented IS NOT NULL
           }) as permissions,
           COLLECT(DISTINCT {
               object_id: owner.object_id,
               display_name: owner.display_name,
               type: CASE WHEN owner:EntraIDUser THEN 'User' WHEN owner:EntraIDGroup THEN 'Group' WHEN owner:EntraIDServicePrincipal THEN 'Service principal' ELSE 'Unknown' END,
               user_principal_name: CASE WHEN owner:EntraIDUser THEN owner.user_principal_name ELSE null END,
               mail: owner.mail
           }) as owners,
           COLLECT(DISTINCT {
               key_id: cred.key_id,
               credential_type: credential_type,
               display_name: cred.display_name,
               start_datetime: cred.start_datetime,
               end_datetime: cred.end_datetime,
               days_until_expiration: days_until_expiration,
               is_expired: is_expired
           }) as credentials,
           COLLECT(DISTINCT {
               object_id: sp.object_id,
               app_id: sp.app_id,
               display_name: sp.display_name,
               account_enabled: sp.account_enabled
           }) as service_principals
    """

    results = neo4j.execute_query(query, {"app_id": app_id, "platform":platform_id})

    if not results:
        raise HTTPException(status_code=404, detail=f"App {app_id} not found")

    r = results[0]

    permissions = [
        PermissionSummary(
            permission_id=p["permission_id"],
            api_name=p["api_name"],
            permission_name=p["permission_name"],
            permission_type=p["permission_type"],
            risk_level=p.get("risk_level"),
            effective_risk_level=p.get("effective_risk_level"),
            requested_risk_level=p.get("requested_risk_level"),
            risk_reasons=p.get("risk_reasons"),
            risk_score=p.get("risk_score"),
            admin_consent_required=p.get("admin_consent_required"),
            admin_consent_granted=p.get("admin_consent_granted"),
        )
        for p in r["permissions"]
        if p.get("permission_name")
    ]

    owners = [
        OwnerSummary(
            object_id=o["object_id"],
            display_name=o["display_name"],
            type=o["type"],
            user_principal_name=o.get("user_principal_name"),
            mail=o.get("mail"),
        )
        for o in r["owners"]
        if o.get("object_id")
    ]

    credentials = [
        CredentialSummary(
            key_id=c["key_id"],
            credential_type=c["credential_type"],
            display_name=c.get("display_name"),
            start_datetime=c.get("start_datetime"),
            end_datetime=c.get("end_datetime"),
            days_until_expiration=c.get("days_until_expiration"),
            is_expired=(c.get("is_expired") if c.get("is_expired") is not None else False),
        )
        for c in r["credentials"]
        if c.get("key_id") and c.get("credential_type")
    ]

    service_principal = None
    if r["service_principals"] and r["service_principals"][0].get("object_id"):
        sp = r["service_principals"][0]
        service_principal = ServicePrincipalSummary(
            object_id=sp["object_id"],
            app_id=sp.get("app_id"),
            display_name=sp["display_name"],
            account_enabled=sp.get("account_enabled"),
        )

    from app.integrations.entraid.services.delegation_api import app_delegations
    delegated_grants, delegated_grants_total = app_delegations(neo4j, app_id, r.get("source_platform_id"))

    return AppRegistrationDetail(
        attributes=stored(neo4j, "EntraIDAppRegistration", "app_id", r["app_id"], r.get("source_platform_id")),
        source_platform_id=r.get("source_platform_id"),
        direct_risk_level=r.get("direct_risk_level"),
        inherited_risk_level=r.get("inherited_risk_level"),
        exposure_risk_level=r.get("exposure_risk_level"),
        risk_coverage=r.get("risk_coverage"),
        app_id=r["app_id"],
        delegated_grants=delegated_grants,
        delegated_grants_total=delegated_grants_total,
        object_id=r["object_id"],
        display_name=r["display_name"],
        risk_score=r.get("risk_score"),
        risk_level=r.get("risk_level"),
        hygiene_risk_level=r.get("hygiene_risk_level"),
        hygiene_risk_score=r.get("hygiene_risk_score"),
        hygiene_finding_count=r.get("hygiene_finding_count"),
        unclassified_permission_count=r.get("unclassified_permission_count"),
        created_datetime=r.get("created_datetime"),
        publisher_domain=r.get("publisher_domain"),
        sign_in_audience=r.get("sign_in_audience"),
        description=r.get("description"),
        created_at=r.get("created_at"),
        updated_at=r.get("updated_at"),
        last_seen_at=r.get("last_seen_at"),
        permissions=permissions,
        owners=owners,
        credentials=credentials,
        service_principal=service_principal,
    )
