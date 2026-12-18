"""Credential resource endpoints (certificates and client secrets)."""

from datetime import datetime, timedelta
from typing import Any, Optional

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
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel


class CredentialSummary(BaseModel):
    """Summary schema for credential list responses."""

    key_id: str
    credential_type: str  # "Certificate" or "ClientSecret"
    display_name: Optional[str] = None
    start_datetime: Optional[str] = None
    end_datetime: Optional[str] = None
    days_until_expiration: Optional[int] = None
    is_expired: bool
    # App information
    app_id: str
    app_display_name: str
    app_risk_level: Optional[str] = None
    source_platform_id: Optional[int] = None


class CredentialDetail(BaseModel):
    """Detailed schema for credential."""

    key_id: str
    credential_type: str  # "Certificate" or "ClientSecret"
    display_name: Optional[str] = None
    start_datetime: Optional[str] = None
    end_datetime: Optional[str] = None
    days_until_expiration: Optional[int] = None
    is_expired: bool
    thumbprint: Optional[str] = None  # Certificate only
    hint: Optional[str] = None  # ClientSecret only
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    # App information
    app_id: str
    app_object_id: str
    app_display_name: str
    app_risk_score: Optional[float] = None
    app_risk_level: Optional[str] = None


router = APIRouter()

GRID_FIELDS = {
    "display_name": ("cred.display_name", "text"),
    "credential_type": ("credential_type", "text"),
    "app_display_name": ("a.display_name", "text"),
    "end_datetime": ("cred.end_datetime", "text"),
    "days_until_expiration": ("days_until_expiration", "number"),
}


def serialize_datetime(value: Any) -> Optional[str]:
    """Convert Neo4j DateTime to ISO format string."""
    if value is None:
        return None
    if hasattr(value, "iso_format"):
        return value.iso_format()
    if isinstance(value, str):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


@router.get("/credentials")
def list_credentials(
    grid: InventoryGridParams = Depends(),
    sort: SortParams = Depends(),
    filters: FilterParams = Depends(),
    credential_type: Optional[str] = Query(None, regex="^(Certificate|ClientSecret)$", description="Filter by type"),
    expiration_status: Optional[str] = Query(
        None,
        regex="^(expired|expiring_soon|active|all)$",
        description="Filter by expiration status",
    ),
    days_threshold: int = Query(30, ge=0, le=365, description="Days threshold for 'expiring_soon' status"),
    app_id: Optional[str] = Query(None, description="Filter by app ID"),
    platform_id: Optional[int] = Query(None, description="Filter by source platform ID (multi-tenant)"),
    count_only: bool = Query(False, description="Return only the count of matching items"),
    page: Optional[int] = Query(None, ge=1, description="Page number (starting from 1). Omit for all results."),
    page_size: Optional[int] = Query(None, ge=1, le=1000, description="Items per page. Omit for all results."),
):
    """
    List all credentials (certificates and client secrets) with filtering, sorting, and pagination.

    **Filters:**
    - search: Search by display_name or app display_name (case-insensitive)
    - risk_level: Filter by app risk level
    - credential_type: Filter by Certificate or ClientSecret
    - expiration_status: Filter by expired, expiring_soon, active, or all
    - days_threshold: Days threshold for 'expiring_soon' (default: 30)
    - app_id: Filter by specific app

    **Sorting:**
    - Supported fields: days_until_expiration, end_datetime, display_name
    - Default: days_until_expiration ASC (most urgent first)

    **Pagination:**
    - page, page_size: Optional pagination parameters
    - If omitted, all results are returned (unpaginated)

    **Count Only:**
    - count_only: When true, returns only {"count": N}
    """
    neo4j = get_neo4j()
    now = datetime.utcnow()
    threshold_date = now + timedelta(days=days_threshold)

    # Build WHERE clauses
    where_clauses = []
    query_params = {
        "now": now.isoformat(),
        "threshold_date": threshold_date.isoformat(),
    }

    # Add search filter
    if filters.search:
        where_clauses.append(
            "(toLower(cred.display_name) CONTAINS toLower($search) OR toLower(a.display_name) CONTAINS toLower($search))"
        )
        query_params["search"] = filters.search

    # Add risk level filter
    if filters.risk_level:
        where_clauses.append("a.risk_level = $risk_level")
        query_params["risk_level"] = filters.risk_level

    # Add credential type filter (defaults to the :Credential mixin)
    credential_type_filter = ":Credential"
    if credential_type == "Certificate":
        credential_type_filter = ":EntraIDCertificate"
    elif credential_type == "ClientSecret":
        credential_type_filter = ":EntraIDClientSecret"

    # Add expiration status filter (uniform :Credential expires_at)
    if expiration_status == "expired":
        where_clauses.append("cred.expires_at < $now")
    elif expiration_status == "expiring_soon":
        where_clauses.append("cred.expires_at >= $now AND cred.expires_at <= $threshold_date")
    elif expiration_status == "active":
        where_clauses.append("cred.expires_at >= $now")
    # "all" or None = no filter

    # Add app_id filter (the AppRegistration's clientId)
    if app_id:
        where_clauses.append("a.app_id = $app_id")
        query_params["app_id"] = app_id

    # Credentials are tenant-scoped through their owning AppRegistration.
    if platform_id is not None:
        where_clauses.append("a.source_platform_id = $platform_id")
        query_params["platform_id"] = platform_id

    # Build match clause — credentials hang off the AppRegistration via HAS_CREDENTIAL
    match_clause = f"""
    MATCH (a:EntraIDAppRegistration)-[r:HAS_CREDENTIAL]->(cred{credential_type_filter})
    WITH a, cred,
         duration.inDays(datetime($now), datetime(cred.expires_at)).days as days_until_expiration,
         cred.expires_at < $now as is_expired,
         CASE
             WHEN 'EntraIDCertificate' IN LABELS(cred) THEN 'Certificate'
             WHEN 'EntraIDClientSecret' IN LABELS(cred) THEN 'ClientSecret'
             ELSE 'Unknown'
         END as credential_type
    """

    return_clause = """
    RETURN cred.key_id as key_id,
           credential_type,
           cred.display_name as display_name,
           cred.start_datetime as start_datetime,
           cred.end_datetime as end_datetime,
           days_until_expiration,
           is_expired,
           a.app_id as app_id,
           a.display_name as app_display_name,
           a.risk_level as app_risk_level,
           a.source_platform_id as source_platform_id
    """

    # Default sort by days_until_expiration ASC (most urgent first)
    if not sort.sort:
        sort.sort = "days_until_expiration"
        sort.sort_order = "asc"

    sort_mapping = {
        "days_until_expiration": "days_until_expiration",
        "end_datetime": "cred.end_datetime",
        "display_name": "cred.display_name",
    }

    sort_field = sort_mapping.get(sort.sort, "days_until_expiration")
    order_clause = f"ORDER BY {sort_field} {sort.sort_order.upper()}"

    # Build count query
    order_clause = grid.apply(GRID_FIELDS, where_clauses, query_params, order_clause + ", cred.key_id ASC")

    count_query = build_count_query(match_clause=match_clause, where_clauses=where_clauses)

    # Execute count query
    count_result = neo4j.execute_query(count_query, query_params)
    total = count_result[0]["count"] if count_result else 0

    # If only count is requested, return early
    if count_only:
        return {"count": total}

    # Determine pagination
    if page is not None and page_size is not None:
        skip = (page - 1) * page_size
        limit = page_size
        current_page = page
        current_page_size = page_size
    else:
        skip = 0
        limit = total if total > 0 else 10000
        current_page = 1
        current_page_size = total

    # Build data query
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

    credentials = [
        CredentialSummary(
            key_id=r["key_id"],
            credential_type=r["credential_type"],
            display_name=r.get("display_name"),
            start_datetime=serialize_datetime(r.get("start_datetime")),
            end_datetime=serialize_datetime(r.get("end_datetime")),
            days_until_expiration=r.get("days_until_expiration"),
            is_expired=bool(r.get("is_expired")),
            app_id=r["app_id"],
            app_display_name=r["app_display_name"],
            app_risk_level=r.get("app_risk_level"),
            source_platform_id=r.get("source_platform_id"),
        )
        for r in results
    ]

    return PaginatedResponse.create(items=credentials, total=total, page=current_page, page_size=current_page_size)


@router.get("/credentials/{key_id}", response_model=CredentialDetail)
def get_credential(key_id: str):
    """
    Get detailed information about a specific credential.

    Accepts a key_id (UUID) for the certificate or client secret.
    """
    neo4j = get_neo4j()
    now = datetime.utcnow()

    query = """
    MATCH (a:EntraIDAppRegistration)-[r:HAS_CREDENTIAL]->(cred:Credential)
    WHERE cred.key_id = $key_id
    WITH a, cred,
         duration.inDays(datetime($now), datetime(cred.expires_at)).days as days_until_expiration,
         cred.expires_at < $now as is_expired,
         CASE
             WHEN 'EntraIDCertificate' IN LABELS(cred) THEN 'Certificate'
             WHEN 'EntraIDClientSecret' IN LABELS(cred) THEN 'ClientSecret'
             ELSE 'Unknown'
         END as credential_type
    RETURN cred.key_id as key_id,
           credential_type,
           cred.display_name as display_name,
           cred.start_datetime as start_datetime,
           cred.end_datetime as end_datetime,
           cred.thumbprint as thumbprint,
           cred.hint as hint,
           cred.created_at as created_at,
           cred.updated_at as updated_at,
           cred.last_seen_at as last_seen_at,
           days_until_expiration,
           is_expired,
           a.app_id as app_id,
           a.application_object_id as app_object_id,
           a.display_name as app_display_name,
           a.risk_score as app_risk_score,
           a.risk_level as app_risk_level
    """

    results = neo4j.execute_query(query, {"key_id": key_id, "now": now.isoformat()})

    if not results:
        raise HTTPException(status_code=404, detail=f"Credential {key_id} not found")

    r = results[0]

    return CredentialDetail(
        key_id=r["key_id"],
        credential_type=r["credential_type"],
        display_name=r.get("display_name"),
        start_datetime=serialize_datetime(r.get("start_datetime")),
        end_datetime=serialize_datetime(r.get("end_datetime")),
        days_until_expiration=r.get("days_until_expiration"),
        is_expired=bool(r.get("is_expired")),
        thumbprint=r.get("thumbprint"),
        hint=r.get("hint"),
        created_at=serialize_datetime(r.get("created_at")),
        updated_at=serialize_datetime(r.get("updated_at")),
        last_seen_at=serialize_datetime(r.get("last_seen_at")),
        app_id=r["app_id"],
        app_object_id=r["app_object_id"],
        app_display_name=r["app_display_name"],
        app_risk_score=r.get("app_risk_score"),
        app_risk_level=r.get("app_risk_level"),
    )
