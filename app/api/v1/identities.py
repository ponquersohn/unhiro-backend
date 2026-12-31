"""Cross-platform identity browser endpoints.

Read-only views over `:Persona` anchors (kind = 'person' | 'workload') and the
`:Identity` accounts they group via `HAS_IDENTITY`. Replaces the Cypher
previously embedded in `IdentitiesView.vue` so the frontend never sends raw
queries.

A person Persona rolls up `EntraIDUser` identities. A workload Persona rolls up
`EntraIDServicePrincipal` identities and its `EntraIDAppRegistration` definition.
The inventory sort key is derived at collection time from the
AppRegistration (when present) else the service principal / user display name.
"""

from typing import List, Optional

from app.api.schemas.identities import (IdentityDetail, IdentityListResponse,
                                        IdentityRow)
from app.api.v1.workbench import format_query_result_value
from app.db.neo4j import get_neo4j
from fastapi import APIRouter, HTTPException, Query

router = APIRouter()

VALID_KINDS = ("person", "workload")
VALID_RISK_LEVELS = ("critical", "high", "medium", "low", "none")

# Display face (doc §7.6): AppRegistration name when present, else the identity
# (SP/user) display name. Derive missing values for legacy snapshots.
#
# Filtering/sorting: the left rail drives $kinds/$risk_levels/$search; the AG Grid
# column headers drive the independent column filters ($name on the derived display
# name, $kind_filter / $risk_level_filter substrings, $score_min/$score_max range)
# and the ORDER BY clause (injected via {order_by} from a validated allowlist —
# never from raw user input). All predicates AND together.
PAGE_QUERY = """
MATCH (p:Persona)
WHERE (p.kind IS NOT NULL AND ($kinds IS NULL OR p.kind IN $kinds))
  AND ($risk_levels IS NULL OR coalesce(nullIf(p.risk_level, ''), 'none') IN $risk_levels)
  AND ($search IS NULL
       OR toLower(coalesce(p.id, '')) CONTAINS $search
       OR EXISTS { (p)-[:HAS_IDENTITY]->(si) WHERE toLower(coalesce(si.display_name, '')) CONTAINS $search }
       OR EXISTS { (p)-[:HAS_REGISTRATION]->(sa:EntraIDAppRegistration) WHERE toLower(coalesce(sa.display_name, '')) CONTAINS $search })
  AND ($kind_filter IS NULL OR toLower(coalesce(p.kind, '')) CONTAINS $kind_filter)
  AND ($risk_level_filter IS NULL OR toLower(coalesce(nullIf(p.risk_level, ''), 'none')) CONTAINS $risk_level_filter)
  AND ($direct_risk_level IS NULL OR toLower(coalesce(p.direct_risk_level,'')) CONTAINS $direct_risk_level)
  AND ($inherited_risk_level IS NULL OR toLower(coalesce(p.inherited_risk_level,'')) CONTAINS $inherited_risk_level)
  AND ($exposure_risk_level IS NULL OR toLower(coalesce(p.exposure_risk_level,'')) CONTAINS $exposure_risk_level)
  AND ($risk_coverage IS NULL OR toLower(coalesce(p.risk_coverage,'')) CONTAINS $risk_coverage)
  AND ($data_blast_radius_level IS NULL OR toLower(coalesce(p.data_blast_radius_level,'')) CONTAINS $data_blast_radius_level)
  AND ($score_min IS NULL OR coalesce(p.risk_score, 0) >= $score_min)
  AND ($score_max IS NULL OR coalesce(p.risk_score, 0) <= $score_max)
WITH p, coalesce(p.inventory_name,
    head([(p)-[:HAS_REGISTRATION]->(reg) WHERE trim(reg.display_name) <> '' | trim(reg.display_name)]),
    head([(p)-[:HAS_IDENTITY]->(account) WHERE trim(account.display_name) <> '' | trim(account.display_name)]),
    p.id,'') AS display_name
WHERE ($name IS NULL OR toLower(display_name) CONTAINS $name)
WITH p,display_name ORDER BY __ORDER_BY__, p.id SKIP $skip LIMIT $limit
OPTIONAL MATCH (p)-[:HAS_IDENTITY]->(identity)
WITH p,display_name,collect(DISTINCT {
    id: coalesce(identity.object_id,identity.id,identity.app_id),
    label: head([l IN labels(identity) WHERE l <> 'Identity' AND l <> 'RiskObject' AND l <> 'AzureRiskTarget' AND l <> 'AWSObject' AND l <> 'ADOObject']),
    display_name: identity.display_name,
    upn: coalesce(identity.user_principal_name,identity.app_id)
}) AS identities_raw
RETURN coalesce(p.id, '') AS id,
       display_name,
       p.kind AS kind,
       p.direct_risk_level AS direct_risk_level,
       p.inherited_risk_level AS inherited_risk_level,
       p.exposure_risk_level AS exposure_risk_level,
       p.risk_coverage AS risk_coverage,
       p.data_blast_radius_level AS data_blast_radius_level,
       coalesce(nullIf(p.risk_level, ''), 'none') AS risk_level,
       coalesce(p.risk_score, 0) AS risk_score,
       [ref IN identities_raw WHERE ref.id IS NOT NULL] AS personas,
       p { .* } AS props
ORDER BY __ORDER_BY__, p.id
"""

# Use the ordered composite index for unfiltered pages once a collection
# has populated the inventory keys. An older installation can still page
# through the derived-name query above before its first collection.
INDEXED_PAGE = """
MATCH (p:Persona)
WHERE p.inventory_order >= 0 AND p.inventory_name IS NOT NULL AND p.id IS NOT NULL
WITH p,p.inventory_name AS display_name
ORDER BY p.inventory_order,p.inventory_name,p.id SKIP $skip LIMIT $limit
""" + PAGE_QUERY[PAGE_QUERY.index("OPTIONAL MATCH (p)-[:HAS_IDENTITY]->(identity)"):]


# Sortable columns → the Cypher expression to ORDER BY. Allowlist: the sort_by
# query param is validated against these keys, so the injected ORDER BY can never
# carry user-controlled text. `display_name` references the RETURN alias.
SORT_EXPRESSIONS = {
    "display_name": "display_name",
    "kind": "p.kind",
    "direct_risk_level": "p.direct_risk_level",
    "inherited_risk_level": "p.inherited_risk_level",
    "exposure_risk_level": "p.exposure_risk_level",
    "risk_coverage": "p.risk_coverage",
    "risk_level": "coalesce(nullIf(p.risk_level, ''), 'none')",
    "data_blast_radius_level": "p.data_blast_radius_level",
    "risk_score": "coalesce(p.risk_score, 0)",
}

# Default ordering when no explicit sort is requested: workloads first, then by name.
DEFAULT_ORDER_BY = "CASE p.kind WHEN 'workload' THEN 0 ELSE 1 END, display_name"


def _build_order_by(sort_by: Optional[str], sort_dir: Optional[str]) -> str:
    """Validated ORDER BY clause for PAGE_QUERY (allowlist only — no raw input)."""
    if not sort_by or sort_by not in SORT_EXPRESSIONS:
        return DEFAULT_ORDER_BY
    direction = "DESC" if (sort_dir or "").lower() == "desc" else "ASC"
    # Tie-break on display_name for a stable page order under pagination.
    expr = SORT_EXPRESSIONS[sort_by]
    if sort_by == "display_name":
        return f"{expr} {direction}"
    return f"{expr} {direction}, display_name"

DETAIL_QUERY_WORKLOAD = """
MATCH (p:Persona {id: $entity_id, kind: 'workload'})
OPTIONAL MATCH (p)-[:HAS_IDENTITY]->(sp:EntraIDServicePrincipal|AWSIAMUser|AWSIAMRole|ADOIdentity)
OPTIONAL MATCH (p)-[:HAS_REGISTRATION]->(reg:EntraIDAppRegistration)
OPTIONAL MATCH (p)-[:OWNED_BY]->(owner)
OPTIONAL MATCH (reg)-[:HAS_CREDENTIAL]->(cs:EntraIDClientSecret)
OPTIONAL MATCH (reg)-[:HAS_CREDENTIAL]->(cert:EntraIDCertificate)
OPTIONAL MATCH (reg)-[req:REQUESTS_PERMISSION]->(perm)
RETURN
  collect(DISTINCT owner { id: coalesce(owner.user_principal_name, owner.id),
                           display_name: owner.display_name,
                           upn: owner.user_principal_name }) AS owners,
  collect(DISTINCT cs { .key_id, .display_name, .start_datetime, .end_datetime, .expires_at, .hint }) AS secrets,
  collect(DISTINCT cert { .key_id, .display_name, .start_datetime, .end_datetime, .expires_at }) AS certificates,
  collect(DISTINCT perm { id: perm.permission_id, name: perm.permission_name,
                          api_name: perm.api_name, permission_type: perm.permission_type,
                          risk_level: perm.risk_level, risk_score: perm.risk_score,
                          admin_consent_required: perm.admin_consent_required,
                          granted: req.consent_granted }) AS permissions,
  collect(DISTINCT sp { .object_id, .display_name, .service_principal_type, .account_enabled,
                        .source_tenant_id, .source_platform_id, .app_owner_organization_id }) AS sp_list,
  head(collect(DISTINCT reg { .application_object_id, .app_id, .display_name, .publisher_domain,
                              .sign_in_audience, .description, .redirect_uris, .created_datetime,
                              .home_tenant_id })) AS registration
"""

DETAIL_QUERY_PERSON = """
MATCH (p:Persona {id: $entity_id, kind: 'person'})
OPTIONAL MATCH (p)-[:HAS_IDENTITY]->(u:EntraIDUser|ADUser|AWSIAMUser|ADOIdentity)
RETURN [] AS owners, [] AS secrets, [] AS certificates, [] AS permissions,
       collect(DISTINCT u { object_id: u.object_id, display_name: u.display_name,
                            service_principal_type: coalesce(u.user_type, CASE WHEN u:ADUser THEN 'Active Directory' WHEN u:AWSIAMUser THEN 'AWS' WHEN u:ADOIdentity THEN 'Azure DevOps' END), account_enabled: u.account_enabled,
                            source_tenant_id: u.source_tenant_id,
                            source_platform_id: u.source_platform_id,
                            app_owner_organization_id: u.user_principal_name }) AS sp_list,
       null AS registration
"""


def _validate_csv(value: Optional[str], allowed: tuple, name: str) -> Optional[List[str]]:
    if value is None or value.strip() == "":
        return None
    items = [v.strip() for v in value.split(",") if v.strip()]
    invalid = [v for v in items if v not in allowed]
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid {name}: {invalid}. Allowed: {list(allowed)}",
        )
    return items or None


@router.get("", response_model=IdentityListResponse)
@router.get("/", response_model=IdentityListResponse, include_in_schema=False)
def list_identities(
    kinds: Optional[str] = Query(
        None,
        description="Comma-separated kinds: person, workload (left-rail filter)",
    ),
    risk_levels: Optional[str] = Query(
        None,
        description="Comma-separated risk levels: critical, high, medium, low (left-rail filter)",
    ),
    search: Optional[str] = Query(None, description="Case-insensitive substring match on display name / id"),
    # AG Grid column filters (independent of the left rail; all AND together).
    name: Optional[str] = Query(None, description="Column filter: substring on the derived display name"),
    kind: Optional[str] = Query(None, description="Column filter: substring on kind"),
    direct_risk_level: Optional[str] = Query(None),
    inherited_risk_level: Optional[str] = Query(None),
    exposure_risk_level: Optional[str] = Query(None),
    risk_coverage: Optional[str] = Query(None),
    data_blast_radius_level: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None, description="Column filter: substring on risk level"),
    score_min: Optional[float] = Query(None, description="Column filter: minimum risk score (inclusive)"),
    score_max: Optional[float] = Query(None, description="Column filter: maximum risk score (inclusive)"),
    # AG Grid column-header sort.
    sort_by: Optional[str] = Query(None, description="Sort column: display_name | kind | risk_level | risk_score"),
    sort_dir: Optional[str] = Query(None, description="Sort direction: asc | desc"),
    skip: int = Query(0, ge=0, description="Rows to skip (offset)"),
    limit: int = Query(100, ge=1, le=1000, description="Max rows to return"),
):
    """Paginated identity list. Left-rail filters (kinds/risk_levels/search) and the
    AG Grid column filters/sort are pushed to Neo4j here so paging stays server-side.
    """
    kinds_list = _validate_csv(kinds, VALID_KINDS, "kinds")
    risk_levels_list = _validate_csv(risk_levels, VALID_RISK_LEVELS, "risk_levels")
    search_param = search.strip().lower() if search else None

    def _norm(v: Optional[str]) -> Optional[str]:
        v = v.strip().lower() if v else None
        return v or None

    params = {
        "kinds": kinds_list,
        "risk_levels": risk_levels_list,
        "search": search_param,
        "name": _norm(name),
        "kind_filter": _norm(kind),
        "direct_risk_level": _norm(direct_risk_level),
        "inherited_risk_level": _norm(inherited_risk_level),
        "exposure_risk_level": _norm(exposure_risk_level),
        "risk_coverage": _norm(risk_coverage),
        "data_blast_radius_level": _norm(data_blast_radius_level),
        "risk_level_filter": _norm(risk_level),
        "score_min": score_min,
        "score_max": score_max,
        "skip": skip,
        "limit": limit,
    }

    query = PAGE_QUERY.replace("__ORDER_BY__", _build_order_by(sort_by, sort_dir))
    graph = get_neo4j()
    default_page = not sort_by and all(value is None for key,value in params.items() if key not in ("skip","limit"))
    if default_page:
        page_rows = graph.execute_query(INDEXED_PAGE.replace("__ORDER_BY__", DEFAULT_ORDER_BY), parameters=params)
    if not default_page or len(page_rows) < limit:
        page_rows = graph.execute_query(query, parameters=params)

    items: List[IdentityRow] = []
    for r in page_rows:
        items.append(
            IdentityRow(
                id=r.get("id") or "",
                display_name=r.get("display_name") or r.get("id") or "",
                kind=r.get("kind"),
                direct_risk_level=r.get("direct_risk_level"),
                inherited_risk_level=r.get("inherited_risk_level"),
                exposure_risk_level=r.get("exposure_risk_level"),
                risk_coverage=r.get("risk_coverage"),
                data_blast_radius_level=r.get("data_blast_radius_level"),
                risk_level=r.get("risk_level") or "none",
                risk_score=float(r.get("risk_score") or 0),
                personas=[
                    p
                    for p in (format_query_result_value(r.get("personas")) or [])
                    if p and p.get("id")
                ],
                props=format_query_result_value(r.get("props")) or {},
            )
        )

    return IdentityListResponse(items=items, skip=skip, limit=limit)


@router.get("/{kind}/{entity_id}", response_model=IdentityDetail)
def get_identity_detail(kind: str, entity_id: str):
    """Detail payload for a single Persona.

    workload: per-tenant SP identities, owners, plus credentials and requested
    permissions hanging off the AppRegistration. person: linked user identities.
    """
    if kind not in VALID_KINDS:
        raise HTTPException(status_code=400, detail=f"Invalid kind '{kind}'. Allowed: {list(VALID_KINDS)}")

    query = DETAIL_QUERY_WORKLOAD if kind == "workload" else DETAIL_QUERY_PERSON

    rows = get_neo4j().execute_query(query, parameters={"entity_id": entity_id})
    if not rows:
        raise HTTPException(status_code=404, detail=f"Identity '{entity_id}' ({kind}) not found")

    r = rows[0]
    formatted = {k: format_query_result_value(v) for k, v in r.items()}

    sps = [s for s in (formatted.get("sp_list") or []) if s and s.get("object_id")]

    return IdentityDetail(
        owners=[o for o in (formatted.get("owners") or []) if o and o.get("id")],
        permissions=[p for p in (formatted.get("permissions") or []) if p and p.get("id")],
        secrets=[s for s in (formatted.get("secrets") or []) if s and s.get("key_id")],
        certificates=[c for c in (formatted.get("certificates") or []) if c and c.get("key_id")],
        linked_sps=sps,
        registration=formatted.get("registration") or None,
    )
