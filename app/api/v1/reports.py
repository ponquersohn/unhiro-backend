"""Read-only reports. Group and drill down over the same projected population."""
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request

from app.db.neo4j import get_neo4j

router = APIRouter()
CREDENTIAL = "credential-health"
EXEC = "executive-overview"
KEY_VAULT = "key-vault-access"
REPORTS = ("identity-landscape", "risk-anatomy", "data-blast-radius", CREDENTIAL, EXEC, KEY_VAULT)
# Reports over their own population (not personas): filters follow a WITH.
OWN_POPULATION = (CREDENTIAL, KEY_VAULT)
FIELDS = {
    "kind": "kind", "risk": "risk_level", "direct": "direct_risk_level",
    "inherited": "inherited_risk_level", "radius": "data_blast_radius_level",
    "coverage": "risk_coverage", "exposure": "exposure_risk_level",
}
IDENTITIES = "MATCH (p:Persona) WHERE p.kind IS NOT NULL"
# Absent severity contributes no attributed risk. Track completeness separately.
SEVERITIES = {"risk", "direct", "inherited", "exposure"}
EXPRESSIONS = {
    key: f"coalesce(nullIf(toLower(p.{prop}), ''), '{'none' if key in SEVERITIES else 'unknown'}')"
    for key, prop in FIELDS.items()
}
EXPRESSIONS["risk_recorded"] = "CASE WHEN coalesce(p.risk_level,'') IN ['', 'unknown'] THEN 'no' ELSE 'yes' END"
EXPRESSIONS["sources_recorded"] = """CASE WHEN coalesce(p.direct_risk_level,'') IN ['', 'unknown']
 OR coalesce(p.inherited_risk_level,'') IN ['', 'unknown'] THEN 'no' ELSE 'yes' END"""
EXPIRY = """CASE WHEN p.kind = 'workload' AND EXISTS {
 MATCH (p)-[:HAS_REGISTRATION]->(:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)
 WHERE c.end_datetime >= datetime() AND c.end_datetime < datetime()+duration('P90D')
} THEN 'yes' ELSE 'no' END"""
CREDENTIALS = """
MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(p:Credential)
WHERE (p:EntraIDCertificate OR p:EntraIDClientSecret)
 AND p.end_datetime >= datetime() AND p.end_datetime < datetime()+duration('P90D')
WITH DISTINCT a,p, CASE WHEN p:EntraIDCertificate THEN 'certificate' ELSE 'client secret' END AS kind,
 toString(date(datetime({datetime:p.end_datetime, timezone:'UTC'}))) AS day,
 CASE WHEN p.end_datetime < datetime()+duration('P7D') THEN '7'
 WHEN p.end_datetime < datetime()+duration('P30D') THEN '30' ELSE '90' END AS horizon
"""
# Service principals that can act on key vaults: one row per service principal, at the
# highest level any grant gives it and the widest scope any grant was made at.
# A grant counts only where it works: RBAC data roles on RBAC vaults, access policies on
# legacy vaults, control (change access, assign roles, manage or delete) on every vault.
VAULT_DATA = ["can_list_secrets", "can_read_secrets", "can_modify_secrets", "can_purge_secrets",
              "can_manage_keys", "can_use_keys", "can_manage_certificates"]
VAULT_CONTROL = ["can_modify_vault_access", "can_assign_roles", "can_manage_vault",
                 "can_delete_resources"]
VAULT_CHANGE = ["can_modify_secrets", "can_purge_secrets", "can_manage_keys", "can_manage_certificates"]
VAULT_LEVELS = ["control", "change", "read secrets", "list secrets", "keys only"]
VAULT_REACH = ["management group", "subscription", "resource group", "vault"]
KEY_VAULTS = f"""
CALL {{ MATCH (:EntraIDServicePrincipal)-[:MEMBER_OF*1..6]->(x:EntraIDGroup) RETURN collect(DISTINCT x) AS sp_groups }}
CALL {{
 MATCH (v:AzureKeyVault)<-[:CONTAINS*0..10]-(s)
 WITH s, count(DISTINCT v) AS all_v, count(DISTINCT CASE WHEN NOT v.legacy THEN v END) AS rbac_v
 MATCH (s)<-[:AT_SCOPE]-(a:AzureRoleAssignment)-[:GRANTS_ROLE]->(r:AzureRoleDefinition)
 WITH s, a, all_v, rbac_v, [c IN r.capabilities WHERE c IN {VAULT_CONTROL} OR (c IN {VAULT_DATA} AND rbac_v > 0)] AS caps
 WHERE size(caps) > 0
 MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(a)
 RETURN g, a, s, caps, CASE WHEN any(c IN caps WHERE c IN {VAULT_CONTROL}) THEN all_v ELSE rbac_v END AS vaults
 UNION
 MATCH (s:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(a:AzureAccessPolicy)-[:GRANTS_TO]->(g)
 WHERE s.legacy AND size(a.capabilities) > 0
 RETURN g, a, s, a.capabilities AS caps, 1 AS vaults
}}
CALL {{
 WITH g WITH g WHERE g:EntraIDServicePrincipal RETURN g AS sp, 0 AS depth
 UNION
 WITH g, sp_groups WITH g WHERE g IN sp_groups
 MATCH path=(sp:EntraIDServicePrincipal)-[:MEMBER_OF*1..6]->(g) RETURN sp, length(path) AS depth
}}
WITH sp, depth, vaults,
 CASE WHEN any(c IN caps WHERE c IN {VAULT_CONTROL}) THEN 0
 WHEN any(c IN caps WHERE c IN {VAULT_CHANGE}) THEN 1
 WHEN 'can_read_secrets' IN caps THEN 2 WHEN 'can_list_secrets' IN caps THEN 3 ELSE 4 END AS rank,
 CASE WHEN s:AzureManagementGroup THEN 0 WHEN s:AzureSubscription THEN 1
 WHEN s:AzureResourceGroup THEN 2 ELSE 3 END AS breadth
WITH sp, min(rank) AS rank, min(breadth) AS breadth, max(vaults) AS vaults, count(*) AS grants, min(depth) AS depth
WITH sp, rank, vaults, grants,
 CASE sp.service_principal_type WHEN 'ManagedIdentity' THEN 'managed identity'
 WHEN 'Application' THEN 'application' ELSE toLower(coalesce(sp.service_principal_type,'unknown')) END AS kind,
 {VAULT_LEVELS}[rank] AS level, {VAULT_REACH}[breadth] AS reach,
 CASE WHEN depth = 0 THEN 'direct' ELSE 'group' END AS via
"""


def population(slug, params):
    if slug not in REPORTS:
        raise HTTPException(404, "Unknown report")
    if slug == CREDENTIAL:
        base = CREDENTIALS
        expressions = {k: k for k in ("kind", "day", "horizon")}
    elif slug == KEY_VAULT:
        base = KEY_VAULTS
        expressions = {k: k for k in ("kind", "level", "reach", "via")}
    else:
        base = IDENTITIES
        expressions = EXPRESSIONS.copy()
        if slug == EXEC:
            expressions["expiring"] = EXPIRY

    # Only evaluate selected predicates before grouping or ranking. Project
    # the remaining dimensions on the returned page for row requests.
    filters = {k: params[k] for k in expressions if params.get(k)}
    clauses = []
    for key, value in filters.items():
        expression = expressions[key]
        if key in ("risk", "radius") and value == "elevated":
            clauses.append(f"{expression} IN ['critical','high']")
        else:
            clauses.append(f"{expression} = ${key}")
    if clauses:
        base += (" WHERE " if slug in OWN_POPULATION else " AND ") + " AND ".join(clauses)
    fields = ", ".join(f"{expr} AS {key}" for key, expr in expressions.items())
    return base, fields, filters


def summarize(slug, groups):
    total = sum(g["n"] for g in groups)
    if slug == KEY_VAULT:
        def n(**match):
            return sum(g["n"] for g in groups if all(g[k] in v for k, v in match.items()))
        control = n(level=["control"])
        broad = n(level=["control"], reach=["management group", "subscription"])
        read = n(level=["change", "read secrets"])
        metrics = {"Service principals": total, "Control vaults": control,
                   "Control from MG or subscription": broad, "Read or change only": read}
        findings = [text for count, text in (
            (broad, f"Review {broad} service principals that control vaults from management group or "
                    "subscription level: they can grant themselves access to every secret below."),
            (control - broad, f"Confirm the {control-broad} vault controllers granted at resource group "
                              "or vault level are expected."),
            (read, f"Check that {read} service principals still need the secrets, keys or certificates "
                   "they can read or change.")) if count]
        return dict(groups=groups, metrics=metrics, findings=findings if total else [],
                    generated=datetime.now(timezone.utc))
    if slug == CREDENTIAL:
        week, month = [sum(g["n"] for g in groups if int(g["horizon"]) <= d) for d in (7, 30)]
        metrics = {"Within 90 days": total, "Within 30 days": month, "Within 7 days": week,
                   "Client secrets": sum(g["n"] for g in groups if g["kind"] == "client secret")}
        findings = [f"Coordinate rotation for {week} credentials due within a week.",
                    f"Schedule renewal of another {month-week} credentials by day 30."]
    else:
        risk, radius, inherited = [sum(g["n"] for g in groups if g[k] in ("high", "critical"))
                                   for k in ("risk", "radius", "inherited")]
        complete = sum(g["n"] for g in groups if g.get("risk_recorded") != "no" and "unknown" not in (g["risk"], g["radius"]))
        metrics = {"Identities": total, "Elevated risk": risk, "Elevated radius": radius,
                   "Risk + radius assessed": complete}
        findings = [f"Review access for {risk} high or critical identities, including inherited privileges."
                    if risk else "No high or critical risk recorded in this selection.",
                    f"Check assessment coverage for {total-complete} identities missing risk or radius."
                    if total > complete else "All selected identities have both assessments."]
        if slug == EXEC:
            due = sum(g["n"] for g in groups if g["expiring"] == "yes")
            metrics["Expiry ≤90 days"] = due
            del metrics["Risk + radius assessed"]
            findings.append(f"Both assessments available for {complete} of {total}. Plan credential rotation for {due} identities.")
        elif slug == "risk-anatomy":
            assessed = sum(g["n"] for g in groups if g.get("sources_recorded") != "no" and "unknown" not in (g["direct"], g["inherited"]))
            del metrics["Risk + radius assessed"]
            metrics["Both sources assessed"] = assessed
            findings[1] = f"Check direct and inherited assessments for {total-assessed} incomplete identities."
            metrics["Elevated inherited"] = inherited
            del metrics["Elevated radius"]
            findings.append(f"Trace control relationships for {inherited} identities with elevated inherited risk.")
        else:
            findings.append(f"Prioritize data access reviews for {radius} identities with high or critical blast radius.")
    return dict(groups=groups, metrics=metrics, findings=findings if total else [],
                generated=datetime.now(timezone.utc))


def aggregate(slug, params):
    base, fields, filters = population(slug, params)
    return get_neo4j().execute_query(base + f" RETURN {fields}, count(*) AS n", parameters=filters)


@router.get("")
def gallery():
    identities = aggregate(EXEC, {})
    own = {s: aggregate(s, {}) for s in OWN_POPULATION}
    return {s: summarize(s, own.get(s, identities)) for s in REPORTS}


@router.get("/{slug}")
def report(slug: str, request: Request):
    return summarize(slug, aggregate(slug, request.query_params))


@router.get("/{slug}/rows")
def rows(slug: str, request: Request, search: str = Query("", max_length=200),
         page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100)):
    base, fields, filters = population(slug, request.query_params)
    if slug == CREDENTIAL:
        projection = "p.key_id AS id, coalesce(a.display_name,a.app_id) AS name"
        order = "day, id"
    elif slug == KEY_VAULT:
        projection = """coalesce(head([(p:Persona)-[:HAS_IDENTITY]->(sp) | p.id]), sp.object_id) AS id,
        coalesce(sp.display_name, sp.app_id) AS name, sp.app_id AS app_id, rank, vaults, grants"""
        order = "rank, vaults DESC, grants DESC, name"
    else:
        projection = """p.id AS id, coalesce(p.inventory_name,
        head([(p)-[:HAS_REGISTRATION|HAS_IDENTITY]->(i) | i.display_name]),p.id) AS name,
        coalesce(p.risk_score,0) AS score"""
        order = "score DESC, id"
    query = base + f"""
    WITH {fields}, {projection}
    WHERE $search = '' OR toLower(name) CONTAINS $search OR toLower(id) CONTAINS $search
    RETURN * ORDER BY {order} SKIP $offset LIMIT $limit"""
    if slug not in OWN_POPULATION and not search:
        # Keep relationship expansion out of the full population sort.
        query = base + f"""
        WITH p, coalesce(p.risk_score,0) AS ranking
        ORDER BY ranking DESC, p.id SKIP $offset LIMIT $limit
        RETURN {fields}, {projection} ORDER BY {order}"""
    result = get_neo4j().execute_query(query, parameters={
        **filters, "search": search.lower(), "offset": (page-1)*size, "limit": size+1})
    return {"items": result[:size], "more": len(result) > size}
