"""Read-only reports. Group and drill down over the same projected population."""
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request

from app.db.neo4j import get_neo4j

router = APIRouter()
CREDENTIAL = "credential-health"
EXEC = "executive-overview"
REPORTS = ("identity-landscape", "risk-anatomy", "data-blast-radius", CREDENTIAL, EXEC)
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


def population(slug, params):
    if slug not in REPORTS:
        raise HTTPException(404, "Unknown report")
    if slug == CREDENTIAL:
        base = CREDENTIALS
        expressions = {k: k for k in ("kind", "day", "horizon")}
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
        base += (" WHERE " if slug == CREDENTIAL else " AND ") + " AND ".join(clauses)
    fields = ", ".join(f"{expr} AS {key}" for key, expr in expressions.items())
    return base, fields, filters


def summarize(slug, groups):
    total = sum(g["n"] for g in groups)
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
    credentials = aggregate(CREDENTIAL, {})
    return {s: summarize(s, credentials if s == CREDENTIAL else identities) for s in REPORTS}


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
    else:
        projection = """p.id AS id, coalesce(p.inventory_name,
        head([(p)-[:HAS_REGISTRATION|HAS_IDENTITY]->(i) | i.display_name]),p.id) AS name,
        coalesce(p.risk_score,0) AS score"""
        order = "score DESC, id"
    query = base + f"""
    WITH {fields}, {projection}
    WHERE $search = '' OR toLower(name) CONTAINS $search OR toLower(id) CONTAINS $search
    RETURN * ORDER BY {order} SKIP $offset LIMIT $limit"""
    if slug != CREDENTIAL and not search:
        # Keep relationship expansion out of the full population sort.
        query = base + f"""
        WITH p, coalesce(p.risk_score,0) AS ranking
        ORDER BY ranking DESC, p.id SKIP $offset LIMIT $limit
        RETURN {fields}, {projection} ORDER BY {order}"""
    result = get_neo4j().execute_query(query, parameters={
        **filters, "search": search.lower(), "offset": (page-1)*size, "limit": size+1})
    return {"items": result[:size], "more": len(result) > size}
