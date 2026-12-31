"""Read-only reports. Group and drill down over the same projected population."""
import csv
import io
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.azure.services import resource_access
from app.integrations.azure.services.access_specs import SPECS
from app.models.db.task_execution import TaskExecution
from app.services.graph.catalog import Filters

router = APIRouter()
CREDENTIAL = "credential-health"
EXEC = "executive-overview"
ACCESS = tuple(spec.slug for spec in SPECS)
REPORTS = ("identity-landscape", "risk-anatomy", "data-blast-radius", CREDENTIAL, EXEC, *ACCESS)
# Reports over their own population (not personas): filters follow a WITH.
OWN_POPULATION = (CREDENTIAL,)
ACCESS_FILTERS = ("kind", "level", "reach", "via", "status", "can")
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
        base += (" WHERE " if slug in OWN_POPULATION else " AND ") + " AND ".join(clauses)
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


# ── Access reports: computed in resource_access, from the same models everywhere ──

def graph_version():
    """Changes whenever a task finishes, e.g. a pull, a link run or a risk evaluation."""
    with SessionLocal() as db:
        return db.query(func.max(TaskExecution.completed_at)).filter(TaskExecution.state == "SUCCESS").scalar()


def access_models():
    return resource_access.current(graph_version())


def access_model(slug, params):
    if slug not in ACCESS:
        raise HTTPException(404, "Unknown report")
    model = access_models()[slug]
    if params.get("view") == "grants" or params.get("family") or params.get("certainty"):
        from app.integrations.azure.services.reach_report import ReachReport
        if not isinstance(model, ReachReport):
            return model
        direct = params.get("view") == "grants"
        if direct:
            model = model.direct
        return model.filtered(Filters(
            family=params.get("family", ""), certainty=params.get("certainty", ""),
            scope=(params.get("scope_key") or params.get("grant_scope", "")) if direct else "",
        ))
    return model


def access_filters(params):
    return {k: params[k] for k in ACCESS_FILTERS if params.get(k)}


def access_report(slug, params):
    model = access_model(slug, params)
    filters = access_filters(params)
    metrics, findings = model.spec.summary(model, model.select(filters))
    report = dict(groups=model.groups(filters), metrics=metrics, findings=findings,
                  generated=datetime.now(timezone.utc))
    if params.get("view") == "grants" and hasattr(model, "table"):
        level = params.get("grant_scope")
        if level in ("management group", "subscription"):
            report["scopes"] = model.table.scopes.get(level, {})
    return report


@router.get("/{slug}/paths")
def access_paths(slug: str, request: Request, key: str = Query(..., max_length=200), limit: int = Query(200, ge=0, le=5000)):
    model = access_model(slug, request.query_params)
    principal = model.by_key.get(key)
    if principal is None:
        raise HTTPException(404, "Not found in the current report")
    return {"principal": principal, "paths": model.path_rows(key, limit)}


def grant_table(slug):
    if slug not in ("key-vault-access", "storage-access"):
        raise HTTPException(422, "Direct grants are available for vaults and storage accounts")
    return access_models()[slug].grants


def export_grants(slug, params, search):
    from dataclasses import astuple, fields

    from app.integrations.azure.services.grant_table import Grant

    table = grant_table(slug)

    def lines():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([f.name for f in fields(Grant)])
        for row in table.select(params, search):
            writer.writerow(astuple(row))
            if buffer.tell() > 1 << 16:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate()
        yield buffer.getvalue()

    return StreamingResponse(lines(), media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="{slug}-grants.csv"'
    })


@router.get("/{slug}/export")
def access_export(slug: str, request: Request, what: str = Query("principals", pattern="^(principals|paths|grants)$"),
                  search: str = Query("", max_length=200)):
    if what == "grants":
        return export_grants(slug, request.query_params, search)
    model = access_model(slug, request.query_params)
    spec = model.spec
    rows = model.select(access_filters(request.query_params), search)
    columns = ["name", "kind", "level", "reach", "via", "status", spec.total,
               *(level.field for level in spec.levels.values()), "paths", "app_id", "upn", "object_id"]
    shared = slug in ("key-vault-access", "storage-access")
    if shared:
        columns += ["certainty"]
    path_columns = ["principal", "principal_kind", "principal_app_id", "principal_upn", "principal_object_id",
                    "grant", "type", "access", "scope", "scope_kind", "scope_arm_id", "via", "nested", "status",
                    spec.total, spec.names]
    if shared:
        path_columns += ["families", "relationships", "native_kinds", "certainty", "operations"]

    direct = shared and request.query_params.get("view") == "grants"
    if direct:
        path_columns += ["grant_id", "role_id", "permissions"]

    def lines():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(columns if what == "principals" else path_columns)
        for row in rows:
            if what == "principals":
                writer.writerow([row.get(c) for c in columns])
            else:
                for path in model.path_rows(row["key"]):
                    details = ["; ".join(sorted({p[k] for p in path["evidence"]}))
                               for k in ("family", "relationship_kind", "native_kind", "certainty", "detail")] if shared else []
                    if direct:
                        details.extend(path[k] for k in ("grant_id", "role_id", "permissions"))
                    writer.writerow([row["name"], row["kind"], row["app_id"], row["upn"], row["object_id"],
                                     path["grant"], path["type"], "; ".join(path["access"]), path["scope"],
                                     path["scope_kind"], path["scope_arm_id"], path["via"], path["nested"],
                                     path["status"], path["resources"], "; ".join(path["resource_names"]), *details])
            if buffer.tell() > 1 << 16:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate()
        yield buffer.getvalue()

    if direct:
        slug += "-grants"
    name = f"{slug}-{what}-{datetime.now(timezone.utc):%Y%m%d}.csv"
    return StreamingResponse(lines(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("")
def gallery(legacy_access: bool = True):
    identities = aggregate(EXEC, {})
    own = {s: aggregate(s, {}) for s in OWN_POPULATION}
    result = {s: summarize(s, own.get(s, identities)) for s in REPORTS if s not in ACCESS}
    if legacy_access:
        result.update({s: access_report(s, {}) for s in ACCESS})
    return {s: result[s] for s in REPORTS if s in result}


@router.get("/{slug}")
def report(slug: str, request: Request):
    if slug in ACCESS:
        return access_report(slug, request.query_params)
    return summarize(slug, aggregate(slug, request.query_params))


@router.get("/{slug}/rows")
def rows(slug: str, request: Request, search: str = Query("", max_length=200),
         page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100)):
    if request.query_params.get("view") == "assignments":
        return grant_table(slug).page(request.query_params, search, page, size)
    if slug in ACCESS:
        found = access_model(slug, request.query_params).select(access_filters(request.query_params), search)
        items = found[(page - 1) * size: page * size]
        return {"items": items, "more": len(found) > page * size, "total": len(found)}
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
    if slug not in OWN_POPULATION and not search:
        # Keep relationship expansion out of the full population sort.
        query = base + f"""
        WITH p, coalesce(p.risk_score,0) AS ranking
        ORDER BY ranking DESC, p.id SKIP $offset LIMIT $limit
        RETURN {fields}, {projection} ORDER BY {order}"""
    result = get_neo4j().execute_query(query, parameters={
        **filters, "search": search.lower(), "offset": (page-1)*size, "limit": size+1})
    return {"items": result[:size], "more": len(result) > size}
