"""Read-only reports. Group and drill down over the same projected population."""
import csv
import io
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func

from app.db.neo4j import get_neo4j
from app.db.postgres import SessionLocal
from app.integrations.azure.services import vault_access
from app.models.db.task_execution import TaskExecution

router = APIRouter()
CREDENTIAL = "credential-health"
EXEC = "executive-overview"
KEY_VAULT = "key-vault-access"
REPORTS = ("identity-landscape", "risk-anatomy", "data-blast-radius", CREDENTIAL, EXEC, KEY_VAULT)
# Reports over their own population (not personas): filters follow a WITH.
OWN_POPULATION = (CREDENTIAL,)
VAULT_FILTERS = ("kind", "level", "reach", "via", "status", "can")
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


# ── Key vault access: computed in vault_access, from the same model everywhere ──

def graph_version():
    """Changes whenever a task finishes, e.g. a pull, a link run or a risk evaluation."""
    with SessionLocal() as db:
        return db.query(func.max(TaskExecution.completed_at)).filter(TaskExecution.state == "SUCCESS").scalar()


def vault_model():
    return vault_access.current(graph_version())


def vault_filters(params):
    return {k: params[k] for k in VAULT_FILTERS if params.get(k)}


def vault_report(params):
    model = vault_model()
    rows = model.select(vault_filters(params))
    total = len(rows)
    read = sum(1 for r in rows if "read secrets" in r["can"])
    control = [r for r in rows if "control" in r["can"]]
    broad = sum(1 for r in control if r["level"] == "control" and r["reach"] in ("management group", "subscription"))
    people = sum(1 for r in rows if r["kind"] in ("person", "guest"))
    metrics = {"Principals": total, "Can read secrets": read, "Can control vaults": len(control),
               "Control from MG or subscription": broad}
    findings = [text for count, text in (
        (broad, f"Review {broad} principals that control vaults from management group or subscription "
                "level: they can give themselves access to every secret below."),
        (len(control) - broad, f"Confirm the {len(control) - broad} other vault controllers are expected."),
        (read, f"Check that {read} principals still need to read the secrets they can read."),
        (people, f"{people} of them are people, mostly through groups: open a row to see the paths.")) if count]
    return dict(groups=model.groups(vault_filters(params)), metrics=metrics, findings=findings,
                generated=datetime.now(timezone.utc))


PRINCIPAL_COLUMNS = ["name", "kind", "level", "reach", "via", "status", "vaults", "read_vaults",
                     "change_vaults", "control_vaults", "list_vaults", "paths", "app_id", "upn", "object_id"]
PATH_COLUMNS = ["principal", "principal_kind", "principal_app_id", "principal_upn", "principal_object_id",
                "grant", "type", "access", "scope", "scope_kind", "scope_arm_id", "via", "nested", "status",
                "vaults", "vault_names"]


@router.get("/key-vault-access/paths")
def vault_paths(key: str = Query(..., max_length=200), vaults: int = Query(200, ge=0, le=5000)):
    model = vault_model()
    principal = model.by_key.get(key)
    if principal is None:
        raise HTTPException(404, "Not found in the current report")
    return {"principal": principal, "paths": model.path_rows(key, vaults)}


@router.get("/key-vault-access/export")
def vault_export(request: Request, what: str = Query("principals", pattern="^(principals|paths)$"),
                 search: str = Query("", max_length=200)):
    model = vault_model()
    rows = model.select(vault_filters(request.query_params), search)

    def lines():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(PRINCIPAL_COLUMNS if what == "principals" else PATH_COLUMNS)
        for row in rows:
            if what == "principals":
                writer.writerow([row.get(c) for c in PRINCIPAL_COLUMNS])
            else:
                for path in model.path_rows(row["key"]):
                    writer.writerow([row["name"], row["kind"], row["app_id"], row["upn"], row["object_id"],
                                     path["grant"], path["type"], "; ".join(path["access"]), path["scope"],
                                     path["scope_kind"], path["scope_arm_id"], path["via"], path["nested"],
                                     path["status"], path["vaults"], "; ".join(path["vault_names"])])
            if buffer.tell() > 1 << 16:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate()
        yield buffer.getvalue()

    name = f"key-vault-access-{what}-{datetime.now(timezone.utc):%Y%m%d}.csv"
    return StreamingResponse(lines(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("")
def gallery():
    identities = aggregate(EXEC, {})
    own = {s: aggregate(s, {}) for s in OWN_POPULATION}
    result = {s: summarize(s, own.get(s, identities)) for s in REPORTS if s != KEY_VAULT}
    result[KEY_VAULT] = vault_report({})
    return {s: result[s] for s in REPORTS}


@router.get("/{slug}")
def report(slug: str, request: Request):
    if slug == KEY_VAULT:
        return vault_report(request.query_params)
    return summarize(slug, aggregate(slug, request.query_params))


@router.get("/{slug}/rows")
def rows(slug: str, request: Request, search: str = Query("", max_length=200),
         page: int = Query(1, ge=1), size: int = Query(25, ge=1, le=100)):
    if slug == KEY_VAULT:
        found = vault_model().select(vault_filters(request.query_params), search)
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
