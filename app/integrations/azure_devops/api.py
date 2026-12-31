from fastapi import APIRouter, Depends, Query

from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.integrations.entraid.services.entity_details import project, reference, serial
from app.integrations.entraid.services.overview import _findings

router = APIRouter()


def coverage(neo, platform_id):
    return serial(
        neo.execute_query(
            """
        MATCH (p:ADOProject) WHERE $platform IS NULL OR p.source_platform_id=$platform
        RETURN p.display_name AS project,p.coverage AS coverage,p.warnings AS warnings,
               p.collected_at AS collected_at ORDER BY project""",
            {"platform": platform_id},
        )
    )


@router.get("/azure-devops/overview")
def overview(platform_id: int | None = None, neo=Depends(get_neo4j)):  # noqa: B008
    params = {"platform": platform_id}
    scope = "WHERE $platform IS NULL OR n.source_platform_id=$platform"
    counts, risk = {}, {}
    for row in neo.execute_query(
        f"""MATCH (n:ADOObject) {scope}
        RETURN n.object_type AS kind,n.risk_level AS level,count(*) AS total""",
        params,
    ):
        kind = row["kind"]
        counts[kind] = counts.get(kind, 0) + row["total"]
        if row["level"]:
            risk.setdefault(kind, {})[row["level"]] = row["total"]
    findings = neo.execute_query(
        f"""MATCH (n:ADOObject)-[:HAS_FINDING]->(f:RiskFinding) {scope}
        RETURN f.rule_id AS rule_id,f.rule_display AS rule,f.risk_level AS risk_level,
               count(DISTINCT n) AS objects""",
        params,
    )
    return {
        "counts": counts,
        "coverage": coverage(neo, platform_id),
        "risk": risk,
        "findings": _findings(findings),
    }


TEXT = (
    "display_name",
    "native_id",
    "project",
    "risk_level",
    "coverage",
    "visibility",
    "subject_kind",
    "origin",
    "default_branch",
    "queue_status",
    "job_scope",
    "type",
    "scheme",
    "authentication_type",
    "gate",
    "pool_name",
    "collected_at",
)
BOOLEAN = (
    "disabled",
    "protected",
    "enabled",
    "blocking",
    "ready",
    "hosted",
    "open_access",
)
NUMBER = ("authorized_count", "secret_count", "variable_count")
FIELDS = {
    **{key: (f"n.{key}", "text") for key in TEXT},
    **{key: (f"n.{key}", "boolean") for key in BOOLEAN},
    **{key: (f"n.{key}", "number") for key in NUMBER},
    "unhiro_tags": ("n.unhiro_tags", "tags"),
}


@router.get("/azure-devops/inventory")
def inventory(
    platform_id: int | None = None,
    kind: str = "",
    search: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    neo=Depends(get_neo4j),  # noqa: B008
    grid: InventoryGridParams = Depends(),  # noqa: B008
):
    params = {
        "platform": platform_id,
        "kind": kind,
        "search": search.casefold(),
        "offset": offset,
        "limit": limit,
    }
    clauses = ["($platform IS NULL OR n.source_platform_id=$platform)"]
    if search:
        clauses.append("""any(value IN [n.display_name,n.project,n.native_id]
            WHERE toLower(value) CONTAINS $search)""")
    order = grid.apply(
        FIELDS, clauses, params, "ORDER BY toLower(n.display_name), n.uid"
    )
    base = "MATCH (n:ADOObject) WHERE " + " AND ".join(clauses)
    counts = {
        r["kind"]: r["total"]
        for r in neo.execute_query(
            base + " RETURN n.object_type AS kind,count(*) AS total", params
        )
    }
    items = neo.execute_query(
        base
        + f""" AND ($kind='' OR n.object_type=$kind)
        RETURN {project("n")} AS node {order} SKIP $offset LIMIT $limit""",
        params,
    )
    return {
        "items": [reference(r["node"]) for r in items],
        "counts": counts,
        "coverage": coverage(neo, platform_id),
        "total": counts.get(kind, 0) if kind else sum(counts.values()),
    }


@router.get("/azure-devops/access")
def access(
    platform_id: int | None = None,
    search: str = "",
    gate: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    neo=Depends(get_neo4j),  # noqa: B008
):
    rows = neo.execute_query(
        f"""
        MATCH (r:ADOObject) WHERE r.object_type IN ['connection','pool','variables','environment']
          AND r.coverage <> 'Stale' AND ($platform IS NULL OR r.source_platform_id=$platform)
          AND ($gate='' OR r.gate=$gate)
        OPTIONAL MATCH (p:ADOPipeline)-[:ADO_AUTHORIZED]->(r)
        OPTIONAL MATCH (r)-[:ADO_RUNS_AS]->(sp)
        OPTIONAL MATCH (r)-[g:ADO_AZURE_ACCESS]->(t)
        WITH * WHERE $search='' OR any(x IN [r.project,r.display_name,p.display_name,sp.display_name,t.name,g.role]
          WHERE toLower(x) CONTAINS $search)
        RETURN {project("p")} AS pipeline,{project("r")} AS resource,{project("sp")} AS workload,
               {project("t")} AS target,properties(g) AS grant
        ORDER BY r.project,r.uid,p.uid,t.uid,elementId(g) SKIP $offset LIMIT $limit""",
        {
            "platform": platform_id,
            "search": search.casefold(),
            "gate": gate,
            "offset": offset,
            "limit": limit + 1,
        },
    )
    items = []
    for row in rows[:limit]:
        entry = {
            k: reference(row[k]) for k in ("pipeline", "resource", "workload", "target")
        }
        grant = row["grant"] or {}
        resource = entry["resource"]["properties"]
        status = grant.get("confidence", "Confirmed")
        if (
            resource.get("access_partial")
            or resource.get("gate") == "Unknown"
            or resource.get("ready") is False
            or not entry["pipeline"]
        ):
            status = "Unknown"
        elif status == "Confirmed" and (grant or resource.get("gate") != "None"):
            status = "Potential"
        items.append(dict(entry, grant=grant, confidence=status))
    return {
        "items": items,
        "more": len(rows) > limit,
        "coverage": coverage(neo, platform_id),
    }
