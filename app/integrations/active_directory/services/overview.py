"""Aggregates behind Inventory -> Windows Active Directory -> Overview (one domain or all)."""

from collections import defaultdict

from app.integrations.active_directory.rules import ADMIN_SIDS
from app.integrations.entraid.services.overview import _findings, _pairs
from app.services.overview import ALL, register, run_parallel

STALE = "coalesce(n.last_logon, n.created_datetime) < datetime() - duration('P90D')"


def _flags(label, **conditions):
    columns = ", ".join(f"count(CASE WHEN {test} THEN 1 END) AS {name}" for name, test in conditions.items())
    return f"MATCH (n:{label}) WHERE n.source_platform_id IN $ps RETURN count(n) AS total, {columns}"


QUERIES = {
    "users": _flags(
        "ADUser", enabled="n.account_enabled", spn="n.account_enabled AND n.has_spn",
        no_preauth="n.account_enabled AND n.preauth_not_required",
        never_expires="n.account_enabled AND n.password_never_expires",
        no_password="n.account_enabled AND n.password_not_required",
        stale=f"n.account_enabled AND {STALE}", employee_id="n.employee_id IS NOT NULL",
    ),
    "computers": _flags(
        "ADComputer", enabled="n.account_enabled", controllers="n.is_domain_controller",
        laps="n.account_enabled AND n.has_laps", stale=f"n.account_enabled AND {STALE}",
        unconstrained="n.account_enabled AND n.unconstrained_delegation AND NOT n.is_domain_controller",
    ),
    "groups": """
        MATCH (n:ADGroup) WHERE n.source_platform_id IN $ps
        RETURN coalesce(n.group_scope, 'other') AS value, count(*) AS total""",
    "systems": """
        MATCH (n:ADComputer) WHERE n.source_platform_id IN $ps AND n.account_enabled
        RETURN coalesce(n.operating_system, 'Not reported') AS value, count(*) AS total""",
    "admins": """
        MATCH (g:ADGroup) WHERE g.source_platform_id IN $ps AND g.sid =~ $admins
        CALL { WITH g MATCH (m)-[:MEMBER_OF*1..8]->(g) WHERE NOT m:ADGroup RETURN DISTINCT m }
        RETURN g.display_name AS value, count(DISTINCT m) AS total""",
    "people": """
        MATCH (n:ADUser) WHERE n.source_platform_id IN $ps
        RETURN CASE WHEN EXISTS { (n)<-[:HAS_IDENTITY]-(:Persona)-[:HAS_IDENTITY]->(:EntraIDUser) } THEN 'entra'
                    WHEN EXISTS { (n)<-[:HAS_IDENTITY]-(:Persona) } THEN 'directory' ELSE 'none' END AS value,
               count(*) AS total""",
    "other": """
        MATCH (n:ADObject) WHERE n.source_platform_id IN $ps
        RETURN n.object_type AS value, count(*) AS total""",
    "risk": """
        MATCH (n:ADObject:RiskObject) WHERE n.source_platform_id IN $ps AND n.risk_level IS NOT NULL
        RETURN n.object_type AS kind, n.risk_level AS level, count(*) AS total""",
    "findings": """
        MATCH (n:ADObject)-[:HAS_FINDING]->(f:RiskFinding) WHERE n.source_platform_id IN $ps
        RETURN f.rule_id AS rule_id, f.rule_display AS rule, f.risk_level AS risk_level, count(DISTINCT n) AS objects""",
    "domains": """
        MATCH (n:ADDomain) WHERE n.source_platform_id IN $ps
        RETURN n.source_platform_id AS platform_id, n.display_name AS name, toString(n.last_seen_at) AS collected
        ORDER BY name""",
}


def platform_ids(platform_id) -> list[int]:
    if platform_id != ALL:
        return [int(platform_id)]
    from app.db.postgres import SessionLocal
    from app.models.db import Platform

    with SessionLocal() as db:
        rows = db.query(Platform.id).filter_by(platform_type="active_directory", enabled=True).all()
    return [row.id for row in rows]


@register("active_directory")
def build(graph, platform_id) -> dict:
    r = run_parallel(graph, QUERIES, {"ps": platform_ids(platform_id), "admins": ADMIN_SIDS})
    risk = defaultdict(dict)
    for row in r["risk"]:
        risk[row["kind"]][row["level"]] = row["total"]
    groups = _pairs(r["groups"])
    return {
        "domains": r["domains"], "users": r["users"][0], "computers": r["computers"][0],
        "groups": {"total": sum(g["total"] for g in groups), "scopes": groups},
        "systems": _pairs(r["systems"]), "admins": _pairs(r["admins"]),
        "people": {row["value"]: row["total"] for row in r["people"]},
        "objects": {row["value"]: row["total"] for row in r["other"]},
        "risk": risk, "findings": _findings(r["findings"]),
    }
