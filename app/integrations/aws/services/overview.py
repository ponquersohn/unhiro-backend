"""Aggregates behind Inventory → AWS → Overview (one platform or all)."""

from collections import defaultdict

from app.integrations.entraid.services.overview import _findings, _pairs
from app.services.overview import ALL, register, run_parallel

from ..resources import TYPES

P = "WHERE n.source_platform_id IN $ps"
QUERIES = {
    "types": f"MATCH (n:AWSObject) {P} RETURN n.object_type AS value, count(*) AS total",
    "users": f"""MATCH (n:AWSIAMUser) {P} RETURN count(n) AS total, count(CASE WHEN n.is_admin THEN 1 END) AS admins,
        count(CASE WHEN n.password_enabled THEN 1 END) AS console,
        count(CASE WHEN n.password_enabled AND NOT n.mfa_enabled THEN 1 END) AS no_mfa,
        count(CASE WHEN n.read_secret_count > 0 THEN 1 END) AS read_secrets,
        count(CASE WHEN n.can_escalate THEN 1 END) AS can_escalate""",
    "roles": f"""MATCH (n:AWSIAMRole) {P} RETURN count(n) AS total, count(CASE WHEN n.is_admin THEN 1 END) AS admins,
        count(CASE WHEN n.role_kind = 'service_linked' THEN 1 END) AS service_linked,
        count(CASE WHEN n.role_kind = 'sso' THEN 1 END) AS sso,
        count(CASE WHEN size(coalesce(n.outside_accounts, [])) > 0 THEN 1 END) AS outside,
        count(CASE WHEN n.read_secret_count > 0 THEN 1 END) AS read_secrets,
        count(CASE WHEN n.can_escalate THEN 1 END) AS can_escalate""",
    "keys": f"""MATCH (n:AWSAccessKey) {P} RETURN count(n) AS total, count(CASE WHEN n.active THEN 1 END) AS active,
        count(CASE WHEN n.active AND n.created_at < toString(datetime() - duration('P365D')) THEN 1 END) AS old""",
    "accounts": f"""MATCH (n:AWSAccount) {P} AND coalesce(n.collected, false)
        RETURN count(n) AS total, count(CASE WHEN n.limits_known = false THEN 1 END) AS limits_unknown,
        count(CASE WHEN n.present = false THEN 1 END) AS left""",
    "risk": f"""MATCH (n:AWSObject:RiskObject) {P} AND n.risk_level IS NOT NULL
        RETURN n.object_type AS kind, n.risk_level AS level, count(*) AS total""",
    "findings": f"""MATCH (n:AWSObject)-[:HAS_FINDING]->(f:RiskFinding) {P}
        RETURN f.rule_id AS rule_id, f.rule_display AS rule, f.risk_level AS risk_level, count(DISTINCT n) AS objects""",
}


def platform_ids(platform_id) -> list[int]:
    if platform_id != ALL:
        return [int(platform_id)]
    from app.db.postgres import SessionLocal
    from app.models.db import Platform

    with SessionLocal() as db:
        return [row.id for row in db.query(Platform.id).filter_by(platform_type="aws", enabled=True).all()]


@register("aws")
def build(graph, platform_id) -> dict:
    r = run_parallel(graph, QUERIES, {"ps": platform_ids(platform_id)})
    risk = defaultdict(dict)
    for row in r["risk"]:
        risk[row["kind"]][row["level"]] = row["total"]
    totals = {row["value"]: row["total"] for row in r["types"]}
    return {
        **{name: r[name][0] for name in ("accounts", "users", "roles", "keys")},
        "objects": totals, "risk": risk, "findings": _findings(r["findings"]),
        "resources": _pairs([{"value": t.title, "total": totals.get(t.key, 0)} for t in TYPES.values()]),
    }
