"""Aggregates behind Inventory -> Microsoft Entra ID -> Overview (one tenant or all)."""

from collections import Counter, defaultdict

from app.services.overview import ALL, register, run_parallel

# Tenants that publish Microsoft first-party applications.
MICROSOFT_TENANTS = [
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
    "72f988bf-86f1-41af-91ab-2d7cd011db47",
    "33e01921-4d64-4f8c-a055-5bdaffd5e33d",
    "cdc5aeea-15c5-4db6-b079-fcadd2505dc2",
]

KINDS = {
    "EntraIDUser": "users",
    "EntraIDGroup": "groups",
    "EntraIDAppRegistration": "apps",
    "EntraIDServicePrincipal": "service_principals",
}

QUERIES = {
    "users": """
        MATCH (u:EntraIDUser) WHERE u.source_platform_id IN $ps
        RETURN coalesce(u.user_type, 'Unknown') AS value, count(*) AS total""",
    "groups": """
        MATCH (g:EntraIDGroup) WHERE g.source_platform_id IN $ps
        RETURN CASE
                 WHEN g.security_enabled AND g.mail_enabled THEN 'mail_security'
                 WHEN g.security_enabled THEN 'security'
                 WHEN g.mail_enabled THEN 'microsoft365'
                 ELSE 'other' END AS value, count(*) AS total""",
    "apps": """
        MATCH (a:EntraIDAppRegistration) WHERE a.source_platform_id IN $ps
        RETURN coalesce(a.sign_in_audience, 'Unknown') AS audience,
               toInteger(coalesce(a.owner_count, 0)) = 0 AS ownerless,
               EXISTS { (a)-[:HAS_CREDENTIAL]->() } AS has_credentials,
               count(*) AS total""",
    "service_principals": """
        MATCH (s:EntraIDServicePrincipal) WHERE s.source_platform_id IN $ps
        RETURN coalesce(s.service_principal_type, 'Unknown') AS type,
               CASE
                 WHEN s.service_principal_type <> 'Application' THEN 'n/a'
                 WHEN s.app_owner_organization_id IN $microsoft THEN 'microsoft'
                 WHEN s.app_owner_organization_id = s.source_tenant_id THEN 'tenant'
                 ELSE 'third_party' END AS publisher,
               coalesce(s.account_enabled, true) AS enabled,
               count(*) AS total""",
    "credentials": """
        MATCH (c:Credential) WHERE c.source_platform_id IN $ps
          AND (c:EntraIDClientSecret OR c:EntraIDCertificate)
        RETURN CASE WHEN c:EntraIDClientSecret THEN 'secret' ELSE 'certificate' END AS kind,
               CASE
                 WHEN c.expires_at IS NULL THEN 'unknown'
                 WHEN c.expires_at < datetime() THEN 'expired'
                 WHEN c.expires_at < datetime() + duration('P30D') THEN 'expiring'
                 ELSE 'valid' END AS state,
               c.start_datetime IS NOT NULL AND c.expires_at IS NOT NULL
                 AND c.expires_at > c.start_datetime + duration('P2Y') AS long_lived,
               count(*) AS total""",
    "app_roles": """
        MATCH (s:EntraIDServicePrincipal)-[g:GRANTED_APP_ROLE]->() WHERE s.source_platform_id IN $ps
        RETURN coalesce(g.effective_risk_level, 'unknown') AS value, count(*) AS total""",
    "scopes": """
        MATCH (s:EntraIDServicePrincipal)-[g:GRANTED_SCOPE]->() WHERE s.source_platform_id IN $ps
        RETURN coalesce(g.effective_risk_level, 'unknown') AS value, count(*) AS total""",
    "consents": """
        MATCH (d:EntraIDDelegatedGrant) WHERE d.source_platform_id IN $ps
        RETURN d.consent_type AS value, count(*) AS total""",
    "directory_roles": """
        MATCH (d:EntraIDDirectoryRoleAssignment) WHERE d.source_platform_id IN $ps
        RETURN coalesce(d.role_name, 'Unknown role') AS value, count(*) AS total""",
    "risk": """
        MATCH (n:RiskObject) WHERE n.source_platform_id IN $ps
          AND n.risk_level IS NOT NULL
        RETURN [l IN labels(n) WHERE l IN $kinds][0] AS kind, n.risk_level AS level, count(*) AS total""",
    "findings": """
        MATCH (o)-[:HAS_FINDING]->(f:RiskFinding)
        WHERE o.source_platform_id IN $ps AND NOT o:AzureObject
        RETURN f.rule_id AS rule_id, f.rule_display AS rule, f.risk_level AS risk_level,
               count(DISTINCT o) AS objects""",
    "tenants": """
        MATCH (t:EntraIDTenant) WHERE t.source_platform_id IN $ps
        RETURN t.source_platform_id AS platform_id, t.display_name AS name, t.tenant_id AS tenant_id,
               toString(t.last_seen_at) AS collected
        ORDER BY name""",
}


def _pairs(rows):
    return [{"value": r["value"], "total": r["total"]} for r in sorted(rows, key=lambda r: -r["total"])]


def _apps(rows):
    audience, total, ownerless, with_credentials = Counter(), 0, 0, 0
    for r in rows:
        total += r["total"]
        audience[r["audience"]] += r["total"]
        ownerless += r["total"] if r["ownerless"] else 0
        with_credentials += r["total"] if r["has_credentials"] else 0
    return {
        "total": total,
        "audience": [{"value": v, "total": t} for v, t in audience.most_common()],
        "ownerless": ownerless,
        "with_credentials": with_credentials,
    }


def _service_principals(rows):
    types, publishers, total, disabled = Counter(), Counter(), 0, 0
    for r in rows:
        total += r["total"]
        types[r["type"]] += r["total"]
        if r["publisher"] != "n/a":
            publishers[r["publisher"]] += r["total"]
        disabled += 0 if r["enabled"] else r["total"]
    return {
        "total": total,
        "types": [{"value": v, "total": t} for v, t in types.most_common()],
        "publishers": [{"value": k, "total": publishers[k]} for k in ("tenant", "third_party", "microsoft")],
        "disabled": disabled,
    }


def _credentials(rows):
    kinds, states = Counter(), Counter()
    long_lived = 0
    for r in rows:
        kinds[r["kind"]] += r["total"]
        states[r["state"]] += r["total"]
        long_lived += r["total"] if r["long_lived"] and r["state"] != "expired" else 0
    return {
        "total": sum(kinds.values()),
        "secrets": kinds["secret"],
        "certificates": kinds["certificate"],
        "states": [{"value": k, "total": states[k]} for k in ("valid", "expiring", "expired", "unknown") if states[k]],
        "long_lived_active": long_lived,
    }


def _risk(rows):
    out = defaultdict(dict)
    for r in rows:
        if r["kind"]:
            out[KINDS[r["kind"]]][r["level"]] = r["total"]
    return out


def _findings(rows):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(
        ({k: r[k] for k in ("rule_id", "rule", "risk_level", "objects")} for r in rows),
        key=lambda f: (order.get(f["risk_level"], 9), -f["objects"]),
    )


def platform_ids(platform_id) -> list[int]:
    """One tenant, or every enabled Entra ID source for ALL."""
    if platform_id != ALL:
        return [int(platform_id)]
    from app.db.postgres import SessionLocal
    from app.models.db import Platform

    with SessionLocal() as db:
        rows = db.query(Platform.id).filter(Platform.platform_type == "entraid", Platform.enabled.is_(True)).all()
    return [row.id for row in rows]


@register("entraid")
def build(graph, platform_id) -> dict:
    """platform_id is one Entra ID platform, or ALL for every collected tenant."""
    ids = platform_ids(platform_id)
    r = run_parallel(graph, QUERIES, {"ps": ids, "microsoft": MICROSOFT_TENANTS, "kinds": list(KINDS)})
    users = _pairs(r["users"])
    groups = _pairs(r["groups"])
    return {
        "tenants": [dict(t) for t in r["tenants"]],
        "users": {"total": sum(u["total"] for u in users), "types": users},
        "groups": {"total": sum(g["total"] for g in groups), "types": groups},
        "apps": _apps(r["apps"]),
        "service_principals": _service_principals(r["service_principals"]),
        "credentials": _credentials(r["credentials"]),
        "permissions": {
            "app_roles": _pairs(r["app_roles"]),
            "scopes": _pairs(r["scopes"]),
            "consents": _pairs(r["consents"]),
        },
        "directory_roles": _pairs(r["directory_roles"]),
        "risk": _risk(r["risk"]),
        "findings": _findings(r["findings"]),
    }
