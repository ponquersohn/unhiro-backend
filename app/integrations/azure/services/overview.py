"""Aggregates behind Inventory -> Microsoft Azure -> Overview.

The payload is grouped by the question it answers (estate, risk, access, key
vaults, resources, collection) instead of one flat bag of counters. Labels
and names are left raw (ARM types, region codes); the frontend owns the
human-readable dictionary.
"""

from collections import Counter, defaultdict

from app.services.overview import register, run_parallel

PRINCIPAL_KINDS = {
    "EntraIDUser": "user",
    "EntraIDGroup": "group",
    "EntraIDServicePrincipal": "service_principal",
}

QUERIES = {
    "counts": """
        RETURN COUNT { (n:AzureManagementGroup {source_platform_id:$p}) } AS management_groups,
               COUNT { (n:AzureSubscription {source_platform_id:$p}) } AS subscriptions,
               COUNT { (n:AzureResourceGroup {source_platform_id:$p}) } AS resource_groups,
               COUNT { (n:AzureDenyAssignment {source_platform_id:$p}) } AS deny_assignments,
               COUNT { (n:AzureAccessPolicy {source_platform_id:$p}) } AS access_policy_entries""",
    # Three narrow scans in parallel beat one wide group-by over 425k nodes.
    "resource_types": """
        MATCH (n:AzureResource {source_platform_id:$p}) WHERE NOT n.incomplete
        RETURN toLower(n.type) AS value, count(*) AS total""",
    "resource_locations": """
        MATCH (n:AzureResource {source_platform_id:$p}) WHERE NOT n.incomplete
        RETURN toLower(n.location) AS value, count(*) AS total""",
    "resource_state": """
        MATCH (n:AzureResource {source_platform_id:$p}) WHERE NOT n.incomplete
        RETURN n.risk_level AS risk_level, n.coverage AS coverage, count(*) AS total""",
    "assignments": """
        MATCH (a:AzureRoleAssignment {source_platform_id:$p})
        WITH a,
             head([(i)-[:HAS_AZURE_ASSIGNMENT]->(a) | head([l IN labels(i) WHERE l IN $kinds])]) AS kind,
             CASE
               WHEN a.scope = '/' OR toLower(a.scope) CONTAINS '/managementgroups/' THEN 'management_group'
               WHEN size(split(a.scope, '/')) = 3 THEN 'subscription'
               WHEN size(split(a.scope, '/')) = 5 THEN 'resource_group'
               ELSE 'resource' END AS level
        OPTIONAL MATCH (a)-[:GRANTS_ROLE]->(r:AzureRoleDefinition)
        RETURN kind, level, r.uid AS role, count(*) AS total""",
    "roles": """
        MATCH (r:AzureRoleDefinition {source_platform_id:$p})
        RETURN r.uid AS uid, r.name AS name,
               r.detail CONTAINS '"assignableScopes": ["/"]' AS builtin""",
    "vaults": """
        MATCH (k:AzureKeyVault {source_platform_id:$p})
        RETURN k.vault CONTAINS '"enableRbacAuthorization": true' AS rbac,
               coalesce(k.public_network, false) AS public_network,
               coalesce(k.purge_disabled, false) AS purge_disabled,
               (k.legacy AND EXISTS { MATCH (k)-[:HAS_ACCESS_POLICY]->(x) WHERE 'can_read_secrets' IN x.capabilities })
               OR (NOT k.legacy AND EXISTS {
                 MATCH (k)<-[:CONTAINS*0..10]-()<-[:AT_SCOPE]-(x:AzureRoleAssignment)-[:GRANTS_ROLE]->(r)
                 WHERE 'can_read_secrets' IN r.capabilities AND NOT coalesce(x.eligible, false)
                   AND NOT coalesce(x.conditional, false) }) AS secret_readers,
               count(*) AS total""",
    "findings": """
        MATCH (o:AzureObject {source_platform_id:$p})-[:HAS_FINDING]->(f:RiskFinding)
        RETURN f.rule_id AS rule_id, f.rule_display AS rule, f.risk_level AS risk_level,
               count(DISTINCT o) AS objects""",
    "privileged": """
        MATCH (r:AzureRoleDefinition {source_platform_id:$p})
        WHERE any(c IN r.capabilities WHERE c IN ['can_assign_roles', 'can_manage_resources'])
        MATCH (r)<-[:GRANTS_ROLE]-(a)<-[:HAS_AZURE_ASSIGNMENT]-(g)
        WHERE NOT coalesce(a.eligible, false) AND NOT coalesce(a.conditional, false)
        WITH DISTINCT g
        MATCH (i)-[:MEMBER_OF*0..6]->(g) WHERE i:EntraIDUser OR i:EntraIDServicePrincipal
        WITH DISTINCT i
        RETURN count(CASE WHEN i:EntraIDUser THEN 1 END) AS users,
               count(CASE WHEN i:EntraIDServicePrincipal THEN 1 END) AS service_principals""",
    "collected": """
        MATCH (s:AzureSubscription {source_platform_id:$p})
        RETURN min(s.collected_at) AS oldest, max(s.collected_at) AS newest""",
}


def _merge(rows):
    merged = Counter()
    for row in rows:
        merged[row["value"]] += row["total"]
    return [{"value": v, "total": t} for v, t in merged.most_common()]


def _resources(types, locations, state):
    risk, coverage = Counter(), Counter()
    for row in state:
        risk[row["risk_level"] or "unassessed"] += row["total"]
        coverage[row["coverage"] or "Unknown"] += row["total"]
    return {
        "total": sum(r["total"] for r in types),
        "types": _merge(types),
        "locations": _merge(locations),
        "risk": [{"value": v, "total": t} for v, t in risk.most_common()],
        "coverage": [{"value": v, "total": t} for v, t in coverage.most_common()],
    }


def _access(assignments, roles):
    role_info = {r["uid"]: r for r in roles}
    principals, levels, by_role = Counter(), Counter(), Counter()
    total = 0
    for row in assignments:
        total += row["total"]
        principals[PRINCIPAL_KINDS.get(row["kind"], "unresolved")] += row["total"]
        levels[row["level"]] += row["total"]
        by_role[row["role"]] += row["total"]
    top_roles = [
        {
            "uid": uid,
            "name": role_info.get(uid, {}).get("name") or "Unknown role",
            "builtin": bool(role_info.get(uid, {}).get("builtin")),
            "total": n,
        }
        for uid, n in by_role.most_common(10)
    ]
    builtin = sum(1 for r in roles if r["builtin"])
    return {
        "assignments": total,
        "principals": [{"value": k, "total": principals[k]} for k in ("group", "service_principal", "user", "unresolved")],
        "scopes": [{"value": k, "total": levels[k]} for k in ("management_group", "subscription", "resource_group", "resource")],
        "top_roles": top_roles,
        "roles_in_use": len([uid for uid in by_role if uid]),
        "role_definitions": {"total": len(roles), "builtin": builtin, "custom": len(roles) - builtin},
    }


def _vaults(rows, policy_entries):
    agg = defaultdict(int)
    for row in rows:
        agg["total"] += row["total"]
        for flag in ("rbac", "public_network", "purge_disabled", "secret_readers"):
            if row[flag]:
                agg[flag] += row["total"]
    return {
        "total": agg["total"],
        "rbac": agg["rbac"],
        "access_policies": agg["total"] - agg["rbac"],
        "public_network": agg["public_network"],
        "purge_disabled": agg["purge_disabled"],
        "secret_readers": agg["secret_readers"],
        "access_policy_entries": policy_entries,
    }


def _findings(rows):
    merged = defaultdict(lambda: {"objects": 0})
    for row in rows:
        item = merged[(row["rule_id"], row["rule"], row["risk_level"])]
        item.update(rule_id=row["rule_id"], rule=row["rule"], risk_level=row["risk_level"])
        item["objects"] += row["objects"]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(merged.values(), key=lambda f: (order.get(f["risk_level"], 9), -f["objects"]))


@register("azure")
def build(graph, platform_id: int) -> dict:
    r = run_parallel(graph, QUERIES, {"p": platform_id, "kinds": list(PRINCIPAL_KINDS)})
    counts = r["counts"][0]
    return {
        "estate": {k: counts[k] for k in ("management_groups", "subscriptions", "resource_groups")},
        "resources": _resources(r["resource_types"], r["resource_locations"], r["resource_state"]),
        "access": {
            **_access(r["assignments"], r["roles"]),
            "deny_assignments": counts["deny_assignments"],
            "privileged": dict(r["privileged"][0]) if r["privileged"] else {"users": 0, "service_principals": 0},
        },
        "key_vaults": _vaults(r["vaults"], counts["access_policy_entries"]),
        "findings": _findings(r["findings"]),
        "collected": {k: str(v) if v else None for k, v in dict(r["collected"][0]).items()},
    }
