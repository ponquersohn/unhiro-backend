"""What each Azure role allows, stored once on the role.

Access is then read from the graph itself, never copied per person or resource:

    (identity)-[:MEMBER_OF*0..]->(principal)-[:HAS_AZURE_ASSIGNMENT]->(assignment)
    (assignment)-[:GRANTS_ROLE]->(role)      what: role.capabilities
    (assignment)-[:AT_SCOPE]->(scope)-[:CONTAINS*0..]->(resource)      where

An assignment that is eligible (PIM) or has a condition gives potential access; any
other gives confirmed access. Deny assignments and legacy vault access policies carry
the same `capabilities`. ARM expresses permissions as wildcard patterns with
exclusions, which Cypher cannot evaluate, so they are resolved here.
"""

import json

from .access_resolver import DATA, LEGACY, OPERATIONS, matches

# Only a provider wildcard covers a type that does not exist.
ANY = "unhiro.probe/anything"
VAULT = "Microsoft.KeyVault/vaults/"


def operations(capability):
    return [
        VAULT + op + ("" if op.endswith(("/write", "/delete")) else "/action")
        for op in DATA[capability]
    ]


def role_capabilities(permissions, types):
    """Capabilities of a set of permission blocks, plus the resource types whose
    write access differs from the general answer."""
    caps = {cap for cap, op in OPERATIONS.items() if matches(permissions, op, False)}
    caps |= {
        cap
        for cap in DATA
        if any(matches(permissions, op, True) for op in operations(cap))
    }
    for cap, verb in (
        ("can_read_resources", "/read"),
        ("can_manage_resources", "/write"),
        ("can_delete_resources", "/delete"),
    ):
        if matches(permissions, ANY + verb, False):
            caps.add(cap)
    broad = "can_manage_resources" in caps
    differs = [t for t in types if matches(permissions, t + "/write", False) != broad]
    return {
        "capabilities": sorted(caps),
        "write_types": [] if broad else differs,
        "write_except": differs if broad else [],
    }


def policy_capabilities(policy):
    """Capabilities of a vault access policy, in the same vocabulary as roles."""
    permissions = policy.get("permissions") or {}
    caps = set()
    for cap, ops in DATA.items():
        for op in ops:
            kind, verb = op.split("/")
            held = {p.lower() for p in permissions.get(kind) or []}
            if held & {LEGACY.get(verb, verb).lower(), "all"}:
                caps.add(cap)
    return sorted(caps)


def vault_flags(vault):
    rbac = vault.get("enableRbacAuthorization")
    return {
        "rbac": rbac,
        "legacy": rbac is False,
        "public_network": vault.get("publicNetworkAccess", "Enabled") == "Enabled"
        and (vault.get("networkAcls") or {}).get("defaultAction", "Allow") == "Allow",
        "purge_disabled": not vault.get("enablePurgeProtection", False),
    }


def deny_facts(detail, types):
    ids = {
        key: [x["id"].lower() for x in detail.get(key) or []]
        for key in ("principals", "excludePrincipals")
    }
    return {
        **role_capabilities(detail.get("permissions") or [], types),
        "everyone": "00000000-0000-0000-0000-000000000000" in ids["principals"],
        "principals": ids["principals"],
        "excluded": ids["excludePrincipals"],
        "own_scope_only": bool(detail.get("doNotApplyToChildScopes")),
    }


def classify(graph, p):
    """Store capabilities on roles, denies and vault policies, and flags on vaults
    and assignments. Cost grows with the number of objects, not with people × resources."""
    args = {"p": p}
    types = [
        r["type"]
        for r in graph.execute_query(
            """MATCH (n:AzureObject {source_platform_id:$p})
            WHERE (n:AzureResource OR n:AzureResourceGroup OR n:AzureSubscription) AND n.type IS NOT NULL
            RETURN DISTINCT toLower(n.type) AS type ORDER BY type""",
            args,
        )
    ]
    counts = {}
    for label, field, facts in (
        (
            "AzureRoleDefinition",
            "detail",
            lambda d: role_capabilities(d.get("permissions") or [], types),
        ),
        ("AzureDenyAssignment", "detail", lambda d: deny_facts(d, types)),
        (
            "AzureRoleAssignment",
            "detail",
            lambda d: {"conditional": bool(d.get("condition"))},
        ),
        (
            "AzureAccessPolicy",
            "detail",
            lambda d: {
                "capabilities": policy_capabilities(d),
                "conditional": bool(d.get("applicationId")),
            },
        ),
        ("AzureKeyVault", "vault", vault_flags),
    ):
        records = graph.execute_query(
            f"""MATCH (n:{label} {{source_platform_id:$p}}) WHERE n.{field} IS NOT NULL
            RETURN elementId(n) AS id, n.{field} AS body""",
            args,
        )
        rows = [{"id": r["id"], "facts": facts(json.loads(r["body"]))} for r in records]
        for i in range(0, len(rows), 5000):
            graph.execute_write(
                "UNWIND $rows AS row MATCH (n) WHERE elementId(n)=row.id SET n += row.facts",
                {"rows": rows[i : i + 5000]},
            )
        counts[label] = len(rows)
    return counts
