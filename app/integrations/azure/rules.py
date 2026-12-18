"""Azure risk rules for the shared engine, as ordinary editable Cypher.

Rules follow the real edges (see ``services/role_grants``): a principal holds an
assignment, the assignment grants a role at a scope, and the role says what it allows.
Findings are reported where the grant was made; a management-group grant counts for
every subscription below it, and vault rules include access inherited from above.
"""

from app.integrations.azure.rule_texts import TEXTS

RULES = []
OWNER_ROLE = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
DEPTH = 6  # Deepest group nesting followed.
EVIDENCE = 50  # Grants listed per finding; `count` is always the full number.

ASSIGN, WRITE, READ, POLICY = (
    "can_assign_roles",
    "can_manage_resources",
    "can_read_secrets",
    "can_modify_vault_access",
)

CURRENT = "n.coverage IN ['Complete','Partial'] AND NOT n.incomplete"
POTENTIAL = "(coalesce(a.eligible,false) OR coalesce(a.conditional,false) OR NOT coalesce(n.authorization_complete,false))"
CONFIRMED = "NOT " + POTENTIAL

GUEST = "i:EntraIDUser AND i.user_type='Guest'"
WORKLOAD = "i:EntraIDServicePrincipal"
# An expired credential cannot sign in, so it does not make an app easier to take over.
HIGH_APP = """EXISTS { MATCH (app)-[:HAS_FINDING]->(risk:RiskFinding)
 WHERE risk.risk_level IN ['critical','high'] AND risk.rule_name STARTS WITH 'app_'
 AND risk.rule_name <> 'app_credential_expired'
 AND (risk.rule_name CONTAINS 'credential' OR risk.rule_name CONTAINS 'secret') }"""


def allows(capability, role="r"):
    """Cypher: `role` (or a deny) covers `capability` on target `n`."""
    if capability == "can_manage_resources":
        return (
            f"(toLower(n.type) IN coalesce({role}.write_types,[]) OR ('can_manage_resources' IN {role}.capabilities"
            f" AND NOT toLower(n.type) IN coalesce({role}.write_except,[])))"
        )
    return f"'{capability}' IN {role}.capabilities"


def not_denied(capability):
    return f"""NOT EXISTS {{ MATCH (n)<-[:CONTAINS*0..10]-(s)<-[:DENIES_AT]-(d:AzureDenyAssignment)
   WHERE {allows(capability, "d")} AND (s=n OR NOT d.own_scope_only)
   AND (d.everyone OR g.object_id IN d.principals) AND NOT g.object_id IN d.excluded }}"""


def at_scope(*capabilities, where="true", grant="true", status=CONFIRMED, principal=True):
    """Grants where they were made → g, a, role, n. `where` tests the target n and
    `grant` the assignment a."""
    conditions = [CURRENT, f"({where})", f"({status})"]
    conditions += [allows(c) for c in capabilities]
    if principal:
        conditions += [not_denied(c) for c in capabilities]
    holder = (
        "MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(a)"
        if principal
        else "WITH a,r,null AS g WHERE NOT ()-[:HAS_AZURE_ASSIGNMENT]->(a)"
    )
    # Start from the few roles that matter, not from every assignment.
    useful = [
        f"('{c}' IN r.capabilities OR size(r.write_types) > 0)"
        if c == WRITE
        else allows(c)
        for c in capabilities
    ] or ["size(r.capabilities)+size(r.write_types) > 0"]
    return f"""MATCH (r:AzureRoleDefinition) WHERE {" AND ".join(useful)}
MATCH (a:AzureRoleAssignment)-[:GRANTS_ROLE]->(r) WHERE {grant}
{holder}
MATCH (a)-[:AT_SCOPE]->(s)
CALL {{
 WITH s WITH s WHERE NOT s:AzureManagementGroup RETURN s AS n
 UNION WITH s MATCH tree=(s)-[:CONTAINS*0..9]->(m:AzureManagementGroup)
  WHERE all(x IN nodes(tree) WHERE x:AzureManagementGroup) MATCH (m)-[:CONTAINS]->(n:AzureSubscription) RETURN n
}}
WITH g,a,r,n WHERE {" AND ".join(conditions)}
WITH g,a,r.name AS role,n
"""


def on_vault(capability, status=CONFIRMED, vault="true", policies=True, principal=True):
    """Grants on vaults, inherited ones included → g, a, role, n."""
    branches = [
        f"""WITH n WITH n WHERE {"n.legacy IS NOT NULL AND NOT n.legacy" if policies else "true"}
 MATCH (n)<-[:CONTAINS*0..10]-()<-[:AT_SCOPE]-(a:AzureRoleAssignment)-[:GRANTS_ROLE]->(r)
 WHERE {allows(capability)} MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(a)
 WITH n,g,a,r WHERE {not_denied(capability)} RETURN g,a,r.name AS role"""
    ]
    if policies:
        branches.append(
            f"""WITH n WITH n WHERE n.legacy
 MATCH (n)-[:HAS_ACCESS_POLICY]->(a) WHERE {allows(capability, "a")}
 MATCH (a)-[:GRANTS_TO]->(g) RETURN g,a,'Legacy access policy' AS role"""
        )
    return f"""MATCH (n:AzureKeyVault) WHERE {CURRENT} AND {vault}
CALL {{
 {" UNION ".join(branches)}
}}
WITH g,a,role,n WHERE {status}
"""


def held_by(condition):
    """Every identity matching `condition` that holds g itself or through groups → i."""
    return f"""WITH g,collect({{n:n,a:a,role:role}}) AS grants
CALL {{ WITH g MATCH (i)-[:MEMBER_OF*0..{DEPTH}]->(g) WHERE {condition} RETURN DISTINCT i }}
UNWIND grants AS grant WITH i,g,grant.n AS n,grant.a AS a,grant.role AS role
"""


# `deepest` is the shortest chain to each holder, so a direct member is never "deep".
DEEP = f"""WITH g,collect({{n:n,a:a,role:role}}) AS grants
CALL {{ WITH g MATCH path=(i)-[:MEMBER_OF*1..{DEPTH}]->(g) WITH i,min(length(path)) AS depth
 WHERE depth >= $levels RETURN i }}
UNWIND grants AS grant WITH i,g,grant.n AS n,grant.a AS a,grant.role AS role
"""
LARGE = f"""WITH g,collect({{n:n,a:a,role:role}}) AS grants WHERE g:EntraIDGroup
CALL {{ WITH g MATCH (m)-[:MEMBER_OF*1..{DEPTH}]->(g) RETURN count(DISTINCT m) AS members }}
WITH g,grants WHERE members >= $members
UNWIND grants AS grant WITH g AS i,g,grant.n AS n,grant.a AS a,grant.role AS role
"""
DIRECT = "WITH g AS i,g,a,role,n\n"
APPLICATION = """MATCH (i:EntraIDServicePrincipal)<-[:HAS_IDENTITY]-(:Persona)-[:HAS_REGISTRATION]->(app:EntraIDAppRegistration)
WHERE i.source_platform_id=app.source_platform_id AND """


def also(capability):
    """i can also do `capability` on n, through any grant at n or above."""
    return f"""EXISTS {{ MATCH (n)<-[:CONTAINS*0..10]-()<-[:AT_SCOPE]-(x:AzureRoleAssignment)-[:GRANTS_ROLE]->(y)
  WHERE {allows(capability, "y")} AND NOT coalesce(x.eligible,false) AND NOT coalesce(x.conditional,false)
  AND EXISTS {{ MATCH (i)-[:MEMBER_OF*0..{DEPTH}]->()-[:HAS_AZURE_ASSIGNMENT]->(x) }} }}"""


def rule(name, level, query, entity="resource", display=None, *, enabled=True):
    target, key = {
        "resource": ("n", "uid"),
        "identity": ("i", "object_id"),
        "app_registration": ("app", "application_object_id"),
    }[entity]
    keep = "app,i,g,a,role,n" if "(app:" in query else "i,g,a,role,n"
    query += f"""WITH DISTINCT {keep}
RETURN {target}.{key} AS entity_id,{target}.source_platform_id AS source_platform_id,
collect(DISTINCT n.source_platform_id) AS origins,
{{count:count(DISTINCT n),resources:collect(DISTINCT {{arm_id:n.arm_id,name:n.name,subscription:n.subscription,
 role:role,assignment:a.arm_id,holder:coalesce(i.display_name,i.object_id,a.principal),
 through:CASE WHEN g<>i THEN g.display_name END,eligible:a.eligible,
 coverage:n.coverage,collected_at:n.collected_at}})[..{EVIDENCE}]}} AS evidence"""
    RULES.append(
        {
            "name": "azure_" + name,
            "display_name": display or name.replace("_", " ").capitalize(),
            "description": TEXTS[name][0],
            "remediation": TEXTS[name][1],
            "platform_type": "azure",
            "entity_type": entity,
            "condition_query": query,
            "condition_params": {"members": 100, "levels": 3},
            "risk_level": level,
            "score": {"critical": 95, "high": 75, "medium": 50}[level],
            "tags_applied": ["privilege"],
            "enabled": enabled,
            "requires_rule_ids": [],
        }
    )


SUBSCRIPTION = "n:AzureSubscription"
owner = at_scope(
    ASSIGN, where=SUBSCRIPTION, grant=f"a.role ENDS WITH '/{OWNER_ROLE}'"
)
read = on_vault(READ)
# Under RBAC, access policies are ignored, so changing them grants nothing.
policy_write = on_vault(POLICY, vault="n.legacy", policies=False)

rule("guest_subscription_owner", "critical", owner + held_by(GUEST), "identity")
rule("guest_secret_read", "critical", read + held_by(GUEST), "identity")
rule(
    "workload_list_secrets",
    "medium",
    on_vault("can_list_secrets", vault="n.vault_current")
    + held_by(WORKLOAD),
    "identity",
    "Non-human identity can list Key Vault secrets",
)
rule(
    "workload_read_secrets",
    "high",
    on_vault(READ, vault="n.vault_current") + held_by(WORKLOAD),
    "identity",
    "Non-human identity can read Key Vault secret values",
    enabled=False,
)
rule(
    "workload_modify_secrets",
    "high",
    on_vault("can_modify_secrets", vault="n.vault_current") + held_by(WORKLOAD),
    "identity",
    "Non-human identity can set Key Vault secrets",
    enabled=False,
)
# Role assignment writes change RBAC access. Policy writes only grant data access
# on legacy vaults, and a single finding should cover both paths.
vault_access = f"""CALL {{
{on_vault(ASSIGN, vault="n.vault_current AND n.legacy=false", policies=False)}
RETURN g,a,role,n
UNION
{on_vault(POLICY, vault="n.vault_current AND n.legacy", policies=False)}
RETURN g,a,role,n
}}
"""
rule(
    "workload_modify_vault_access",
    "critical",
    vault_access + held_by(WORKLOAD),
    "identity",
    "Non-human identity can change Key Vault access",
    enabled=False,
)
rule(
    "service_principal_subscription_owner",
    "critical",
    owner + held_by(WORKLOAD),
    "identity",
)
rule(
    "subscription_role_assignment",
    "critical",
    at_scope(ASSIGN, where=SUBSCRIPTION) + held_by("true"),
    "identity",
)
rule(
    "potential_subscription_role_assignment",
    "high",
    at_scope(ASSIGN, where=SUBSCRIPTION, grant="a.eligible", status="true")
    + held_by("true"),
    "identity",
    "Can activate subscription role assignment (PIM)",
)
rule("legacy_policy_write", "high", policy_write + DIRECT, "identity")
rule(
    "group_subscription_owner",
    "high",
    owner + DIRECT + "WHERE i:EntraIDGroup\n",
    "identity",
)
rule(
    "managed_identity_subscription_write",
    "high",
    at_scope(WRITE, where=SUBSCRIPTION)
    + held_by(
        WORKLOAD + " AND EXISTS { MATCH (:AzureResource)-[:USES_MANAGED_IDENTITY]->(i) }"
    ),
    "identity",
)
rule(
    "guest_potential_secret_read",
    "high",
    on_vault(READ, status=POTENTIAL) + held_by(GUEST),
    "identity",
)
rule("deep_privileged_identity", "medium", at_scope(WRITE) + DEEP, "identity")
rule(
    "risky_credentials_secret_read",
    "critical",
    read + held_by(WORKLOAD) + APPLICATION + HIGH_APP + "\n",
    "app_registration",
)
rule(
    "external_owner_privileged_application",
    "critical",
    at_scope(ASSIGN)
    + held_by(WORKLOAD)
    + APPLICATION
    + "EXISTS { MATCH (app)-[:HAS_FINDING]->(:RiskFinding {rule_name:'app_owned_by_guest'}) }\n",
    "app_registration",
)
rule(
    "external_ownership",
    "critical",
    at_scope(where=f"{allows(ASSIGN)} OR {allows(WRITE)}")
    + held_by(GUEST)
    + f"WHERE {also(ASSIGN)} AND {also(WRITE)}\n",
)
rule(
    "risky_service_principal_admin",
    "critical",
    at_scope(ASSIGN)
    + held_by(
        WORKLOAD
        + """ AND EXISTS { MATCH (i)-[:HAS_FINDING]->(f:RiskFinding)
 WHERE f.rule_name STARTS WITH 'sp_' AND f.risk_level IN ['high','critical'] }"""
    ),
)
rule("guest_role_assignment", "critical", at_scope(ASSIGN) + held_by(GUEST))
rule("external_write", "high", at_scope(WRITE) + held_by(GUEST))
rule("large_group_write", "high", at_scope(WRITE) + LARGE)
rule(
    "unresolved_privilege",
    "medium",
    f"""CALL {{
{at_scope(where=" OR ".join(map(allows, (ASSIGN, WRITE, READ))), status="true", principal=False)}RETURN a,role,n
UNION
MATCH (n:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(a) WHERE {CURRENT} AND n.legacy AND {allows(READ, "a")} AND NOT (a)-[:GRANTS_TO]->()
RETURN a,'Legacy access policy' AS role,n
}}
WITH null AS i,null AS g,a,role,n
""",
)
rule("deep_resource_privilege", "medium", at_scope(WRITE) + DEEP)
rule("external_secret_read", "critical", read + held_by(GUEST))
rule(
    "risky_application_secret_read",
    "critical",
    read + held_by(WORKLOAD) + APPLICATION + HIGH_APP + "\n",
)
rule("external_vault_policy_write", "critical", policy_write + held_by(GUEST))
rule("broad_secret_read", "high", read + LARGE)
for name, level, flag in [
    ("public_vault", "high", "public_network"),
    ("purge_protection_disabled", "high", "purge_disabled"),
    ("legacy_vault", "medium", "legacy"),
]:
    RULES.append(
        {
            **RULES[0],
            "name": "azure_" + name,
            "display_name": name.replace("_", " ").capitalize(),
            "description": TEXTS[name][0],
            "remediation": TEXTS[name][1],
            "entity_type": "resource",
            "risk_level": level,
            "score": {"high": 75, "medium": 50}[level],
            "condition_query": f"""MATCH (n:AzureObject:AzureKeyVault) WHERE {CURRENT} AND n.vault_current AND n.{flag}
RETURN n.uid AS entity_id,n.source_platform_id AS source_platform_id,[n.source_platform_id] AS origins,
{{count:1,resources:[{{arm_id:n.arm_id,subscription:n.subscription,coverage:n.coverage,collected_at:n.collected_at}}]}} AS evidence""",
        }
    )
