from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol

CORE = [
    (
        "dashboard.view",
        "View Dashboard",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "inventory.view",
        "View Inventory",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "identities.view",
        "View Identities",
        "Inventory, investigation and reporting",
        True,
    ),
    ("graph.explore", "Explore Graph", "Inventory, investigation and reporting", True),
    ("reports.view", "View Reports", "Inventory, investigation and reporting", True),
    ("risk.view", "View Risk Findings", "Inventory, investigation and reporting", True),
    (
        "risk.rules.view",
        "View Risk Rules and Insights",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "permission_risk.view",
        "View Permission Risk Statements",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "blast_radius.view",
        "View Data Blast Radius",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "live_details.view",
        "View Live Account Details",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "live_details.refresh",
        "Refresh Live Account Details",
        "Inventory, investigation and reporting",
        True,
    ),
    (
        "inventory.refresh",
        "Refresh Inventory Overviews",
        "Inventory, investigation and reporting",
        True,
    ),
    ("tags.view", "View Tags and Tag Rules", "Inventory, investigation and reporting", True),
    ("tags.manage", "Tag Objects by Hand", "Inventory, investigation and reporting", False),
    (
        "workbench.execute",
        "Execute Workbench Queries",
        "Inventory, investigation and reporting",
        False,
    ),
    (
        "workbench.queries.view",
        "View Saved Queries",
        "Inventory, investigation and reporting",
        False,
    ),
    (
        "workbench.queries.manage",
        "Manage Saved Queries",
        "Inventory, investigation and reporting",
        False,
    ),
    ("risk.rules.manage", "Manage Risk Rules", "Risk administration", False),
    ("tags.rules.manage", "Manage Tag Rules", "Risk administration", False),
    ("tags.rules.cypher", "Write Cypher Tag Rules", "Risk administration", False),
    ("risk.rules.test", "Test Risk Rules", "Risk administration", False),
    ("risk.rules.restore", "Restore Built-in Risk Rules", "Risk administration", False),
    ("risk.evaluate", "Run and Cancel Risk Evaluations", "Risk administration", False),
    (
        "permission_risk.manage",
        "Manage Permission Risk Statements",
        "Risk administration",
        False,
    ),
    (
        "blast_radius.manage",
        "Manage Data Blast Radius Rules",
        "Risk administration",
        False,
    ),
    ("ai.chat", "Use AskAI", "AI", False),
    ("platforms.view", "View Platform Configuration", "Platform administration", False),
    ("platforms.manage", "Manage Platforms", "Platform administration", False),
    ("credentials.view", "View Credential Metadata", "Platform administration", False),
    ("credentials.manage", "Manage Credentials", "Platform administration", False),
    ("tasks.view", "View Tasks", "Platform administration", False),
    ("tasks.manage", "Manage Tasks", "Platform administration", False),
    ("tasks.execute", "Execute and Cancel Tasks", "Platform administration", False),
    ("executions.view", "View Execution History", "Platform administration", False),
    ("executions.logs.view", "View Execution Logs", "Platform administration", False),
    ("workers.view", "View Workers and Statistics", "Platform administration", False),
    ("workers.manage", "Change Worker Parallelism", "Platform administration", False),
    ("access.view", "View Access Control", "Security and diagnostics", False),
    ("access.manage", "Manage Access Control", "Security and diagnostics", False),
    ("audit.view", "View Audit Log", "Security and diagnostics", False),
    ("logs.api.view", "View API Logs", "Security and diagnostics", False),
    ("logs.workers.view", "View Worker Logs", "Security and diagnostics", False),
    (
        "system.diagnostics.view",
        "View System Diagnostics",
        "Security and diagnostics",
        False,
    ),
]


@dataclass(frozen=True)
class CapabilityDefinition:
    id: str
    display_name: str
    category: str
    source: str
    description: str


@dataclass(frozen=True)
class RoleDefinition:
    id: str
    display_name: str
    description: str
    capabilities: frozenset[str] = frozenset()
    source: str = "core"
    grant_all: bool = False
    built_in: bool = True
    editable: bool = False


@dataclass
class SecurityContribution:
    capabilities: list[CapabilityDefinition] = field(default_factory=list)
    roles: list[RoleDefinition] = field(default_factory=list)
    role_grants: dict[str, set[str]] = field(default_factory=dict)


def build(contributions):
    caps = {
        k: CapabilityDefinition(k, label, cat, "core", label)
        for k, label, cat, _ in CORE
    }
    roles = {
        "admin": RoleDefinition(
            "admin",
            "Built-in Administrator",
            "Full access to Unhiro and extensions",
            grant_all=True,
        ),
        "readonly": RoleDefinition(
            "readonly",
            "Built-in Reader",
            "Investigate inventory, findings and live data",
            frozenset(k for k, _, _, read in CORE if read),
        ),
    }
    from dataclasses import replace

    for owner, c in contributions:
        if not owner.isidentifier() or owner == "core":
            raise ValueError(owner)
        for item in [*c.capabilities, *c.roles]:
            target = roles if isinstance(item, RoleDefinition) else caps
            if (
                item.id in target
                or item.source != owner
                or not item.id.startswith(owner + ".")
            ):
                raise ValueError(item.id)
            target[item.id] = item
    for owner, c in contributions:
        for key, grant in c.role_grants.items():
            if key not in roles or any(
                k not in caps or caps[k].source != owner for k in grant
            ):
                raise ValueError(key)
            roles[key] = replace(
                roles[key], capabilities=roles[key].capabilities.union(grant)
            )
    for key, r in roles.items():
        if not r.capabilities <= caps.keys():
            raise ValueError(key)
        roles[key] = replace(
            r, capabilities=frozenset(caps if r.grant_all else r.capabilities)
        )
    return MappingProxyType(caps), MappingProxyType(roles)


def integration(owner, permissions):
    items = [
        CapabilityDefinition(
            owner + "." + p,
            owner.title() + " " + p.replace(".", " ").replace("_", " "),
            owner,
            owner,
            p,
        )
        for p in permissions.split()
    ]
    return owner, SecurityContribution(
        items, role_grants={"readonly": {i.id for i in items if i.id.endswith(".view")}}
    )


def platform_contributions():
    from app.integrations.registry import all_platforms

    for platform in all_platforms:
        if hasattr(platform, "security"):
            yield platform.platform_type, platform.security()


caps, roles = build(list(platform_contributions()))


class RoleRepository(Protocol):
    def get(self, key: str) -> RoleDefinition | None: ...


def resolve(keys, repository: RoleRepository = roles):
    granted = set()
    for key in keys:
        role = repository.get(key)
        if role:
            granted.update(role.capabilities)
    return sorted(granted.intersection(caps))
