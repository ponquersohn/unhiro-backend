"""Direct Azure assignments at their original scope, before access evaluation."""

import json
from collections import Counter
from dataclasses import asdict, dataclass

SCOPE_ORDER = ("management group", "subscription", "resource group")


@dataclass(frozen=True, slots=True)
class Grant:
    platform_id: int
    grant_id: str
    scope_kind: str
    scope: str
    scope_id: str
    principal: str
    principal_id: str
    principal_kind: str
    principal_platform_id: int | None
    role: str
    role_id: str
    status: str
    permissions: str

    @property
    def scope_key(self):
        return f"{self.platform_id}:{self.scope_id}"


def _principal_kind(node):
    labels = node.get("labels", ())
    if "EntraIDGroup" in labels:
        return "Group"
    if "EntraIDUser" in labels:
        return "User"
    if "EntraIDServicePrincipal" in labels:
        return "Managed identity" if node.get("sp_type") == "ManagedIdentity" else "Service principal"
    return "Unresolved"


def assignments(grants, resources, nodes):
    vaults = {r["id"]: r for r in resources}
    for grant in grants:
        policy = grant["mode"] == "policy"
        permissions = ""
        if policy:
            permissions = "; ".join(
                f"{key} — {', '.join(verbs)}"
                for key, verbs in json.loads(grant["policy"])["permissions"].items()
                if verbs
            )
        for holder, assignment_id, principal_id, scope in grant.get("assignments", ()):
            if policy:
                vault = vaults.get(scope)
                if not vault:
                    continue
                platform, scope_id, name = vault["platform"], vault["arm_id"], vault["name"]
            else:
                platform, scope_id, name = grant["platform"], scope or grant["scope_arm_id"], grant["scope_name"]
            node = nodes.get(holder, {})
            yield grant, holder, scope, Grant(
                platform_id=platform,
                grant_id=assignment_id or "",
                scope_kind=grant["scope_kind"],
                scope=name or scope_id,
                scope_id=scope_id,
                principal=node.get("name") or principal_id or "Unresolved",
                principal_id=node.get("object_id") or principal_id or "",
                principal_kind=_principal_kind(node),
                principal_platform_id=node.get("platform_id"),
                role=grant["name"] or grant.get("role_id") or "Unnamed role",
                role_id=grant.get("role_id") or "",
                status=grant["status"],
                permissions=permissions,
            )


class GrantTable:
    """One row per source assignment. No membership or descendant expansion."""

    def __init__(self, records):
        self.rows = sorted(
            records,
            key=lambda r: (
                SCOPE_ORDER.index(r.scope_kind) if r.scope_kind in SCOPE_ORDER else len(SCOPE_ORDER),
                r.scope.casefold(),
                r.scope_key,
                r.principal.casefold(),
                r.role.casefold(),
                r.grant_id,
            ),
        )
        self.counts = Counter(row.scope_kind for row in self.rows)
        self.scopes = {}
        for row in self.rows:
            if row.scope_kind in SCOPE_ORDER:
                self.scopes.setdefault(row.scope_kind, {})[row.scope_key] = row.scope

    def select(self, params, search):
        level = params.get("grant_scope")
        scope = params.get("scope_key")
        kind = params.get("holder_kind")
        status = params.get("grant_status")
        term = search.strip().casefold()
        for row in self.rows:
            if (level and row.scope_kind != level) or (scope and row.scope_key != scope):
                continue
            if (kind and row.principal_kind != kind) or (status and row.status != status):
                continue
            if term and not any(
                term in str(value).casefold()
                for value in (
                    row.scope,
                    row.scope_id,
                    row.role,
                    row.principal,
                    row.principal_id,
                    row.grant_id,
                    row.role_id,
                    row.permissions,
                )
            ):
                continue
            yield row

    def page(self, params, search, page, size):
        rows = list(self.select(params, search))
        start = (page - 1) * size
        selected = rows[start : start + size]
        level = params.get("grant_scope")
        options = self.scopes.get(level, {}) if level in ("management group", "subscription") else {}
        return {
            "items": [asdict(r) | {"scope_key": r.scope_key} for r in selected],
            "total": len(rows),
            "more": start + size < len(rows),
            "counts": self.counts,
            "scopes": options,
            "holders": len({(r.principal_platform_id, r.principal_id) for r in rows}),
            "groups": len(
                {(r.principal_platform_id, r.principal_id) for r in rows if r.principal_kind == "Group"}
            ),
        }
