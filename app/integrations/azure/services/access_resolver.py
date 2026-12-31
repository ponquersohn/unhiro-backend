"""Evaluate specific operations against applicable grants and denies."""

import re
from collections import deque
from functools import lru_cache

OPERATIONS = {
    "can_assign_roles": "Microsoft.Authorization/roleAssignments/write",
    "can_manage_role_definitions": "Microsoft.Authorization/roleDefinitions/write",
    "can_manage_vault": "Microsoft.KeyVault/vaults/write",
    "can_modify_vault_access": "Microsoft.KeyVault/vaults/accessPolicies/write",
}
DATA = {
    "can_read_secrets": ["secrets/getSecret"],
    "can_list_secrets": ["secrets/readMetadata"],
    "can_modify_secrets": ["secrets/setSecret"],
    "can_purge_secrets": ["secrets/purge"],
    "can_use_keys": [
        "keys/" + op
        for op in ("encrypt", "decrypt", "sign", "verify", "wrap", "unwrap")
    ],
    "can_manage_keys": ["keys/write", "keys/delete", "keys/import"],
    "can_manage_certificates": [
        "certificates/write",
        "certificates/delete",
        "certificates/import",
    ],
}
LEGACY = {
    "getSecret": "get",
    "readMetadata": "list",
    "setSecret": "set",
    "write": "create",
    "wrap": "wrapkey",
    "unwrap": "unwrapkey",
}
ALL = "00000000-0000-0000-0000-000000000000"


def paths(principal, groups):
    result = {principal: [principal]}
    queue = deque([principal])
    while queue:
        node = queue.popleft()
        for group in sorted(groups.get(node, ())):
            if group not in result:
                result[group] = result[node] + [group]
                queue.append(group)
    return result


@lru_cache(maxsize=None)
def _pattern(text):
    # A tenant uses thousands of distinct patterns, far beyond re's own cache.
    return re.compile(re.escape(text).replace(r"\*", ".*"), re.IGNORECASE)


def matches(blocks, op, data):
    def any_match(patterns):
        return any(_pattern(p).fullmatch(op) for p in patterns or [])

    allow, exclude = (
        ("dataActions", "notDataActions") if data else ("actions", "notActions")
    )
    return any(
        any_match(b.get(allow)) and not any_match(b.get(exclude)) for b in blocks
    )


def deny_applies(deny, members, target):
    """The caller selects denies on the target and its ancestor scopes."""
    if deny.get("doNotApplyToChildScopes") and deny["scope"].lower() != target:
        return False

    def ids(key):
        return {p["id"].lower() for p in deny.get(key) or []}

    return bool(ids("principals") & (members | {ALL}) and not ids("excludePrincipals") & members)


def resolve(
    principal,
    groups,
    scopes,
    resource_type,
    assignments,
    roles,
    denies,
    vault=None,
    complete=True,
    permission_cache=None,
):
    membership = paths(principal, groups)

    def permits(record, operation, data):
        if permission_cache is None:
            return matches(record["permissions"], operation, data)
        # One Evidence object owns this cache for a single subscription snapshot.
        key = (record["id"], operation, data)
        if key not in permission_cache:
            permission_cache[key] = matches(record["permissions"], operation, data)
        return permission_cache[key]

    operations = {
        "can_read_resources": [resource_type + "/read"],
        "can_manage_resources": [resource_type + "/write"],
        "can_delete_resources": [resource_type + "/delete"],
    }
    for cap, op in OPERATIONS.items():
        if "vault" not in cap or vault is not None:
            operations[cap] = [op]
    if vault is not None:
        operations.update(
            {
                cap: [
                    "Microsoft.KeyVault/vaults/"
                    + v
                    + ("" if v.endswith(("/write", "/delete")) else "/action")
                    for v in values
                ]
                for cap, values in DATA.items()
            }
        )
    facts = []
    for cap, ops in operations.items():
        for op in ops:
            grants = []
            blocked = []
            data = cap in DATA
            legacy = data and vault.get("enableRbacAuthorization") is False
            if legacy:
                kind, verb = op.split("/")[2:4]
                for policy in vault.get("accessPolicies", []):
                    pid = policy["objectId"].lower()
                    perms = policy.get("permissions", {}).get(kind, [])
                    if pid in membership and LEGACY.get(verb, verb).lower() in [
                        p.lower() for p in perms
                    ]:
                        grants.append(
                            {
                                "path": membership[pid],
                                "policy": pid,
                                "condition": policy.get("applicationId"),
                            }
                        )
            else:
                for a in assignments:
                    pid = a["principalId"].lower()
                    role = roles.get(a["roleDefinitionId"].lower())
                    if (
                        pid in membership
                        and a["scope"].lower() in scopes
                        and role
                        and permits(role, op, data)
                    ):
                        grants.append(
                            {
                                "path": membership[pid],
                                "assignment": a["id"],
                                "role": role["roleName"],
                                "role_id": a["roleDefinitionId"],
                                "scope": a["scope"],
                                "condition": a.get("condition")
                                or ("Eligible through PIM" if a.get("eligible") else None),
                                "permissions": role["permissions"],
                            }
                        )
            for d in denies:
                if (d["scope"].lower() in scopes and deny_applies(d, set(membership), scopes[-1])
                        and permits(d, op, data)):
                    blocked.append(d["id"])
            status = "Unknown"
            if blocked:
                status = "Denied" if complete else "Potential" if grants else "Unknown"
            elif grants:
                confirmed = (
                    complete
                    and (not data or vault.get("enableRbacAuthorization") is not None)
                    and any(not g["condition"] for g in grants)
                )
                status = "Granted" if confirmed else "Potential"
            if grants or blocked:
                facts.append(
                    {
                        "capability": cap,
                        "operation": op,
                        "status": status,
                        "grants": grants,
                        "denies": blocked,
                        "deny_evidence": [d for d in denies if d["id"] in blocked],
                        "scopes": scopes,
                    }
                )
    return facts
