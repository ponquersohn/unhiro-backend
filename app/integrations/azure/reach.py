"""Evaluate the grants connected to an anchor. Reverse queries stop at the holder."""

import json
from functools import lru_cache

from app.services.graph.reach import MAX_GRANTS

from .services.access_resolver import DATA, LEGACY, OPERATIONS, deny_applies, matches
from .services.access_specs import ACCOUNTS, CLUSTERS, SPECS, VAULTS
from .services.role_grants import operations

CAPABILITIES = {
    "can_assign_roles": "CAN_MANAGE_ACCESS",
    "can_manage_role_definitions": "CAN_MANAGE_ACCESS",
    "can_modify_vault_access": "CAN_MANAGE_ACCESS",
    "can_manage_vault": "CAN_WRITE",
    "can_manage_storage": "CAN_WRITE",
    "can_get_account_keys": "CAN_MANAGE_CREDENTIALS",
    "can_change_data": "CAN_WRITE",
    "can_read_data": "CAN_READ",
    "can_manage_cluster": "CAN_WRITE",
    "can_get_admin_credential": "CAN_MANAGE_CREDENTIALS",
    "can_get_user_credential": "CAN_USE",
    "can_run_commands": "CAN_EXECUTE",
    "is_named_cluster_admin": "CAN_ADMINISTER",
    "can_administer_kubernetes": "CAN_ADMINISTER",
    "can_change_workloads": "CAN_WRITE",
    "can_read_kubernetes_secrets": "CAN_READ",
    "can_read_workloads": "CAN_READ",
    "can_read_secrets": "CAN_READ",
    "can_list_secrets": "CAN_DISCOVER",
    "can_modify_secrets": "CAN_WRITE",
    "can_purge_secrets": "CAN_WRITE",
    "can_manage_keys": "CAN_WRITE",
    "can_manage_certificates": "CAN_WRITE",
    "can_use_keys": "CAN_USE",
    "can_sign": "CAN_USE_SIGNING_KEY",
    "can_decrypt": "CAN_READ",
    "can_manage_resources": "CAN_WRITE",
    "can_delete_resources": "CAN_WRITE",
    "can_read_resources": "CAN_DISCOVER",
}
SPEC = {spec.type: spec for spec in SPECS}


def supports(anchor, outgoing):
    labels = set(anchor["labels"])
    if outgoing:
        return bool(labels & {"EntraIDUser", "EntraIDGroup", "EntraIDServicePrincipal"})
    return bool(
        labels
        & {"AzureResource", "AzureSubscription", "AzureResourceGroup", "AzureManagementGroup", "AzureKeyVault"}
    )


# Bind the anchor before expanding its grants. Preserve the granting group even
# for a very large membership. Namespace/container grants project onto their
# enclosing resource with their original narrower scope.
HOLDERS = """
MATCH (anchor) WHERE elementId(anchor)=$eid
MATCH path=(anchor)-[:MEMBER_OF*0..6]->(holder)
WITH holder, head(collect([member IN nodes(path) | member.object_id])) AS via
WITH collect({holder: holder, via: via}) AS grants, collect(holder.object_id) AS memberships
UNWIND grants AS entry
WITH entry.holder AS bound, entry.via AS via, memberships
"""
TARGET = """
MATCH (target:AzureObject) WHERE elementId(target)=$eid
WITH target AS bound, [] AS via, null AS memberships
"""
GRANTS = """
CALL {
    WITH bound WITH bound AS %s
    MATCH (holder)-[:HAS_AZURE_ASSIGNMENT]->(grant)-[:AT_SCOPE]->(scope)
    MATCH (grant)-[:GRANTS_ROLE]->(role)
    MATCH (scope)-[:CONTAINS*0..10]->(target)
    RETURN holder, target, grant, role, scope, false AS part, 'role' AS mode
    UNION ALL
    WITH bound WITH bound AS %s
    MATCH (holder)-[:HAS_AZURE_ASSIGNMENT]->(grant)-[:AT_SCOPE]->(scope)
    MATCH (grant)-[:GRANTS_ROLE]->(role)
    MATCH (scope)<-[:CONTAINS*1..5]-(target)
    WHERE toLower(target.type) IN $parts
    RETURN holder, target, grant, role, scope, true AS part, 'role' AS mode
    UNION ALL
    WITH bound WITH bound AS %s
    MATCH (holder)<-[:GRANTS_TO]-(grant:AzureAccessPolicy)<-[:HAS_ACCESS_POLICY]-(target:AzureKeyVault)
    WHERE target.legacy
    RETURN holder, target, grant, null AS role, target AS scope, false AS part, 'policy' AS mode
    UNION ALL
    WITH bound WITH bound AS %s
    MATCH (holder)-[:AZURE_CLUSTER_ADMIN]->(target)
    RETURN holder, target, target AS grant, null AS role, target AS scope, false AS part, 'admin' AS mode
}
WITH * WHERE (target:AzureResource OR target:AzureSubscription OR target:AzureResourceGroup
              OR target:AzureManagementGroup OR target:AzureKeyVault)
    AND NOT coalesce(target.incomplete,false) AND coalesce(target.coverage,'') <> 'Unavailable'
WITH * LIMIT $limit
RETURN {labels:labels(holder), element_id:elementId(holder),
        properties:holder{.object_id,.source_platform_id,.display_name,.risk_level,.user_principal_name}} AS principal,
       via, part, mode, grant.arm_id AS grant_id, scope.arm_id AS scope,
       role.name AS role_name, role.detail AS role, role.capabilities AS capabilities,
       grant.eligible AS eligible, grant.conditional AS conditional,
       CASE WHEN mode='policy' THEN grant.detail END AS policy,
       coalesce(memberships, [(holder)-[:MEMBER_OF*0..6]->(parent) | parent.object_id]) AS groups,
       collect({resource:{labels:labels(target), element_id:elementId(target),
        properties:target{.uid,.name,.source_platform_id,.arm_id,.type,.authorization_complete,.risk_level,
        .legacy,.rbac,.vault_current,.settings_known,.local_accounts,.entra,.azure_rbac,.shared_key}},
       denies: [(target)<-[:CONTAINS*0..10]-()<-[:DENIES_AT]-(d) | d.detail] +
       CASE WHEN part THEN [(scope)<-[:CONTAINS*0..5]-()<-[:DENIES_AT]-(d) | d.detail] ELSE [] END}) AS targets
"""


@lru_cache(maxsize=256)
def _operations(resource_type):
    spec = SPEC.get(resource_type)
    result = {key: ((op,), False) for key, op in OPERATIONS.items() if "vault" not in key}
    if spec is VAULTS:
        result.update({key: ((op,), False) for key, op in OPERATIONS.items()})
        result.update({key: (operations(key), True) for key in DATA})
    elif spec:
        result.update(spec.operations)
    if resource_type:
        for cap, verb in (
            ("can_read_resources", "read"),
            ("can_delete_resources", "delete"),
            ("can_manage_resources", "write"),
        ):
            if verb != "write" or not spec:
                result[cap] = ((resource_type + "/" + verb,), False)
    return result


def _blocked(denies, members, target, op, data):
    return any(deny_applies(deny, members, target) and matches(deny["permissions"], op, data) for deny in denies)


@lru_cache(maxsize=256)
def _permissions(role):
    return json.loads(role or "{}").get("permissions") or []


@lru_cache(maxsize=8192)
def _permitted(role, operation, data):
    return matches(_permissions(role), operation, data)


def grant_operations(row, kind):
    """Match the assignment itself before evaluating a resource or member."""
    spec = SPEC.get(kind)
    blocks = _permissions(row["role"])
    policy = json.loads(row["policy"] or "{}").get("permissions", {})
    for cap, (ops, data) in _operations(kind).items():
        if row["part"] and cap not in spec.part_levels:
            continue
        for op in ops:
            if row["mode"] == "policy":
                if not data:
                    continue
                section, verb = op.split("/")[2:4]
                permissions = {v.lower() for v in policy.get(section, [])}
                if not permissions.intersection({"all", LEGACY.get(verb, verb).lower()}):
                    continue
            elif not _permitted(row["role"], op, data):
                # Older snapshots can only support a capability-level explanation.
                if blocks or cap not in (row["capabilities"] or []):
                    continue
                yield cap, None, data
                break
            effect = cap
            if cap == "can_use_keys":
                effect = {"sign": "can_sign", "decrypt": "can_decrypt"}.get(op.split("/")[3], cap)
            if row["part"] and cap == "can_assign_roles":
                effect = "can_change_workloads" if spec is CLUSTERS else "can_change_data"
            yield effect, op, data


def decisions(row):
    resource = row["resource"]["properties"]
    kind = (resource.get("type") or "").lower()
    spec = SPEC.get(kind)
    complete = bool(resource.get("authorization_complete"))
    status = "Potential" if row["eligible"] or row["conditional"] else "Confirmed"
    if row["mode"] == "admin":
        yield "is_named_cluster_admin", "Cluster admin setting", status if complete else "Unknown"
        return
    denies = [json.loads(d) for d in row["denies"] if d]
    members = {v.lower() for v in [*row["groups"], *row["via"], row["principal"]["properties"]["object_id"]] if v}
    for cap, op, data in grant_operations(row, kind):
        if spec is VAULTS and data and resource.get("legacy") and row["mode"] != "policy":
            continue
        if spec is ACCOUNTS and cap == "can_get_account_keys" and resource.get("shared_key") is False:
            continue
        if spec is CLUSTERS:
            if cap == "can_get_admin_credential" and resource.get("local_accounts") is False:
                continue
            if data and resource.get("azure_rbac") is False:
                continue
        known = complete
        if spec is VAULTS and data:
            known &= resource.get("vault_current") is not False and resource.get("rbac") is not None
        if spec is ACCOUNTS and cap == "can_get_account_keys":
            known &= resource.get("shared_key") is not None
        if spec is CLUSTERS and (data or "credential" in cap or cap == "can_run_commands"):
            known &= bool(resource.get("settings_known"))
        if op is None:
            yield cap, cap.replace("_", " "), "Unknown"
            continue
        if _blocked(denies, members, (row["scope"] if row["part"] else resource["arm_id"]).lower(), op, data):
            continue
        if cap in ("can_run_commands", "can_get_user_credential") and resource.get("entra") is False:
            cap = "can_administer_kubernetes"
        yield cap, op, status if known else "Unknown"


def evaluate(neo, anchor, outgoing, result):
    binding = "holder" if outgoing else "target"
    # Subquery imports cannot return an already bound variable.
    query = (HOLDERS if outgoing else TARGET) + GRANTS % ((binding,) * 4)
    rows = neo.execute_query(
        query, {"eid": anchor["element_id"], "limit": MAX_GRANTS + 1, "parts": [ACCOUNTS.type, CLUSTERS.type]}
    )
    scanned = 0
    for row in rows:
        for target in row.pop("targets"):
            scanned += 1
            if scanned > MAX_GRANTS:
                result.limit()
                return
            other = target["resource"] if outgoing else row["principal"]
            for cap, operation, status in decisions({**row, **target}):
                result.add(
                    "azure",
                    cap,
                    other,
                    status,
                    operation,
                    row["scope"],
                    grant=row["grant_id"],
                    principal_platform_id=row["principal"]["properties"]["source_platform_id"],
                    target_platform_id=target["resource"]["properties"]["source_platform_id"],
                    target_scope=target["resource"]["properties"]["arm_id"],
                    role=row["role_name"],
                    principal=(row["via"] or [row["principal"]["properties"]["object_id"]])[0],
                    via=row["via"][1:],
                    eligible=row["eligible"],
                    conditional=row["conditional"],
                )
