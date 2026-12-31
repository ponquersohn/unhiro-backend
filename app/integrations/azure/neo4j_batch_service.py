"""Platform-scoped ARM evidence. Publish only complete enumerations."""

import json
from datetime import UTC, datetime
from hashlib import sha256

LABELS = {
    "management-groups": "AzureManagementGroup",
    "subscriptions": "AzureSubscription",
    "resource-groups": "AzureResourceGroup",
    "resources": "AzureResource",
    "key-vaults": "AzureResource:AzureKeyVault",
    "role-definitions": "AzureRoleDefinition",
    "role-assignments": "AzureRoleAssignment",
    # An assignment like any other (same links and reads), marked `eligible`.
    "role-eligibilities": "AzureRoleAssignment:AzureRoleEligibility",
    "denies": "AzureDenyAssignment",
    "policies": "AzureAccessPolicy",
}
FIELDS = {
    "role-definitions": "roleName description permissions assignableScopes",
    "role-assignments": "principalId principalType roleDefinitionId scope condition conditionVersion",
    "role-eligibilities": "principalId principalType roleDefinitionId scope condition conditionVersion endDateTime",
    "denies": "permissions principals excludePrincipals scope doNotApplyToChildScopes",
    "key-vaults": "enableRbacAuthorization accessPolicies publicNetworkAccess networkAcls privateEndpointConnections enableSoftDelete softDeleteRetentionInDays enablePurgeProtection",
}


# Resources that vanished from a subscription stay (as incomplete stubs) only
# while a role assignment is scoped to them. The anti-join must go through
# :AzureObject so it uses the (source_platform_id, scope) index: matching on
# :AzureRoleAssignment label-scans every assignment per vanished resource,
# which cost up to ~10 minutes per subscription when snapshots rotated.
DROP_UNREFERENCED = """MATCH (n:AzureObject:AzureResource {source_platform_id:$p,subscription:$sub})
WHERE n.incomplete AND NOT n:AzureKeyVault AND NOT EXISTS {
  MATCH (a:AzureObject {source_platform_id:$p, scope:n.arm_id})
  USING INDEX SEEK a:AzureObject(source_platform_id, scope)
  WHERE a:AzureRoleAssignment }
DETACH DELETE n"""


def opaque(platform, arm):
    return sha256(f"{platform}:{arm.lower()}".encode()).hexdigest()


def role_definition_id(arm):
    """Tenant-level id of a role definition. ARM lists every definition (built-in
    or custom) under each subscription's path, but its GUID is unique in the
    tenant and the content is identical, so one node serves all subscriptions;
    OBSERVED edges record which subscriptions list it."""
    return "/providers/microsoft.authorization/roledefinitions/" + arm.lower().rstrip("/").rsplit("/", 1)[-1]


def parent(arm):
    parts = arm.split("/")
    if len(parts) <= 3:
        return None
    if len(parts) >= 5 and parts[-4] == "providers":
        return "/".join(parts[:-4])
    return "/".join(parts[:-2])


def access_settings(kind, settings):
    """Settings that decide which grants work on a cluster or storage account, with the
    defaults Azure applies when they are not set."""
    if not settings:
        return {}
    if kind.lower().endswith("/managedclusters"):
        entra = settings.get("aadProfile") or {}
        named = [*(entra.get("adminGroupObjectIDs") or []), *(entra.get("adminUsers") or [])]
        return {
            "settings_known": True,
            "local_accounts": settings.get("disableLocalAccounts") is not True,
            "entra": bool(entra),
            "azure_rbac": entra.get("enableAzureRBAC") is True,
            "admin_principals": sorted({p.lower() for p in named if isinstance(p, str)}),
            "private_api": settings.get("privateCluster") is True,
        }
    return {
        "settings_known": True,
        "shared_key": settings.get("allowSharedKeyAccess") is not False,
        "public_blobs": settings.get("allowBlobPublicAccess") is True,
        "network_open": settings.get("publicNetworkAccess") in (None, "Enabled")
        and settings.get("defaultAction") in (None, "Allow"),
    }


def normalize(platform, sub, dataset, item):
    arm = item["id"].lower().rstrip("/")
    if dataset == "role-definitions":
        arm = role_definition_id(arm)
    props = item.get("properties") or {}
    kind = item.get("type") or {
        "subscriptions": "Microsoft.Resources/subscriptions",
        "resource-groups": "Microsoft.Resources/subscriptions/resourceGroups",
    }.get(dataset, "")
    identity = item.get("identity") or {}
    ids = [identity.get("principalId")] + [
        v.get("principalId")
        for v in (identity.get("userAssignedIdentities") or {}).values()
    ]
    if kind.lower() == "microsoft.managedidentity/userassignedidentities":
        ids.append(props.get("principalId") or item.get("principalId"))
    row = {
        "arm_id": arm,
        "uid": opaque(platform, arm),
        "subscription": sub,
        "name": item.get("displayName")
        or props.get("roleName")
        or props.get("displayName")
        or item.get("name")
        or arm.split("/")[-1],
        "type": kind,
        "provider": kind.split("/")[0],
        "location": item.get("location"),
        "tags": json.dumps(item.get("tags") or {}),
        "sku": json.dumps(item.get("sku") or props.get("sku")),
        "parent": parent(arm),
        "incomplete": False,
    }
    if dataset == "role-definitions":
        # Shared across subscriptions: no owning subscription or parent scope.
        row.update(subscription=None, parent=None)
    if dataset == "resources":
        row.update(
            identities=[i.lower() for i in ids if i],
            identity_type=identity.get("type"),
            client_id=identity.get("clientId")
            or props.get("clientId")
            or item.get("clientId"),
            resource_group=arm.split("/")[4] if "/resourcegroups/" in arm else None,
            **access_settings(kind, item.get("settings")),
        )
    if dataset == "subscriptions":
        row.update(tenant=item["tenantId"], state=item.get("state"))
    if dataset == "management-groups":
        ancestor = props.get("parent") or props.get("details", {}).get("parent") or {}
        row.update(parent=(ancestor.get("id") or "").lower())
    if dataset in FIELDS:
        detail = {k: props[k] for k in FIELDS[dataset].split() if k in props}
        if dataset == "key-vaults":
            # Private endpoint responses can carry provider-specific fields.
            detail["privateEndpointConnections"] = [
                {
                    "id": connection.get("id"),
                    "state": connection.get("properties", {})
                    .get("privateLinkServiceConnectionState", {})
                    .get("status"),
                }
                for connection in detail.get("privateEndpointConnections") or []
            ]
            row["vault"] = json.dumps(detail)
        else:
            if dataset == "role-eligibilities":
                detail["eligible"] = row["eligible"] = True
            row.update(
                detail=json.dumps(dict(detail, id=arm)),
                principal=(props.get("principalId") or "").lower(),
                scope=(props.get("scope") or "").lower(),
                role=(props.get("roleDefinitionId") or "").lower(),
            )
    return {k: v for k, v in row.items() if v is not None}


def publish(graph, p, sub, dataset, scan, items):
    rows = [normalize(p, sub, dataset, i) for i in items]
    label = LABELS[dataset]
    stamp = dataset.replace("-", "_") + "_scan"
    args = {
        "p": p,
        "sub": sub,
        "scan": scan,
        "now": datetime.now(UTC).isoformat(),
    }

    def write_chunks(session, query, entries):
        for start in range(0, len(entries), 500):
            chunk = entries[start : start + 500]
            session.execute_write(
                lambda tx: tx.run(query, rows=chunk, **args).consume()
            )

    def drain(session, query):
        # Each iteration commits at most 500 changes. A failed write never
        # starts reconciliation, so older snapshot rows remain available.
        while session.execute_write(
            lambda tx: tx.run(query, batch=500, **args).single()["count"]
        ):
            pass

    with graph.get_session() as session:
        if dataset == "management-groups":
            links = [r for r in rows if r["arm_id"].startswith("/subscriptions/")]
            write_chunks(
                session,
                """UNWIND $rows AS link
                MERGE (s:AzureObject {source_platform_id:$p,arm_id:link.arm_id})
                SET s.parent=link.parent,s.hierarchy_scan=$scan""",
                links,
            )

        entries = (
            [r for r in rows if not r["arm_id"].startswith("/subscriptions/")]
            if dataset == "management-groups" else rows
        )
        shared = dataset in (
            "role-assignments", "role-eligibilities", "role-definitions", "denies"
        )
        observation = ""
        if shared:
            observation = """ WITH n
                MATCH (s:AzureObject:AzureSubscription {source_platform_id:$p,subscription:$sub})
                MERGE (s)-[r:OBSERVED]->(n) SET r.scan=$scan"""
        write_chunks(
            session,
            f"""UNWIND $rows AS row
            MERGE (n:AzureObject {{source_platform_id:$p,arm_id:row.arm_id}})
            SET n:{label}, n += row,n.{stamp}=$scan,n.collected_at=$now{observation}""",
            entries,
        )
        if dataset == "management-groups":
            drain(session, """MATCH (s:AzureSubscription {source_platform_id:$p})
                WHERE s.parent IS NOT NULL AND (s.hierarchy_scan IS NULL OR s.hierarchy_scan <> $scan)
                WITH s LIMIT $batch REMOVE s.parent RETURN count(s) AS count""")
        if shared:
            eligibility = "AND NOT old:AzureRoleEligibility" if dataset == "role-assignments" else ""
            drain(session, f"""MATCH (s:AzureObject:AzureSubscription {{source_platform_id:$p,subscription:$sub}})
                -[r:OBSERVED]->(old:{label})
                WHERE (r.scan IS NULL OR r.scan <> $scan) {eligibility}
                WITH r LIMIT $batch DELETE r RETURN count(r) AS count""")
            drain(session, f"""MATCH (n:AzureObject:{label} {{source_platform_id:$p}})
                WHERE NOT (:AzureSubscription)-[:OBSERVED]->(n)
                {"AND NOT n:AzureRoleEligibility" if dataset == "role-assignments" else ""}
                WITH n LIMIT $batch DETACH DELETE n RETURN count(n) AS count""")
            return len(rows)
        if dataset == "subscriptions":
            return len(rows)
        action = "DETACH DELETE n"
        if dataset == "key-vaults":
            action = "REMOVE n:AzureKeyVault,n.vault,n.key_vaults_scan"
        if dataset == "resources":
            action = "REMOVE n.resources_scan SET n.incomplete=true"
        stale = (
            f"n.{stamp} IS NOT NULL AND n.{stamp} <> $scan"
            if dataset == "resources" else f"n.{stamp} IS NULL OR n.{stamp} <> $scan"
        )
        drain(session, f"""MATCH (n:AzureObject:{label} {{source_platform_id:$p,subscription:$sub}})
            WHERE {stale}
            WITH n LIMIT $batch {action} RETURN count(n) AS count""")
        if dataset == "resources":
            drain(session, DROP_UNREFERENCED.replace(
                "DETACH DELETE n", "WITH n LIMIT $batch DETACH DELETE n RETURN count(n) AS count"
            ))
        if dataset == "key-vaults":
            policies = []
            for row in rows:
                for i, policy in enumerate(json.loads(row["vault"]).get("accessPolicies", [])):
                    policies.append({
                        "arm_id": row["arm_id"] + "/policies/" + str(i),
                        "parent": row["arm_id"],
                        "principal": policy["objectId"].lower(),
                        "detail": json.dumps(policy),
                        "subscription": sub,
                    })
            write_chunks(session, """UNWIND $rows AS row
                MERGE (n:AzureObject:AzureAccessPolicy {source_platform_id:$p,arm_id:row.arm_id})
                SET n+=row,n.policy_scan=$scan""", policies)
            drain(session, """MATCH (n:AzureAccessPolicy {source_platform_id:$p,subscription:$sub})
                WHERE n.policy_scan IS NULL OR n.policy_scan <> $scan
                WITH n LIMIT $batch DETACH DELETE n RETURN count(n) AS count""")
    return len(rows)


def in_batches(graph, source, variables, write, **params):
    # Auto-commit is required for CALL IN TRANSACTIONS. Consume the result so
    # a failed batch cannot silently advance to the authorization stage.
    with graph.get_session() as session:
        session.run(f"{source} CALL {{ WITH {variables} {write} }} IN TRANSACTIONS OF 2000 ROWS", **params).consume()


def correlate(graph, p):
    """Connect the Azure objects of this platform with each other."""
    args = {"p": p}
    scopes = graph.execute_query(
        """MATCH (a:AzureRoleAssignment {source_platform_id:$p})
    WHERE a.scope STARTS WITH '/subscriptions/' RETURN DISTINCT a.scope AS arm""",
        args,
    )
    refs = []
    for record in scopes:
        arm = record["arm"]
        parts = arm.split("/")
        if len(parts) < 5:
            continue
        kind = (
            "/".join(parts[6::2])
            if len(parts) > 6
            else "Microsoft.Resources/subscriptions/resourceGroups"
        )
        if len(parts) > 7:
            kind = parts[6] + "/" + "/".join(parts[7::2])
        refs.append(
            {
                "arm_id": arm,
                "subscription": parts[2],
                "type": kind,
                "name": parts[-1],
                "parent": parent(arm),
                "uid": opaque(p, arm),
            }
        )

    def batches(source, variables, write, **extra):
        in_batches(graph, source, variables, write, **args, **extra)

    batches(
        "UNWIND $refs AS row",
        "row",
        """
        MERGE (n:AzureObject {source_platform_id:$p,arm_id:row.arm_id})
        ON CREATE SET n+=row,n.incomplete=true,n:AzureResource""",
        refs=refs,
    )
    batches(
        """MATCH (n:AzureObject {source_platform_id:$p})-[r:CONTAINS|GRANTS_ROLE|AT_SCOPE|DENIES_AT|HAS_ACCESS_POLICY]->()""",
        "r",
        "DELETE r",
    )
    batches(
        """MATCH (n:AzureResource {source_platform_id:$p})
        WHERE n.incomplete AND NOT n:AzureKeyVault AND NOT EXISTS {
          MATCH (a:AzureObject:AzureRoleAssignment {source_platform_id:$p,scope:n.arm_id}) }""",
        "n",
        "DETACH DELETE n",
    )
    batches(
        # Copies of access kept by earlier versions; rules now follow the graph.
        "MATCH (f:AzureExposure {source_platform_id:$p})",
        "f",
        "DETACH DELETE f",
    )
    # Match the other endpoint via the composite platform/ARM index, avoiding
    # a cartesian join of all definitions with all assignments.
    for label, field, edge, reverse in [
        ("AzureObject", "parent", "CONTAINS", True),
        ("AzureAccessPolicy", "parent", "HAS_ACCESS_POLICY", True),
        ("AzureRoleAssignment", "role", "GRANTS_ROLE", False),
        ("AzureRoleAssignment", "scope", "AT_SCOPE", False),
        ("AzureDenyAssignment", "scope", "DENIES_AT", False),
    ]:
        rel = f"(b)-[:{edge}]->(a)" if reverse else f"(a)-[:{edge}]->(b)"
        where = (
            " AND (a:AzureResource OR a:AzureResourceGroup OR a:AzureSubscription OR a:AzureManagementGroup)"
            if edge == "CONTAINS"
            else ""
        )
        batches(
            f"MATCH (a:{label} {{source_platform_id:$p}}) WHERE a.{field} IS NOT NULL"
            + where,
            "a",
            f"MATCH (b:AzureObject {{source_platform_id:$p,arm_id:a.{field}}}) MERGE {rel}",
        )
    # "/" is above every management group; the root group stands for it.
    batches(
        "MATCH (a:AzureRoleAssignment {source_platform_id:$p,scope:'/'})",
        "a",
        """MATCH (m:AzureManagementGroup {source_platform_id:$p})
        WHERE NOT (m)<-[:CONTAINS]-() MERGE (a)-[:AT_SCOPE]->(m)""",
    )
    batches(
        """MATCH (a:AzureRoleAssignment {source_platform_id:$p})
        WHERE NOT (a)-[:GRANTS_ROLE]->()""",
        "a",
        """
        WITH a,'/providers/microsoft.authorization/roledefinitions/'+last(split(a.role,'/')) AS id
        MATCH (r:AzureObject:AzureRoleDefinition {source_platform_id:$p,arm_id:id})
        MERGE (a)-[:GRANTS_ROLE]->(r)""",
    )


def link_principals(graph, p, linked, managed=True):
    """Connect assignments, access policies and resources to the Entra accounts they
    name. Links that still hold are left alone, so access never disappears meanwhile."""
    args = {"p": p, "linked": linked}
    for label, field, relation, incoming in [
        ("AzureRoleAssignment", "[a.principal]", "HAS_AZURE_ASSIGNMENT", True),
        ("AzureAccessPolicy", "[a.principal]", "GRANTS_TO", False),
        ("AzureResource", "a.admin_principals", "AZURE_CLUSTER_ADMIN", True),
        ("AzureResource", "a.identities" if managed else "[]", "USES_MANAGED_IDENTITY", False),
    ]:
        edge = f"(a)<-[r:{relation}]-(b)" if incoming else f"(a)-[r:{relation}]->(b)"
        in_batches(
            graph,
            f"""MATCH (a:{label} {{source_platform_id:$p}})-[r:{relation}]-(b)
            WHERE b.source_platform_id <> $linked OR NOT b.object_id IN coalesce({field}, [])""",
            "r", "DELETE r", **args,
        )
        targets = ["EntraIDServicePrincipal"]
        if relation != "USES_MANAGED_IDENTITY":
            targets += ["EntraIDUser", "EntraIDGroup"]
        for target in targets:
            in_batches(
                graph,
                f"MATCH (a:{label} {{source_platform_id:$p}}) UNWIND {field} AS pid",
                "a,pid",
                f"MATCH (b:{target} {{source_platform_id:$linked,object_id:pid}}) MERGE {edge}",
                **args,
            )
