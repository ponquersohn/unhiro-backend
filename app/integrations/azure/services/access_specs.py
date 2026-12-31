"""What access means on each kind of resource, for `resource_access`."""
from .resource_access import PEOPLE, Level, Spec

ASSIGN = (("Microsoft.Authorization/roleAssignments/write",), False)
BROAD = ("management group", "subscription")


def _count(rows, *levels):
    return sum(1 for r in rows if any(level in r["can"] for level in levels))


def _broad(rows, *levels):
    return sum(1 for r in rows if r["level"] in levels and r["reach"] in BROAD)


def _people(rows):
    count = sum(1 for r in rows if r["kind"] in PEOPLE)
    return count, f"{count} of them are people, mostly through groups: open a row to see the paths."


def _findings(*pairs):
    return [text for count, text in pairs if count]


def _uncollected(model):
    count = sum(1 for r in model.resources if not r.get("settings_known"))
    return count, (f"The settings of {count} {model.spec.plural} are not collected yet, so their access is shown as "
                   "if every grant worked. Run an Azure pull.")


# ── Key vaults ────────────────────────────────────────────────────────────────

def _policies(neo, resources):
    """Collapse identical legacy permissions for one holder into a set of vaults."""
    import json

    found = {}
    for row in neo.execute_query("""
        MATCH (v:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(p:AzureAccessPolicy)
        WHERE v.legacy
        OPTIONAL MATCH (p)-[:GRANTS_TO]->(h)
        RETURN elementId(h) AS holder, p.detail AS policy, p.conditional AS conditional,
               p.arm_id AS grant_id, p.principal AS principal,
               elementId(v) AS vault, v.source_platform_id AS platform"""):
        policy = json.loads(row["policy"] or "{}")
        permissions = {key: sorted(verbs or []) for key, verbs in (policy.get("permissions") or {}).items()}
        detail = json.dumps({"permissions": permissions}, sort_keys=True)
        status = "conditional" if row["conditional"] else "active"
        key = (row["platform"], row["holder"] or row.get("principal"), status, policy.get("applicationId"), detail)
        if key not in found:
            found[key] = {"name": "Access policy", "mode": "policy", "policy": detail, "role": None,
                          "scope": None, "scope_kind": "vault", "scope_arm_id": None, "status": status,
                          "holders": [row["holder"]] if row["holder"] else [], "resources": set(),
                          "assignments": []}
        found[key]["resources"].add(row["vault"])
        found[key]["assignments"].append((row["holder"], row.get("grant_id"), row.get("principal"), row["vault"]))
    return list(found.values())


def _vault_summary(model, rows):
    read, control, broad = _count(rows, "read secrets"), _count(rows, "control"), _broad(rows, "control")
    return ({"Principals": len(rows), "Can read secrets": read, "Can control vaults": control,
             "Control from MG or subscription": broad},
            _findings(
                (broad, f"Review {broad} principals with Control over vaults from a management group or subscription."),
                (control - broad, f"Confirm the {control - broad} other vault controllers are expected."),
                (read, f"Check that {read} principals still need to read the secrets they can read."),
                _people(rows)))


# Data roles work on vaults that use Azure RBAC, access policies on vaults that use those.
# Control works on every vault, because it lets the holder give itself any data access.
VAULTS = Spec(
    slug="key-vault-access", noun="vault", plural="vaults", total="vaults", names="vault_names",
    type="microsoft.keyvault/vaults",
    levels={
        "control": Level("control_vaults", dict.fromkeys(
            ("can_modify_vault_access", "can_assign_roles", "can_manage_vault"))),
        "change": Level("change_vaults", dict.fromkeys(
            ("can_modify_secrets", "can_purge_secrets", "can_manage_keys", "can_manage_certificates",
             "can_delete_resources"), "rbac")),
        "read secrets": Level("read_vaults", {"can_read_secrets": "rbac"}),
        "list secrets": Level("list_vaults", {"can_list_secrets": "rbac"}),
        "use keys": Level("use_vaults", {"can_use_keys": "rbac"}),
    },
    conditions={"rbac": lambda v: not v["legacy"], "legacy": lambda v: v["legacy"]},
    own_grants=_policies,
    own_condition="legacy",
    summary=_vault_summary,
)

# ── Kubernetes clusters ───────────────────────────────────────────────────────

AKS = "Microsoft.ContainerService/managedClusters/"
ADMINS = """
MATCH (n) WHERE (n:EntraIDGroup OR n:EntraIDUser) AND n.object_id IN $ids
RETURN n.object_id AS object_id, elementId(n) AS id"""


def _cluster_admins(neo, clusters):
    """Entra groups (and users) named as administrators in the cluster's settings."""
    named = {}
    for cluster in clusters:
        for principal in cluster.get("admin_principals") or []:
            named.setdefault(principal, []).append(cluster["id"])
    if not named:
        return []
    return [{"name": "Cluster admin setting", "caps": ["is_named_cluster_admin"], "scope": None, "scope_name": None,
             "scope_arm_id": None, "scope_kind": "cluster", "status": "active", "holders": [r["id"]],
             "resources": named[r["object_id"]]}
            for r in neo.execute_query(ADMINS, {"ids": sorted(named)})]


def _cluster_summary(model, rows):
    levels = ("cluster admin", "take control")
    admin, control, broad = _count(rows, "cluster admin"), _count(rows, *levels), _broad(rows, *levels)
    services = _count([r for r in rows if r["kind"] not in PEOPLE], *levels)
    inside = sum(1 for c in model.resources if c.get("settings_known") and not c.get("azure_rbac"))
    return ({"Principals": len(rows), "Can control clusters": control, "Service principals in control": services,
             "Control from MG or subscription": broad},
            _findings(
                _uncollected(model),
                (services, f"Review {services} applications and managed identities that are cluster admin or can "
                           "make themselves one."),
                (broad, f"{broad} principals control clusters from management group or subscription level, usually "
                        "through a general role such as Contributor."),
                (admin, f"{admin} principals are cluster admin now, without changing anything first."),
                (inside, f"{inside} clusters decide access with roles defined inside the cluster. Those are not "
                         "collected, so more principals may have access there.")))


# On a cluster without Entra integration, the user credential and "run command" are cluster
# admin; with it, they only act as the caller, who then needs a role in the cluster. The
# admin credential bypasses Entra, unless local accounts are disabled. An unknown setting
# (None) counts as if the grant works.
CLUSTERS = Spec(
    slug="kubernetes-access", noun="cluster", plural="clusters", total="clusters", names="cluster_names",
    type="microsoft.containerservice/managedclusters",
    levels={
        "cluster admin": Level("admin_clusters", {
            "is_named_cluster_admin": None, "can_get_admin_credential": "local accounts",
            "can_administer_kubernetes": "azure rbac", "can_get_user_credential": "no entra",
            "can_run_commands": "no entra"}),
        "take control": Level("control_clusters", {"can_manage_cluster": None, "can_assign_roles": None}),
        "change workloads": Level("change_clusters", {"can_change_workloads": "azure rbac"}),
        "read secrets": Level("read_clusters", {"can_read_kubernetes_secrets": "azure rbac"}),
        "read workloads": Level("view_clusters", {"can_read_workloads": "azure rbac"}),
        "connect": Level("connect_clusters", {"can_get_user_credential": None, "can_run_commands": None}),
    },
    conditions={
        "local accounts": lambda c: c.get("local_accounts") is not False,
        "azure rbac": lambda c: c.get("azure_rbac") is not False,
        "no entra": lambda c: c.get("entra") is False,
    },
    operations={
        "can_get_admin_credential": ((AKS + "listClusterAdminCredential/action",), False),
        "can_get_user_credential": ((AKS + "listClusterUserCredential/action",), False),
        "can_run_commands": ((AKS + "runcommand/action",), False),
        "can_manage_cluster": ((AKS + "write",), False),
        "can_assign_roles": ASSIGN,
        "can_administer_kubernetes": ((AKS + "rbac.authorization.k8s.io/clusterrolebindings/write",), True),
        "can_change_workloads": ((AKS + "pods/write", AKS + "apps/deployments/write"), True),
        "can_read_kubernetes_secrets": ((AKS + "secrets/read",), True),
        "can_read_workloads": ((AKS + "pods/read",), True),
    },
    own_grants=_cluster_admins,
    part="namespace",
    part_levels={"can_assign_roles": "change workloads", "can_change_workloads": "change workloads",
                 "can_read_kubernetes_secrets": "read secrets", "can_read_workloads": "read workloads"},
    summary=_cluster_summary,
)

# ── Storage accounts ──────────────────────────────────────────────────────────

STORAGE = "Microsoft.Storage/storageAccounts/"
DATA = ("blobServices/containers/blobs/", "fileServices/fileshares/files/", "queueServices/queues/messages/",
        "tableServices/tables/entities/")


def _storage_summary(model, rows):
    read, control = _count(rows, "control", "account keys", "read data"), _count(rows, "control")
    broad = _broad(rows, "control")
    keys = _count(rows, "account keys")
    missing = sum(1 for r in model.resources if r.get("shared_key") is None)
    public = sum(1 for a in model.resources if a.get("public_blobs"))
    return ({"Principals": len(rows), "Can read data": read, "Can control accounts": control,
             "Control from MG or subscription": broad},
            _findings(
                (missing,
                 f"Shared key access is unknown for {missing} accounts. Check collection coverage."),
                (broad, f"Review {broad} principals with Control over storage accounts from a management group or subscription."),
                (keys, f"{keys} principals can get account keys, which give full access to the data and are not tied "
                       "to a person. Turning off shared key access closes this path."),
                (public, f"{public} storage accounts allow containers to be opened to anonymous readers."),
                _people(rows)))


ACCOUNTS = Spec(
    slug="storage-access", noun="storage account", plural="storage accounts", total="accounts",
    names="account_names", type="microsoft.storage/storageaccounts",
    levels={
        "control": Level("control_accounts", {"can_manage_storage": None, "can_assign_roles": None}),
        "account keys": Level("key_accounts", {"can_get_account_keys": "shared key"}),
        "change data": Level("change_accounts", {"can_change_data": None}),
        "read data": Level("read_accounts", {"can_read_data": None}),
    },
    conditions={"shared key": lambda a: a.get("shared_key") is not False},
    operations={
        "can_manage_storage": ((STORAGE + "write",), False),
        "can_assign_roles": ASSIGN,
        # A SAS signed with the account key gives the same access without showing the key.
        "can_get_account_keys": (tuple(STORAGE + op + "/action" for op in (
            "listKeys", "regenerateKey", "listAccountSas", "listServiceSas")), False),
        "can_change_data": (tuple(STORAGE + d + op for d in DATA for op in ("write", "delete")), True),
        "can_read_data": (tuple(STORAGE + d + "read" for d in DATA), True),
    },
    part="container or share",
    part_levels={"can_assign_roles": "change data", "can_change_data": "change data", "can_read_data": "read data"},
    summary=_storage_summary,
)

SPECS = (VAULTS, CLUSTERS, ACCOUNTS)
