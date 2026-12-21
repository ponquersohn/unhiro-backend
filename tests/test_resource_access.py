"""Access models (key vaults, clusters, storage accounts): which grants work where, and how a principal is summarised."""
from functools import partial

from app.integrations.azure.services.access_specs import ACCOUNTS, CLUSTERS, VAULTS as VAULT_SPEC
from app.integrations.azure.services.resource_access import AccessModel, spec_grants

VaultAccess = partial(AccessModel, VAULT_SPEC)

VAULTS = [
    {"id": "rbac", "name": "kv-rbac", "arm_id": "/kv/rbac", "legacy": False, "scopes": ["mg", "sub", "rg"]},
    {"id": "old", "name": "kv-old", "arm_id": "/kv/old", "legacy": True, "scopes": ["mg", "sub", "rg"]},
    {"id": "other", "name": "kv-other", "arm_id": "/kv/other", "legacy": True, "scopes": ["mg"]},
]


def node(kind, name, **extra):
    labels = {"sp": ["EntraIDServicePrincipal"], "user": ["EntraIDUser"], "group": ["EntraIDGroup"]}[kind]
    return {"labels": labels, "name": name, "object_id": name, "sp_type": extra.get("sp_type", "Application"),
            "user_type": extra.get("user_type", "Member"), "app_id": None, "upn": None, "persona": None}


def role(name, scope, kind, caps, holders, status="active"):
    return {"name": name, "caps": caps, "scope": scope, "scope_name": scope, "scope_arm_id": None,
            "scope_kind": kind, "status": status, "holders": holders, "resources": []}


def policy(caps, holder, vaults, status="active"):
    return {"name": "Access policy", "caps": caps, "scope": None, "scope_name": None, "scope_arm_id": None,
            "scope_kind": "vault", "status": status, "holders": [holder], "resources": vaults}


def model():
    nodes = {"app": node("sp", "app"), "mi": node("sp", "mi", sp_type="ManagedIdentity"),
             "alice": node("user", "alice"), "admins": node("group", "admins")}
    grants = [
        # A data role at resource group level works on the RBAC vault only.
        role("Key Vault Secrets User", "rg", "resource group", ["can_read_secrets"], ["app"]),
        # Control works on every vault, here eligible only.
        role("Owner", "mg", "management group", ["can_assign_roles", "can_manage_vault"], ["mi"], "eligible"),
        role("Key Vault Reader", "mg", "management group", ["can_list_secrets"], ["mi"]),
        # Access policies count only on vaults that use them.
        policy(["can_list_secrets", "can_read_secrets"], "app", ["old", "rbac"]),
        role("Key Vault Secrets Officer", "sub", "subscription", ["can_read_secrets", "can_modify_secrets"], ["admins"]),
    ]
    return VaultAccess(VAULTS, grants, {"admins": [("alice", 2)]}, nodes)


def test_grants_count_only_where_the_vault_honours_them():
    m = model()
    app = next(r for r in m.principals if r["name"] == "app")
    # Secrets User on the RBAC vault, access policy on the legacy one: two vaults, not three.
    assert (app["level"], app["read_vaults"], app["vaults"], app["paths"]) == ("read secrets", 2, 2, 2)
    paths = {p["grant"]: p for p in m.path_rows(app["key"])}
    assert paths["Access policy"]["resource_names"] == ["kv-old"]
    assert paths["Key Vault Secrets User"]["resource_names"] == ["kv-rbac"]


def test_level_and_reach_come_from_the_same_access():
    mi = next(r for r in model().principals if r["name"] == "mi")
    assert (mi["kind"], mi["level"], mi["reach"], mi["status"]) == ("managed identity", "control", "management group", "eligible only")
    assert (mi["control_vaults"], mi["list_vaults"]) == (3, 1)  # list works on the RBAC vault only


def test_widest_scope_prefers_active_grants():
    nodes = {"app": node("sp", "app")}
    grants = [role("Owner", "mg", "management group", ["can_assign_roles"], ["app"], "conditional"),
              role("Contributor", "rg", "resource group", ["can_manage_vault"], ["app"])]
    app = VaultAccess(VAULTS, grants, {}, nodes).principals[0]
    assert (app["level"], app["reach"], app["status"], app["control_vaults"]) == ("control", "resource group", "active", 3)


def test_people_get_access_through_groups_and_filters_include_stronger_holders():
    m = model()
    alice = next(r for r in m.principals if r["name"] == "alice")
    assert (alice["kind"], alice["level"], alice["via"], alice["reach"]) == ("person", "change", "group", "subscription")
    path = m.path_rows(alice["key"])[0]
    assert (path["via"], path["nested"], path["access"]) == ("admins", True, ["change", "read secrets"])
    # "Can read secrets" includes those whose strongest access is change.
    assert {r["name"] for r in m.select({"can": "read secrets"})} == {"app", "alice"}
    assert [r["name"] for r in m.select({"level": "read secrets"})] == ["app"]
    assert [r["name"] for r in m.select({}, search="ALI")] == ["alice"]
    assert {(g["kind"], g["n"]) for g in m.groups({})} == {("application", 1), ("managed identity", 1), ("person", 1)}


def test_resources_of_unavailable_subscriptions_are_left_out():
    from app.integrations.azure.services.resource_access import RESOURCES

    assert "coverage, '') <> 'Unavailable'" in RESOURCES and "incomplete" in RESOURCES


SUB = "/subscriptions/s"
AKS = SUB + "/resourcegroups/r/providers/microsoft.containerservice/managedclusters/"
STORAGE = SUB + "/resourcegroups/r/providers/microsoft.storage/storageaccounts/"


def resource(arm, **settings):
    return {"id": arm, "name": arm.rsplit("/", 1)[-1], "arm_id": arm, "scopes": ["sub"], **settings}


def access(spec, resources, *assignments, extra=()):
    """Rows by principal name, from role definitions given as (actions, data actions)."""
    roles, rows, nodes = [], [], {}
    for i, (who, arm, allowed, data) in enumerate(assignments):
        roles.append({"id": i, "name": f"role {i}", "capabilities": None,
                      "permissions": [{"actions": allowed, "dataActions": data}]})
        rows.append({"role": i, "scope": "sub" if arm is None else "element", "scope_name": (arm or "sub").rsplit("/", 1)[-1],
                     "scope_arm_id": arm or SUB, "scope_kind": "subscription" if arm is None else None,
                     "status": "active", "holders": [who]})
        nodes[who] = node("sp", who)
    caps = {r["id"]: has for r in roles if (has := spec.role_caps(r))}
    grants = [*spec_grants(spec, {r["id"]: r["name"] for r in roles}, caps, rows), *extra]
    nodes["admins"], nodes["bot"] = node("group", "admins"), node("sp", "bot")
    model = AccessModel(spec, resources, grants, {"admins": [("bot", 1)]}, nodes)
    return model, {r["name"]: r for r in model.principals}


def test_cluster_settings_decide_who_is_admin():
    clusters = [
        resource(AKS + "plain", settings_known=True, local_accounts=True, entra=False, azure_rbac=False),
        resource(AKS + "entra", settings_known=True, local_accounts=True, entra=True, azure_rbac=False),
        resource(AKS + "strict", settings_known=True, local_accounts=False, entra=True, azure_rbac=True),
    ]
    aks = "Microsoft.ContainerService/managedClusters/"
    named = {"name": "Cluster admin setting", "caps": ["is_named_cluster_admin"], "scope": None, "scope_name": None,
             "scope_arm_id": None, "scope_kind": "cluster", "status": "active", "holders": ["admins"],
             "resources": [AKS + "strict"]}
    model, rows = access(
        CLUSTERS, clusters,
        ("contributor", None, ["*"], []),
        ("user", None, [aks + "listClusterUserCredential/action"], []),
        ("runner", AKS + "entra", [aks + "runcommand/action"], []),
        ("rbac", None, [], [aks + "*"]),
        ("tenant", AKS + "strict/namespaces/team", [], [aks + "*"]),
        ("reader", None, ["*/read"], []),
        extra=[named])
    # The admin credential works unless local accounts are off; control works everywhere.
    assert (rows["contributor"]["admin_clusters"], rows["contributor"]["control_clusters"]) == (2, 3)
    # The user credential is admin only without Entra; elsewhere it just connects.
    assert (rows["user"]["level"], rows["user"]["admin_clusters"], rows["user"]["connect_clusters"]) == ("cluster admin", 1, 3)
    assert rows["runner"]["level"] == "connect"
    # Azure roles for Kubernetes work only where the cluster uses them.
    assert (rows["rbac"]["level"], rows["rbac"]["clusters"]) == ("cluster admin", 1)
    # In one namespace they never make a cluster admin.
    assert (rows["tenant"]["level"], rows["tenant"]["reach"]) == ("change workloads", "namespace")
    assert model.path_rows("tenant")[0]["scope"] == "strict/team"
    # Members of a group named in the cluster's settings are admins without any Azure role.
    assert (rows["bot"]["level"], rows["bot"]["via"]) == ("cluster admin", "group")
    assert model.path_rows("bot")[0]["type"] == "cluster admin setting"
    assert "reader" not in rows
    metrics, findings = model.spec.summary(model, model.principals)
    assert metrics["Service principals in control"] == 4
    assert any(f.startswith("2 clusters decide access") for f in findings)


def test_unknown_cluster_settings_count_as_if_grants_work():
    aks = "Microsoft.ContainerService/managedClusters/"
    model, rows = access(CLUSTERS, [resource(AKS + "new")], ("app", None, [aks + "listClusterAdminCredential/action"], []))
    assert rows["app"]["level"] == "cluster admin"
    assert "not collected yet" in model.spec.summary(model, model.principals)[1][0]


def test_storage_keys_need_shared_key_access_and_containers_stay_narrow():
    accounts = [resource(STORAGE + "keys", settings_known=True, shared_key=True, public_blobs=True),
                resource(STORAGE + "entra", settings_known=True, shared_key=False)]
    st = "Microsoft.Storage/storageAccounts/"
    blob = st + "blobServices/containers/blobs/"
    model, rows = access(
        ACCOUNTS, accounts,
        ("keys", None, [st + "listKeys/action"], []),
        ("contributor", None, ["Microsoft.Storage/*"], []),
        ("reader", None, [], [blob + "read"]),
        ("container", STORAGE + "entra/blobservices/default/containers/logs", ["*"], [blob + "read", blob + "write"]),
        ("locked", STORAGE + "entra", [st + "listKeys/action"], []))
    assert (rows["keys"]["level"], rows["keys"]["key_accounts"]) == ("account keys", 1)
    assert (rows["contributor"]["control_accounts"], rows["contributor"]["key_accounts"]) == (2, 1)
    assert (rows["reader"]["level"], rows["reader"]["read_accounts"]) == ("read data", 2)
    # Everything on one container is data access there, not control of the account.
    assert (rows["container"]["can"], rows["container"]["reach"]) == (["change data", "read data"], "container or share")
    assert "locked" not in rows
    metrics, findings = model.spec.summary(model, model.principals)
    assert metrics == {"Principals": 4, "Can read data": 4, "Can control accounts": 1, "Control from MG or subscription": 1}
    assert any("1 storage accounts allow containers" in f for f in findings)


def test_settings_are_stored_with_the_defaults_azure_applies():
    from app.integrations.azure.neo4j_batch_service import normalize

    def stored(arm, kind, settings):
        return normalize(1, "s", "resources", {"id": arm, "type": kind, "settings": settings})

    kind = "microsoft.containerservice/managedclusters"
    row = stored(AKS + "c", kind, {"disableLocalAccounts": None, "aadProfile": {"adminGroupObjectIDs": ["ABC"]}})
    assert (row["local_accounts"], row["entra"], row["azure_rbac"], row["admin_principals"]) == (True, True, False, ["abc"])
    row = stored(AKS + "c", kind, {"disableLocalAccounts": True, "aadProfile": None})
    assert (row["local_accounts"], row["entra"], row["admin_principals"]) == (False, False, [])
    row = stored(STORAGE + "a", "microsoft.storage/storageaccounts", {"allowSharedKeyAccess": None, "defaultAction": "Deny"})
    assert (row["shared_key"], row["public_blobs"], row["network_open"]) == (True, False, False)
    assert "settings_known" not in stored(AKS + "c", kind, None)


def test_service_principal_filter_leaves_people_out():
    m = model()
    assert {r["name"] for r in m.select({"kind": "service principal"})} == {"app", "mi"}
