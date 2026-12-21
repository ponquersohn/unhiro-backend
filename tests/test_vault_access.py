"""Key vault access model: which grants work where, and how a principal is summarised."""
from app.integrations.azure.services.vault_access import VaultAccess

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
            "scope_kind": kind, "status": status, "holders": holders, "vaults": []}


def policy(caps, holder, vaults, status="active"):
    return {"name": "Access policy", "caps": caps, "scope": None, "scope_name": None, "scope_arm_id": None,
            "scope_kind": "vault", "status": status, "holders": [holder], "vaults": vaults}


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
    assert paths["Access policy"]["vault_names"] == ["kv-old"]
    assert paths["Key Vault Secrets User"]["vault_names"] == ["kv-rbac"]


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


def test_vaults_of_unavailable_subscriptions_are_left_out():
    from app.integrations.azure.services.vault_access import VAULTS

    assert "coverage, '') <> 'Unavailable'" in VAULTS and "incomplete" in VAULTS
