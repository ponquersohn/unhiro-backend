"""Agreement between native Azure reports and the resource evaluator."""

import json

from app.integrations.azure.services.access_specs import ACCOUNTS, VAULTS
from app.integrations.azure.services.reach_report import (
    ReachReport,
    report_grants,
    role_caps,
)
from app.services.graph.catalog import Filters


def resource(spec, name, **settings):
    return {
        "id": name,
        "uid": name,
        "platform": 7,
        "name": name,
        "type": spec.type,
        "arm_id": "/" + name,
        "authorization_complete": True,
        "scopes": ["sub"],
        "denies": [],
        **settings,
    }


def role(spec, permissions, status="active"):
    detail = {"permissions": [permissions]}
    record = {**detail, "name": "Custom", "detail": json.dumps(detail)}
    row = {
        "role": "r",
        "scope": "sub",
        "scope_kind": "subscription",
        "scope_name": "test",
        "scope_arm_id": "/subscriptions/test",
        "holders": ["g"],
        "status": status,
    }
    return next(report_grants(spec, {"r": record}, {"r": role_caps(spec, record)}, [row]))


def report(spec, resources, grants):
    nodes = {
        "g": {"name": "Readers", "labels": ["EntraIDGroup"], "object_id": "g"},
        "u": {"name": "First", "labels": ["EntraIDUser"], "object_id": "u", "memberships": ["g", "extra"]},
        "v": {"name": "Second", "labels": ["EntraIDUser"], "object_id": "v", "memberships": ["g"]},
    }
    return ReachReport(spec, resources, grants, {"g": [("u", 1), ("v", 2)]}, nodes)


def test_keys_are_control_and_member_denies_are_specific():
    grant = role(ACCOUNTS, {"actions": ["Microsoft.Storage/storageAccounts/listKeys/action"]})
    deny = json.dumps({"principals": [{"id": "extra"}], "permissions": [{"actions": ["*"]}], "scope": "/a"})
    m = report(
        ACCOUNTS,
        [
            resource(ACCOUNTS, "a", shared_key=True, denies=[deny]),
            resource(ACCOUNTS, "b", shared_key=False),
            resource(ACCOUNTS, "c", shared_key=None),
        ],
        [grant],
    )
    assert m.by_key["v"]["control_accounts"] == m.by_key["v"]["key_accounts"] == 2
    assert m.by_key["u"]["control_accounts"] == 1
    assert m.by_key["u"]["certainty"] == "Unknown"
    assert m.filtered(Filters(certainty="Confirmed")).by_key.keys() == {"v"}
    for family in ("Control", "Read", "Write"):
        selected = m.filtered(Filters(family=family, certainty="Confirmed"))
        path = selected.path_rows("v", 10)[0]
        assert path["nested"] and path["via"] == "Readers"
        assert path["resource_names"] == ["a"]
        assert path["targets"] == [{"uid": "a", "platform_id": 7}]
        assert path["evidence"][0]["relationship_kind"] == "CAN_MANAGE_CREDENTIALS"
        assert path["evidence"][0]["indices"] == [0]


def test_vault_roles_and_policy_keep_their_own_capabilities():
    grant = role(
        VAULTS,
        {
            "dataActions": [
                "Microsoft.KeyVault/vaults/keys/sign/action",
                "Microsoft.KeyVault/vaults/keys/decrypt/action",
            ]
        },
        "conditional",
    )
    policy = {
        "mode": "policy",
        "policy": json.dumps({"permissions": {"secrets": ["get"]}}),
        "role": None,
        "scope": "old",
        "scope_arm_id": "/old",
        "scope_kind": "vault",
        "scope_name": "old",
        "holders": ["g"],
        "name": "Access policy",
        "status": "active",
    }
    m = report(
        VAULTS,
        [resource(VAULTS, "current", rbac=True), resource(VAULTS, "old", legacy=True, rbac=False)],
        [grant, policy],
    )
    row = m.by_key["u"]
    assert row["control_vaults"] == row["decrypt_vaults"] == row["read_vaults"] == 1
    assert row["certainty"] == "Potential" and row["status"] == "conditional"
    assert m.filtered(Filters(family="Control", certainty="Confirmed")).principals == []
    path = m.filtered(Filters(family="Control")).path_rows("u", 10)[0]
    assert path["resource_names"] == ["current"]
    assert path["capabilities"] == ["can_sign"]
    assert path["evidence"][0]["relationship_kind"] == "CAN_USE_SIGNING_KEY"
    assert m.filtered(Filters(certainty="Confirmed")).path_rows("u")[0]["type"] == "access policy"
    assert m.path_rows("u", 0)[0]["resource_names"] == []


def test_management_write_is_distinct_from_data_read():
    grant = role(ACCOUNTS, {"actions": ["Microsoft.Storage/storageAccounts/write"]})
    m = report(ACCOUNTS, [resource(ACCOUNTS, "a")], [grant])
    assert m.filtered(Filters(family="Read")).principals == []
    assert m.filtered(Filters(family="Write")).by_key["u"]["level"] == "manage account"


def test_equivalent_policy_paths_keep_individual_vault_decisions():
    from app.integrations.azure.services.access_specs import _policies

    class Graph:
        def execute_query(self, query):
            for vault in ("one", "two"):
                yield {
                    "holder": "g",
                    "platform": 7,
                    "conditional": False,
                    "vault": vault,
                    "policy": json.dumps({"permissions": {"secrets": ["get"]}}),
                }

    vaults = [
        resource(VAULTS, "one", legacy=True, rbac=False),
        resource(VAULTS, "two", legacy=True, rbac=False, authorization_complete=False),
    ]
    m = report(VAULTS, vaults, _policies(Graph(), vaults))
    assert m.by_key["v"]["paths"] == 1
    assert m.by_key["v"]["vaults"] == 2
    assert m.filtered(Filters(certainty="Unknown")).path_rows("v", 5)[0]["resource_names"] == ["two"]
    assert m.filtered(Filters(certainty="Confirmed")).path_rows("v", 5)[0]["resource_names"] == ["one"]


def test_direct_assignments_stop_at_group_and_retain_disabled_or_unresolved_grants():
    grant = role(ACCOUNTS, {"actions": ["Microsoft.Storage/storageAccounts/listKeys/action"]})
    grant.update(
        scope_kind="management group",
        scope_name="Core",
        scope_arm_id="/mg/core",
        platform=3,
        assignments=[("g", "a1", "g", "/mg/core"), ("g", "a2", "g", "/mg/core"), (None, "a3", "gone", "/mg/core")],
    )
    m = report(ACCOUNTS, [resource(ACCOUNTS, "a", shared_key=False)], [grant])
    assert not m.principals
    assert len(m.direct.principals) == 2
    assert m.direct.select({"kind": "service principal"}) == []
    group = m.direct.by_key["g"]
    assert group["kind"] == "group" and group["paths"] == 2
    assert group["control_accounts"] == 1
    assert sum(r["n"] for r in m.direct.groups({})) == 2
    assert {p["grant_id"] for p in m.direct.path_rows("g")} == {"a1", "a2"}
    page = m.grants.page({"grant_scope": "management group"}, "", 1, 25)
    assert page["total"] == 3 and page["groups"] == 1
    assert {r["principal_kind"] for r in page["items"]} == {"Group", "Unresolved"}
    assert page["scopes"] == {"3:/mg/core": "Core"}
    filtered = m.grants.page({"scope_key": "3:/mg/core", "holder_kind": "Group"}, "readers", 1, 1)
    assert filtered["total"] == 2 and filtered["more"]
    assert filtered["items"][0]["grant_id"] == "a1"
    assert not m.grants.page({"grant_scope": "subscription"}, "", 1, 10)["total"]


def test_grant_view_presents_each_policy_at_its_vault():
    from app.integrations.azure.services.access_specs import _policies

    class Graph:
        def execute_query(self, query):
            for vault in ("one", "two"):
                yield {
                    "holder": "g",
                    "platform": 7,
                    "conditional": True,
                    "vault": vault,
                    "grant_id": vault + "/policy",
                    "policy": json.dumps({"permissions": {"secrets": ["get"]}}),
                }

    vaults = [resource(VAULTS, v, legacy=True, rbac=False) for v in ("one", "two")]
    m = report(VAULTS, vaults, _policies(Graph(), vaults))
    assert m.by_key["v"]["paths"] == 1
    assert m.direct.by_key["g"]["read_vaults"] == 2
    assert m.direct.by_key["g"]["certainty"] == "Potential"
    assert [p["resource_names"] for p in m.direct.path_rows("g")] == [["one"], ["two"]]
    rows = list(m.grants.select({"grant_status": "conditional"}, "get"))
    assert [r.scope for r in rows] == ["one", "two"]
    assert all(r.principal_kind == "Group" and r.role == "Access policy" for r in rows)

def test_grant_scope_filters_apply_before_ranking_and_preserve_zero_resource_grants(monkeypatch):
    from app.api.v1 import reports

    read = role(VAULTS, {"dataActions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action"]})
    read.update(platform=7, assignments=[("g", "r", "g", "/sub")])
    control = role(VAULTS, {"actions": ["Microsoft.Authorization/roleAssignments/write"]})
    control.update(scope_kind="management group", scope="mg", scope_name="Core", platform=7,
                   assignments=[("g", "c", "g", "/mg")])
    report_model = report(VAULTS, [resource(VAULTS, "one", legacy=False, rbac=True)], [read, control])
    monkeypatch.setattr(reports, "access_models", lambda: {VAULTS.slug: report_model})
    assert reports.access_report(VAULTS.slug, {})["metrics"]["Principals"] == 2
    params = {"view": "grants"}
    assert reports.access_report(VAULTS.slug, params)["metrics"]["Principals"] == 1
    params["grant_scope"] = "management group"
    summary = reports.access_report(VAULTS.slug, params)
    assert summary["scopes"] == {"7:/mg": "Core"}
    assert summary["metrics"]["Granted control"] == 1
    direct = reports.access_model(VAULTS.slug, params)
    assert direct.by_key["g"]["vaults"] == 0
    assert direct.path_rows("g")[0]["grant_id"] == "c"
    params.update(grant_scope="subscription", scope_key="7:/sub", family="Read")
    selected = reports.access_model(VAULTS.slug, params)
    assert selected.by_key["g"]["level"] == "read secrets"
    assert selected.by_key["g"]["paths"] == 1
    assert selected.path_rows("g")[0]["grant_id"] == "r"
