"""Inventory overview builders: pure aggregation helpers and the Redis cache."""

import json

from app.integrations.azure.services import overview as azure
from app.integrations.entraid.services import overview as entra
from app.services import overview as overviews


def test_azure_access_groups_principals_scopes_and_roles():
    rows = [
        {"kind": "EntraIDGroup", "level": "subscription", "role": "r1", "total": 5},
        {"kind": "EntraIDUser", "level": "resource", "role": "r2", "total": 2},
        {"kind": None, "level": "management_group", "role": "r1", "total": 1},
    ]
    roles = [{"uid": "r1", "name": "Reader", "builtin": True}, {"uid": "r2", "name": "Mine", "builtin": False}]
    out = azure._access(rows, roles)
    assert out["assignments"] == 8
    assert {p["value"]: p["total"] for p in out["principals"]} == {
        "group": 5, "service_principal": 0, "user": 2, "unresolved": 1,
    }
    assert [s["value"] for s in out["scopes"]] == ["management_group", "subscription", "resource_group", "resource"]
    assert out["top_roles"][0] == {"uid": "r1", "name": "Reader", "builtin": True, "total": 6}
    assert out["role_definitions"] == {"total": 2, "builtin": 1, "custom": 1}


def test_azure_resources_merge_case_variants_and_mark_unassessed():
    out = azure._resources(
        [{"value": "microsoft.keyvault/vaults", "total": 2}, {"value": "microsoft.keyvault/vaults", "total": 1}],
        [{"value": "eastus", "total": 3}],
        [{"risk_level": None, "coverage": "Stale", "total": 2}, {"risk_level": "high", "coverage": "Partial", "total": 1}],
    )
    assert out["total"] == 3
    assert out["types"] == [{"value": "microsoft.keyvault/vaults", "total": 3}]
    assert {r["value"] for r in out["risk"]} == {"unassessed", "high"}


def test_azure_vaults_and_findings_order():
    vaults = azure._vaults(
        [
            {"rbac": True, "public_network": False, "purge_disabled": False, "secret_readers": False, "total": 2},
            {"rbac": False, "public_network": True, "purge_disabled": True, "secret_readers": False, "total": 3},
        ],
        40,
    )
    assert vaults == {
        "total": 5, "rbac": 2, "access_policies": 3, "public_network": 3,
        "purge_disabled": 3, "secret_readers": 0, "access_policy_entries": 40,
    }
    findings = azure._findings([
        {"rule_id": "a", "rule": "Legacy", "risk_level": "medium", "objects": 9},
        {"rule_id": "b", "rule": "Public", "risk_level": "high", "objects": 1},
    ])
    assert [f["rule"] for f in findings] == ["Public", "Legacy"]


def test_entra_credentials_and_service_principals():
    creds = entra._credentials([
        {"kind": "secret", "state": "valid", "long_lived": True, "total": 3},
        {"kind": "secret", "state": "expired", "long_lived": True, "total": 4},
        {"kind": "certificate", "state": "expiring", "long_lived": False, "total": 1},
    ])
    assert creds["total"] == 8 and creds["secrets"] == 7 and creds["certificates"] == 1
    assert creds["long_lived_active"] == 3  # expired long-lived credentials don't count
    assert [s["value"] for s in creds["states"]] == ["valid", "expiring", "expired"]

    sps = entra._service_principals([
        {"type": "Application", "publisher": "third_party", "enabled": True, "total": 2},
        {"type": "ManagedIdentity", "publisher": "n/a", "enabled": False, "total": 5},
    ])
    assert sps["disabled"] == 5
    assert {p["value"]: p["total"] for p in sps["publishers"]} == {"tenant": 0, "third_party": 2, "microsoft": 0}


class FakeRedis:
    def __init__(self):
        self.store = {}

    def get(self, key):
        return self.store.get(key)

    def setex(self, key, ttl, value):
        self.store[key] = value


def test_cache_serves_until_refresh(monkeypatch):
    redis = FakeRedis()
    calls = []
    monkeypatch.setattr(overviews, "_redis", lambda: redis)
    monkeypatch.setitem(overviews.BUILDERS, "fake", lambda graph, pid: calls.append(pid) or {"n": len(calls)})

    first = overviews.get(None, "fake", 7)
    assert first["n"] == 1 and "generated_at" in first
    assert overviews.get(None, "fake", 7)["n"] == 1  # cached
    assert overviews.get(None, "fake", 7, refresh=True)["n"] == 2
    assert json.loads(redis.store["overview:v2:fake:7"])["n"] == 2


def test_cache_failure_falls_back_to_building(monkeypatch):
    def broken():
        raise ConnectionError("down")

    monkeypatch.setattr(overviews, "_redis", broken)
    monkeypatch.setitem(overviews.BUILDERS, "fake", lambda graph, pid: {"ok": True})
    assert overviews.get(None, "fake", 1)["ok"] is True
