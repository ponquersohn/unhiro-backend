"""Additional Entra attributes: what is read, how it is flattened, what the writer gets.

All data is synthetic.
"""

import asyncio
import json
from unittest.mock import MagicMock
from urllib.parse import unquote

import httpx

from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService
from app.integrations.entraid.services.attributes import Plan, plan_for, property_name, stored
from app.integrations.entraid.services.entra_collector import EntraIDCollector
from tests.test_entra_http import credential

from app.integrations.entraid.services.graph_http import GraphHttp

EXTENSION = "extension_0123456789abcdef0123456789abcdef_costCenter"
HIRED = "extension_0123456789abcdef0123456789abcdef_contractEnd"


def tenant(denied=(), requests=None):
    """A Graph double: two extensions, probes for `denied` fields answer 403."""

    def handler(request: httpx.Request):
        url = unquote(str(request.url))
        if requests is not None:
            requests.append(url)
        if request.url.path.endswith("/getAvailableExtensionProperties"):
            return httpx.Response(200, json={"value": [
                {"name": EXTENSION, "dataType": "String", "targetObjects": ["User", "Application"]},
                {"name": HIRED, "dataType": "DateTime", "targetObjects": ["User"]},
            ]})
        if "$top=1&" in url and any(field in url for field in denied):
            return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied", "message": "no"}})
        if request.url.path.endswith("/users"):
            return httpx.Response(200, json={"value": [{
                "id": "u1", "userPrincipalName": "ada@example.com", "displayName": "Ada",
                "employeeType": "Contractor", "proxyAddresses": ["SMTP:ada@example.com"],
                "onPremisesExtensionAttributes": {"extensionAttribute1": "Tier0", "extensionAttribute2": None},
                "customSecurityAttributes": {"Security": {
                    "@odata.type": "#microsoft.graph.customSecurityAttributeValue",
                    "Tier@odata.type": "#Collection(String)", "Tier": ["Zero", "One"], "Owner": "platform",
                }},
                "signInActivity": {"lastSignInDateTime": "2026-12-01T10:00:00Z", "lastSignInRequestId": "r1"},
                EXTENSION: "CC-42", HIRED: "2027-01-31T00:00:00Z",
            }]})
        if request.url.path.endswith("/applications") and "$select=id," in url:
            return httpx.Response(200, json={"value": [{"id": "a1", EXTENSION: "CC-7"}]})
        if request.url.path.endswith("/applications"):
            return httpx.Response(200, json={"value": [{
                "id": "a1", "appId": "app-1", "displayName": "Payroll", "tags": ["HideApp"],
                "web": {"redirectUris": ["https://example.com/cb"],
                        "implicitGrantSettings": {"enableIdTokenIssuance": True, "enableAccessTokenIssuance": False}},
                "optionalClaims": {"idToken": [{"name": "groups", "essential": False}]},
            }]})
        return httpx.Response(200, json={"value": []})

    return GraphHttp(credential(), transport=httpx.MockTransport(handler))


def run(coro):
    return asyncio.run(coro)


def by_name(extra):
    return dict(zip(extra["names"], (extra["props"][k] for k in extra["keys"])))


async def users(plan, requests=None, denied=()):
    graph = tenant(denied, requests)
    await plan.prepare(graph)
    collector = EntraIDCollector(credential=credential(), attributes=plan)
    collector.graph = graph
    rows = [u async for kind, page in collector.stream_all_users() for u in page]
    return rows


def test_off_unless_turned_on():
    assert plan_for({}) is None
    assert plan_for({"collect_attributes": False, "attribute_names": ["x"]}) is None
    assert plan_for({"collect_attributes": True}).filters == []


def test_user_attributes_of_every_kind():
    requests = []
    [user] = run(users(Plan(), requests))
    values = by_name(user["extra"])
    assert values["employeeType"] == "Contractor"
    assert values["proxyAddresses"] == ["SMTP:ada@example.com"]
    assert values["extensionAttribute1"] == "Tier0"
    assert "extensionAttribute2" not in values  # empty values are not stored
    assert values["customSecurityAttributes.Security.Tier"] == ["Zero", "One"]
    assert values["customSecurityAttributes.Security.Owner"] == "platform"
    assert values["signInActivity.lastSignInDateTime"] == "2026-12-01T10:00:00Z"
    assert values[EXTENSION] == "CC-42"
    assert not any("@odata" in name for name in values)
    keys = dict(zip(user["extra"]["names"], user["extra"]["keys"]))
    assert keys[EXTENSION] == "extra_ext_cost_center"
    assert keys["customSecurityAttributes.Security.Tier"] == "extra_csa_security_tier"
    assert keys["extensionAttribute1"] == "extra_extension_attribute1"
    # Timestamps become native DateTime on write: by name, or by the extension's type.
    assert set(user["extra"]["dates"]) == {keys["signInActivity.lastSignInDateTime"], keys[HIRED]}
    listing = next(u for u in requests if "/users?$select=" in u)
    assert "customSecurityAttributes" in listing and EXTENSION in listing and "signInActivity" in listing
    assert "$top=500" in listing  # Graph's limit with sign-in activity


def test_denied_fields_are_left_out_not_fatal():
    plan = Plan()
    requests = []
    [user] = run(users(plan, requests, denied=("signInActivity",)))
    assert "user.signInActivity" in plan.skipped
    listing = next(u for u in requests if "/users?$select=" in u)
    assert "signInActivity" not in listing and "$top=999" in listing
    assert by_name(user["extra"])["employeeType"] == "Contractor"


def test_names_limit_what_is_read_and_kept():
    plan = Plan(["extensionAttribute1", "customSecurityAttributes.Security", "EMPLOYEETYPE"])
    requests = []
    [user] = run(users(plan, requests))
    assert set(by_name(user["extra"])) == {
        "extensionAttribute1", "employeeType",
        "customSecurityAttributes.Security.Tier", "customSecurityAttributes.Security.Owner",
    }
    listing = next(u for u in requests if "/users?$select=" in u)
    assert "signInActivity" not in listing and EXTENSION not in listing and "proxyAddresses" not in listing
    assert not any("$top=1&" in u for u in requests)  # nothing asked needs a probe


def test_application_attributes_and_extensions():
    plan = Plan()
    graph = tenant()
    run(plan.prepare(graph))
    collector = EntraIDCollector(credential=credential(), attributes=plan)
    collector.graph = graph
    [app] = run(collector._collect_all_apps_streaming())
    values = by_name(app["extra"])
    assert values["tags"] == ["HideApp"]
    assert values["web.implicitGrantSettings.enableIdTokenIssuance"] is True
    assert values["web.implicitGrantSettings.enableAccessTokenIssuance"] is False
    assert "web.redirectUris" not in values  # stored by the poll already
    assert json.loads(values["optionalClaims.idToken"][0]) == {"essential": False, "name": "groups"}
    assert values[EXTENSION] == "CC-7"
    assert app["display_name"] == "Payroll"


def test_no_plan_changes_nothing():
    requests = []
    graph = tenant(requests=requests)
    collector = EntraIDCollector(credential=credential())
    collector.graph = graph

    async def collect():
        return [u async for kind, page in collector.stream_all_users() for u in page]

    [user] = run(collect())
    assert "extra" not in user
    assert "customSecurityAttributes" not in next(u for u in requests if "/users?" in u)


def test_too_many_extensions_are_cut_with_a_reason():
    plan = Plan()
    plan.extensions["user"] = [f"extension_{'0' * 32}_field{i:04d}" for i in range(400)]
    plan._fit("user")
    assert 0 < len(plan.extensions["user"]) < 400
    assert len(plan.select("user")) < 6100
    assert any("too many" in reason for reason in plan.skipped.values())


def test_property_names():
    assert property_name("employeeHireDate") == "extra_employee_hire_date"
    assert property_name("web.implicitGrantSettings.enableIdTokenIssuance") == \
        "extra_web_implicit_grant_settings_enable_id_token_issuance"
    assert property_name("extension_abc_custom") == "extra_extension_abc_custom"  # not an app id


def test_mixed_lists_and_objects_are_storable():
    assert Plan._storable([1, "a"]) == ["1", "a"]
    assert Plan._storable({"a": 1}) == '{"a": 1}'
    assert Plan._storable([]) is None and Plan._storable("") is None
    assert Plan._storable(0) == 0 and Plan._storable(False) is False


def test_writer_replaces_and_clears_attributes():
    service = Neo4jBatchService(MagicMock())
    service._run_count = MagicMock(return_value=1)
    users = [
        {"id": "u1", "extra": {"keys": ["extra_a"], "names": ["a"], "props": {"extra_a": 1}, "dates": []}},
        {"id": "owner-only"},  # read as an owner: keeps whatever it had
    ]
    service.write_extra_attributes("user", service._extra_rows(users), 7)
    query, params = service._run_count.call_args.args
    assert params == {"platform": 7, "nodes": [{"id": "u1", "keys": ["extra_a"], "names": ["a"],
                                                "props": {"extra_a": 1}, "dates": []}]}
    assert "SET n[k] = null" in query and "datetime(n[k])" in query
    service._run_count.reset_mock()
    assert service.write_extra_attributes("user", [], 7) == 0
    service._run_count.assert_not_called()
    service.clear_extra_attributes(["user", "application"], 7)
    assert [c.args[0].split("{")[0].split(":")[1] for c in service._run_count.call_args_list] == \
        ["EntraIDUser ", "EntraIDAppRegistration "]


def test_stored_attributes_for_the_blade():
    from datetime import datetime, timezone

    from neo4j.time import DateTime

    stamp = DateTime.from_native(datetime(2026, 12, 1, 10, tzinfo=timezone.utc))

    neo4j = MagicMock()
    neo4j.execute_query.return_value = [{"attributes": [{"name": "employeeType", "value": "Contractor"},
                                                        {"name": "signInActivity.lastSignInDateTime", "value": stamp}]}]
    assert stored(neo4j, "EntraIDUser", "object_id", "u1", 3) == [
        {"name": "employeeType", "value": "Contractor"},
        {"name": "signInActivity.lastSignInDateTime", "value": "2026-12-01T10:00:00+00:00"},
    ]
    assert stored(neo4j, "EntraIDUser", "object_id", "u1", None) == []
