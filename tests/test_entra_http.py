"""Graph httpx client, SDK-style object view, and JSON → writer-dict parity.

`fixtures/graph/expected.json` was produced by the previous msgraph-SDK code path
from `fixtures/graph/pages.json` (synthetic data); the httpx collector must
produce identical dicts.
"""

import os
import asyncio
import json
import time
import uuid
from pathlib import Path
from types import SimpleNamespace as NS
from urllib.parse import unquote

import httpx
import pytest

from app.integrations.entraid.services import entra_collector as collector_module
from app.integrations.entraid.services.entra_collector import USER_DIRECTORY_FIELDS, EntraIDCollector
from app.integrations.entraid.services.graph_http import GraphError, GraphHttp, GraphObject

FIXTURES = Path(__file__).parent / "fixtures" / "graph"
PAGES = json.loads((FIXTURES / "pages.json").read_text())
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())
GRAPH_SP = "dddddddd-0000-0000-0000-000000000001"


def credential(calls=None, lifetime=3600):
    def get_token(*scopes):
        if calls is not None:
            calls.append(scopes)
        return NS(token=f"token-{len(calls or [])}", expires_on=time.time() + lifetime)

    return NS(get_token=get_token)


def graph(handler, cred=None):
    return GraphHttp(cred or credential(), transport=httpx.MockTransport(handler))


def run(coro):
    return asyncio.run(coro)


def fixture_route(request):
    path, query = request.url.path, unquote(str(request.url))
    if path.endswith("/applications"):
        return PAGES["applications"]
    if path.endswith("/servicePrincipals") and "appId eq" in query:
        return {"value": [{"id": GRAPH_SP}]}
    if path.endswith("/servicePrincipals"):
        return PAGES["service_principals"]
    if path.endswith(f"/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo"):
        return PAGES["app_role_assignments"]
    if path.endswith("/users"):
        return PAGES["users"]
    if path.endswith("/groups/delta"):
        return PAGES["groups"]
    if path.endswith("/oauth2PermissionGrants"):
        return PAGES["grants"]
    if path.endswith("/owners"):
        return PAGES["owners"]
    raise AssertionError(f"unexpected request {request.url}")


def fixture_collector():
    collector = object.__new__(EntraIDCollector)
    collector._service_principal_cache = {}
    collector._delegated_grants = []
    collector.graph = graph(lambda request: httpx.Response(200, json=fixture_route(request)))
    return collector


def plain(value):
    return json.loads(json.dumps(value))


# ── Parity with the SDK path ─────────────────────────────────────────────────


def test_bulk_serializers_match_sdk_output():
    async def collect():
        c = fixture_collector()
        resources = await c.collect_all_resources_parallel()
        return {
            "applications": resources["applications"],
            "service_principals": resources["full_service_principals"],
            "delegated_grants": resources["delegated_grants"],
            "app_role_assignments": resources["app_role_assignments"],
            "users": [page async for page in c.stream_all_users()],
            "owners": await c.get_application_owners("11111111-1111-1111-1111-111111111111"),
        }

    actual = plain(run(collect()))
    for key, expected in EXPECTED.items():
        if key == "users":  # the SDK version never read the fields added since
            assert actual[key][0][1][0].keys() >= USER_DIRECTORY_FIELDS.keys()
            for _, users in actual[key]:
                for user in users:
                    for name in USER_DIRECTORY_FIELDS:
                        del user[name]
        if key != "groups":
            assert actual[key] == expected, key


def test_group_mapping_matches_sdk_output():
    (_, expected), = EXPECTED["groups"]
    assert [EntraIDCollector._group(g) for g in PAGES["groups"]["value"]] == expected["groups"]


# ── Directory: $batch member reads ─────────────────────────────────────────────


def test_group_members_batch_follows_pages_retries_throttled_and_skips_vanished(monkeypatch):
    async def no_sleep(seconds):
        pass

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    direct = []

    def handler(request):
        url = unquote(str(request.url))
        if request.method == "POST":
            subs = json.loads(request.content)["requests"]
            assert len(subs) <= 20
            responses = []
            for sub in subs:
                gid = sub["url"].split("/")[2]
                if gid == "gone":
                    responses.append({"id": sub["id"], "status": 404, "body": {"error": {"code": "Request_ResourceNotFound"}}})
                elif gid == "busy":
                    responses.append({"id": sub["id"], "status": 429, "headers": {"Retry-After": "3"}, "body": {}})
                elif gid == "big":
                    responses.append({"id": sub["id"], "status": 200, "body": {
                        "value": [{"@odata.type": "#microsoft.graph.user", "id": "u1"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/groups/big/members?$skiptoken=2"}})
                else:
                    responses.append({"id": sub["id"], "status": 200, "body": {"value": [
                        {"@odata.type": "#microsoft.graph.group", "id": "child"},
                        {"@odata.type": "#microsoft.graph.device", "id": "laptop"}]}})
            return httpx.Response(200, json={"responses": responses})
        direct.append(url)
        if "skiptoken" in url:
            return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp"}]})
        return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.user", "id": "u9"}]})

    collector = object.__new__(EntraIDCollector)
    collector.graph = graph(handler)
    stats = {}

    async def collect():
        ids = ["big", "gone", "busy"] + [f"g{i}" for i in range(40)]
        result = {}
        async for groups in collector.stream_group_members(ids, stats, concurrency=2):
            assert not result.keys() & groups.keys()  # each group once, complete
            result.update(groups)
        return result

    by_group = {gid: [(e["member_id"], e["member_type"]) for e in edges] for gid, edges in run(collect()).items()}
    assert by_group["big"] == [("u1", "user"), ("sp", "service_principal")]
    assert by_group["busy"] == [("u9", "user")]
    assert "gone" not in by_group
    assert by_group["g39"] == [("child", "group")]
    assert stats == {"vanished": 1, "unmodeled": 40, "retried": 1, "restarted": 0, "requeued": 0, "unread": []}


def test_expired_next_page_link_reads_the_group_again_from_the_start(monkeypatch):
    monkeypatch.setattr(collector_module, "RESTART_DELAYS", (0.0,))
    calls = []

    def handler(request):
        url = unquote(str(request.url))
        if request.method == "POST":
            sub = json.loads(request.content)["requests"][0]
            return httpx.Response(200, json={"responses": [{"id": sub["id"], "status": 200, "body": {
                "value": [{"@odata.type": "#microsoft.graph.user", "id": "stale"}],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/groups/big/members?$skiptoken=old"}}]})
        calls.append(url.split("/v1.0")[-1])
        if "skiptoken=old" in url:
            return httpx.Response(400, json={"error": {"code": "Directory_ExpiredPageToken", "message": "expired"}})
        if "skiptoken=new" in url:
            return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.user", "id": "u2"}]})
        return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.user", "id": "u1"}],
                                         "@odata.nextLink": "https://graph.microsoft.com/v1.0/groups/big/members?$skiptoken=new"})

    collector = object.__new__(EntraIDCollector)
    collector.graph = graph(handler)
    stats = {}

    async def collect():
        result = {}
        async for chunk in collector.stream_group_members(["big"], stats):
            result.update(chunk)
        return result

    result = run(collect())
    assert [e["member_id"] for e in result["big"]] == ["u1", "u2"]  # the first read is dropped
    assert calls[1] == "/groups/big/members?$select=id&$top=999" and stats["restarted"] == 1


def _members_of(handler, ids, stats):
    collector = object.__new__(EntraIDCollector)
    collector.graph = graph(handler)

    async def collect():
        result = {}
        async for chunk in collector.stream_group_members(ids, stats):
            result.update(chunk)
        return result

    return run(collect())


def _first_page(request, gid, link):
    sub = json.loads(request.content)["requests"][0]
    return httpx.Response(200, json={"responses": [{"id": sub["id"], "status": 200, "body": {
        "value": [{"@odata.type": "#microsoft.graph.user", "id": f"{gid}-1"}], "@odata.nextLink": link}}]})


def test_member_list_that_keeps_expiring_is_left_unread_and_the_rest_is_read(monkeypatch):
    monkeypatch.setattr(collector_module, "RESTART_DELAYS", (0.0,))
    monkeypatch.setattr(collector_module, "PAGE_RESTARTS", 2)
    expired = httpx.Response(400, json={"error": {"code": "Directory_ExpiredPageToken", "message": "expired"}})

    def handler(request):
        url = unquote(str(request.url))
        if request.method == "POST":
            ids = [json.loads(request.content)["requests"][i]["url"].split("/")[2] for i in range(2)]
            return httpx.Response(200, json={"responses": [
                {"id": "0", "status": 200, "body": {"value": [{"@odata.type": "#microsoft.graph.user", "id": "a"}],
                 "@odata.nextLink": f"https://graph.microsoft.com/v1.0/groups/{ids[0]}/members?$skiptoken=x"}},
                {"id": "1", "status": 200, "body": {"value": [{"@odata.type": "#microsoft.graph.user", "id": "b"}]}},
            ]})
        if "skiptoken" in url:
            return expired
        return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.user", "id": "a"}],
                                         "@odata.nextLink": "https://graph.microsoft.com/v1.0/groups/huge/members?$skiptoken=y"})

    stats = {}
    result = _members_of(handler, ["huge", "small"], stats)
    assert list(result) == ["small"]  # the unread group is not reported, so its edges stay
    assert stats["unread"] == ["huge"] and stats["restarted"] == 2


def test_next_page_link_that_waited_too_long_is_not_used(monkeypatch):
    monkeypatch.setattr(collector_module, "LINK_MAX_AGE", -1.0)
    calls = []

    def handler(request):
        url = unquote(str(request.url))
        if request.method == "POST":
            return _first_page(request, "g", "https://graph.microsoft.com/v1.0/groups/g/members?$skiptoken=old")
        calls.append(url.split("/v1.0")[-1])
        return httpx.Response(200, json={"value": [{"@odata.type": "#microsoft.graph.user", "id": "g-1"},
                                                   {"@odata.type": "#microsoft.graph.user", "id": "g-2"}]})

    stats = {}
    result = _members_of(handler, ["g"], stats)
    assert calls == ["/groups/g/members?$select=id&$top=999"]
    assert [e["member_id"] for e in result["g"]] == ["g-1", "g-2"]
    assert stats["requeued"] == 1 and stats["restarted"] == 0


def test_service_principal_groups_are_read_from_their_own_side():
    seen = []

    def handler(request):
        subs = json.loads(request.content)["requests"]
        seen.extend(sub["url"] for sub in subs)
        return httpx.Response(200, json={"responses": [
            {"id": sub["id"], "status": 200, "body": {"value": [{"id": "g1"}, {"id": "g2"}]}} for sub in subs]})

    collector = object.__new__(EntraIDCollector)
    collector.graph = graph(handler)

    async def collect():
        result = {}
        async for chunk in collector.stream_group_members(["sp1", "sp2"], {}, side="service_principal"):
            result.update(chunk)
        return result

    result = run(collect())
    assert seen == [f"/servicePrincipals/{sp}/memberOf/microsoft.graph.group?$select=id&$top=999" for sp in ("sp1", "sp2")]
    assert result["sp1"] == [{"member_id": "sp1", "group_id": g, "member_type": "service_principal"} for g in ("g1", "g2")]


def test_prefetch_requests_next_page_before_caller_finishes():
    order = []

    def handler(request):
        order.append(request.url.path)
        if request.url.path.endswith("/a"):
            return httpx.Response(200, json={"value": [1], "@odata.nextLink": "https://graph.microsoft.com/v1.0/b"})
        return httpx.Response(200, json={"value": [2]})

    client = graph(handler)

    async def consume():
        async for page in client.pages("/a", prefetch=True):
            await asyncio.sleep(0)  # yield to the loop as an offloaded write would
            order.append(f"processed {page}")

    run(consume())
    assert order == ["/v1.0/a", "/v1.0/b", "processed [1]", "processed [2]"]


# ── GraphHttp ────────────────────────────────────────────────────────────────


def test_pages_follow_next_links_and_reject_incomplete_or_repeated():
    served = {
        "/v1.0/a": {"value": [1], "@odata.nextLink": "https://graph.microsoft.com/v1.0/b"},
        "/v1.0/b": {"value": [2]},
        "/v1.0/broken": {"value": None},
        "/v1.0/loop": {"value": [], "@odata.nextLink": "https://graph.microsoft.com/v1.0/loop"},
    }
    client = graph(lambda request: httpx.Response(200, json=served[request.url.path]))

    async def collect(path):
        return [page async for page in client.pages(path)]

    assert run(collect("/a")) == [[1], [2]]
    for path in ("/broken", "/loop"):
        with pytest.raises(RuntimeError):
            run(collect(path))


def test_throttling_honours_retry_after_and_authorization_errors_are_not_retried(monkeypatch):
    waits = []

    async def no_sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    calls = {"n": 0}

    def throttled(request):
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"error": {"code": "TooManyRequests"}})
        return httpx.Response(200, json={"ok": True})

    assert run(graph(throttled).get("/x")) == {"ok": True}
    assert calls["n"] == 3 and waits == [7.0, 7.0]

    calls["n"] = 0

    def forbidden(request):
        calls["n"] += 1
        return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied", "message": "no"}})

    with pytest.raises(GraphError) as error:
        run(graph(forbidden).get("/x"))
    assert error.value.response_status_code == 403 and error.value.code == "Authorization_RequestDenied"
    assert calls["n"] == 1


def test_connection_closed_by_graph_is_sent_again_quietly(monkeypatch, caplog):
    waits, calls = [], {"n": 0}

    async def no_sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    goaway = "<ConnectionTerminated error_code:0, last_stream_id:2147483647, additional_data:None>"

    def closing(times):
        def handler(request):
            calls["n"] += 1
            if calls["n"] <= times:
                raise httpx.RemoteProtocolError(goaway, request=request)
            return httpx.Response(200, json={"ok": True})
        return handler

    with caplog.at_level("WARNING"):
        assert run(graph(closing(3)).get("/x")) == {"ok": True}
    assert calls["n"] == 4 and waits == [] and not caplog.records

    # Closed again and again is a real failure: the usual retries, with a warning.
    calls["n"] = 0
    with caplog.at_level("WARNING"):
        assert run(graph(closing(4)).get("/x")) == {"ok": True}
    assert calls["n"] == 5 and len(waits) == 1 and len(caplog.records) == 1

    def broken(request):
        raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=request)

    with pytest.raises(httpx.RemoteProtocolError):
        run(graph(broken).get("/x"))
    assert len(waits) == 1 + 4  # other protocol errors keep their five attempts with backoff


def test_token_is_cached_and_refreshed_before_expiry():
    calls = []
    seen = []

    def handler(request):
        seen.append(request.headers["Authorization"])
        return httpx.Response(200, json={})

    cached = graph(handler, credential(calls))

    async def twice(client):
        await client.get("/x")
        await client.get("/x")

    run(twice(cached))
    assert len(calls) == 1 and seen == ["Bearer token-1", "Bearer token-1"]

    calls.clear()
    expiring = graph(handler, credential(calls, lifetime=60))  # inside the refresh margin
    run(twice(expiring))
    assert len(calls) == 2


def test_graph_object_reads_graph_json_like_sdk_models():
    obj = GraphObject.wrap({
        "id": "sp",
        "@odata.type": "#microsoft.graph.servicePrincipal",
        "appId": "app",
        "oauth2PermissionScopes": [{"value": "User.Read", "type": "Admin", "id": "s1"}],
        "isBuiltIn": False,
    })
    assert obj.odata_type == "#microsoft.graph.servicePrincipal"
    assert obj.app_id == "app" and obj.is_built_in is False and obj.missing_field is None
    assert obj.oauth2_permission_scopes[0].value == "User.Read"
    assert obj.oauth2_permission_scopes[0].type == "Admin"


# ── Permission resolution for APIs outside the Microsoft Graph catalog ──────


def test_processor_names_non_graph_permissions_from_resource_service_principal():
    from app.integrations.entraid.processor import EntraIdProcessor

    api = "fc780465-2017-40d4-a0c5-307022471b92"
    role = "b3d65f0a-0000-0000-0000-000000000001"

    def handler(request):
        assert "appId eq" in unquote(str(request.url))
        return httpx.Response(200, json={"value": [{
            "id": "resource-sp", "appId": api, "displayName": "Contoso API",
            "appRoles": [{"id": role, "value": "Reports.Read.All", "description": "Read reports"}],
            "oauth2PermissionScopes": [],
        }]})

    collector = object.__new__(EntraIDCollector)
    collector._service_principal_cache = {}
    collector.graph = graph(handler)
    processor = EntraIdProcessor(neo4j_service=None, collector=collector, db_session=None, platform_context={})
    resolved = run(processor._resolve_permission(api, role, "Role"))
    assert resolved.permission_name == "Reports.Read.All"
    assert resolved.api_name == "Contoso API"


# ── Membership comparison ──────────────────────────────────────────────────────


def sync_memberships(batches, batch, found=None, group_ids=("g1", "g2"), side="group"):
    from unittest.mock import AsyncMock, Mock

    from app.integrations.entraid.tasks.full_poll import FullEntraPollTask

    async def members(ids, stats, **kw):
        for item in batches:
            if isinstance(item, Exception):
                raise item
            yield item

    connector = Mock(stream_group_members=members)
    connector.fetch_members_by_ids = AsyncMock(return_value=found or {"user": [], "group": [], "service_principal": []})
    return run(FullEntraPollTask._sync_memberships(
        Mock(), "job", connector, batch, {"platform_id": 2}, "scan", list(group_ids), side=side))


def edge(gid, member, kind="user"):
    return {"group_id": gid, "member_id": member, "member_type": kind}


def test_memberships_write_only_differences_and_fetch_objects_created_mid_run():
    from unittest.mock import AsyncMock, Mock

    batch = Mock()
    batch.diff_group_memberships = Mock(return_value=([edge("g1", "new"), edge("g1", "late"), edge("g1", "deleted")],
                                                      [edge("g1", "left")]))
    batch.delete_group_memberships = Mock(return_value=1)
    batch.create_group_membership_relationships_batch = AsyncMock(side_effect=[1, 1])
    batch.missing_members = Mock(return_value=["late", "deleted"])
    batch.create_user_nodes_batch = AsyncMock(return_value=1)
    live = {"g1": [edge("g1", m) for m in ("same", "new", "late", "deleted")]}

    result = sync_memberships([live], batch, {"user": [{"id": "late"}], "group": [], "service_principal": []})

    assert batch.create_user_nodes_batch.call_args.args[0] == [{"id": "late"}]
    assert batch.create_group_membership_relationships_batch.call_args.args[0] == [edge("g1", "late")]
    assert {k: result[k] for k in ("seen", "added", "removed", "unresolved", "deleted_during_run")} == {
        "seen": 4, "added": 2, "removed": 1, "unresolved": 0, "deleted_during_run": 1}


def test_service_principal_memberships_are_compared_from_their_side():
    from unittest.mock import AsyncMock, Mock

    batch = Mock()
    batch.diff_principal_memberships = Mock(return_value=([edge("g1", "sp1", "service_principal"),
                                                            edge("new-group", "sp1", "service_principal")], []))
    batch.create_group_membership_relationships_batch = AsyncMock(return_value=1)
    live = {"sp1": [edge("g1", "sp1", "service_principal"), edge("new-group", "sp1", "service_principal")]}

    result = sync_memberships([live], batch, group_ids=["sp1"], side="service_principal")

    batch.diff_group_memberships.assert_not_called()
    batch.missing_members.assert_not_called()  # a group created mid-run waits for the next poll
    assert {k: result[k] for k in ("seen", "added", "unresolved")} == {"seen": 2, "added": 1, "unresolved": 1}


def test_failed_member_read_fails_the_sync():
    from unittest.mock import Mock

    batch = Mock()
    with pytest.raises(GraphError):
        sync_memberships([{"g1": [edge("g1", "a")]}, GraphError(403, "Authorization_RequestDenied", "no")], batch)
    batch.diff_group_memberships.assert_not_called()


@pytest.mark.skipif(
    __import__("os").getenv("RUN_NEO4J_TESTS") != "1",
    reason="Set RUN_NEO4J_TESTS=1 for graph checks (uses a throwaway platform id, cleaned up)",
)
def test_membership_diff_and_directory_sweep_on_neo4j():
    import uuid

    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j
    from app.integrations.entraid.neo4j_batch_service import NODE_GROUP, NODE_USER, Neo4jBatchService

    neo = get_neo4j()
    service = Neo4jBatchService(neo)
    platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
    ctx = {"platform_id": platform}
    try:
        neo.execute_write(
            """CREATE (a:EntraIDUser {object_id:'a', source_platform_id:$p, scan_marker:'new'})
            CREATE (b:EntraIDUser {object_id:'b', source_platform_id:$p})
            CREATE (c:EntraIDUser {object_id:'c', source_platform_id:$p, scan_marker:'new'})
            CREATE (g:EntraIDGroup {object_id:'g', source_platform_id:$p, scan_marker:'new'})
            CREATE (h:EntraIDGroup {object_id:'h', source_platform_id:$p, scan_marker:'new'})
            CREATE (a)-[:MEMBER_OF]->(g) CREATE (b)-[:MEMBER_OF]->(g) CREATE (b)-[:MEMBER_OF]->(h)
            CREATE (s:EntraIDServicePrincipal {object_id:'s', source_platform_id:$p})-[:MEMBER_OF]->(g)
            CREATE (s)-[:MEMBER_OF]->(h)""",
            {"p": platform},
        )
        # A group's member list leaves service principals out: s is neither added nor removed here.
        live = {"g": [edge("g", "a"), edge("g", "c"), edge("g", "ghost"), edge("g", "s2", "service_principal")]}
        added, removed = service.diff_group_memberships(live, ctx)  # h was not read: untouched
        assert added == [edge("g", "c"), edge("g", "ghost")] and removed == [edge("g", "b")]
        # From the service principal's side: still in g, left h, joined the unread group i.
        sp = {"s": [edge("g", "s", "service_principal"), edge("i", "s", "service_principal")]}
        assert service.diff_principal_memberships(sp, ctx) == (
            [edge("i", "s", "service_principal")], [edge("h", "s", "service_principal")])
        assert service.missing_members(added, ctx) == ["ghost"]
        assert service.delete_group_memberships(removed, ctx) == 1
        assert run(service.create_group_membership_relationships_batch(added, ctx)) == 1
        assert service.diff_group_memberships(live, ctx) == ([edge("g", "ghost")], [])

        swept = run(service.sweep_stale_directory_nodes("new", ctx))
        assert (swept[NODE_USER], swept[NODE_GROUP]) == (1, 0)      # b vanished from the directory
    finally:
        neo.execute_write("""MATCH (n {source_platform_id:$p}) WHERE n:EntraIDUser OR n:EntraIDGroup
            OR n:EntraIDServicePrincipal DETACH DELETE n""", {"p": platform})


@pytest.mark.skipif(not os.getenv("RUN_NEO4J_TESTS"), reason="requires live Neo4j")
def test_deleted_applications_are_swept_with_their_findings_and_credentials():
    from pathlib import Path

    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j
    from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService

    neo = get_neo4j()
    service = Neo4jBatchService(neo)
    platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
    tag = {"p": platform}
    try:
        started = service.graph_time()
        neo.execute_write(
            """CREATE (old:EntraIDServicePrincipal {object_id:'old', source_platform_id:$p, last_seen_at:datetime()-duration('P1D')})
            CREATE (gone:EntraIDAppRegistration {application_object_id:'gone', source_platform_id:$p, last_seen_at:datetime()-duration('P1D')})
            CREATE (live:EntraIDServicePrincipal {object_id:'live', source_platform_id:$p, last_seen_at:datetime()})
            CREATE (kept:EntraIDAppRegistration {application_object_id:'kept', source_platform_id:$p, last_seen_at:datetime()})
            CREATE (a:Persona {kind:'workload', app_id:'sweep-a', source_platform_id:$p})-[:HAS_IDENTITY]->(old)
            CREATE (a)-[:HAS_REGISTRATION]->(gone)
            CREATE (b:Persona {kind:'workload', app_id:'sweep-b', source_platform_id:$p})-[:HAS_REGISTRATION]->(gone)
            CREATE (b)-[:HAS_IDENTITY]->(live)
            CREATE (gone)-[:HAS_FINDING]->(:RiskFinding {name:'gone', source_platform_id:$p})
            CREATE (a)-[:HAS_FINDING]->(:RiskFinding {name:'persona', source_platform_id:$p})
            CREATE (kept)-[:HAS_FINDING]->(:RiskFinding {name:'kept', source_platform_id:$p})
            CREATE (gone)-[:HAS_CREDENTIAL]->(:Credential {name:'own', source_platform_id:$p})
            CREATE (gone)-[:HAS_CREDENTIAL]->(s:Credential {name:'shared', source_platform_id:$p})
            CREATE (kept)-[:HAS_CREDENTIAL]->(s)""",
            tag,
        )
        swept = service.sweep_stale_applications(started, {"platform_id": platform})
        assert swept == {"EntraIDServicePrincipal": 1, "EntraIDAppRegistration": 1,
                         "findings": 2, "credentials": 1, "Persona": 1}
        left = neo.execute_query(
            """MATCH (n {source_platform_id:$p}) WHERE n:Persona OR n:RiskFinding OR n:Credential
                OR n:EntraIDServicePrincipal OR n:EntraIDAppRegistration
            RETURN coalesce(n.object_id,n.application_object_id,n.app_id,n.name) AS id""", tag)
        assert {r["id"] for r in left} == {"live", "kept", "sweep-b", "shared"}
    finally:
        neo.execute_write(
            """MATCH (n {source_platform_id:$p}) WHERE n:Persona OR n:RiskFinding OR n:Credential
                OR n:EntraIDServicePrincipal OR n:EntraIDAppRegistration DETACH DELETE n""", tag)


@pytest.mark.skipif(not os.getenv("RUN_NEO4J_TESTS"), reason="requires live Neo4j")
def test_revoked_permissions_and_removed_secrets_of_remaining_apps_are_swept():
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j
    from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService

    neo = get_neo4j()
    service = Neo4jBatchService(neo)
    platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
    tag = {"p": platform}
    try:
        neo.execute_write(
            """CREATE (sp:EntraIDServicePrincipal {object_id:'sp', source_platform_id:$p})
            CREATE (a:EntraIDAppRegistration {application_object_id:'a', source_platform_id:$p})
            CREATE (other:EntraIDAppRegistration {application_object_id:'o', source_platform_id:$p})
            CREATE (role:EntraIDAppRole {permission_id:'sweep-role-' + toString($p), last_seen_at:datetime()-duration('P1D')})
            CREATE (fresh:EntraIDAppRole {permission_id:'sweep-fresh-' + toString($p), last_seen_at:datetime()})
            CREATE (role)-[:DEFINED_BY {source_platform_id:$p, last_seen_at:datetime()-duration('P1D')}]->(sp)
            CREATE (sp)-[:GRANTED_APP_ROLE {last_seen_at:datetime()-duration('P1D')}]->(role)
            CREATE (a)-[:REQUESTS_PERMISSION {last_seen_at:datetime()-duration('P1D')}]->(role)
            CREATE (a)-[:HAS_CREDENTIAL {last_seen_at:datetime()-duration('P1D')}]->
                   (old:Credential:EntraIDClientSecret {key_id:'old', source_platform_id:$p})
            CREATE (old)-[:HAS_FINDING]->(:RiskFinding {name:'old', source_platform_id:$p})
            CREATE (a)-[:HAS_CREDENTIAL {last_seen_at:datetime()-duration('P1D')}]->
                   (shared:Credential:EntraIDClientSecret {key_id:'shared', source_platform_id:$p})
            CREATE (other)-[:HAS_CREDENTIAL {last_seen_at:datetime()+duration('PT1M')}]->(shared)""",
            tag,
        )
        started = service.graph_time()
        neo.execute_write(
            """MATCH (a:EntraIDAppRegistration {application_object_id:'a', source_platform_id:$p})
            CREATE (a)-[:HAS_CREDENTIAL {last_seen_at:datetime()}]->
                   (:Credential:EntraIDCertificate {key_id:'new', source_platform_id:$p})""", tag)

        assert service.sweep_stale_links(started, {"platform_id": platform}) == {
            "GRANTED_APP_ROLE": 1, "REQUESTS_PERMISSION": 1, "HAS_CREDENTIAL": 2, "findings": 1, "credentials": 1,
            "DEFINED_BY": 1}
        # The role is now unused and old; a permission a poll wrote just now stays.
        ids = [f"sweep-role-{platform}", f"sweep-fresh-{platform}"]
        assert service.sweep_unused_permissions(started, only=ids) == {"permissions": 1, "findings": 0}
        left = neo.execute_query(
            "MATCH (c:Credential {source_platform_id:$p}) RETURN c.key_id AS id ORDER BY id", tag)
        assert [r["id"] for r in left] == ["new", "shared"]
    finally:
        neo.execute_write(
            """MATCH (n) WHERE n.source_platform_id = $p OR n.permission_id IN
            ['sweep-role-' + toString($p), 'sweep-fresh-' + toString($p)] DETACH DELETE n""", tag)


@pytest.mark.skipif(not os.getenv("RUN_NEO4J_TESTS"), reason="requires live Neo4j")
def test_every_unpublished_consent_snapshot_is_removed_except_one_still_staging():
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j
    from app.integrations.entraid.services.consent_snapshot import cleanup_unpublished

    neo = get_neo4j()
    platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
    tag = {"p": platform}
    try:
        neo.execute_write(
            """CREATE (:EntraIDConsentSnapshot {source_platform_id:$p, snapshot_id:'now', roles_snapshot_id:'now',
                       collected_at:datetime()-duration('PT1M'), roles_collected_at:datetime()-duration('PT1M')})
            WITH 1 AS x UNWIND [['now', 'P0D'], ['previous', 'P1D'], ['left over', 'P30D']] AS s
            CREATE (:EntraIDDelegatedGrant {source_platform_id:$p, snapshot_id:s[0], collected_at:datetime()-duration(s[1])})
            CREATE (:EntraIDDirectoryRoleAssignment {source_platform_id:$p, snapshot_id:s[0], collected_at:datetime()-duration(s[1])})
            WITH 1 AS x LIMIT 1
            CREATE (:EntraIDDelegatedGrant {source_platform_id:$p, snapshot_id:'staging', collected_at:datetime()})""",
            tag,
        )
        assert cleanup_unpublished(neo, platform) == 4
        left = neo.execute_query(
            """MATCH (g {source_platform_id:$p}) WHERE g:EntraIDDelegatedGrant OR g:EntraIDDirectoryRoleAssignment
            RETURN labels(g)[0] AS label, g.snapshot_id AS id ORDER BY label, id""", tag)
        assert [(r["label"], r["id"]) for r in left] == [
            ("EntraIDDelegatedGrant", "now"), ("EntraIDDelegatedGrant", "staging"), ("EntraIDDirectoryRoleAssignment", "now")]
    finally:
        neo.execute_write("""MATCH (n {source_platform_id:$p}) WHERE n:EntraIDDelegatedGrant
            OR n:EntraIDDirectoryRoleAssignment OR n:EntraIDConsentSnapshot DETACH DELETE n""", tag)
