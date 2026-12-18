"""On-demand details: what is cached, for how long, and what a failure leaves behind."""

import httpx
import pytest

from app.integrations.cyera import live_details as cyera_live
from app.integrations.cyera.client import Cyera
from app.integrations.entraid.services import live_details as entra_live
from app.integrations.entraid.services.entra_collector import USER_DIRECTORY_FIELDS, USER_SELECT, EntraIDCollector
from app.services import live_details
from app.services.live_details import LiveDetailsError, LiveSource

USER = {"object_id": "u1", "source_platform_id": 2, "source_tenant_id": "T1",
        "user_principal_name": "a@x", "mail": "b@x"}


@pytest.fixture(autouse=True)
def key(monkeypatch):
    from cryptography.fernet import Fernet

    from app.core.config import settings

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", Fernet.generate_key().decode())


def source(key, load, available=lambda db, account: True):
    return LiveSource(key, key.title(), "", load, available)


class Redis(dict):
    def setex(self, key, ttl, value):
        self[key], self.ttl = value, ttl


def test_cached_for_an_hour_and_refresh_replaces_it():
    redis, answers = Redis(), iter([{"n": 1}, {"n": 2}])
    src = source("test", lambda db, account: next(answers))
    first = live_details.get(None, src, USER, redis=redis)
    again = live_details.get(None, src, USER, redis=redis)
    assert first["cached"] is False and again["cached"] is True
    assert again["data"] == {"n": 1} and again["fetched_at"] == first["fetched_at"]
    assert redis.ttl == 3600
    assert live_details.get(None, src, USER, refresh=True, redis=redis)["data"] == {"n": 2}
    assert live_details.get(None, src, USER, redis=redis)["data"] == {"n": 2}


def test_cache_is_encrypted_and_separate_per_user_platform_and_source():
    redis = Redis()
    src = source("test", lambda db, account: {"secret": "a@x"})
    for account, s in ((USER, src), ({**USER, "source_platform_id": 3}, src), ({**USER, "object_id": "u2"}, src),
                       (USER, source("other", src.load))):
        live_details.get(None, s, account, redis=redis)
    assert len(redis) == 4
    assert all("a@x" not in str(k) + str(v) and "u1" not in str(k) for k, v in redis.items())


def test_failed_refresh_keeps_the_previous_copy():
    redis = Redis()
    live_details.get(None, source("test", lambda *a: {"n": 1}), USER, redis=redis)

    def broken(db, account):
        raise LiveDetailsError("down")

    with pytest.raises(LiveDetailsError):
        live_details.get(None, source("test", broken), USER, refresh=True, redis=redis)
    assert live_details.get(None, source("test", broken), USER, redis=redis)["data"] == {"n": 1}


def cyera(identities, stores=(), status=None):
    def handler(request):
        path = request.url.path
        if path == "/v1/login":
            return httpx.Response(200, json={"jwt": "t", "expiresIn": 7200})
        if status:
            return httpx.Response(status, text="private body")
        if path == "/v1/identities":
            rows = [i for i in identities if i["identityIdentifier"] == request.url.params["identityIdentifier"]]
            return httpx.Response(200, json={"total": len(rows), "results": rows})
        if path.endswith("/datastores"):
            offset = int(request.url.params["offset"])
            return httpx.Response(200, json={"total": len(stores), "results": list(stores[offset:offset + 100])})
        return httpx.Response(200, json={"total": 42, "results": []})

    return Cyera("id", "secret", transport=httpx.MockTransport(handler), sleep=lambda s: None, attempts=1)


def identity(name, tenant="t1", **extra):
    return {"uid": "c-" + name, "identityIdentifier": name, "scopeId": tenant, "sensitiveRecords": 5, **extra}


def test_cyera_reads_every_page_and_returns_the_largest_stores():
    stores = [{"uid": f"s{i}", "name": f"n{i}", "recordCountBySensitivity": {"VerySensitive": i}} for i in range(250)]
    found = cyera_live.read(cyera([identity("a@x")], stores), USER)
    assert [s["records"] for s in found["stores"]] == list(range(249, 239, -1))
    assert found["stores_total"] == found["stores_read"] == 250 and found["stores"][0]["identities"] == 42


def test_store_reach_is_reused():
    redis = Redis()
    stores = [{"uid": "s1", "recordCountBySensitivity": {"VerySensitive": 1}}]
    cyera_live.read(cyera([identity("a@x")], stores), USER, redis)
    assert redis == {"cyera-store-identities:s1": 42} and redis.ttl == 86400
    redis["cyera-store-identities:s1"] = "7"
    assert cyera_live.read(cyera([identity("a@x")], stores), USER, redis)["stores"][0]["identities"] == 7


def test_cyera_matches_the_tenant_then_mail_and_never_guesses():
    assert cyera_live.read(cyera([identity("a@x", "other")]), USER) is None
    assert cyera_live.read(cyera([identity("b@x")]), USER)["records"] == 5
    assert cyera_live.read(cyera([identity("a@x", isDeleted=True)]), USER) is None
    with pytest.raises(LiveDetailsError, match="more than one"):
        cyera_live.read(cyera([identity("a@x"), identity("a@x")]), USER)


def graph(responses):
    def handler(request):
        for end, (status, body) in responses.items():
            if request.url.path.endswith(end):
                return httpx.Response(status, json=body)
        return httpx.Response(200, json={"companyName": "C", "employeeId": None})

    return httpx.Client(base_url="https://graph.test/v1.0", transport=httpx.MockTransport(handler))


def test_entra_details_without_a_manager():
    licenses = (200, {"value": [{"skuPartNumber": "B"}, {"skuPartNumber": "A"}]})
    data = entra_live.read(graph({"/manager": (404, {}), "/licenseDetails": licenses}), "u1")
    assert data["manager"] is None and data["licenses"] == ["A", "B"] and data["company_name"] == "C"


def test_entra_error_does_not_show_the_response():
    with pytest.raises(LiveDetailsError) as error:
        entra_live.read(graph({"/u1": (403, {"error": "private body"})}), "u1")
    assert "private" not in str(error.value)


def test_sync_reads_the_stored_fields():
    assert all(field in USER_SELECT.split(",") for field in USER_DIRECTORY_FIELDS.values())
    user = EntraIDCollector._user({"id": "u1", "accountEnabled": False, "department": None})
    # A cleared field is present and empty, so the writer can remove the old value.
    assert user["account_enabled"] is False and user["department"] is None and "department" in user


def test_owner_records_leave_stored_directory_fields_alone(monkeypatch):
    import asyncio

    from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService

    service, seen = Neo4jBatchService.__new__(Neo4jBatchService), []
    monkeypatch.setattr(service, "_run_count_chunked", lambda q, nodes, **kw: seen.extend(nodes) or len(nodes), raising=False)
    asyncio.run(service.create_user_nodes_batch([
        EntraIDCollector._user({"id": "u1", "jobTitle": "J"}), {"id": "u2", "display_name": "Owner"}]))
    full, owner = (n["props"] for n in seen)
    assert full["job_title"] == "J" and full["department"] is None and "department" in full
    assert not set(USER_DIRECTORY_FIELDS) & set(owner)


def test_only_connected_sources_are_offered(monkeypatch):
    entra, cyera_ = source("entra", None), source("cyera", None, lambda db, account: False)
    monkeypatch.setattr(live_details, "sources", lambda: {"entra": entra, "cyera": cyera_})
    assert [s["key"] for s in live_details.offered(None, USER)] == ["entra"]


def test_sources_follow_the_connected_platforms(monkeypatch):
    from types import SimpleNamespace

    platforms = {"entraid": [SimpleNamespace(id=2)], "cyera": []}
    for module in (entra_live, cyera_live):
        monkeypatch.setattr(module, "connected", lambda db, types, task: platforms[types[0]])
    assert entra_live.available(None, USER) and not cyera_live.available(None, USER)
    assert not entra_live.available(None, {**USER, "source_platform_id": 9})
    platforms["cyera"] = [SimpleNamespace(id=5)]
    assert cyera_live.available(None, USER)
