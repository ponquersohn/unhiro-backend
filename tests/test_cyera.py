"""Offline Cyera tests. Every account here is made up."""

import httpx
import pytest

from app.integrations.cyera.client import Cyera, CyeraError, Pace
from app.integrations.cyera.collect import collect
from app.integrations.cyera.definition import CyeraConfig
from app.integrations.cyera.report import summarize
from app.services.blast_radius.accounts import Matches
from app.services.blast_radius.rules import Rule

TENANT = "00000000-0000-0000-0000-000000000001"


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def user(number, records, **extra):
    return {
        "uid": f"u{number}", "sensitiveRecords": records, "scopeNamespace": "MicrosoftEntraId", "scopeId": TENANT,
        "identityIdentifier": f"user{number}@example.com", "trustLevel": "Trusted", "isStale": False,
        "isEnabled": True, "isDeleted": False, **extra,
    }


class Server:
    """Enough of Cyera to page through users and their stores."""

    def __init__(self, users, fail=None):
        self.users, self.fail = users, fail or (lambda request, count: None)
        self.requests = []
        self.logins = 0

    def __call__(self, request):
        self.requests.append(request)
        if failure := self.fail(request, len(self.requests)):
            return failure
        path, query = request.url.path, request.url.params
        if path == "/v1/login":
            self.logins += 1
            return httpx.Response(200, json={"jwt": f"token-{self.logins}", "expiresIn": 7200})
        limit, offset = int(query["limit"]), int(query.get("offset", 0))
        if path == "/v1/identities":
            return httpx.Response(200, json={"total": len(self.users), "results": self.users[offset:offset + limit]})
        if path.startswith("/v1/identities/"):
            stores = [{"uid": f"s{i}", "infrastructure": "OneDrive", "name": "Jane Doe",
                       "recordCountBySensitivity": {"VerySensitive": i}} for i in range(15)]
            return httpx.Response(200, json={"total": 15, "results": stores[offset:offset + limit]})
        return httpx.Response(200, json={"total": 290000, "results": []})

    def pages(self):
        return [int(r.url.params["offset"]) for r in self.requests
                if r.url.path == "/v1/identities" and r.url.params["limit"] == "100"]


def client(server, clock=None):
    clock = clock or Clock()
    return Cyera("id", "secret", transport=httpx.MockTransport(server), sleep=clock.sleep, clock=clock)


def tenant(top, shared=2000, shared_records=5_000_000):
    return [user(i, records) for i, records in enumerate(top)] + [
        user(len(top) + i, shared_records) for i in range(shared)
    ]


def test_subtracts_shared_amount_and_stops_early():
    server = Server(tenant([9_000_000_000, 600_000_000, 6_000_000, 5_999_999]))
    result = collect(client(server), 1_000_000)
    assert result.total == 2004 and result.shared_records == 5_000_000
    # 5,999,999 is one record short of a million above the shared amount.
    assert [f["records_above_shared"] for f in result.facts.values()] == [8_995_000_000, 595_000_000, 1_000_000]
    # Breaking out of executor.map can cancel pending requests within the first window.
    pages = server.pages()
    assert 0 in pages and set(pages) <= {0, 100, 200} and len(pages) == len(set(pages))


def test_reads_on_while_users_are_above_the_cutoff():
    server = Server(tenant([7_000_000] * 450))
    assert len(collect(client(server), 1_000_000).facts) == 450
    # The page after the cut-off may or may not have been requested in parallel.
    assert {0, 100, 200, 300, 400} <= set(server.pages()) <= {0, 100, 200, 300, 400, 500}


def test_skips_deleted_and_repeated_users():
    users = tenant([9_000_000, 8_000_000, 8_000_000, 7_000_000])
    users[1]["isDeleted"] = True
    users[3]["uid"] = "u2"  # the list moved between two reads
    result = collect(client(Server(users)), 1_000_000)
    assert list(result.facts) == ["u0", "u2"] and result.deleted == 1


def test_refuses_an_unordered_list():
    with pytest.raises(CyeraError, match="no longer ordered"):
        collect(client(Server(tenant([7_000_000, 9_000_000]))), 1_000_000)


def test_shared_stores_have_reach_but_no_names():
    stores = collect(client(Server(tenant([9_000_000]))), 1_000_000).shared_stores
    assert len(stores) == 10
    assert stores[0] == {"uid": "s14", "type": "OneDrive", "records": 14, "identities": 290000}


def test_empty_tenant():
    assert collect(client(Server([])), 1).total == 0


def test_never_more_than_ten_identity_calls_a_minute():
    clock = Clock()
    pace = Pace(10, 61, clock, clock.sleep)
    starts = []
    for _ in range(25):
        pace.wait()
        starts.append(clock())
    assert all(later - earlier >= 60 for earlier, later in zip(starts, starts[10:]))


@pytest.mark.parametrize("failure", [
    httpx.Response(429, headers={"X-RateLimit-Reset": "42"}), httpx.Response(503), httpx.ReadTimeout("slow"),
])
def test_retries_temporary_failures(failure):
    def fail(request, count):
        if count == 2:
            if isinstance(failure, Exception):
                raise failure
            return failure

    clock = Clock()
    assert client(Server([user(1, 5)], fail), clock).get("/v1/identities", {"limit": 1})["total"] == 1
    if isinstance(failure, httpx.Response) and failure.status_code == 429:
        assert 42.0 in clock.slept


def test_gives_up_without_leaking_the_response():
    server = Server([], lambda r, n: None if r.url.path == "/v1/login" else httpx.Response(500, text="jane@example.com"))
    with pytest.raises(CyeraError) as error:
        client(server).get("/v1/identities", {"limit": 1})
    assert "jane" not in str(error.value) and "after 5 attempts" in str(error.value)


def test_bad_request_is_not_retried():
    server = Server([], lambda r, n: None if r.url.path == "/v1/login" else httpx.Response(400))
    with pytest.raises(CyeraError):
        client(server).get("/v1/identities", {"limit": 101})
    assert len(server.requests) == 2


def test_wrong_secret():
    with pytest.raises(CyeraError, match="rejected the client ID or secret"):
        client(Server([], lambda r, n: httpx.Response(401))).get("/v1/identities")


def test_token_is_renewed_before_expiry_and_after_rejection():
    clock, rejected = Clock(), []

    def fail(request, count):
        if request.headers.get("Authorization") == "Bearer token-2" and not rejected:
            rejected.append(1)
            return httpx.Response(401)

    server = Server([user(1, 5)], fail)
    api = client(server, clock)
    api.get("/v1/identities", {"limit": 1})
    api.get("/v1/identities", {"limit": 1})
    assert server.logins == 1
    clock.now += 7000
    api.get("/v1/identities", {"limit": 1})
    assert server.logins == 3 and rejected


def test_report_has_counts_and_no_names():
    collected = collect(client(Server(tenant([9_000_000_000, 8_000_000]))), 1_000_000)
    rules = [Rule("big", "", "critical", {"fact": "cyera.records_above_shared", "op": "gte", "value": 10**9})]
    report = summarize(collected, Matches({"u0": "e0", "u1": "e1"}), rules)
    assert report["levels"] == {"critical": 1, "none": 1} and report["rules"] == {"big": 1}
    assert "example.com" not in str(report) and "Jane" not in str(report)


def test_saving_is_off_by_default():
    assert CyeraConfig().report_only is True


# --- the task: what is saved, and when --------------------------------------


@pytest.fixture
def run_import(monkeypatch):
    """Runs the task's import step with every outside system replaced."""
    from unittest.mock import MagicMock

    from app.integrations.cyera.tasks import import_facts as module

    calls = {"save": MagicMock(), "calculate": MagicMock()}
    monkeypatch.setattr(module, "get_neo4j", MagicMock())
    monkeypatch.setattr(module, "SessionLocal", MagicMock())
    monkeypatch.setattr(module.rules, "load", lambda db: [])
    monkeypatch.setattr(module.store, "save", calls["save"])
    monkeypatch.setattr(module, "calculate", calls["calculate"])
    monkeypatch.setattr(module.CyeraImportTask, "update_progress", MagicMock())
    monkeypatch.setattr(module.CyeraImportTask, "request", MagicMock(id="job"))

    def run(server, matched=True, **config):
        monkeypatch.setattr(
            module.accounts, "match", lambda graph, refs: Matches({r.key: "e-" + r.key for r in refs} if matched else {}))
        return module.CyeraImportTask()._import(7, CyeraConfig(**config), client(server), MagicMock()), calls

    run.calls = calls
    return run


def test_report_only_saves_nothing(run_import):
    result, calls = run_import(Server(tenant([9_000_000])))
    assert result["matched"] == 1 and result["saved"] is False
    calls["save"].assert_not_called()
    calls["calculate"].assert_not_called()


def test_saving_writes_facts_then_calculates(run_import):
    result, calls = run_import(Server(tenant([9_000_000])), report_only=False)
    assert result["saved"] is True
    platform, _, facts = calls["save"].call_args.args[2:]
    assert platform == 7 and facts["e-u0"]["records_above_shared"] == 4_000_000
    calls["calculate"].assert_called_once()


def test_failed_read_or_no_match_changes_nothing(run_import):
    broken = Server(tenant([7_000_000] * 450),
                    lambda r, n: httpx.Response(500) if r.url.params.get("offset") == "300" else None)
    with pytest.raises(CyeraError):
        run_import(broken, report_only=False)
    with pytest.raises(ValueError, match="nothing was saved"):
        run_import(Server(tenant([9_000_000])), matched=False, report_only=False)
    run_import.calls["save"].assert_not_called()


def test_import_does_not_queue_a_risk_evaluation():
    from app.integrations.cyera.tasks.import_facts import CyeraImportTask
    from app.workers.base_task import BaseTask

    assert CyeraImportTask.on_success is BaseTask.on_success
