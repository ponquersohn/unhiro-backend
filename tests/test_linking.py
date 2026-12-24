"""Connecting what was read from different platforms."""

import os
from contextlib import contextmanager
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from app.integrations.system import tasks as system
from app.services import linking, people


def entra(id, platform=1, **values):
    return {"id": id, "platform": platform, "upn": None, "mail": None, "user_type": "Member",
            "external_user_state": None, "home": None, "sid": None, "current": [], **values}


def directory(id, platform=5, **values):
    return {"id": id, "platform": platform, "upn": None, "mail": None, "sid": None, "current": [], **values}


def matched(*args):
    return {account["id"]: (person, how) for _, (account, person, how) in people.match(*args)}


def test_the_strongest_evidence_decides():
    cloud = [
        entra("jane", upn="jane@example.com", mail="j.doe@example.com", sid="S-1"),
        entra("guest", 2, upn="jane_example.com#EXT#@other.example", mail="jane@example.com", home="jane"),
        entra("unknown-home", 2, upn="x#EXT#@other.example", home="not-collected"),
        entra("nameless"),
    ]
    local = [
        directory("synced", sid="S-1", mail="someone@example.com", upn="someone@example.com"),
        directory("alias", sid="S-2", mail="j.doe@example.com", upn="other@corp.example"),
        directory("owner", sid="S-3", mail="sam@example.com", upn="sam@example.com"),
        directory("admin", sid="S-4", mail="sam@example.com", upn="adm-sam@example.com"),
        directory("elsewhere", 6, sid="S-5", mail="sam@example.com", upn="sam@corp.example"),
        directory("bare", sid="S-6"),
    ]
    assert matched(cloud, local) == {
        "jane": ("jane@example.com", "upn"),
        "guest": ("jane@example.com", "home_object_id"),
        "unknown-home": ("x#ext#@other.example", "upn"),
        "synced": ("jane@example.com", "sid"),
        "alias": ("jane@example.com", "email"),
        "owner": ("sam@example.com", "upn"),
        "admin": ("adm-sam@example.com", "upn"),
        "elsewhere": ("sam@example.com", "email"),
    }


def test_only_differences_are_written_and_manual_links_stay():
    accounts = [
        entra("same", upn="a@example.com", current=[["a@example.com", "upn"]]),
        entra("moved", upn="b@example.com", current=[["old@example.com", "upn"]]),
        entra("manual", upn="c@example.com", current=[["chosen@example.com", "manual"]]),
        entra("doubled", upn="d@example.com", current=[["d@example.com", "upn"], ["x@example.com", "email"]]),
    ]
    rows = [row for _, row in people.changes(people.match(accounts, []))]
    assert [(r["id"], r["person"]) for r in rows] == [("moved", "b@example.com"), ("doubled", "d@example.com")]


class FakeRedis:
    def __init__(self):
        self.values = set()

    def sadd(self, _, *values):
        self.values |= set(values)

    def exists(self, _):
        return bool(self.values)


@pytest.fixture
def redis(monkeypatch):
    fake = FakeRedis()

    def take():
        taken, fake.values = fake.values, set()
        return taken

    monkeypatch.setattr(linking, "_redis", lambda: fake)
    monkeypatch.setattr(linking, "take_requests", take)
    return fake


def test_the_widest_evaluation_wins():
    assert linking.scope_of({"azure", "full"}) == "full"
    assert linking.scope_of({"azure", "none"}) == "azure"
    assert linking.scope_of({"none"}) is None
    assert linking.scope_of(set()) == "full"  # started by hand


@pytest.mark.parametrize("arrives", [False, True])
def test_a_request_during_a_run_causes_another_instead_of_an_evaluation(monkeypatch, redis, arrives):
    from app.services import risk_service
    from app.workers.base_task import BaseTask

    monkeypatch.setattr(BaseTask, "on_success", Mock())
    queue, evaluate = Mock(), Mock()
    monkeypatch.setattr(linking, "request", queue)
    monkeypatch.setattr(risk_service, "enqueue_evaluation", evaluate)
    if arrives:
        redis.sadd("", "none")
    system.LinkTask().on_success({"requests": ["azure"]}, "job", (), {})
    assert (queue.called, evaluate.called) == (arrives, not arrives)
    call = queue.call_args.args[1] if arrives else evaluate.call_args.kwargs["scope"]
    assert call == "azure"  # the evaluation already owed is not forgotten


def test_a_failed_run_keeps_its_requests(monkeypatch, redis):
    redis.sadd("", "full")
    monkeypatch.setattr(linking, "link_all", Mock(side_effect=RuntimeError("graph down")))
    monkeypatch.setattr("app.db.neo4j.get_neo4j", Mock())
    with pytest.raises(RuntimeError):
        system.LinkTask.run(Mock(request=Mock(id="job")), 4)
    assert redis.values == {"full"}


def test_a_nested_report_is_logged_and_the_run_succeeds(monkeypatch, redis):
    redis.sadd("", "azure")
    report = {"people": {"linked": 1200}, "azure": {"platforms": 1, "authorization": {7: {"subscriptions": 3}}}, "names": "x"}
    monkeypatch.setattr(linking, "link_all", Mock(return_value=report))
    monkeypatch.setattr("app.db.neo4j.get_neo4j", Mock())
    result = system.LinkTask.run(Mock(request=Mock(id="job"), name="link"), 4)
    assert result["requests"] == ["azure"]  # on_success queues the evaluation from these
    assert linking.describe(report["azure"]) == "1 platforms, 3 authorization 7 subscriptions"
    assert linking.describe(report["people"]) == "1,200 linked"
    assert linking.describe({}) == "no change"
    assert linking.describe("x") == "x"


def test_azure_asks_for_links_even_without_automatic_risk(monkeypatch):
    from app.integrations.azure.tasks.full_poll import FullAzurePollTask
    from app.workers.base_task import BaseTask

    monkeypatch.setattr(BaseTask, "on_success", Mock())
    asked = Mock()
    monkeypatch.setattr(linking, "request", asked)
    task = FullAzurePollTask()
    task.on_success({"probe": True, "evaluate": False}, "job", (), {})
    assert not asked.called
    task.on_success({"probe": False, "evaluate": False}, "job", (), {})
    task.on_success({"probe": False, "evaluate": True}, "job", (), {})
    assert [c.args[1] for c in asked.call_args_list] == [None, "azure"]


@pytest.fixture
def graph():
    """An empty throwaway database: these writes commit, so never point it at real data."""
    url = os.getenv("LINK_TEST_NEO4J")
    if not url:
        pytest.skip("Set LINK_TEST_NEO4J to the bolt URL of an empty, disposable Neo4j without authentication")
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(url)

    @contextmanager
    def session():
        with driver.session() as s:
            yield s

    def run(query, params=None, **_):
        with driver.session() as s:
            return [r.data() for r in s.run(query, params or {})]

    assert run("MATCH (n) RETURN count(n) AS n") == [{"n": 0}], "the database is not empty"
    yield NS(execute_query=run, iter_query=run, get_session=session, execute_write=run)
    run("MATCH (n) DETACH DELETE n")
    driver.close()


def test_placeholders_give_way_to_the_real_object(graph):
    from app.integrations.active_directory import links

    graph.execute_query("""
        CREATE (real:ADObject:ADUser {object_id:'guid', sid:'S-1-5-21-2-9', source_platform_id:2})
        CREATE (ph:ADObject:ADExternalPrincipal {object_id:'S-1-5-21-2-9', sid:'S-1-5-21-2-9', source_platform_id:1})
        CREATE (unknown:ADObject:ADExternalPrincipal {object_id:'S-1-5-21-3-9', sid:'S-1-5-21-3-9', source_platform_id:1})
        CREATE (wellKnown:ADObject:ADExternalPrincipal {object_id:'S-1-5-11', sid:'S-1-5-11', source_platform_id:1})
        CREATE (:ADObject:ADUser {object_id:'other', sid:'S-1-5-11', source_platform_id:2})
        CREATE (g:ADObject:ADGroup {object_id:'g', sid:'S-1-5-21-1-5', source_platform_id:1})
        CREATE (ou:ADObject:ADOrganizationalUnit {object_id:'ou', source_platform_id:1})
        CREATE (ph)-[:MEMBER_OF {source_platform_id:1, scan_marker:'x'}]->(g), (unknown)-[:MEMBER_OF {source_platform_id:1}]->(g)
        CREATE (ph)-[:HAS_INHERITABLE_AD_RIGHT {source_platform_id:1, applies_to:'user', one_level:false, rights:['a']}]->(ou)
        CREATE (ph)-[:HAS_INHERITABLE_AD_RIGHT {source_platform_id:1, applies_to:'group', one_level:false, rights:['b']}]->(ou)
        CREATE (g)-[:HAS_AD_RIGHT {source_platform_id:1, rights:['GenericAll']}]->(ph)
        CREATE (ph)-[:HAS_FINDING]->(:RiskFinding)""")
    assert links.link(graph) == {"placeholders replaced": 1, "relationships moved": 4}
    assert links.link(graph) == {"placeholders replaced": 0, "relationships moved": 0}
    rows = graph.execute_query("""MATCH (:ADUser {object_id:'guid'})-[r]-() RETURN type(r) AS t, r.applies_to AS a,
        r.scan_marker AS m ORDER BY t, a""")
    assert [(r["t"], r["a"], r["m"]) for r in rows] == [
        ("HAS_AD_RIGHT", None, None), ("HAS_INHERITABLE_AD_RIGHT", "group", None),
        ("HAS_INHERITABLE_AD_RIGHT", "user", None), ("MEMBER_OF", None, "x")]
    assert graph.execute_query("MATCH (n) WHERE n:ADExternalPrincipal OR n:RiskFinding RETURN count(n) AS n") == [{"n": 2}]


def test_people_follow_the_accounts(graph):
    graph.execute_query("""
        CREATE (:Persona {id:'old@example.com', kind:'person'})-[:HAS_IDENTITY]->
               (:EntraIDUser {object_id:'u', source_platform_id:1, user_principal_name:'new@example.com'})
        CREATE (p:Persona {id:'gone@example.com', kind:'person'})-[:HAS_FINDING]->(:RiskFinding)
        CREATE (:Persona {id:'app', kind:'workload'})
        CREATE (:ADUser {object_id:'a', source_platform_id:5, mail:'new@example.com'})""")
    assert people.link(graph)["people removed"] == 2
    rows = graph.execute_query("MATCH (p:Persona) OPTIONAL MATCH (p)-[r]->(u) RETURN p.id AS p, u.object_id AS u, r.matched_by AS m ORDER BY u")
    assert [tuple(r.values()) for r in rows] == [
        ("new@example.com", "a", "email"), ("new@example.com", "u", "upn"), ("app", None, None)]
    again = people.link(graph)
    assert not again.get("moved") and not again.get("relabelled") and not again["people removed"]


def test_azure_links_follow_the_assignments(graph):
    from app.integrations.azure.neo4j_batch_service import correlate, link_principals

    graph.execute_query("""
        CREATE (old:EntraIDUser {object_id:'old', source_platform_id:1}), (:EntraIDGroup {object_id:'team', source_platform_id:1})
        CREATE (sp:EntraIDServicePrincipal {object_id:'mi', source_platform_id:1}), (:EntraIDUser {object_id:'old', source_platform_id:2})
        CREATE (a:AzureObject:AzureRoleAssignment {source_platform_id:3, arm_id:'a', principal:'team', role:'/x/r', scope:'/s'})
        CREATE (old)-[:HAS_AZURE_ASSIGNMENT]->(a)
        CREATE (:AzureObject:AzureAccessPolicy {source_platform_id:3, arm_id:'p', principal:'old'})
        CREATE (:AzureObject:AzureResource {source_platform_id:3, arm_id:'vm', identities:['mi']})""")
    def links():
        return {tuple(r.values()) for r in graph.execute_query("""MATCH (a:AzureObject)-[r]-(b) WHERE NOT b:AzureObject
            RETURN a.arm_id AS a, type(r) AS r, b.object_id AS b, b.source_platform_id AS p""")}
    expected = {("a", "HAS_AZURE_ASSIGNMENT", "team", 1), ("p", "GRANTS_TO", "old", 1), ("vm", "USES_MANAGED_IDENTITY", "mi", 1)}
    for _ in range(2):
        link_principals(graph, 3, 1)
        correlate(graph, 3)  # a read of Azure alone leaves them in place
        assert links() == expected
    link_principals(graph, 3, 1, managed=False)
    assert links() == {row for row in expected if row[0] != "vm"}
