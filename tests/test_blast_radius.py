"""Data Blast Radius: rules, matching, and source isolation.

Graph tests need a Neo4j to write to. They use labels and IDs of their own and
remove them afterwards; without NEO4J_TEST=1 they are skipped.
"""

import os
import uuid

import pytest

from app.db.seed_blast_radius_rules import BUILTIN_BLAST_RADIUS_RULES
from app.services.blast_radius import rules, sources
from app.services.blast_radius.accounts import Reference, match
from app.services.blast_radius.rules import Rule, evaluate
from app.services.permission_risk.conditions import validate
from app.services.permission_risk.facts import FactDef

BUILTIN = [Rule(r["name"], r["reason"], r["level"], r["condition"]) for r in BUILTIN_BLAST_RADIUS_RULES]


def level(above, **extra):
    facts = {"records_above_shared": above, "enabled": True, "stale": False, "trust_level": "Trusted", **extra}
    return evaluate(BUILTIN, {"cyera": facts}).level


@pytest.mark.parametrize("above,expected", [
    (999_999, None), (1_000_000, "medium"), (99_999_999, "medium"), (100_000_000, "high"),
    (999_999_999, "high"), (1_000_000_000, "critical"),
])
def test_thresholds(above, expected):
    assert level(above) == expected


@pytest.mark.parametrize("exposed", [{"stale": True}, {"trust_level": "External"}, {"trust_level": "Public"}])
def test_external_or_stale_raises_one_level(exposed):
    assert level(1_000_000, **exposed) == "high"
    assert level(100_000_000, **exposed) == "critical"
    assert level(999_999, **exposed) is None
    assert level(1_000_000, **exposed, enabled=False) == "medium"


def test_builtin_rules_are_valid():
    for rule in BUILTIN_BLAST_RADIUS_RULES:
        assert validate(rule["condition"], sources.catalog()) == []
        assert rule["level"] in rules.LEVELS


def test_highest_level_wins_with_its_own_reasons():
    result = evaluate(BUILTIN, {"cyera": {"records_above_shared": 2_000_000_000, "enabled": True, "stale": True}})
    assert result.level == "critical" and len(result.reasons) == 2


def test_missing_source_and_empty_condition_never_match():
    assert evaluate(BUILTIN, {}).level is None
    assert evaluate([Rule("all", "", "critical", {})], {"cyera": {}}).level is None


def test_sources_combine_in_one_rule():
    combined = Rule("both", "", "critical", {"all": [
        {"fact": "cyera.records", "op": "gte", "value": 10}, {"fact": "other.admin", "op": "eq", "value": True}]})
    assert evaluate([combined], {"cyera": {"records": 10}, "other": {"admin": True}}).level == "critical"
    assert evaluate([combined], {"cyera": {"records": 10}}).level is None


def test_property_names_must_be_plain():
    with pytest.raises(ValueError):
        sources.register(sources.Source("bad key", "", ()))


class FakeGraph:
    def __init__(self, accounts):
        self.accounts = accounts

    def execute_query(self, query, params=None):
        if "DISTINCT" in query:
            return [{"tenant": t} for t in {a["tenant"] for a in self.accounts}]
        key = "upn" if "user_principal_name" in query else "mail"
        return [{"tenant": a["tenant"], "name": a[key], "id": a["id"]} for a in self.accounts
                if a["tenant"] in params["tenants"] and a[key] in params["names"]]


def test_matching_never_guesses():
    graph = FakeGraph([
        {"id": "1", "tenant": "t1", "upn": "a@x", "mail": "a@mail"},
        {"id": "2", "tenant": "t1", "upn": "b@x", "mail": "shared@mail"},
        {"id": "3", "tenant": "t1", "upn": "c@x", "mail": "shared@mail"},
        {"id": "4", "tenant": "t2", "upn": "a@x", "mail": "z@mail"},
    ])
    entra = "MicrosoftEntraId"
    result = match(graph, [
        Reference("upn", entra, "T1", "A@X"),
        Reference("mail", entra, "t2", "z@mail"),
        Reference("two", entra, "t1", "shared@mail"),
        Reference("gone", entra, "t1", "nobody@x"),
        Reference("tenant", entra, "t9", "a@x"),
        Reference("okta", "Okta", "t1", "a@x"),
        Reference("blank", entra, "t1", ""),
    ])
    assert result.accounts == {"upn": "1", "mail": "4"}
    assert result.counts == {
        "matched_user_principal_name": 1, "matched_mail": 1, "ambiguous": 1, "not_found": 1,
        "other_tenant": 1, "unsupported_provider": 1, "no_identifier": 1,
    }


def test_two_source_accounts_for_one_user_are_left_out():
    graph = FakeGraph([{"id": "1", "tenant": "t", "upn": "a@x", "mail": "a@mail"}])
    result = match(graph, [Reference("1", "MicrosoftEntraId", "t", "a@x"), Reference("2", "MicrosoftEntraId", "t", "a@mail")])
    assert result.accounts == {} and result.counts["conflicting"] == 2


# --- against a real graph -------------------------------------------------


@pytest.fixture
def graph():
    if os.environ.get("NEO4J_TEST") != "1":
        pytest.skip("set NEO4J_TEST=1 to run against a graph")
    from app.db.neo4j import get_neo4j

    neo4j, mark = get_neo4j(), "blast-test-" + uuid.uuid4().hex
    yield neo4j, mark
    neo4j.execute_query("MATCH (n:BlastRadiusTest {mark:$mark}) DETACH DELETE n", {"mark": mark})


def test_sources_do_not_touch_each_other(graph, monkeypatch):
    """Runs the real Cypher, limited to this test's own nodes by the relabelling below."""
    from app.services.blast_radius import calculate, store

    neo4j, mark = graph
    other = sources.Source("testsource", "Test", (FactDef("admin", "bool", ""),))
    monkeypatch.setitem(sources._SOURCES, "testsource", other)
    cyera = sources.all_sources()["cyera"]

    class Scoped:
        def execute_query(self, query, params=None):
            query = query.replace(":Identity)", ":BlastRadiusTest {mark:$mark})").replace(
                ":Persona)", ":BlastRadiusTestPersona {mark:$mark})")
            assert ":Identity" not in query and ":Persona" not in query
            return neo4j.execute_query(query, {**(params or {}), "mark": mark})

    ids = neo4j.execute_query("""
        CREATE (p:BlastRadiusTest:BlastRadiusTestPersona {mark:$mark, risk_level:'low'})
        CREATE (p)-[:HAS_IDENTITY]->(a:BlastRadiusTest {mark:$mark, risk_level:'low'})
        CREATE (p)-[:HAS_IDENTITY]->(b:BlastRadiusTest {mark:$mark})
        RETURN elementId(p) AS p, elementId(a) AS a, elementId(b) AS b""", {"mark": mark})[0]
    scoped = Scoped()
    ruleset = [
        Rule("records", "many records", "medium", {"fact": "cyera.records", "op": "gte", "value": 10}),
        Rule("both", "records and admin", "critical", {"all": [
            {"fact": "cyera.records", "op": "gte", "value": 10},
            {"fact": "testsource.admin", "op": "eq", "value": True}]}),
    ]

    def props(name):
        return neo4j.execute_query(
            "MATCH (n:BlastRadiusTest) WHERE elementId(n)=$id RETURN properties(n) AS p", {"id": ids[name]})[0]["p"]

    store.save(scoped, cyera, 1, "r1", {ids["a"]: {"records": 10}, ids["b"]: {"records": 10}})
    store.save(scoped, other, 2, "r1", {ids["a"]: {"admin": True}})
    assert calculate._calculate(scoped, ruleset) == {"critical": 1, "medium": 1}
    assert props("a")["data_blast_radius_level"] == "critical"
    assert props("a")["data_blast_radius_sources"] == ["cyera", "testsource"]
    assert props("p")["data_blast_radius_level"] == "critical"  # the highest account
    assert props("p")["risk_level"] == props("a")["risk_level"] == "low"

    # The next complete import of one source no longer lists account a.
    store.save(scoped, other, 2, "r2", {})
    assert "blast_testsource_admin" not in props("a") and props("a")["blast_cyera_records"] == 10
    assert calculate._calculate(scoped, ruleset) == {"medium": 2}
    assert props("p")["data_blast_radius_level"] == "medium"

    store.clear_platform(scoped, [cyera, other], 1)
    assert calculate._calculate(scoped, ruleset) == {}
    for name in ("a", "b", "p"):
        assert not [k for k in props(name) if "blast" in k]


def test_unregistered_fact_is_refused():
    from app.services.blast_radius import store

    with pytest.raises(ValueError, match="Unregistered"):
        store.save(None, sources.all_sources()["cyera"], 1, "r", {"x": {"typo": 1}})
