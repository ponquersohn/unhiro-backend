"""Tags: normalising, templates, builder conditions, applying rules, column filters."""

import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api.inventory_query import InventoryGridParams
from app.models.db.tag import EntityTag, TagRule
from app.services import tagging
from app.services.tagging import TagError


def rule(**fields):
    base = dict(
        name="r", display_name="R", entity_kind="apps", condition_type="match",
        conditions=[], condition_query=None, tag_template="crown-jewel", enabled=True,
    )
    return SimpleNamespace(**{**base, **fields})


@pytest.mark.parametrize("raw, expected", [
    ("Env: Prod", "env:prod"),
    ("  Crown Jewel ", "crown-jewel"),
    ("dept:Finance & Ops", "dept:finance-ops"),
    ("owner:team@example.com", "owner:team@example.com"),
    ("key:", None),
    (":value", None),
    ("", None),
    (None, None),
    ("x" * 101, None),
])
def test_normalize(raw, expected):
    assert tagging.normalize(raw) == expected


def test_template_fields_and_errors():
    assert tagging.template_fields("dept:{department}") == ["department"]
    assert tagging.template_fields("{a}:{b}") == ["a", "b"]
    for bad in ("", "dept:{bad name}", "dept:{x", "dept:x}", "{a}}", ":"):
        with pytest.raises(TagError):
            tagging.template_fields(bad)


def test_render_values_lists_and_missing():
    assert tagging.render("crown-jewel", {}) == ["crown-jewel"]
    assert tagging.render("dept:{d}", {"d": "Finance Team"}) == ["dept:finance-team"]
    assert tagging.render("role:{r}", {"r": ["Owner", "Reader", "owner"]}) == ["role:owner", "role:reader"]
    assert tagging.render("dept:{d}", {"d": None}) == []
    assert tagging.render("dept:{d}", {"d": ""}) == []
    assert tagging.render("dept:{d}", {}) == []
    assert len(tagging.render("{a}-{b}", {"a": list(range(20)), "b": list(range(20))})) == tagging.MAX_TAGS_PER_ROW


def test_compile_match_uses_parameters():
    query, params = tagging.compile_match("users", [
        {"attribute": "department", "operator": "equals", "value": "O'Reilly"},
        {"attribute": "account_enabled", "operator": "is_true"},
        {"attribute": "extra_employee_type", "operator": "one_of", "value": "Contractor, Vendor"},
        {"attribute": "last_sign_in", "operator": "older_than_days", "value": "90"},
        {"attribute": "mail", "operator": "missing"},
    ], ["department"])
    assert query.startswith("MATCH (e:EntraIDUser) WHERE ")
    assert "O'Reilly" not in query
    assert params == {"c0": "o'reilly", "c2": ["contractor", "vendor"], "c3": 90}
    assert "RETURN e.object_id AS entity_id, e.source_platform_id AS platform_id, e.department AS department" in query


@pytest.mark.parametrize("condition", [
    {"attribute": "x) DETACH DELETE e //", "operator": "exists"},
    {"attribute": "name", "operator": "matches", "value": "x"},
    {"attribute": "name", "operator": "equals"},
    {"attribute": "created", "operator": "older_than_days", "value": "soon"},
])
def test_compile_match_rejects(condition):
    with pytest.raises(TagError):
        tagging.compile_match("users", [condition], [])


def test_check_rule():
    with pytest.raises(TagError):
        tagging.check_rule(rule(entity_kind="nothing"))
    with pytest.raises(TagError):
        tagging.check_rule(rule(condition_type="cypher", condition_query="MATCH (e) DETACH DELETE e"))
    with pytest.raises(TagError):
        tagging.check_rule(rule(condition_type="cypher", condition_query=" "))
    assert tagging.check_rule(rule(condition_type="cypher", condition_query="MATCH (e) RETURN e.id AS entity_id", tag_template="k:{v}")) == ["v"]


class Graph:
    """Answers rule queries from `rows` and records writes."""

    def __init__(self, rows=None, fail=False, existing=None):
        self.rows, self.fail, self.existing = rows or [], fail, existing or []
        self.writes = []

    def read_query(self, query, params=None):
        if self.fail:
            raise RuntimeError("syntax error")
        return self.rows

    def execute_query(self, query, params=None):
        if "STARTS WITH $p" in query:
            return self.existing
        self.writes.append((query, params or {}))
        return [{"n": len(params.get("rows", [])) if params and "rows" in params else 0}]


class Query:
    def __init__(self, items):
        self.items = items

    def filter(self, *_):
        return self

    def order_by(self, *_):
        return self

    def all(self):
        return self.items


class Db:
    def __init__(self, rules, manual=()):
        self.rules, self.manual = rules, list(manual)

    def query(self, model):
        return Query(self.rules if model is TagRule else self.manual if model is EntityTag else [])


def written(graph, label):
    rows = [r for q, p in graph.writes if f"(n:{label} " in q and "rows" in p for r in p["rows"]]
    return {(r["pid"], r["id"]): r for r in rows}


def test_apply_all_merges_rules_and_manual_tags():
    graph = Graph(rows=[
        {"entity_id": "a1", "platform_id": 2, "audience": "AzureADMultipleOrgs"},
        {"entity_id": "a2", "platform_id": 2, "audience": None},
    ])
    rules = [rule(name="aud", tag_template="audience:{audience}")]
    manual = [EntityTag(entity_kind="apps", platform_id=2, entity_id="a1", tag="crown-jewel"),
              EntityTag(entity_kind="personas", platform_id=0, entity_id="p1", tag="vip")]
    graph.read_query = lambda q, p=None: graph.rows
    rules[0].condition_type = "cypher"
    rules[0].condition_query = "MATCH (e) RETURN e.app_id AS entity_id, e.source_platform_id AS platform_id, e.x AS audience"
    stats = tagging.apply_all(Db(rules, manual), graph)
    apps = written(graph, "EntraIDAppRegistration")
    assert apps == {(2, "a1"): {
        "id": "a1", "pid": 2,
        "tags": ["audience:azureadmultipleorgs", "crown-jewel"],
        "manual": ["crown-jewel"],
        "by": ["aud=audience:azureadmultipleorgs"],
    }}
    assert written(graph, "Persona")[(None, "p1")]["tags"] == ["vip"]
    assert stats["rules"] == {"aud": 1}
    cleanup = [q for q, _ in graph.writes if "REMOVE" in q]
    assert len(cleanup) == len({label for label, _, _ in tagging.KINDS.values()})


def test_a_failing_rule_keeps_its_tags():
    graph = Graph(fail=True, existing=[{"id": "a1", "pid": 2, "by": ["broken=env:prod"]}])
    stats = tagging.apply_all(Db([rule(name="broken", condition_type="cypher", condition_query="MATCH (e) RETURN e")]), graph)
    assert "broken" in stats["errors"]
    assert written(graph, "EntraIDAppRegistration")[(2, "a1")]["tags"] == ["env:prod"]


def grid(model):
    clauses, params = [], {}
    InventoryGridParams(json.dumps(model), None, "asc").apply(
        {"unhiro_tags": ("n.unhiro_tags", "tags")}, clauses, params, "ORDER BY n.id")
    return clauses, params


def test_tag_column_filters():
    clauses, params = grid({"unhiro_tags": {"filterType": "text", "type": "contains", "filter": " Multi-Tenant"}})
    assert clauses == ["any(t IN coalesce(n.unhiro_tags, []) WHERE t CONTAINS $grid_0)"]
    assert params == {"grid_0": "multi-tenant"}
    assert grid({"unhiro_tags": {"filterType": "text", "type": "blank"}})[0] == ["size(coalesce(n.unhiro_tags, [])) = 0"]
    with pytest.raises(HTTPException):
        grid({"unhiro_tags": {"filterType": "text", "type": "contains", "filter": 1}})


def test_tag_set_filters():
    def one(kind, values=("Audience:Multi-Tenant", "env:prod")):
        return grid({"unhiro_tags": {"filterType": "tags", "type": kind, "values": list(values)}})

    assert one("anyOf") == (["any(t IN coalesce(n.unhiro_tags, []) WHERE t IN $grid_0)"],
                            {"grid_0": ["audience:multi-tenant", "env:prod"]})
    assert one("allOf")[0] == ["all(v IN $grid_0 WHERE v IN coalesce(n.unhiro_tags, []))"]
    assert one("noneOf")[0] == ["none(t IN coalesce(n.unhiro_tags, []) WHERE t IN $grid_0)"]
    assert one("notBlank", ())[0] == ["size(coalesce(n.unhiro_tags, [])) > 0"]
    for bad in (one.__defaults__[0][:0], ["x"] * 101, [1], [""]):
        with pytest.raises(HTTPException):
            one("anyOf", bad)
    with pytest.raises(HTTPException):
        one("someOf")
    with pytest.raises(HTTPException):  # only a tags column takes a set of tags
        clauses, params = [], {}
        InventoryGridParams(json.dumps({"name": {"filterType": "tags", "type": "anyOf", "values": ["a"]}}), None, "asc").apply(
            {"name": ("n.name", "text")}, clauses, params, "ORDER BY n.id")


def test_builtin_rules_are_valid():
    from app.db.seed_tag_rules import BUILTIN_TAG_RULES

    names = [r["name"] for r in BUILTIN_TAG_RULES]
    assert len(names) == len(set(names))
    for data in BUILTIN_TAG_RULES:
        tagging.check_rule(SimpleNamespace(**data))


def test_apply_only_some_kinds():
    graph = Graph(rows=[{"entity_id": "a1", "platform_id": 2}])
    rules = [rule(name="apps_rule"), rule(name="azure_rule", entity_kind="azure")]
    manual = [EntityTag(entity_kind="users", platform_id=1, entity_id="u1", tag="vip")]
    stats = tagging.apply_all(Db(rules, manual), graph, kinds=("azure",))
    assert stats["rules"] == {"azure_rule": 1}
    assert {q.split("(n:")[1].split(" ")[0].rstrip(")") for q, _ in graph.writes} == {"AzureObject"}


def test_builtin_rules_start_switched_off():
    from unittest.mock import MagicMock

    from app.db.refresh_seeds import refresh_builtin_tag_rules
    from app.db.seed_tag_rules import BUILTIN_TAG_RULES

    db = MagicMock()
    db.query.return_value.filter.return_value = []
    refresh_builtin_tag_rules(db)
    added = [call.args[0] for call in db.add.call_args_list]
    assert len(added) == len(BUILTIN_TAG_RULES)
    assert all(rule.builtin and rule.enabled is False for rule in added)
