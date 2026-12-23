from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncio
import pytest

from app.db.control_rules import control_rules
from app.integrations.entraid.services.entra_collector import EntraIDCollector
from app.services.risk_engine import topological_sort


def test_ordering_and_invalid_dependencies():
    def rule(name, stage, *deps):
        return SimpleNamespace(
            id=name, evaluation_stage=stage, requires_rule_ids=list(deps)
        )

    a = rule("a", "direct")
    b = rule("b", "direct", "a")
    c = rule("c", "relationship")
    d = rule("d", "summary", "c")
    assert topological_sort([d, c, b, a]) == [[a], [b], [c], [d]]
    a.requires_rule_ids = ["d"]
    with pytest.raises(ValueError, match="later"):
        topological_sort([a, b, c, d])
    a.requires_rule_ids = ["b"]
    with pytest.raises(ValueError, match="Cycle"):
        topological_sort([a, b])


def test_rollout_defaults():
    rules = list(control_rules())
    assert len(rules) == 6
    for rule in rules:
        assert not rule["enabled"]
        assert rule["condition_params"]["require_confirmation"]
        assert rule["risk_category"] == "inherited"
        assert rule["evaluation_stage"] == "relationship"


def test_owners_all_pages_or_error():
    collector = object.__new__(EntraIDCollector)
    fetch = collector._fetch_application_owners = AsyncMock()
    owner = {"id": "sp", "@odata.type": "#microsoft.graph.servicePrincipal", "displayName": "Payroll"}
    first = {"value": [], "@odata.nextLink": "next"}
    fetch.side_effect = [first, {"value": [owner]}]
    assert asyncio.run(collector.get_application_owners("app")) == [
        {"id": "sp", "@odata.type": "#microsoft.graph.servicePrincipal", "display_name": "Payroll"}
    ]
    fetch.side_effect = [first, None]
    with pytest.raises(ValueError, match="Incomplete"):
        asyncio.run(collector.get_application_owners("app"))
    fetch.side_effect = [first, first]
    with pytest.raises(ValueError, match="Repeated"):
        asyncio.run(collector.get_application_owners("app"))
    fetch.side_effect = [{"value": []}]
    assert asyncio.run(collector.get_application_owners("app")) == []


def test_control_tiers_and_persona_order():
    from unittest.mock import Mock, patch
    from app.services.risk_engine import RiskEngine

    critical, high = [
        SimpleNamespace(id=str(i), builtin=True, **rule)
        for i, rule in enumerate(list(control_rules())[:2])
    ]
    summary = SimpleNamespace(
        id="summary",
        evaluation_stage="summary",
        platform_type=None,
        builtin=True,
        requires_rule_ids=[high.id],
    )
    db = Mock()
    engine = RiskEngine(db, Mock())
    engine.neo4j.execute_query.return_value = []
    engine._aggregate_risk_scores = Mock(return_value=2)
    events = []

    def evaluate(rule, ids):
        if rule is summary:
            assert ids == {"other"}
            assert events[-1] == ("cleanup", "relationship")
            return []
        rows = [dict(entity_id="same", source_platform_id=1)]
        if rule is high:
            rows.append(dict(entity_id="other", source_platform_id=1))
        return rows

    def write(run, rule, rows):
        events.append((rule.id, [r["entity_id"] for r in rows]))
        return len(rows)

    engine._evaluate_rule = evaluate
    engine._upsert_findings = write
    engine._clear_stale_findings = lambda run: events.append(("cleanup", engine.phase))
    with patch("app.db.permission_catalog_migration.reconcile", return_value={}), patch("app.services.tagging.apply_all", return_value={}), patch(
        "app.integrations.entraid.services.permission_statement_resolver.resolve",
        return_value={"edges": {}},
    ):
        engine._run_stages(SimpleNamespace(id="test"), [high, summary, critical])
    assert (critical.id, ["same"]) in events
    assert (high.id, ["other"]) in events


def test_rule_configuration_validation():
    from app.services.risk_service import RuleService

    rule = SimpleNamespace(id="control", builtin=True, **next(control_rules()))
    RuleService._validate(rule, [])
    rule.condition_params["capabilities"] = ["UNKNOWN"]
    with pytest.raises(ValueError):
        RuleService._validate(rule, [])


def test_graph_fixture():
    import os

    if os.getenv("RUN_NEO4J_TESTS") != "1":
        pytest.skip("Set RUN_NEO4J_TESTS=1 for rollback-only graph tests")
    from scripts.check_control_rules import check
    from app.db.neo4j import get_neo4j

    with get_neo4j().get_session() as session, session.begin_transaction() as tx:
        try:
            check(tx)
        finally:
            tx.rollback()
