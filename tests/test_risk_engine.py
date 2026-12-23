import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.services.risk_engine import RiskEngine, topological_sort


class RiskEngineTests(unittest.TestCase):
    def test_rule_failure_cannot_be_mistaken_for_no_risk(self):
        neo = Mock()
        neo.read_query.side_effect = ValueError("bad query")
        rule = SimpleNamespace(name="test_rule", condition_params={}, condition_query="RETURN 1")
        with self.assertRaisesRegex(RuntimeError, "test_rule"):
            RiskEngine(None, neo)._evaluate_rule(rule, set())

    def test_rollups_wait_for_native_rules_even_when_listed_first(self):
        summary = SimpleNamespace(
            id="summary",
            name="principal_has_critical_persona_finding",
            builtin=True,
            platform_type=None,
            requires_rule_ids=[],
        )
        native = SimpleNamespace(
            id="native", name="app_critical_permission", builtin=True, platform_type="entraid", requires_rule_ids=[]
        )
        self.assertEqual(topological_sort([summary, native]), [[native], [summary]])

    def test_stale_findings_are_removed_before_rollups(self):
        summary = SimpleNamespace(
            id="summary",
            name="principal_has_critical_persona_finding",
            builtin=True,
            platform_type=None,
            requires_rule_ids=[],
        )
        native = SimpleNamespace(
            id="native", name="app_critical_permission", builtin=True, platform_type="entraid", requires_rule_ids=[]
        )
        db = Mock()
        db.query.return_value.filter.return_value.all.return_value = [summary, native]
        neo = Mock()
        neo.execute_query.return_value = []
        neo.iter_query.return_value = iter(())
        engine = RiskEngine(db, neo)
        events = []
        engine._evaluate_rule = Mock(side_effect=lambda rule, prereqs: events.append(rule.name) or [])
        engine._upsert_findings = Mock(return_value=0)
        engine._clear_stale_findings = Mock(side_effect=lambda run: events.append("clear"))
        engine._aggregate_risk_scores = Mock(return_value=0)
        run = SimpleNamespace(id="run")
        with patch("app.db.permission_catalog_migration.reconcile", return_value={}) as migrate, patch(
            "app.services.tagging.apply_all", return_value={}
        ):
            engine.execute(run)
            migrate.assert_called_once_with(db, neo)
        self.assertEqual(
            events, ["app_critical_permission", "clear", "principal_has_critical_persona_finding", "clear"]
        )
        self.assertEqual(run.status, "success")


if __name__ == "__main__":
    unittest.main()
