import unittest
from unittest.mock import Mock, patch

from app.api.inventory_query import InventoryGridParams
from app.api.v1.risk import RuleUpdateRequest, update_rule
from app.db.refresh_seeds import refresh_builtin_rules
from app.db.seed_rules import BUILTIN_RULES, SEEDS, differs_from_seed
from app.models.db.rule_definition import RuleDefinition
from app.services.risk_service import RuleService
from app.services.rule_insights import rule_matches, summarize


class RuleTextTests(unittest.TestCase):
    def test_every_builtin_rule_is_explained(self):
        for rule in BUILTIN_RULES:
            self.assertTrue(rule.get("description"), rule["name"])
            self.assertTrue(rule.get("remediation"), rule["name"])


class SummaryTests(unittest.TestCase):
    def test_grant(self):
        resource = {"holder": "Ann", "role": "Owner", "name": "Prod", "through": "Admins"}
        self.assertEqual(summarize({"resources": [resource], "count": 1}), "Ann · Owner · Prod (through Admins)")
        self.assertEqual(summarize({"resources": [resource]}, name="Ann"), "Owner · Prod (through Admins)")
        self.assertTrue(summarize({"resources": [resource] * 50, "count": 1234}).endswith("+1,233 more"))

    def test_flag_rules_have_nothing_to_add(self):
        self.assertEqual(summarize({}), "")
        self.assertEqual(summarize({"resources": [{"arm_id": "/x", "subscription": "s"}], "count": 1}), "")

    def test_plain_values_permissions_and_rules(self):
        self.assertEqual(
            summarize({"credential_id": "k", "expired_at": "2026-01-02T03:04:05Z"}), "Expired at: 2026-01-02"
        )
        self.assertEqual(summarize({"permissions": [{"permission": "A"}, {"permission": "B"}]}), "A +1 more")
        self.assertEqual(summarize({"rule": "x"}, {"x": "Rule X"}), "Rule X")
        self.assertEqual(summarize({"supporting_records": [{"rule": "x"}, {"rule": "y"}]}), "x +1 more")


class MatchQueryTests(unittest.TestCase):
    def test_filters_are_parameters(self):
        neo, db = Mock(), Mock()
        neo.execute_query.side_effect = [[{"total": 0}], []]
        db.query.return_value.all.return_value = []
        grid = InventoryGridParams(None, "name", "desc")
        rule_matches(neo, db, Mock(id="r"), grid, search=" Bob' ", platform_id=3, type_key="t'")
        query, params = neo.execute_query.call_args_list[1].args
        self.assertEqual((params["search"], params["platform_id"], params["type"]), ("bob'", 3, "t'"))
        self.assertNotIn("bob", query)
        self.assertIn("DESC", query)


class UpdateTests(unittest.TestCase):
    def test_only_texts_can_be_cleared(self):
        db = Mock()
        seen = {}
        with patch("app.api.v1.risk.RuleService") as service:
            service.return_value.update_rule.side_effect = lambda id, data: seen.update(data)
            with self.assertRaises(Exception):
                update_rule("r", RuleUpdateRequest(description=None, score=None, enabled=False), db, Mock())
        self.assertEqual(seen, {"description": None, "enabled": False})

    def service(self, name):
        rule = RuleDefinition(id="r", builtin=True, customized_fields=[], **SEEDS[name])
        db = Mock()
        db.query.return_value.filter.return_value.first.return_value = rule
        db.query.return_value.filter.return_value.all.return_value = []
        return rule, RuleService(db), db

    def test_rewritten_builtin_survives_the_startup_refresh_and_can_be_restored(self):
        rule, service, db = self.service("app_no_owners")
        original = rule.description
        self.assertFalse(differs_from_seed(rule))
        service.update_rule("r", {"description": "Mine", "display_name": rule.display_name, "score": 5})
        self.assertEqual(rule.customized_fields, ["description"])
        self.assertTrue(differs_from_seed(rule))
        rule.remediation = "outdated"
        db.query.return_value.filter.return_value.all.return_value = [rule]
        refresh_builtin_rules(db)
        self.assertEqual((rule.description, rule.score), ("Mine", 5))
        self.assertEqual(rule.remediation, SEEDS["app_no_owners"]["remediation"])
        service.restore_rule("r")
        self.assertEqual((rule.description, rule.customized_fields), (original, []))
        self.assertFalse(differs_from_seed(rule))

    def test_paired_control_rules_keep_tags_and_stage(self):
        rule, service, _ = self.service("user_controls_high_application")
        service.update_rule("r", {"description": "Mine", "tags_applied": rule.tags_applied})
        with self.assertRaises(ValueError):
            service.update_rule("r", {"tags_applied": ["other"]})
        with self.assertRaises(ValueError):
            service.update_rule("r", {"evaluation_stage": "direct"})


if __name__ == "__main__":
    unittest.main()
