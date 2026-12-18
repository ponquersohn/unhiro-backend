import unittest

from app.services.permission_risk.conditions import evaluate, validate
from app.services.permission_risk.engine import CompiledStatement, StatementIndex, highest_level

FACTS = {
    "permission": {"name": "Mail.Read", "type": "Application", "api_app_id": "graph"},
    "grant": {"kind": "application"},
    "user": {"tenant_wide_role_template_ids": ["ga"], "owned_apps": 2, "exists": True},
}


class ConditionTests(unittest.TestCase):
    def test_operators(self):
        cases = [
            ({"fact": "grant.kind", "op": "eq", "value": "application"}, True),
            ({"fact": "grant.kind", "op": "ne", "value": "application"}, False),
            ({"fact": "grant.kind", "op": "in", "value": ["requested", "application"]}, True),
            ({"fact": "grant.kind", "op": "not_in", "value": ["requested"]}, True),
            ({"fact": "user.tenant_wide_role_template_ids", "op": "contains", "value": "ga"}, True),
            ({"fact": "user.tenant_wide_role_template_ids", "op": "intersects", "value": ["x", "ga"]}, True),
            ({"fact": "user.owned_apps", "op": "gt", "value": 0}, True),
            ({"fact": "user.owned_apps", "op": "lte", "value": 1}, False),
            ({"fact": "permission.name", "op": "glob", "value": "Mail.*"}, True),
            ({"fact": "grant.consent_type", "op": "exists"}, False),
            ({"fact": "grant.consent_type", "op": "not_exists"}, True),
        ]
        for cond, expected in cases:
            with self.subTest(cond=cond):
                self.assertEqual(evaluate(cond, FACTS), expected)

    def test_missing_facts_never_match_positive_comparisons(self):
        self.assertFalse(evaluate({"fact": "app.sign_in_audience", "op": "eq", "value": "x"}, FACTS))
        self.assertFalse(evaluate({"fact": "nope.deep.path", "op": "gt", "value": 1}, FACTS))
        self.assertFalse(evaluate({"fact": "user.owned_apps", "op": "gt", "value": "text"}, FACTS))

    def test_groups(self):
        t = {"fact": "grant.kind", "op": "eq", "value": "application"}
        f = {"fact": "grant.kind", "op": "eq", "value": "requested"}
        self.assertTrue(evaluate({"all": [t, {"not": f}]}, FACTS))
        self.assertFalse(evaluate({"all": [t, f]}, FACTS))
        self.assertTrue(evaluate({"any": [f, t]}, FACTS))
        self.assertTrue(evaluate({}, FACTS))
        self.assertTrue(evaluate({"all": []}, FACTS))
        self.assertFalse(evaluate({"any": []}, FACTS))

    def test_validation(self):
        catalog = {"grant.kind": {"type": "string"}, "user.owned_apps": {"type": "number"}}
        self.assertEqual(validate({"fact": "grant.kind", "op": "eq", "value": "x"}, catalog), [])
        self.assertTrue(validate({"fact": "grant.nope", "op": "eq", "value": "x"}, catalog))
        self.assertTrue(validate({"fact": "grant.kind", "op": "gt", "value": 1}, catalog))
        self.assertTrue(validate({"fact": "grant.kind", "op": "eq"}, catalog))
        self.assertTrue(validate({"all": [], "any": []}, catalog))
        self.assertTrue(validate({"all": "x"}, catalog))


class EngineTests(unittest.TestCase):
    def stmt(self, level, cond=None, **matcher):
        return CompiledStatement.from_row({"id": level + str(len(matcher)), "name": level, "risk_level": level,
                                           "condition": cond or {}, **matcher})

    def test_highest_wins_and_unknown_semantics(self):
        self.assertEqual(highest_level(["low", "high"]), "high")
        self.assertEqual(highest_level(["medium", "unknown"]), "unknown")
        self.assertEqual(highest_level(["critical", "unknown"]), "critical")
        self.assertEqual(highest_level([]), "unknown")

    def test_index_matcher_and_combination(self):
        index = StatementIndex([
            self.stmt("medium", api_app_id="graph"),
            self.stmt("critical", {"fact": "grant.kind", "op": "eq", "value": "application"}, permission_name_pattern="Mail.*"),
            self.stmt("low", api_app_id="other"),
        ])
        result = index.evaluate({**FACTS, "platform": {"id": 1, "type": "entraid"}})
        self.assertEqual(result.level, "critical")
        self.assertEqual(len(result.statement_ids), 2)

    def test_no_match_is_unclassified_unknown(self):
        result = StatementIndex([self.stmt("low", api_app_id="other")]).evaluate(FACTS)
        self.assertEqual((result.level, result.statement_ids), ("unknown", []))

    def test_platform_scope(self):
        s = self.stmt("high", platform_type="entraid", platform_id=2)
        self.assertFalse(s.matches_permission(FACTS["permission"], {"id": 1, "type": "entraid"}))
        self.assertTrue(s.matches_permission(FACTS["permission"], {"id": 2, "type": "entraid"}))
