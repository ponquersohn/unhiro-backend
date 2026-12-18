"""Preserve all previously rated Graph capabilities and their consent behavior."""

import itertools
import unittest

from app.db.seed_permission_statements import BUILTIN_PERMISSION_STATEMENTS
from app.integrations.entraid.services.delegated_risk import GLOBAL_ADMIN, PERMISSION_ROLES
from app.integrations.entraid.services.permission_risk import GRAPH_APP_ID
from tests.legacy_policy import classify_permission, delegated_risk
from app.integrations.entraid.services.permission_statement_resolver import build_facts
from app.services.permission_catalog import permission_catalog
from app.services.permission_risk.engine import CompiledStatement, StatementIndex

INDEX = StatementIndex([CompiledStatement.from_row(s) for s in BUILTIN_PERMISSION_STATEMENTS])
NAMES = sorted({s["permission_name_pattern"] for s in BUILTIN_PERMISSION_STATEMENTS}) + ["Calendars.Read", "Notes.ReadWrite.All"]
USER_ADMIN = "fe930be7-5e62-47db-91af-98c3a49a38b1"
ROLE_SETS = {
    "none": [],
    "ga_tenant": [{"template_id": GLOBAL_ADMIN, "scope": "/", "is_builtin": True, "role_name": "GA"}],
    "ga_scoped": [{"template_id": GLOBAL_ADMIN, "scope": "/administrativeUnits/x", "is_builtin": True}],
    "user_admin": [{"template_id": USER_ADMIN, "scope": "/", "is_builtin": True}],
    "custom": [{"template_id": "custom-1", "scope": "/", "is_builtin": False}],
    "unrelated": [{"template_id": "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", "scope": "/", "is_builtin": True}],
}


def row(name, ptype, api=GRAPH_APP_ID, **extra):
    info = permission_catalog.lookup_by_name(name, ptype)
    return {"permission_id": info.permission_id if info else f"x-{name}", "permission_name": name, "api_app_id": api,
            "permission_type": ptype, "platform_id": 1, **extra}


def legacy_capability(name, ptype, api=GRAPH_APP_ID):
    info = permission_catalog.lookup_by_name(name, ptype)
    return classify_permission(info.permission_id, api, ptype) if info else None


class ParityTests(unittest.TestCase):
    def test_application_and_requested_match_legacy_classification(self):
        for name, ptype, kind in itertools.product(NAMES, ["Application", "Delegated"], ["application", "requested"]):
            if ptype == "Delegated" and kind == "application":
                continue
            if permission_catalog.lookup_by_name(name, ptype) is None:
                continue
            with self.subTest(name=name, ptype=ptype, kind=kind):
                expected = legacy_capability(name, ptype)
                if expected is not None:
                    self.assertEqual(INDEX.evaluate(build_facts(kind, row(name, ptype))).level, expected)

    def test_non_graph_is_unclassified(self):
        result = INDEX.evaluate(build_facts("application", row("Mail.Read", "Application", api="other-api")))
        self.assertEqual((result.level, result.statement_ids), ("unknown", []))

    def test_delegated_matrix_matches_legacy(self):
        checked = 0
        for name in NAMES + list(PERMISSION_ROLES):
            if permission_catalog.lookup_by_name(name, "Delegated") is None:
                continue
            base = legacy_capability(name, "Delegated")
            if base is None:
                continue
            for consent, user_exists, complete, roles_key, owned in itertools.product(
                ["AllPrincipals", "Principal", None], [True, False], [True, False], ROLE_SETS, [0, 2]
            ):
                roles = ROLE_SETS[roles_key]
                legacy, _ = delegated_risk({"permission_name": name, "risk_level": base}, consent,
                                           {"id": "u"} if user_exists else None, roles, complete, owned)
                facts = build_facts("delegated", row(name, "Delegated", consent_type=consent, user_exists=user_exists,
                                                     roles_complete=complete, roles=roles, owned_apps=owned))
                with self.subTest(name=name, consent=consent, user=user_exists, complete=complete, roles=roles_key, owned=owned):
                    self.assertEqual(INDEX.evaluate(facts).level, legacy)
                checked += 1
        self.assertGreater(checked, 1000)


if __name__ == "__main__":
    unittest.main()
