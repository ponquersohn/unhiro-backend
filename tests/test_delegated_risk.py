import unittest
from app.integrations.entraid.services.delegated_risk import GLOBAL_ADMIN
from app.services.permission_risk.engine import highest_level
from tests.policy_helpers import delegated


def delegated_risk(permission, consent_type, user=None, roles=(), roles_complete=False, owned_apps=0):
    """Legacy call shape, now answered by the built-in permission statements."""
    return delegated(permission["permission_name"], consent_type, user, roles, roles_complete, owned_apps)


class DelegatedRiskTests(unittest.TestCase):
    permission = {"permission_name": "Application.ReadWrite.All", "risk_level": "critical"}

    def test_user_consent_counts_without_signin_data(self):
        level, reason = delegated_risk(self.permission, "Principal", {"id": "ordinary"}, roles_complete=True)
        self.assertEqual(level, "medium")
        self.assertIn("user-bound", reason)

    def test_relevant_active_user_role_increases_exposure(self):
        roles = [{"template_id": GLOBAL_ADMIN, "scope": "/", "is_builtin": True}]
        self.assertEqual(delegated_risk(self.permission, "Principal", {"id": "admin"}, roles, True)[0], "high")

    def test_incomplete_or_scoped_privileges_are_not_assumed_safe(self):
        self.assertEqual(delegated_risk(self.permission, "Principal", {"id": "u"}, roles_complete=False)[0], "unknown")
        self.assertEqual(delegated_risk(self.permission, "Principal", None, roles_complete=True)[0], "unknown")
        self.assertEqual(
            delegated_risk(
                self.permission,
                "Principal",
                {"id": "u"},
                [{"template_id": GLOBAL_ADMIN, "scope": "/administrativeUnits/unit", "is_builtin": True}],
                True,
            )[0],
            "unknown",
        )
        self.assertEqual(
            delegated_risk(self.permission, "Principal", {"id": "u"}, [{"scope": "/", "is_builtin": False}], True)[0],
            "unknown",
        )

    def test_tenantwide_is_conditional_not_application_equivalent(self):
        self.assertEqual(delegated_risk(self.permission, "AllPrincipals")[0], "high")

    def test_basic_reads_and_unreviewed_permissions(self):
        self.assertEqual(
            delegated_risk({"permission_name": "User.Read.All", "risk_level": "low"}, "Principal")[0], "low"
        )
        self.assertEqual(
            delegated_risk({"permission_name": "Custom", "risk_level": None}, "AllPrincipals")[0], "unknown"
        )
        self.assertEqual(highest_level(["medium", "unknown"]), "unknown")
        self.assertEqual(highest_level(["high", "unknown"]), "high")
