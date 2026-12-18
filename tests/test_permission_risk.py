import unittest

from app.integrations.entraid.services.permission_risk import BASIC_DIRECTORY_READ
from app.services.permission_catalog import permission_catalog
from tests.policy_helpers import grant_level


class PermissionRiskTests(unittest.TestCase):
    """Built-in statements: capability of granted (application) / requested (delegated) permissions."""

    def classify(self, name, kind, api=None):
        self.assertIsNotNone(permission_catalog.lookup_by_name(name, kind))
        grant = "application" if kind == "Application" else "requested"
        return grant_level(name, kind, grant, **({"api": api} if api else {}))

    def test_basic_signin_is_low_privilege(self):
        self.assertEqual(self.classify("User.Read", "Delegated"), "low")
        self.assertEqual(self.classify("offline_access", "Delegated"), "low")

    def test_basic_directory_reads_are_low_for_both_grant_types(self):
        for name in BASIC_DIRECTORY_READ:
            for kind in ["Application", "Delegated"]:
                with self.subTest(name=name, kind=kind):
                    self.assertEqual(self.classify(name, kind), "low")

    def test_sensitive_content_and_audit_reads_are_not_downgraded(self):
        for name in ["Files.Read.All", "Sites.Read.All"]:
            self.assertEqual(self.classify(name, "Application"), "high")
        self.assertEqual(self.classify("AuditLog.Read.All", "Application"), "medium")

    def test_directory_takeover_permissions_are_critical(self):
        for name in [
            "RoleManagement.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
            "Application.ReadWrite.All",
        ]:
            for kind in ["Application", "Delegated"]:
                with self.subTest(name=name, kind=kind):
                    self.assertEqual(self.classify(name, kind), "critical")

    def test_application_and_delegated_access_are_distinct(self):
        self.assertEqual(self.classify("Mail.Read", "Application"), "high")
        self.assertEqual(self.classify("Mail.Read", "Delegated"), "medium")

    def test_custom_api_and_unreviewed_permissions_are_unknown(self):
        self.assertIsNone(self.classify("User.Read", "Delegated", "custom-api"))
        self.assertIsNone(grant_level("Unreviewed.Read.All", "Application"))

    def test_permission_type_cannot_be_spoofed(self):
        # A delegated scope is never rated by application statements (and vice versa).
        self.assertEqual(grant_level("Mail.Read", "Delegated", "requested"), "medium")
        self.assertEqual(grant_level("Mail.Read", "Application", "application"), "high")


if __name__ == "__main__":
    unittest.main()


def test_microsoft_grants_are_resource_and_type_specific():
    from app.db.seed_permission_statements import BUILTIN_PERMISSION_STATEMENTS as seeds
    from tests.policy_helpers import delegated

    assert len({s["name"] for s in seeds}) == len(seeds)
    assert grant_level("Sites.Selected", "Application") == "high"
    assert grant_level("Calendars.ReadWrite", "Application") == "high"
    assert delegated("Calendars.ReadWrite", "AllPrincipals")[0] == "medium"
    assert delegated("Calendars.ReadWrite", "Principal")[0] == "unknown"
    powerbi = "00000009-0000-0000-c000-000000000000"
    assert grant_level("Dataset.Read.All", "Delegated", "requested", powerbi) == "medium"
    assert grant_level("Dataset.Read.All", "Application", "application", powerbi) is None
    assert grant_level("Dataset.Read.All", "Delegated", "requested", "custom") is None
