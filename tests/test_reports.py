from unittest import TestCase

from fastapi import HTTPException

from app.api.v1.reports import CREDENTIAL, EXEC, population, summarize


class ReportsTest(TestCase):
    def test_population(self):
        groups = [
            dict(n=4, direct="high", risk="critical", radius="none", inherited="unknown", expiring="yes"),
            dict(n=3, direct="low", risk="unknown", radius="high", inherited="high", expiring="no"),
        ]
        for slug in ("identity-landscape", "risk-anatomy", "data-blast-radius", EXEC):
            result = summarize(slug, groups)
            self.assertEqual(len(result["metrics"]), 4)
            self.assertEqual(result["metrics"]["Identities"], 7)
            self.assertEqual(result["metrics"]["Elevated risk"], 4)
        self.assertEqual(summarize(EXEC, groups)["metrics"]["Expiry ≤90 days"], 4)
        self.assertEqual(summarize("risk-anatomy", groups)["metrics"]["Both sources assessed"], 3)

    def test_expirations(self):
        groups = [dict(n=n, horizon=h, kind="certificate")
                  for n,h in enumerate(("7","30","90"),1)]
        metrics = summarize(CREDENTIAL, groups)["metrics"]
        self.assertEqual(list(metrics.values()), [6,3,1,0])
        self.assertFalse(summarize(CREDENTIAL, [])["findings"])

    def test_selection_is_parameterized(self):
        query, _, filters = population(EXEC, {"risk":"elevated", "kind":"person", "page":"1"})
        self.assertIn(" IN ['critical','high']", query)
        self.assertIn(" = $kind", query)
        self.assertNotIn("page", filters)
        with self.assertRaises(HTTPException):
            population("invalid", {})

    def test_no_attribution_does_not_inflate_assessment_counts(self):
        groups = [dict(n=8, direct="none", inherited="none", risk="none", radius="high",
                       risk_recorded="no", sources_recorded="no")]
        self.assertEqual(summarize("identity-landscape", groups)["metrics"]["Risk + radius assessed"], 0)
        self.assertEqual(summarize("risk-anatomy", groups)["metrics"]["Both sources assessed"], 0)

    def test_key_vault_access(self):
        from unittest.mock import patch

        from app.api.v1 import reports
        from tests.test_resource_access import model

        vaults = "key-vault-access"
        with patch.object(reports, "access_models", lambda: {vaults: model()}):
            everyone = reports.access_report(vaults, {})
            self.assertEqual(everyone["metrics"], {"Principals": 3, "Can read secrets": 2, "Can control vaults": 1,
                                                   "Control from MG or subscription": 1})
            self.assertEqual(len(everyone["findings"]), 3)
            # Unknown parameters are ignored; "can" is inclusive, "level" is the strongest only.
            self.assertEqual(reports.access_report(vaults, {"can": "read secrets", "risk": "high"})["metrics"]["Principals"], 2)
            self.assertEqual(reports.access_report(vaults, {"level": "read secrets"})["metrics"]["Principals"], 1)
            self.assertFalse(reports.access_report(vaults, {"kind": "guest"})["findings"])
