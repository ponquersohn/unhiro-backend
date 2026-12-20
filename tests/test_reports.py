from unittest import TestCase

from fastapi import HTTPException

from app.api.v1.reports import CREDENTIAL, EXEC, KEY_VAULT, population, summarize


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
        groups = [dict(n=2, kind="application", level="control", reach="management group", via="direct"),
                  dict(n=3, kind="managed identity", level="control", reach="vault", via="direct"),
                  dict(n=5, kind="application", level="read secrets", reach="vault", via="group"),
                  dict(n=7, kind="application", level="keys only", reach="vault", via="direct")]
        result = summarize(KEY_VAULT, groups)
        self.assertEqual(list(result["metrics"].values()), [17, 5, 2, 5])
        self.assertEqual(len(result["findings"]), 3)
        self.assertEqual(len(summarize(KEY_VAULT, groups[3:])["findings"]), 0)
        self.assertFalse(summarize(KEY_VAULT, [])["findings"])
        query, _, filters = population(KEY_VAULT, {"level": "control", "reach": "vault", "risk": "high"})
        self.assertIn(" WHERE level = $level AND reach = $reach", query)
        self.assertEqual(filters, {"level": "control", "reach": "vault"})
