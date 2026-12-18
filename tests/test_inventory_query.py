"""Column values stay parameterized; unsupported expressions cannot reach Cypher."""

import json
import unittest

from fastapi import HTTPException
from app.api.inventory_query import InventoryGridParams


class InventoryGridTests(unittest.TestCase):
    fields = {"name": ("n.name", "text"), "count": ("count", "number"), "enabled": ("n.enabled", "boolean")}

    def apply(self, model, sort=None):
        clauses, params = [], {}
        order = InventoryGridParams(json.dumps(model), sort, "desc").apply(
            self.fields, clauses, params, "ORDER BY n.id ASC"
        )
        return clauses, params, order

    def test_combined_filters_are_parameterized(self):
        clauses, params, order = self.apply(
            {
                "name": {"filterType": "text", "type": "contains", "filter": "O'Reilly"},
                "count": {"filterType": "number", "type": "greaterThan", "filter": 0},
                "enabled": {"filterType": "text", "type": "equals", "filter": "false"},
            },
            "count",
        )
        self.assertEqual(params, {"grid_0": "o'reilly", "grid_1": 0, "grid_2": False})
        self.assertNotIn("O'Reilly", " ".join(clauses))
        self.assertEqual(order, "ORDER BY count DESC, n.id ASC")
        self.assertEqual(len(clauses), 3)

    def test_invalid_models_are_rejected(self):
        for model, sort in [
            ({"injected": {"filterType": "text", "type": "equals", "filter": "x"}}, None),
            ({"count": {"filterType": "number", "type": "greaterThan", "filter": "0 OR true"}}, None),
            ({"name": {"filterType": "text", "type": "unknown", "filter": "x"}}, None),
            ({"enabled": {"filterType": "text", "type": "equals", "filter": "maybe"}}, None),
            ({}, "n.id DESC //"),
        ]:
            with self.subTest(model=model, sort=sort), self.assertRaises(HTTPException) as error:
                self.apply(model, sort)
            self.assertEqual(error.exception.status_code, 422)

    def test_blank_filters_include_missing_properties(self):
        clauses, params, _ = self.apply(
            {
                "name": {"filterType": "text", "type": "blank"},
                "count": {"filterType": "number", "type": "notBlank"},
            }
        )
        self.assertEqual(params, {})
        self.assertIn("n.name IS NULL", clauses[0])
        self.assertTrue(clauses[1].startswith("NOT "))

    def test_invalid_json_is_rejected(self):
        for value in ["{", "[]", "null"]:
            with self.subTest(value=value), self.assertRaises(HTTPException):
                InventoryGridParams(value, None, "asc")


class InventoryPagingTests(unittest.TestCase):
    def app_queries(self, model=None, sort=None):
        from unittest.mock import patch
        from app.api.common import FilterParams, SortParams
        from app.integrations.entraid.api.v1 import apps

        with patch.object(apps, "get_neo4j") as connect:
            execute = connect.return_value.execute_query
            execute.side_effect = [[{"count": 200}], []]
            apps.list_apps(
                grid=InventoryGridParams(json.dumps(model or {}), sort, "asc"),
                sort=SortParams(sort=sort), filters=FilterParams(), platform_id=None,
                has_owners=None, has_active_credentials=None, has_expired_credentials=None,
                count_only=False, page=2, page_size=100,
            )
            return [call.args[0] for call in execute.call_args_list]

    def test_default_app_page_limits_nodes_before_relationship_counts(self):
        count, data = self.app_queries()
        self.assertNotIn("REQUESTS_PERMISSION", count)
        self.assertLess(data.index("SKIP 100 LIMIT 100"), data.index("REQUESTS_PERMISSION"))

    def test_computed_sort_and_filter_apply_before_limiting(self):
        count, data = self.app_queries(sort="owner_count")
        self.assertNotIn("OWNED_BY", count)
        self.assertLess(data.index("OWNED_BY"), data.index("SKIP 100"))
        count, data = self.app_queries({"owner_count": {"filterType": "number", "type": "equals", "filter": 0}})
        self.assertIn("OWNED_BY", count)
        self.assertLess(data.index("owner_count = $grid_0"), data.index("SKIP 100"))


if __name__ == "__main__":
    unittest.main()
