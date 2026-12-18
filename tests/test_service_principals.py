"""Service principal inventory: counts are sortable, filterable and read per page."""

import json
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.integrations.entraid.api.v1 import service_principals as module


def listing(monkeypatch, **params):
    neo = MagicMock()
    neo.execute_query.side_effect = [[{"count": 1}], [{"object_id": "s1", "display_name": "S", "app_permission_count": 3,
                                              "delegated_permission_count": 0, "azure_access_count": 0}]]
    monkeypatch.setattr(module, "get_neo4j", lambda: neo)
    app = FastAPI()
    app.include_router(module.router)
    response = TestClient(app).get("/service-principals", params=params)
    return response, [call.args[0] for call in neo.execute_query.call_args_list]


def test_page_is_cut_before_counts_are_read(monkeypatch):
    response, (_, query) = listing(monkeypatch, page=2, page_size=50, sort="app_permission_count", sort_order="desc")
    assert response.json()["items"][0]["app_permission_count"] == 3
    assert query.index("SKIP 50 LIMIT 50") < query.index("RETURN sp.object_id")
    assert "ORDER BY COUNT { (sp)-[:GRANTED_APP_ROLE]->() } DESC" in query


def test_computed_columns_can_be_filtered(monkeypatch):
    model = {"azure_access_count": {"filterType": "number", "type": "greaterThan", "filter": 10},
             "origin": {"filterType": "text", "type": "equals", "filter": "External"}}
    response, (count, _) = listing(monkeypatch, page=1, page_size=50, filter_model=json.dumps(model))
    assert response.status_code == 200 and "> $grid_0" in count and "= $grid_1" in count
