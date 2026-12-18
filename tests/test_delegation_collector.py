import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
from app.integrations.entraid.services.entra_collector import EntraIDCollector
from app.integrations.entraid.services.delegation_collector import collect_role_context


def grant(id, kind, user, resource="api"):
    return {
        "id": id,
        "clientId": "client",
        "resourceId": resource,
        "consentType": kind,
        "principalId": user,
        "scope": "User.Read Application.ReadWrite.All",
    }


def collector_with(pages):
    """Collector whose Graph transport serves `pages` in order (None = HTTP 500)."""
    import time

    import httpx

    from app.integrations.entraid.services.graph_http import GraphHttp

    served = iter(pages)
    requests = []

    def handler(request):
        requests.append(str(request.url))
        page = next(served)
        return httpx.Response(200, json=page) if page is not None else httpx.Response(404, json={"error": {"code": "x"}})

    collector = object.__new__(EntraIDCollector)
    collector.graph = GraphHttp(
        NS(get_token=lambda *a: NS(token="t", expires_on=time.time() + 3600)),
        transport=httpx.MockTransport(handler),
    )
    return collector, requests


class DelegationCollectorTests(unittest.IsolatedAsyncioTestCase):
    async def test_individuals_resources_and_pagination_are_preserved(self):
        collector, requests = collector_with([
            {"value": [grant("g1", "AllPrincipals", None)], "@odata.nextLink": "https://graph.microsoft.com/next"},
            {"value": [grant("g2", "Principal", "u", "other-api")]},
        ])
        rows = await collector.collect_delegated_grants()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["principal_id"], "u")
        self.assertEqual(rows[1]["resource_id"], "other-api")
        self.assertEqual(rows[1]["scopes"], ["User.Read", "Application.ReadWrite.All"])
        self.assertEqual(requests[1], "https://graph.microsoft.com/next")

    async def test_partial_pagination_never_becomes_complete_snapshot(self):
        from app.integrations.entraid.services.graph_http import GraphError

        collector, _ = collector_with([{"value": [], "@odata.nextLink": "https://graph.microsoft.com/next"}, None])
        with self.assertRaises(GraphError):
            await collector.collect_delegated_grants()

    async def test_missing_value_and_repeated_pages_are_rejected(self):
        for pages in (
            [{"value": None}],
            [
                {"value": [], "@odata.nextLink": "https://graph.microsoft.com/next"},
                {"value": [], "@odata.nextLink": "https://graph.microsoft.com/next"},
            ],
        ):
            collector, _ = collector_with(pages)
            with self.assertRaises(RuntimeError):
                await collector.collect_delegated_grants()

    def test_authorization_errors_are_not_retried(self):
        from app.integrations.entraid.services.entra_collector import _is_retryable_exception

        for status, expected in [(403, False), (404, False), (429, True), (503, True)]:
            error = RuntimeError("test")
            error.response_status_code = status
            self.assertEqual(_is_retryable_exception(error), expected)

    async def test_role_definitions_are_fetched_once_and_non_user_principals_are_filtered(self):
        collector = NS(graph=NS(base_url="https://graph.microsoft.com/v1.0"))
        assignment = NS(
            id="assignment",
            principal_id="u",
            principal=None,
            role_definition=None,
            role_definition_id="role",
            directory_scope_id="/",
            app_scope_id=None,
        )
        definition = NS(id="role", template_id="62e90394-69f5-4237-9190-012177145e10", display_name="Administrator", is_built_in=True)
        collector._fetch_delta_page = AsyncMock(
            side_effect=[NS(value=[assignment], odata_next_link=None), NS(value=[definition], odata_next_link=None)]
        )
        collector.fetch_directory_objects_by_ids = AsyncMock(
            return_value=[NS(id="u", odata_type="#microsoft.graph.user")]
        )
        rows = await collect_role_context(collector)
        self.assertEqual(rows[0]["template_id"], "62e90394-69f5-4237-9190-012177145e10")
        collector.fetch_directory_objects_by_ids.assert_awaited_once_with(["u"], types=["user", "group"])
        self.assertNotIn("appScopeId", collector._fetch_delta_page.call_args_list[0].args[0])
        self.assertNotIn("$expand", collector._fetch_delta_page.call_args_list[0].args[0])

    async def test_scoped_group_assignments_keep_scope_and_inherited_users(self):
        collector = NS(graph=NS(base_url="https://graph.microsoft.com/v1.0"))
        role = NS(
            id="assignment",
            principal_id="group",
            principal=NS(odata_type="#microsoft.graph.group"),
            role_definition=NS(id="role", template_id="62e90394-69f5-4237-9190-012177145e10", display_name="App admin", is_built_in=True),
            directory_scope_id="/administrativeUnits/unit",
            app_scope_id=None,
        )
        collector._fetch_delta_page = AsyncMock(
            side_effect=[NS(value=[role], odata_next_link=None), NS(value=[NS(id="member")], odata_next_link=None)]
        )
        rows = await collect_role_context(collector)
        self.assertEqual(rows[0]["user_id"], "member")
        self.assertEqual(rows[0]["via_group_id"], "group")
        self.assertEqual(rows[0]["scope"], "/administrativeUnits/unit")
