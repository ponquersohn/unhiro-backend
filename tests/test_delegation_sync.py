"""Opt-in atomic snapshot replacement test, entirely rolled back."""

import os
import unittest
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch


@unittest.skipUnless(os.getenv("RUN_NEO4J_TESTS") == "1", "Set RUN_NEO4J_TESTS=1 for rollback-only graph tests")
class DelegationSyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_consent_user_resource_revocation_and_platform_isolation(self):
        from dotenv import load_dotenv

        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        from app.db.neo4j import get_neo4j
        from app.integrations.entraid.services.delegation_sync import sync_delegations
        from app.integrations.entraid.services.permission_statement_resolver import resolve
        from tests.policy_helpers import BUILTINS
        from app.integrations.entraid.services.delegated_risk import GLOBAL_ADMIN
        from app.integrations.entraid.services.permission_risk import GRAPH_APP_ID
        from app.services.permission_catalog import permission_catalog

        original = get_neo4j()
        prefix = "delegation-test-" + str(uuid.uuid4())
        platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
        permission = permission_catalog.lookup_by_name("Application.ReadWrite.All", "Delegated")
        resource = NS(
            id=prefix + "api",
            app_id=GRAPH_APP_ID,
            display_name="Graph",
            service_principal_type="Application",
            account_enabled=True,
            app_role_assignment_required=False,
            oauth2_permission_scopes=[
                NS(
                    value="Application.ReadWrite.All",
                    id=permission.permission_id,
                    admin_consent_description="",
                    type="Admin",
                )
            ],
        )
        client = NS(
            id=prefix + "client",
            app_id=prefix + "app",
            display_name="Client",
            service_principal_type="Application",
            account_enabled=True,
            app_role_assignment_required=False,
        )
        grant = {
            "id": prefix + "grant",
            "client_id": client.id,
            "resource_id": resource.id,
            "consent_type": "Principal",
            "principal_id": prefix + "user",
            "scopes": ["Application.ReadWrite.All"],
        }
        with original.get_session() as session:
            tx = session.begin_transaction()

            class Connection:
                fail_on = None

                def execute_query(self, query, parameters=None):
                    return [r.data() for r in tx.run(query, parameters or {})]

                def execute_write(self, query, parameters=None):
                    if self.fail_on and self.fail_on in query:
                        self.fail_on = None
                        raise RuntimeError("Injected staged import failure")
                    tx.run(query, parameters or {}).consume()

                @contextmanager
                def get_session(self):
                    yield NS(execute_write=lambda fn: fn(tx))

            neo = Connection()

            async def objects(collector, ids, kind):
                if kind == "users":
                    return {
                        id: NS(display_name="Authorized user", user_principal_name=prefix + "@test.invalid")
                        for id in ids
                    }
                return {id: resource if id == resource.id else client for id in ids}

            role = {
                "assignment_id": prefix + "role",
                "user_id": grant["principal_id"],
                "template_id": GLOBAL_ADMIN,
                "role_name": "Global Administrator",
                "scope": "/",
                "is_builtin": True,
                "via_group_id": None,
            }
            try:
                # A grant in another platform must survive replacement here.
                tx.run(
                    "CREATE (:EntraIDDelegatedGrant {grant_id:$id,source_platform_id:$platform})",
                    id=prefix + "other",
                    platform=platform - 1,
                ).consume()
                with (
                    patch("app.integrations.entraid.services.delegation_sync.resolve_objects", side_effect=objects),
                    patch(
                        "app.integrations.entraid.services.delegation_sync.collect_role_context",
                        new=AsyncMock(return_value=[role]),
                    ) as role_lookup,
                ):
                    await sync_delegations(NS(), neo, {"platform_id": platform, "tenant_id": prefix}, [grant])
                    resolve(neo, statements=BUILTINS.statements, platform_id=platform)
                    row = tx.run(
                        "MATCH (g:EntraIDDelegatedGrant {grant_id:$id})-[:FOR_USER]->(u) MATCH (g)-[r:GRANTS_SCOPE]->(p) RETURN u.object_id AS user,p.permission_id AS permission,r.effective_risk_level AS risk",
                        id=grant["id"],
                    ).single()
                    self.assertEqual(row["user"], grant["principal_id"])
                    self.assertEqual(row["permission"], permission.permission_id)
                    self.assertEqual(row["risk"], "high")
                    self.assertEqual(
                        tx.run(
                            "MATCH (:EntraIDServicePrincipal {object_id:$id,source_platform_id:$platform})-[r:GRANTED_SCOPE]->() RETURN r.effective_risk_level AS risk",
                            id=client.id,
                            platform=platform,
                        ).single()["risk"],
                        "high",
                    )
                    from app.integrations.entraid.services.app_risk import aggregate_app_risk
                    from unittest.mock import Mock

                    capture = Mock()
                    capture.execute_query.return_value = []
                    aggregate_app_risk(capture)
                    app_query = capture.execute_query.call_args.args[0].replace(
                        "MATCH (a:EntraIDAppRegistration)",
                        "MATCH (a:EntraIDAppRegistration) WHERE a.app_id=$test_app",
                        1,
                    )
                    tx.run(
                        "MATCH (s:EntraIDServicePrincipal {object_id:$client,source_platform_id:$platform}) CREATE (s)-[:REALIZES]->(:EntraIDAppRegistration {app_id:$app,application_object_id:$app,source_platform_id:$platform})",
                        client=client.id,
                        platform=platform,
                        app=prefix + "app",
                    ).consume()
                    tx.run(app_query, test_app=prefix + "app").consume()
                    self.assertEqual(
                        tx.run(
                            "MATCH (a:EntraIDAppRegistration {app_id:$app}) RETURN a.risk_level AS risk",
                            app=prefix + "app",
                        ).single()["risk"],
                        "high",
                    )
                    # A change in the authorized user replaces the old link and
                    # recalculates access without using any activity signals.
                    role_lookup.return_value = []
                    grant["principal_id"] = prefix + "ordinary"
                    await sync_delegations(NS(), neo, {"platform_id": platform, "tenant_id": prefix}, [grant])
                    # Until that evaluation, the pull itself leaves risk as it was.
                    self.assertEqual(
                        tx.run(
                            """MATCH (:EntraIDDelegatedGrant {grant_id:$id})-[g:GRANTS_SCOPE]->(p)<-[s:GRANTED_SCOPE]-()
                            RETURN [g.effective_risk_level,s.effective_risk_level] AS risk""",
                            id=grant["id"],
                        ).single()["risk"],
                        ["high", "high"],
                    )
                    resolve(neo, statements=BUILTINS.statements, platform_id=platform)
                    row = tx.run(
                        "MATCH (g:EntraIDDelegatedGrant {grant_id:$id})-[:FOR_USER]->(u) MATCH (g)-[r:GRANTS_SCOPE]->() RETURN u.object_id AS user,r.effective_risk_level AS risk",
                        id=grant["id"],
                    ).single()
                    self.assertEqual(row["user"], grant["principal_id"])
                    self.assertEqual(row["risk"], "medium")
                    tx.run(app_query, test_app=prefix + "app").consume()
                    self.assertEqual(
                        tx.run(
                            "MATCH (a:EntraIDAppRegistration {app_id:$app}) RETURN a.risk_level AS risk",
                            app=prefix + "app",
                        ).single()["risk"],
                        "medium",
                    )
                    neo.fail_on = "MERGE (g)-[r:GRANTS_SCOPE]->(p)"
                    with self.assertRaisesRegex(RuntimeError, "Injected staged import failure"):
                        await sync_delegations(NS(), neo, {"platform_id": platform, "tenant_id": prefix}, [grant])
                    # A staged failure cannot replace or erase the active grant.
                    self.assertEqual(
                        tx.run(
                            "MATCH (g:EntraIDDelegatedGrant {grant_id:$id})-[r:GRANTS_SCOPE]->() RETURN count(g) AS count,collect(r.effective_risk_level) AS levels",
                            id=grant["id"],
                        ).single()["levels"],
                        ["medium"],
                    )
                    role_lookup.side_effect = RuntimeError("Role snapshot unavailable")
                    await sync_delegations(NS(), neo, {"platform_id": platform, "tenant_id": prefix}, [grant])
                    resolve(neo, statements=BUILTINS.statements, platform_id=platform)
                    self.assertEqual(
                        tx.run(
                            "MATCH (:EntraIDDelegatedGrant {grant_id:$id})-[r:GRANTS_SCOPE]->() RETURN r.effective_risk_level AS risk",
                            id=grant["id"],
                        ).single()["risk"],
                        "unknown",
                    )
                    role_lookup.side_effect = None
                    await sync_delegations(NS(), neo, {"platform_id": platform, "tenant_id": prefix}, [])
                self.assertEqual(
                    tx.run(
                        "MATCH (g:EntraIDDelegatedGrant {source_platform_id:$platform}) RETURN count(g) AS count",
                        platform=platform,
                    ).single()["count"],
                    0,
                )
                self.assertEqual(
                    tx.run(
                        "MATCH (:EntraIDServicePrincipal {source_platform_id:$platform})-[r:GRANTED_SCOPE]->() RETURN count(r) AS count",
                        platform=platform,
                    ).single()["count"],
                    0,
                )
                self.assertEqual(
                    tx.run(
                        "MATCH (g:EntraIDDelegatedGrant {grant_id:$id}) RETURN count(g) AS count", id=prefix + "other"
                    ).single()["count"],
                    1,
                )
            finally:
                tx.rollback()


class PowerBIScopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_requests_and_consents_share_legacy_guid(self):
        from app.integrations.entraid.processor import EntraIdProcessor
        from app.integrations.entraid.services.delegation_sync import scope_permission
        from app.integrations.entraid.services.powerbi_scopes import LEGACY_SCOPES, POWER_BI_APP_ID

        resource = NS(app_id=POWER_BI_APP_ID, display_name="Power BI Service")
        processor = EntraIdProcessor(None, AsyncMock(), None, {})
        processor.collector.get_service_principal_for_app.return_value = {"displayName": resource.display_name}
        for guid, name in LEGACY_SCOPES.items():
            request = await processor._resolve_permission(resource.app_id, guid, "Scope")
            grant = scope_permission(resource, name, None)
            self.assertEqual(request.permission_name, name)
            self.assertEqual(grant["permission_id"], guid)
            self.assertFalse(grant["admin_consent_required"])
        role = await processor._resolve_permission(resource.app_id, guid, "Role")
        self.assertTrue(role.permission_name.startswith("Unknown:"))
        definition = NS(id="current", type="Admin", admin_consent_description="")
        self.assertEqual(scope_permission(resource, name, definition)["permission_id"], "current")
        resource.app_id = "custom"
        self.assertEqual(scope_permission(resource, name, None)["permission_id"], "custom:" + name)
        other = await processor._resolve_permission(resource.app_id, guid, "Scope")
        self.assertTrue(other.permission_name.startswith("Unknown:"))
