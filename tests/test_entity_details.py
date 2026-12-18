import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock
from fastapi import HTTPException
from app.integrations.entraid.services.entity_details import reference, locate
from app.db.neo4j import with_node_metadata


class EntityReferenceTests(unittest.TestCase):
    def test_registration_uses_client_id_and_platform(self):
        ref = reference(
            {
                "labels": ["EntraIDAppRegistration", "RiskObject"],
                "properties": {
                    "app_id": "client",
                    "application_object_id": "object",
                    "source_platform_id": 2,
                    "display_name": "Name",
                },
                "element_id": "native",
            }
        )
        self.assertEqual((ref["kind"], ref["id"], ref["platform_id"]), ("apps", "client", 2))

    def test_role_assignment_reference_preserves_user_context(self):
        ref = reference(
            {
                "labels": ["EntraIDDirectoryRoleAssignment"],
                "properties": {"assignment_id": "role", "user_id": "user", "source_platform_id": 2},
            }
        )
        self.assertEqual(ref["id"], "role~user")

    def test_unsupported_kind_never_becomes_cypher(self):
        neo = Mock()
        with self.assertRaises(HTTPException):
            locate(neo, "User) MATCH (secret", "id")
        neo.execute_query.assert_not_called()

    def test_workbench_metadata_survives_nested_nodes(self):
        from neo4j.graph import Graph, Node

        node = Node(Graph(), "node-element", 1, ["EntraIDUser"], {"object_id": "user-id", "source_platform_id": 2})
        result = with_node_metadata({"items": [node]})
        self.assertEqual(result["items"][0]["_labels"], ["EntraIDUser"])
        self.assertEqual(result["items"][0]["_element_id"], "node-element")
        self.assertEqual(result["items"][0]["object_id"], "user-id")


@unittest.skipUnless(os.getenv("RUN_NEO4J_TESTS") == "1", "Set RUN_NEO4J_TESTS=1 for rollback-only graph checks")
class EntityDetailGraphTests(unittest.TestCase):
    def test_scoped_lookup_pagination_and_current_consent(self):
        from dotenv import load_dotenv

        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        from app.db.neo4j import get_neo4j
        from app.integrations.entraid.services.entity_details import entity_details, relationship_page

        prefix = "entity-test-" + str(uuid.uuid4())
        platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
        with get_neo4j().get_session() as session:
            tx = session.begin_transaction()

            class Connection:
                def execute_query(self, query, parameters=None):
                    return [r.data() for r in tx.run(query, parameters or {})]

            neo = Connection()
            try:
                tx.run(
                    """CREATE (a:EntraIDAppRegistration {app_id:$app,application_object_id:$object,source_platform_id:$platform,display_name:'Test app'})
                    CREATE (:EntraIDAppRegistration {app_id:$app,application_object_id:$other,source_platform_id:$second,display_name:'Other platform'})
                    CREATE (identity:Persona {id:$persona,kind:'workload'})-[:HAS_REGISTRATION]->(a)
                    CREATE (u:EntraIDUser {object_id:$user,source_platform_id:$platform,display_name:'Authorized owner',user_principal_name:'owner@test.invalid'})
                    CREATE (identity)-[:OWNED_BY]->(u)
                    CREATE (sp:EntraIDServicePrincipal {object_id:$sp,app_id:$app,source_platform_id:$platform})-[:REALIZES]->(a)
                    CREATE (sp)-[:GRANTED_APP_ROLE {effective_risk_level:'high',risk_reason:'Application access'}]->
                        (:EntraIDAppRole {permission_id:$sp,permission_name:'Example.Read',risk_level:'unknown'})
                    CREATE (sp)-[:GRANTED_SCOPE {effective_risk_level:'medium',risk_reason:'User access'}]->
                        (:EntraIDOAuthScope {permission_id:$grant,permission_name:'Example.Write',risk_level:'high'})
                    CREATE (g:EntraIDDelegatedGrant {grant_id:$grant,source_platform_id:$platform,snapshot_id:'current',consent_type:'Principal'})
                    CREATE (old:EntraIDDelegatedGrant {grant_id:$grant,source_platform_id:$platform,snapshot_id:'old',consent_type:'Principal'})
                    CREATE (sp)-[:HAS_DELEGATED_GRANT]->(g)
                    CREATE (sp)-[:HAS_DELEGATED_GRANT]->(old)
                    CREATE (g)-[:FOR_USER]->(u)
                    CREATE (old)-[:FOR_USER]->(u)
                    CREATE (:EntraIDConsentSnapshot {source_platform_id:$platform,snapshot_id:'current'})
                    CREATE (c:EntraIDClientSecret:Credential {key_id:$key,source_platform_id:$platform})
                    CREATE (a)-[:HAS_CREDENTIAL]->(c)""",
                    app=prefix,
                    object=prefix + "object",
                    other=prefix + "other",
                    platform=platform,
                    second=platform - 1,
                    persona=prefix + "persona",
                    user=prefix + "user",
                    sp=prefix + "sp",
                    grant=prefix + "grant",
                    key=prefix + "key",
                ).consume()
                entity, choices = locate(neo, "apps", prefix)
                self.assertIsNone(entity)
                self.assertEqual(len(choices), 2)
                entity, choices = locate(neo, "apps", prefix + "object", platform)
                self.assertEqual(entity["id"], prefix)
                page = relationship_page(neo, entity, limit=1)
                self.assertEqual(page["total"], 3)
                self.assertEqual(len(page["items"]), 1)
                self.assertEqual(len(relationship_page(neo, entity, offset=1, limit=1)["items"]), 1)
                self.assertEqual(relationship_page(neo, entity, search=prefix + "key")["total"], 1)
                detail = entity_details(neo, "apps", prefix, platform)
                self.assertEqual(
                    {g["grant_type"]: (g["risk_level"], g["reason"]) for g in detail["access"]["granted"]},
                    {"Application": ("high", "Application access"), "Delegated": ("medium", "User access")},
                )
                self.assertEqual(detail["owners"][0]["id"], prefix + "user")
                user, _ = locate(neo, "users", prefix + "user", platform)
                consents = relationship_page(neo, user, relation="FOR_USER")
                self.assertEqual(consents["total"], 1)
                grant, _ = locate(neo, "delegations", prefix + "grant", platform)
                self.assertEqual(grant["properties"]["snapshot_id"], "current")
            finally:
                tx.rollback()
