import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock

from app.services.graph import relations
from app.services.graph.elements import edge, from_workbench_rows, group, node


class RelationRegistryTests(unittest.TestCase):
    def test_default_sides_follow_direction(self):
        self.assertEqual(relations.side("MEMBER_OF", True), relations.ACCESS)
        self.assertEqual(relations.side("MEMBER_OF", False), relations.EXPOSURE)

    def test_credentials_are_exposure(self):
        self.assertEqual(relations.side("HAS_CREDENTIAL", True), relations.EXPOSURE)

    def test_ownership_and_composition_are_not_traversed(self):
        for relation in ("OWNED_BY", "AZURE_ACCESS", "HAS_IDENTITY", "HAS_FINDING"):
            self.assertFalse(relations.visible_relation(relation))
        self.assertTrue(relations.visible_relation("GRANTED_APP_ROLE"))

    def test_labels_read_from_the_anchor(self):
        self.assertEqual(relations.label("MEMBER_OF", False), "Members")
        self.assertEqual(relations.label(relations.CONTROLS, False), "Controlled by")
        self.assertEqual(relations.sentence("OBSCURE_THING"), "obscure thing")


class ElementTests(unittest.TestCase):
    def test_node_uses_entity_reference(self):
        item = node({
            "labels": ["EntraIDAppRegistration", "RiskObject"],
            "properties": {"app_id": "client", "source_platform_id": 2, "display_name": "Payroll",
                           "risk_level": "low", "secret": "x"},
            "element_id": "4:a:1",
        }, side="access", risk_level="high")["data"]
        self.assertEqual((item["id"], item["kind"], item["label"]), ("4:a:1", "apps", "Payroll"))
        self.assertEqual(item["ref"]["id"], "client")
        self.assertEqual(item["risk_level"], "high")
        self.assertNotIn("secret", item["props"])
        self.assertNotIn("properties", item["ref"])

    def test_azure_nodes_are_kept(self):
        item = node({"labels": ["AzureObject"], "properties": {"uid": "/subscriptions/1", "name": "sub"},
                     "element_id": "4:a:2"})
        self.assertEqual(item["data"]["kind"], "azure")

    def test_dormant_request(self):
        data = edge("a", "b", "REQUESTS_PERMISSION", {"consent_granted": False})["data"]
        self.assertTrue(data["dormant"])
        self.assertEqual(data["label"], "requests")

    def test_group_summarises_risk(self):
        data = group("a", "MEMBER_OF", False, "users", None, 412, {"high": 2, "low": 5, "critical": 0})["data"]
        self.assertEqual(data["label"], "Members")
        self.assertEqual(data["risk_level"], "high")
        self.assertEqual(data["group"]["risk_counts"], {"high": 2, "low": 5})

    def test_permission_group_names_the_api(self):
        data = group("a", "GRANTED_APP_ROLE", True, "permissions", "Microsoft Graph", 14, {})["data"]
        self.assertEqual(data["label"], "Microsoft Graph · application permissions")

    def test_workbench_paths_become_elements(self):
        user = {"_labels": ["EntraIDUser"], "_element_id": "u", "object_id": "1", "display_name": "Bob"}
        grp = {"_labels": ["EntraIDGroup"], "_element_id": "g", "object_id": "2", "display_name": "Admins"}
        path = {"_path": True, "nodes": [user, grp], "relationships": [
            {"_relationship": True, "type": "MEMBER_OF", "properties": {}, "source": user, "target": grp}]}
        result = from_workbench_rows([{"p": path, "count": 3}])
        self.assertEqual({n["data"]["id"] for n in result["nodes"]}, {"u", "g"})
        self.assertEqual(result["edges"][0]["data"]["source"], "u")
        self.assertFalse(result["truncated"])

    def test_workbench_caps_nodes(self):
        rows = [{"n": {"_labels": ["EntraIDUser"], "_element_id": str(i), "object_id": str(i)}} for i in range(5)]
        result = from_workbench_rows(rows, max_nodes=3)
        self.assertEqual(len(result["nodes"]), 3)
        self.assertTrue(result["truncated"])


class GraphEndpointTests(unittest.TestCase):
    def test_unknown_kind_never_reaches_cypher(self):
        from fastapi import HTTPException
        from app.services.graph.explore import seed

        neo = Mock()
        with self.assertRaises(HTTPException):
            seed(neo, "User) MATCH (secret", "id")
        neo.execute_query.assert_not_called()


@unittest.skipUnless(os.getenv("RUN_NEO4J_TESTS") == "1", "Set RUN_NEO4J_TESTS=1 for rollback-only graph checks")
class ExploreGraphTests(unittest.TestCase):
    def test_seed_expand_and_group(self):
        from dotenv import load_dotenv

        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        from app.db.neo4j import get_neo4j
        from app.services.graph import explore

        prefix = "graph-test-" + str(uuid.uuid4())
        platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
        with get_neo4j().get_session() as session:
            tx = session.begin_transaction()

            class Connection:
                def execute_query(self, query, parameters=None):
                    return [r.data() for r in tx.run(query, parameters or {})]

            neo = Connection()
            try:
                tx.run(
                    """CREATE (a:EntraIDAppRegistration {app_id:$p+'-app',application_object_id:$p+'-obj',source_platform_id:$platform,display_name:'Payroll'})
                    CREATE (persona:Persona {id:$p+'-app',kind:'workload'})-[:HAS_REGISTRATION]->(a)
                    CREATE (sp:EntraIDServicePrincipal {object_id:$p+'-sp',app_id:$p+'-app',source_platform_id:$platform,display_name:'Payroll'})-[:REALIZES]->(a)
                    CREATE (persona)-[:HAS_IDENTITY]->(sp)
                    CREATE (owner:EntraIDUser {object_id:$p+'-owner',source_platform_id:$platform,display_name:'Owner'})
                    CREATE (persona)-[:OWNED_BY]->(owner)
                    CREATE (g:EntraIDGroup {object_id:$p+'-group',source_platform_id:$platform,display_name:'Ops'})
                    CREATE (sp)-[:MEMBER_OF]->(g)
                    WITH g UNWIND range(1, 12) AS i
                    CREATE (:EntraIDUser {object_id:$p+'-u'+i,source_platform_id:$platform,display_name:'User '+i})-[:MEMBER_OF]->(g)
                    WITH DISTINCT g UNWIND range(1, 9) AS i
                    CREATE (perm:EntraIDAppRole {permission_id:$p+'-perm'+i,permission_name:'Perm'+i,api_name:'Microsoft Graph'})
                    WITH DISTINCT perm
                    MATCH (sp:EntraIDServicePrincipal {object_id:$p+'-sp'})
                    CREATE (sp)-[:GRANTED_APP_ROLE {effective_risk_level:'high'}]->(perm)""",
                    {"p": prefix, "platform": platform},
                )
                seeded = explore.seed(neo, "apps", prefix + "-app", platform)
                kinds = {n["data"]["kind"] for n in seeded["nodes"]}
                self.assertEqual(kinds, {"personas", "apps", "service-principals"})
                card = seeded["card"]
                self.assertTrue(all(n["data"].get("parent") == card for n in seeded["nodes"] if n["data"]["id"] != card))

                expanded = explore.expand(neo, card)
                labels = {n["data"]["label"]: n["data"] for n in expanded["nodes"]}
                self.assertIn("Ops", labels)                      # small bucket → node
                self.assertEqual(labels["Ops"]["side"], "access")
                self.assertIn("Owner", labels)                    # derived control
                self.assertEqual(labels["Owner"]["side"], "exposure")
                groups = [n["data"] for n in expanded["nodes"] if n["data"]["kind"] == "group"]
                self.assertEqual(len(groups), 1)                  # 9 permissions → one group
                info = groups[0]["group"]
                self.assertEqual((info["count"], info["key"]), (9, "Microsoft Graph"))
                self.assertEqual(groups[0]["risk_level"], "high")
                self.assertTrue(any(e["data"]["derived"] for e in expanded["edges"]))

                page = explore.group_page(neo, info["anchor"], info["relation"], info["outgoing"],
                                          info["kind"], info["key"], 0, 5)
                self.assertEqual((page["total"], len(page["nodes"])), (9, 5))
                self.assertTrue(all(n["data"]["parent"] == groups[0]["id"] for n in page["nodes"]))

                group_node = next(n["data"]["id"] for n in expanded["nodes"] if n["data"]["label"] == "Ops")
                members = explore.expand(neo, group_node)
                member_group = next(n["data"] for n in members["nodes"] if n["data"]["kind"] == "group")
                self.assertEqual((member_group["label"], member_group["group"]["count"]), ("Members", 12))   # the SP member is its own bucket
                searched = explore.group_page(neo, group_node, "MEMBER_OF", False, "users", None, search="user 1")
                self.assertEqual(searched["total"], 4)            # User 1, 10, 11, 12

                from unittest.mock import patch
                with patch.object(explore, "LARGE_DEGREE", 10):  # 13 members → large path
                    large = explore.expand(neo, group_node, "MEMBER_OF", False)
                    big = next(n["data"] for n in large["nodes"] if n["data"]["kind"] == "group")
                    self.assertTrue(big["group"]["approximate"])
                    self.assertEqual((big["group"]["kind"], big["group"]["count"]), ("objects", 13))
                    page = explore.group_page(neo, group_node, "MEMBER_OF", False, "objects", None, 0, 5)
                    self.assertEqual((page["total"], len(page["nodes"])), (13, 5))
                    found = explore.group_page(neo, group_node, "MEMBER_OF", False, "objects", None, search="user 1")
                    self.assertIsNone(found["total"])
                    self.assertEqual(len(found["nodes"]), 4)
            finally:
                tx.rollback()


class WorkbenchGraphTests(unittest.TestCase):
    def test_paths_carry_relationships(self):
        from neo4j.graph import Graph, Node, Path, Relationship
        from app.db.neo4j import with_node_metadata

        graph = Graph()
        user = Node(graph, "u", 1, ["EntraIDUser"], {"object_id": "1", "display_name": "Bob"})
        group = Node(graph, "g", 2, ["EntraIDGroup"], {"object_id": "2", "display_name": "Ops"})
        member = type("MEMBER_OF", (Relationship,), {})(graph, "r", 3, {})
        member._start_node, member._end_node = user, group
        result = from_workbench_rows([{"p": with_node_metadata(Path(user, member))}])
        self.assertEqual(len(result["nodes"]), 2)
        self.assertEqual((result["edges"][0]["data"]["source"], result["edges"][0]["data"]["relation"]), ("u", "MEMBER_OF"))
