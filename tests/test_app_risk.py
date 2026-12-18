"""Opt-in graph integration test; every fixture is rolled back."""

import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock


@unittest.skipUnless(os.getenv("RUN_NEO4J_TESTS") == "1", "Set RUN_NEO4J_TESTS=1 for rollback-only graph tests")
class AppRiskTests(unittest.TestCase):
    def test_privilege_hygiene_unknown_and_grants(self):
        from dotenv import load_dotenv

        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        from app.db.neo4j import get_neo4j
        from app.integrations.entraid.services.app_risk import aggregate_app_risk

        neo = get_neo4j()
        capture = Mock()
        capture.execute_query.return_value = []
        aggregate_app_risk(capture)
        query = capture.execute_query.call_args.args[0].replace(
            "MATCH (a:EntraIDAppRegistration)", "MATCH (a:EntraIDAppRegistration) WHERE a.app_id STARTS WITH $prefix", 1
        )
        prefix = "risk-test-" + str(uuid.uuid4())
        cases = [
            ("low-hygiene-high", ["low"], [], True, "low", 15.0),
            ("requested-high", ["high"], [], True, "low", 15.0),
            ("requested-critical", ["critical"], [], False, "low", 15.0),
            ("requested-unknown", [None], [], False, "low", 15.0),
            ("granted-unknown", [], [None], False, "low", 15.0),
            ("empty", [], [], False, "none", 0.0),
            ("requested-low-and-unknown", ["low", None], [], False, "low", 15.0),
            ("grant-only", [], ["critical"], False, "critical", 100.0),
            ("granted-medium", [], ["medium"], False, "medium", 40.0),
            ("requested-critical-granted-low", ["critical"], ["low"], False, "low", 15.0),
            ("requested-critical-granted-high", ["critical"], ["high"], False, "high", 65.0),
            ("partial-medium", [], ["medium", None], False, "medium", 40.0),
            ("partial-grant", [], ["low", None], False, "low", 15.0),
        ]
        with neo.get_session() as session:
            tx = session.begin_transaction()
            try:
                for name, requested, granted, hygiene, expected, score in cases:
                    id = prefix + name
                    tx.run("CREATE (:EntraIDAppRegistration {application_object_id:$id, app_id:$id})", id=id).consume()
                    for i, level in enumerate(requested):
                        tx.run(
                            "MATCH (a:EntraIDAppRegistration {app_id:$id}) CREATE (a)-[:REQUESTS_PERMISSION]->(:EntraIDOAuthScope {permission_id:$pid,risk_level:$level})",
                            id=id,
                            pid=id + str(i),
                            level=level,
                        ).consume()
                    for i, level in enumerate(granted):
                        tx.run(
                            "MATCH (a:EntraIDAppRegistration {app_id:$id}) CREATE (a)<-[:REALIZES]-(:EntraIDServicePrincipal {object_id:$sid})-[:GRANTED_APP_ROLE {effective_risk_level:$level}]->(:EntraIDAppRole {permission_id:$pid,risk_level:'critical'})",
                            id=id,
                            sid=id + "sp" + str(i),
                            pid=id + "g" + str(i),
                            level=level,
                        ).consume()
                    if hygiene:
                        tx.run(
                            "MATCH (a:EntraIDAppRegistration {app_id:$id}) CREATE (a)-[:HAS_FINDING]->(:RiskFinding {risk_category:'hygiene',risk_level:'high',score:65})",
                            id=id,
                        ).consume()
                tx.run(query, prefix=prefix).consume()
                for name, requested, granted, hygiene, expected, score in cases:
                    row = tx.run(
                        "MATCH (a:EntraIDAppRegistration {app_id:$id}) RETURN a.risk_level AS risk,a.risk_score AS score,a.hygiene_risk_level AS hygiene",
                        id=prefix + name,
                    ).single()
                    assert row["risk"] == expected and row["score"] == score, (name, dict(row))
                    assert row["hygiene"] == ("high" if hygiene else "none"), (name, dict(row))
                    self.assertEqual(row["risk"], expected)
            finally:
                tx.rollback()

    def test_workload_grant_without_registration(self):
        from dotenv import load_dotenv

        load_dotenv(Path(__file__).resolve().parents[2] / ".env")
        from app.db.neo4j import get_neo4j
        from app.services.risk_engine import RiskEngine

        engine = Mock()
        RiskEngine._persona_dimensions(engine, ":TestGrantTarget")
        with get_neo4j().get_session() as session, session.begin_transaction() as tx:
            try:
                tx.run("""
                    CREATE (p:Persona:TestGrantTarget {kind:'workload'})
                        -[:HAS_IDENTITY]->(s:EntraIDServicePrincipal)
                        -[:GRANTED_APP_ROLE {effective_risk_level:'medium'}]->(:EntraIDAppRole),
                        (s)-[:GRANTED_SCOPE]->(:EntraIDOAuthScope)
                """).consume()
                for call in engine.neo4j.execute_write.call_args_list:
                    tx.run(call.args[0]).consume()
                row = tx.run("MATCH (p:TestGrantTarget) RETURN p.risk_level,p.risk_score,p.risk_coverage").single()
                self.assertEqual(list(row), ["medium", 40.0, "Partial"])
            finally:
                tx.rollback()
