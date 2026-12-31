"""Integration smoke test against the configured graph. Always rolls back."""

import asyncio
from types import SimpleNamespace
from uuid import uuid4

from app.db.control_rules import control_rules
from app.db.neo4j import Neo4jConnection
from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService
from app.services.risk_engine import RiskEngine


def check(tx):
    def query(statement, params=None):
        return tx.run(
            statement.replace("AzureRiskTarget", "RiskFixtureTarget"), params or {}
        ).data()

    graph = SimpleNamespace(execute_query=query, execute_write=query, read_query=query)
    engine = RiskEngine(None, graph)
    engine.incremental = True
    engine.phase = "relationship"
    engine.removed = 0
    rule = SimpleNamespace(id=str(uuid4()), builtin=True, **next(control_rules()))
    engine.enabled_ids = [rule.id]
    engine.stage_ids = {"relationship": [rule.id]}
    platform = -int(uuid4().int % 1_000_000_000) - 1
    token = str(uuid4())
    query(
        """UNWIND [0,1] AS n
        CREATE (p:Persona {kind:'workload',id:$id+toString(n)})
        CREATE (p)-[:HAS_REGISTRATION]->(:EntraIDAppRegistration:AzureRiskTarget {
            app_id:p.id,application_object_id:p.id,source_platform_id:$platform,
            direct_risk_level:'critical',hygiene_risk_level:'critical'})
        CREATE (:EntraIDUser {object_id:p.id+'user',source_platform_id:$platform})
        CREATE (:EntraIDUser {object_id:p.id+'user',source_platform_id:$platform-1})""",
        {"platform": platform, "id": token},
    )
    ids = [token + str(n) for n in range(2)]

    def reconcile(owners):
        snapshots = [dict(app_id=i, object_id=i, ids=owners) for i in ids]
        return asyncio.run(
            Neo4jBatchService(graph).reconcile_application_owners(
                snapshots, {"platform_id": platform}
            )
        )

    def matches():
        return [
            r
            for r in engine._evaluate_rule(rule, set())
            if r["source_platform_id"] == platform
        ]

    assert reconcile([i + "user" for i in ids]) == 4
    rows = matches()
    assert len(rows) == 2 and all(len(r["evidence"]["sources"]) == 2 for r in rows)
    engine._upsert_findings(token, rule, rows)
    assert (
        query(
            "MATCH (i)-[:HAS_FINDING]->(:RiskFinding {rule_id:$id}) RETURN i.source_platform_id AS p",
            {"id": rule.id},
        )
        == [{"p": platform}] * 2
    )
    query(
        """MATCH (u:EntraIDUser {source_platform_id:$p,object_id:$id})
        CREATE (:DirectoryCoverage {source_platform_id:$p,memberships:'Complete'})
        CREATE (n:AzureObject:RiskObject {uid:$uid,source_platform_id:$p-2,direct_risk_level:'critical',
            authorization_complete:true,coverage:'Complete',incomplete:false,collected_at:datetime()})
        CREATE (u)-[:HAS_AZURE_ASSIGNMENT]->(a:AzureRoleAssignment {arm_id:$uid,eligible:true})-[:AT_SCOPE]->(n)
        CREATE (a)-[:GRANTS_ROLE]->(:AzureRoleDefinition {name:'Owner',capabilities:['can_assign_roles','can_manage_resources']})""",
        {"p": platform, "id": ids[0] + "user", "uid": token},
    )
    azure = SimpleNamespace(id=str(uuid4()), builtin=True, **list(control_rules())[4])

    def azure_rows():
        return [
            r
            for r in engine._evaluate_rule(azure, set())
            if r["source_platform_id"] == platform
        ]

    assert not azure_rows()
    query(
        "MATCH (a:AzureRoleAssignment {arm_id:$uid}) REMOVE a.eligible",
        {"uid": token},
    )
    assert len(azure_rows()) == 1
    query("MATCH (n:AzureObject {uid:$uid}) SET n.coverage='Stale'", {"uid": token})
    assert not azure_rows()
    reconcile(None)
    assert not matches()
    assert reconcile([ids[0] + "user"]) == 2
    query(
        "MATCH (a:EntraIDAppRegistration {source_platform_id:$p}) SET a.direct_risk_level='low'",
        {"p": platform},
    )
    assert not matches()
    reconcile([])
    assert (
        query(
            "MATCH (a:EntraIDUser {source_platform_id:$p})<-[:OWNED_BY]-() RETURN count(*) AS c",
            {"p": platform},
        )[0]["c"]
        == 0
    )
    # Restrict the full-run sweep to the fixture nodes inside this transaction.
    engine.incremental = False
    graph.execute_query = lambda statement, params: query(
        statement.replace(
            "MATCH (e)-[:HAS_FINDING]",
            "MATCH (e:EntraIDUser {source_platform_id:$platform})-[:HAS_FINDING]",
        ),
        {**params, "platform": platform},
    )
    engine._clear_stale_findings("next")
    graph.execute_query = query
    engine.incremental = True
    engine._aggregate_risk_scores(azure_only=True)
    assert query(
        "MATCH (a:EntraIDUser {source_platform_id:$p}) RETURN DISTINCT a.inherited_risk_level AS l",
        {"p": platform},
    ) == [{"l": "none"}]


if __name__ == "__main__":
    with (
        Neo4jConnection().get_session() as session,
        session.begin_transaction() as transaction,
    ):
        try:
            check(transaction)
        finally:
            transaction.rollback()
