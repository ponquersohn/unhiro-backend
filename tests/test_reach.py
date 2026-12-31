import json
import os
from types import SimpleNamespace

import pytest

from app.services.graph import reach
from app.services.graph.catalog import Catalog, Filters, catalog


def test_new_connector_and_qualified_kinds():
    fixture = SimpleNamespace(
        platform_type="fixture",
        relationship_labels=("FixtureUser",),
        relationships={"IN_TEAM": "MEMBER_OF"},
        reach_provider=None,
    )
    assert Catalog([fixture]).describe("IN_TEAM") == {
        "relationship_kind": "MEMBER_OF",
        "family": "Membership",
        "native_kind": "fixture.in_team",
    }
    with pytest.raises(ValueError):
        Catalog([fixture, fixture])
    registry = catalog()
    assert (
        registry.describe("HAS_POLICY", ["AWSObject"], {"policy_type": "scp"})["relationship_kind"]
        == "RESTRICTED_BY"
    )
    assert (
        registry.describe("MEMBER_OF", ["ADObject"], {"primary": True})["native_kind"]
        == "active_directory.primary_group"
    )
    assert registry.describe("MEMBER_OF", ["AWSObject"])["native_kind"] == "aws.member_of"


def test_access_filters_apply_to_each_proof():
    other = {"element_id": "id", "labels": ["AWSObject"], "properties": {"object_id": "role"}}
    results = reach.Results(Filters(family="Read", exclude_kind="CAN_ACT_AS", certainty="Confirmed"))
    for cap, status in [
        ("assume_role", "Confirmed"),
        ("change_role_trust", "Confirmed"),
        ("change_role_trust", "Potential"),
        ("write_secret", "Confirmed"),
    ]:
        results.add("aws", cap, other, status, cap, "role")
    assert list(results.items) == [("CAN_MANAGE_ACCESS", "id")]
    assert len(results.page()["items"][0]["evidence"]) == 1
    assert Filters(family="Write").accepts("CAN_MANAGE_CREDENTIALS")
    assert not Filters(family="Read").accepts("CAN_DISCOVER")


@pytest.mark.skipif(not os.getenv("UNHIRO_TEST_NEO4J"), reason="requires disposable graph")
def test_storage_access_both_ways():
    from neo4j import GraphDatabase

    from app.services.graph import explore

    auth = ("neo4j", os.environ.get("UNHIRO_TEST_NEO4J_PASSWORD", "unhiro-test-pw"))
    with GraphDatabase.driver(os.environ["UNHIRO_TEST_NEO4J"], auth=auth) as driver, driver.session() as session:
        tx = session.begin_transaction()

        class Connection:
            def execute_query(self, query, parameters=None):
                return [r.data() for r in tx.run(query, parameters or {})]

        neo = Connection()
        user, group, target = tx.run(
            """
            CREATE (u:EntraIDUser {object_id:'u',source_platform_id:-23})-[:MEMBER_OF]->
                (g:EntraIDGroup {object_id:'g',source_platform_id:-23})
            CREATE (g)-[:HAS_AZURE_ASSIGNMENT]->(a:AzureRoleAssignment {arm_id:'grant'})
            CREATE (a)-[:GRANTS_ROLE]->(:AzureRoleDefinition {detail:$role})
            CREATE (a)-[:AT_SCOPE]->(s:AzureObject:AzureSubscription {arm_id:'sub'})
            CREATE (s)-[:CONTAINS]->(t:AzureObject:AzureResource {source_platform_id:-24,arm_id:'storage',
                uid:'storage',type:'microsoft.storage/storageaccounts',shared_key:true,authorization_complete:true})
            RETURN elementId(u),elementId(g),elementId(t)
        """,
            role=json.dumps({"permissions": [{"actions": ["Microsoft.Storage/storageAccounts/listKeys/action"]}]}),
        ).single()
        assert reach.query(neo, user, True).page()["items"][0]["evidence"][0]["via"] == ["g"]
        assert reach.query(neo, group, True).page()["items"][0]["entity"]["element_id"] == target
        assert reach.query(neo, target, False).page()["items"][0]["entity"]["element_id"] == group
        result = explore.expand(neo, user, filters=Filters(family="Control"))
        assert [e["data"]["relationship_kind"] for e in result["edges"]] == ["CAN_MANAGE_CREDENTIALS"]
        tx.run(
            """
            MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(a)-[:AT_SCOPE]->(scope), (a)-[:GRANTS_ROLE]->(role)
            WHERE elementId(g)=$group
            CREATE (g)-[:HAS_AZURE_ASSIGNMENT]->(p:AzureRoleAssignment {arm_id:'extra',eligible:true,conditional:true})
            CREATE (p)-[:AT_SCOPE]->(scope), (p)-[:GRANTS_ROLE]->(role)""",
            group=group,
        )
        mixed = reach.query(neo, user, True).page()["items"]
        assert len(mixed) == 1
        assert {proof["certainty"] for proof in mixed[0]["evidence"]} == {"Confirmed", "Potential"}
        only = reach.query(neo, user, True, Filters(certainty="Potential")).page()["items"]
        assert [p["grant"] for p in only[0]["evidence"]] == ["extra"]
        assert not reach.query(neo, user, True, Filters(scope="elsewhere")).items
        tx.run("MATCH (t) WHERE elementId(t)=$id SET t.authorization_complete=false", id=target)
        assert not reach.query(neo, user, True, Filters(certainty="Confirmed")).items
        assert reach.query(neo, user, True, Filters(certainty="Unknown")).items
        tx.run("MATCH (t) WHERE elementId(t)=$id SET t.shared_key=false,t.authorization_complete=true", id=target)
        assert not reach.query(neo, user, True).items
        tx.run(
            """MATCH (t) WHERE elementId(t)=$id SET t.shared_key=true
            CREATE (t)<-[:DENIES_AT]-(:AzureDenyAssignment {detail:$detail})""",
            id=target,
            detail=json.dumps(
                {"scope": "storage", "principals": [{"id": "g"}], "permissions": [{"actions": ["*"]}]}
            ),
        )
        assert not reach.query(neo, user, True).items
        reg, owner = tx.run(
            """
            MATCH (g) WHERE elementId(g)=$group
            CREATE (a:EntraIDAppRegistration {source_platform_id:-23,application_object_id:'app',app_id:'a'})
            CREATE (sp:EntraIDServicePrincipal {source_platform_id:-23,object_id:'sp'})-[:REALIZES]->(a)
            CREATE (sp)-[:MEMBER_OF]->(g)
            CREATE (p:Persona {id:'test-persona'})-[:HAS_REGISTRATION]->(a)
            CREATE (p)-[:HAS_IDENTITY]->(sp)
            CREATE (p)-[:OWNED_BY {confidence:'Confirmed',application_object_id:'app'}]->
                (o:EntraIDUser {source_platform_id:-23,object_id:'owner'})
            RETURN elementId(a),elementId(o)""",
            group=group,
        ).single()
        assert ("CAN_MANAGE_CREDENTIALS", reg) in reach.query(neo, owner, True).items
        assert ("CAN_MANAGE_CREDENTIALS", owner) in reach.query(neo, reg, False).items
        assert reach.anchors(neo, reg, True)[0]["properties"]["object_id"] == "sp"
        # One primary membership among nine ordinary memberships.
        ad = tx.run("""
            CREATE (g:ADObject {object_id:'ad-group',source_platform_id:-25})
            WITH g UNWIND range(1,10) AS i
            CREATE (:ADObject {object_id:toString(i),source_platform_id:-25})-[:MEMBER_OF {primary:i=1}]->(g)
            RETURN DISTINCT elementId(g)""").single()[0]
        only_primary = Filters(native_kind="active_directory.primary_group")
        assert len(explore.expand(neo, ad, "MEMBER_OF", False, only_primary)["edges"]) == 1
        others = Filters(exclude_native=only_primary.native_kind)
        group_data = explore.expand(neo, ad, "MEMBER_OF", False, others)["nodes"][0]["data"]["group"]
        assert group_data["count"] == 9
        members = explore.group_page(neo, ad, "MEMBER_OF", False, "directory", None, filters=others)
        assert members["total"] == 9
        assert all(e["data"]["native_kind"] == "active_directory.member_of" for e in members["edges"])
        tx.rollback()


@pytest.mark.skipif(not os.getenv("UNHIRO_TEST_NEO4J"), reason="requires disposable graph")
def test_aws_graph_report_and_inventory():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1.reach import router
    from app.db.neo4j import get_neo4j
    from tests.aws.fake import World
    from tests.aws.support import PLATFORM, connect, poll, wipe

    neo = connect()
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_neo4j] = lambda: neo

    @app.middleware("http")
    async def authorize(request, call_next):
        request.state.user = {"capabilities": ["aws.inventory.view"]}
        return await call_next(request)

    client = TestClient(app)
    try:
        poll(neo, World(2, roles=12, users=4, policies=3, secrets=4))
        response = client.get("/reports/access/targets", params={"resource_type": "secret", "limit": 1})
        assert response.status_code == 200
        report = response.json()["items"][0]
        params = {"kind": "aws", "id": report["target"]["id"], "platform_id": PLATFORM.id, "outgoing": False}
        incoming = client.get("/reach", params=params).json()
        assert incoming["items"] == report["items"]
        actor = next(
            i["entity"]
            for i in incoming["items"]
            if i["family"] == "Read" and not i["evidence"][0]["decision"]["via"]
        )
        response = client.get("/reach", params={**params, "id": actor["id"], "outgoing": True, "limit": 100})
        assert any(i["entity"]["id"] == params["id"] for i in response.json()["items"])
        assert client.get("/reach", params={**params, "provider": "azure"}).status_code == 403
        export = client.get("/reports/access/download", params={"resource_type": "secret", "what": "paths"})
        assert export.status_code == 200 and "aws.read_secret" in export.text
        role = neo.execute_query(
            """MATCH (r:AWSIAMRole {source_platform_id:$p, name:'role2'})
               RETURN elementId(r) AS eid LIMIT 1""",
            {"p": PLATFORM.id},
        )[0]
        inbound = reach.query(neo, role["eid"], False)
        actor = next(eid for kind, eid in inbound.items if kind == "CAN_ACT_AS")
        outbound = reach.query(neo, actor, True)
        assert ("CAN_ACT_AS", role["eid"]) in outbound.items
        assert (
            inbound.items["CAN_ACT_AS", actor]["evidence"][0]["id"]
            == (outbound.items["CAN_ACT_AS", role["eid"]]["evidence"][0]["id"])
        )
        without_assume = reach.query(neo, actor, True, Filters(family="Control", exclude_kind="CAN_ACT_AS"))
        assert ("CAN_ACT_AS", role["eid"]) not in without_assume.items
        assert ("CAN_MANAGE_ACCESS", role["eid"]) in without_assume.items
    finally:
        wipe(neo)
        neo.close()


def test_signing_requires_a_distinct_supported_operation():
    from app.integrations.azure.reach import decisions

    row = {
        "resource": {
            "properties": {
                "type": "microsoft.keyvault/vaults",
                "arm_id": "vault",
                "authorization_complete": True,
                "legacy": True,
                "rbac": False,
            }
        },
        "mode": "policy",
        "part": False,
        "eligible": False,
        "conditional": False,
        "role": None,
        "policy": json.dumps({"permissions": {"keys": ["sign", "decrypt", "verify"]}}),
        "denies": [],
        "groups": [],
        "via": [],
        "principal": {"properties": {"object_id": "owner"}},
    }
    assert {cap for cap, _, status in decisions(row) if status == "Confirmed"} == {
        "can_sign",
        "can_decrypt",
        "can_use_keys",
    }
