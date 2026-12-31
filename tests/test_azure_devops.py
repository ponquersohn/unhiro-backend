"""Fictional REST and disposable graph fixtures for Azure DevOps."""

import json
import os
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from neo4j import GraphDatabase

from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import Neo4jConnection
from app.integrations.azure_devops import api, graph
from app.integrations.azure_devops.client import SCOPE, Incomplete, Reader, client
from app.integrations.azure_devops.collector import collect
from app.integrations.azure_devops.definition import DevOpsConfig
from app.integrations.azure_devops.rules import RULES
from app.services.graph import explore, reach
from app.services.risk_service import FindingService

TENANT = "11111111-1111-4111-8111-111111111111"
SUBJECT = "22222222-2222-4222-8222-222222222222"
APP = "33333333-3333-4333-8333-333333333333"
CFG = {
    "organization": "Acme",
    "projects": ["Mobile app"],
    "linked_platform_id": -5,
    "tenant_id": TENANT,
}


@pytest.mark.parametrize("kind", ["token", "client_secret", "msi", "workload_identity"])
def test_authorization(kind, monkeypatch):
    provider = Mock()
    provider.get_token.return_value = SimpleNamespace(token="fictional")
    monkeypatch.setattr("app.services.microsoft.provider", lambda cfg: provider)
    with client({"kind": kind, "token": "fictional"}) as http:
        request = next(
            http.auth.auth_flow(httpx.Request("GET", "https://dev.azure.com"))
        )
        if kind == "token":
            assert request.headers["authorization"].startswith("Basic ")
        else:
            assert request.headers["authorization"] == "Bearer fictional"
            provider.get_token.assert_called_once_with(SCOPE)


def test_pagination_backoff_and_cycles(monkeypatch):
    waits = []
    monkeypatch.setattr("app.integrations.azure_devops.client.time.sleep", waits.append)
    calls = []

    def get(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(
            200, headers={"X-MS-ContinuationToken": "next"}, json={"value": [{"id": 2}]}
        )

    with httpx.Client(transport=httpx.MockTransport(get)) as http:
        reader = Reader(http, "Acme")
        with pytest.raises(Incomplete, match="Repeated"):
            list(reader.rows("build/definitions", project="p"))
    assert waits == [3]
    assert calls[-1].url.params["continuationToken"] == "next"


def fixture(gate=False, denied=False):
    data = {
        "graph/groups": [
            {"descriptor": "group", "subjectKind": "group", "displayName": "Team"}
        ],
        "graph/users": [
            {
                "descriptor": "member",
                "subjectKind": "user",
                "displayName": "Example",
                "originId": SUBJECT,
                "domain": TENANT,
                "origin": "aad",
            },
            {
                "descriptor": "wrong",
                "subjectKind": "user",
                "displayName": "Example",
                "originId": SUBJECT,
                "domain": APP,
                "origin": "aad",
            },
        ],
        "graph/memberships/group": [
            {"memberDescriptor": "member", "containerDescriptor": "group"}
        ],
        "git/repositories": [
            {"id": "repo", "name": "Library", "defaultBranch": "refs/heads/main"}
        ],
        "policy/configurations": [
            {
                "id": 1,
                "type": {"displayName": "Review"},
                "isEnabled": True,
                "isBlocking": True,
                "settings": {
                    "scope": [
                        {
                            "repositoryId": "repo",
                            "refName": "refs/heads/main",
                            "matchKind": "Exact",
                        }
                    ]
                },
            }
        ],
        "build/definitions": [
            {
                "id": 1,
                "name": "Build",
                "queueStatus": "enabled",
                "repository": {"id": "repo", "type": "TfsGit"},
            }
        ],
        "serviceendpoint/endpoints": [
            {
                "id": "connection",
                "type": "azurerm",
                "name": "Deploy",
                "isReady": True,
                "authorization": {
                    "scheme": "ServicePrincipal",
                    "parameters": {
                        "serviceprincipalid": APP,
                        "tenantid": TENANT,
                        "serviceprincipalkey": "never-store",
                        "authenticationType": "spnKey",
                    },
                },
            }
        ],
        "distributedtask/variablegroups": [
            {
                "id": 5,
                "name": "Secrets",
                "variables": {"x": {"value": "never-store", "isSecret": True}},
            }
        ],
        "distributedtask/environments": [{"id": 7, "name": "Stage"}],
        "distributedtask/queues": [
            {"id": 6, "name": "Agents", "pool": {"id": 42, "isHosted": False}}
        ],
        "pipelines/checks/configurations": [{"type": {"name": "Approval"}}]
        if gate
        else [],
    }

    def get(request):
        assert request.method == "GET"
        path = request.url.path.split("/_apis/")[-1]
        if path == "projects/Mobile app":
            return httpx.Response(200, json={"name": "Mobile app", "id": "project"})
        if path.startswith("graph/"):
            assert request.url.host == "vssps.dev.azure.com"
            if path == "graph/descriptors/project":
                return httpx.Response(200, json={"value": "scope"})
            if path in ("graph/users", "graph/groups"):
                assert request.url.params["scopeDescriptor"] == "scope"
        else:
            assert request.url.path.startswith("/Acme/project/_apis/")
        if denied and path in (
            "pipelines/checks/configurations",
            "policy/configurations",
            "distributedtask/environments",
        ):
            return httpx.Response(403, json={"message": "never-store"})
        if path.startswith("pipelines/pipelinepermissions/"):
            return httpx.Response(
                200, json={"allPipelines": {"authorized": True}, "pipelines": []}
            )
        return httpx.Response(200, json={"value": data[path]})

    with httpx.Client(transport=httpx.MockTransport(get)) as http:
        return collect(Reader(http, "Acme"), "Mobile app")


def test_scoping_secrets_and_coverage():
    with pytest.raises(ValueError):
        DevOpsConfig(**{**CFG, "projects": [".."]})
    snap = fixture()
    assert not snap.warnings
    assert snap.nodes["repository:repo"]["protected"]
    assert snap.counts["authorizations"] == 4
    assert snap.counts["memberships"] == 1
    assert "never-store" not in repr(snap)
    partial = fixture(denied=True)
    assert partial.warnings == {
        "checks": "HTTP 403",
        "policy": "HTTP 403",
        "environment": "HTTP 403",
    }
    assert partial.nodes["connection:connection"]["gate"] == "Unknown"
    assert "protected" not in partial.nodes["repository:repo"]
    assert "never-store" not in repr(partial)


@pytest.mark.skipif(
    not os.getenv("UNHIRO_TEST_NEO4J"), reason="requires disposable graph"
)
def test_link_access_and_reconciliation():
    driver = GraphDatabase.driver(
        os.environ["UNHIRO_TEST_NEO4J"],
        auth=("neo4j", os.environ.get("UNHIRO_TEST_NEO4J_PASSWORD", "unhiro-test-pw")),
    )
    neo = Neo4jConnection()
    neo._driver = driver
    try:
        neo.execute_write(
            """
          CREATE (:Persona {id:'Example'})-[:HAS_IDENTITY]->(:EntraIDUser {object_id:$id,source_platform_id:-5})
          CREATE (s:EntraIDServicePrincipal {object_id:'sp',app_id:$app,source_platform_id:-5})
          CREATE (s)-[:HAS_AZURE_ASSIGNMENT]->(a:AzureRoleAssignment {arm_id:'examplegrant'})
          CREATE (a)-[:GRANTS_ROLE]->(:AzureRoleDefinition {name:'Key reader',detail:$role})
          CREATE (a)-[:AT_SCOPE]->(:AzureObject:AzureResource {arm_id:'store',uid:'fictional-store',source_platform_id:-6,
            type:'microsoft.storage/storageaccounts',shared_key:true,authorization_complete:true})""",
            {
                "id": SUBJECT,
                "app": APP,
                "role": json.dumps(
                    {
                        "permissions": [
                            {
                                "actions": [
                                    "Microsoft.Storage/storageAccounts/listKeys/action"
                                ]
                            }
                        ]
                    }
                ),
            },
        )
        grid = InventoryGridParams(None, None, "asc")
        for gate, denied in [(False, False), (True, False), (False, True)]:
            graph.publish(neo, -7, CFG, [fixture(gate, denied)], TENANT)
            counts = graph.link(neo)
            assert counts["connections"] == counts["user"] == 1
            assert (
                neo.execute_query(
                    "MATCH (:ADOIdentity)<-[:HAS_IDENTITY]-(:Persona) RETURN count(*) AS n"
                )[0]["n"]
                == 1
            )
            page = api.inventory(-7, "pipeline", "", 0, 10, neo, grid)
            assert api.overview(-7, neo)["counts"]["pipeline"] == 1
            assert not api.overview(-8, neo)["counts"]
            filtered = InventoryGridParams(
                json.dumps(
                    {
                        "display_name": {
                            "filterType": "text",
                            "type": "startsWith",
                            "filter": "bui",
                        }
                    }
                ),
                "display_name",
                "desc",
            )
            assert (
                api.inventory(-7, "pipeline", "BUILD", 0, 1, neo, filtered)["total"]
                == 1
            )
            assert not api.inventory(-7, "pipeline", "", 1, 1, neo, filtered)["items"]
            assert not api.inventory(-7, "repository", "", 0, 1, neo, filtered)["total"]
            assert page["total"] == 1
            node = page["items"][0]
            assert explore.seed(neo, node["kind"], node["id"], -7)["nodes"]
            result = reach.query(
                neo, node["element_id"], True, sources={"azure_devops"}
            )
            assert any(
                r["relationship_kind"] == "CAN_MANAGE_CREDENTIALS"
                for r in result.items.values()
            )
            rows = api.access(-7, "Deploy", "", 0, 10, neo)["items"]
            assert rows[0]["target"]["id"] == "fictional-store"
            assert rows[0]["confidence"] == ("Unknown" if denied else "Potential")
            findings = {}
            for rule in RULES:
                service = FindingService(neo)
                service.check_query(rule["condition_query"], {}, True)
                findings[rule["name"]] = service.dry_run_rule(
                    rule["condition_query"], {}
                )
            assert bool(findings["ado_azure_privilege"]) == (not gate and not denied)
            assert bool(findings["ado_azure_review"]) == (gate or denied)
            assert not findings["ado_unprotected_branch"]
            if not gate and not denied:
                from app.integrations.entraid.services.entity_details import (
                    entity_details,
                )
                from app.services.graph.finding import finding_graph
                from app.services.risk_engine import RiskEngine

                selected = next(r for r in RULES if r["name"] == "ado_azure_privilege")
                rule = SimpleNamespace(
                    **(
                        selected
                        | {
                            "id": "fixture",
                            "builtin": True,
                            "risk_category": "privilege",
                        }
                    )
                )
                assert (
                    RiskEngine(None, neo)._upsert_findings(
                        "demo", rule, findings[rule.name]
                    )
                    == 1
                )
                detail = entity_details(neo, "azure_devops", node["id"], -7)
                finding = detail["findings"][0]
                assert finding["evidence"]["gate"] == "None"
                focused = finding_graph(
                    neo, "azure_devops", node["id"], finding["id"], -7
                )
                assert focused["has_path"] and len(focused["edges"]) == 3
                neo.execute_write(
                    "MATCH (f:RiskFinding {rule_id:'fixture'}) DETACH DELETE f"
                )
        assert (
            api.inventory(-7, "environment", "", 0, 10, neo, grid)["items"][0][
                "properties"
            ]["coverage"]
            == "Stale"
        )
        previous = neo.execute_query("""MATCH (p:ADOPipeline)-[r:ADO_PREVIOUS]->(:ADOEnvironment)
               RETURN r.relation AS relation""")
        assert previous == [{"relation": "ADO_AUTHORIZED"}]
        with pytest.raises(ValueError, match="Organization ID changed"):
            graph.publish(neo, -7, CFG, [fixture()], SUBJECT)
        complete = fixture()
        del complete.nodes["environment:7"]
        graph.publish(neo, -7, CFG, [complete])
        assert not api.inventory(-7, "environment", "", 0, 10, neo, grid)["items"]
    finally:
        neo.execute_write("""MATCH (n) WHERE n.source_platform_id IN [-5,-6,-7] OR n:Persona AND n.id='Example'
            OR n:AzureRoleAssignment AND n.arm_id='examplegrant' OR n:AzureRoleDefinition AND n.name='Key reader'
            DETACH DELETE n""")
        neo.close()


def test_registered_worker_only_publishes_to_the_same_selection(monkeypatch):
    from contextlib import nullcontext

    from app.api.schemas.platforms import AllPlatformRequests
    from app.api.schemas.tasks import AllTasks
    from app.integrations.azure_devops import tasks
    from app.integrations.registry import PlatformRegistry

    definition = PlatformRegistry().get_platform("azure_devops")
    task = definition.default_task
    monkeypatch.setattr(
        task, "request_stack", SimpleNamespace(top=SimpleNamespace(id="fixture"))
    )
    assert task.name in AllTasks and definition.platform_type in AllPlatformRequests
    platform = SimpleNamespace(config=CFG, platform_type="azure_devops", enabled=True)
    db = Mock()
    db.get.return_value = platform
    reader = Mock()
    reader.one.return_value = {"instanceId": TENANT}
    publish = Mock()
    monkeypatch.setattr(tasks, "SessionLocal", lambda: nullcontext(db))
    monkeypatch.setattr(
        tasks, "assigned", lambda *args: {"kind": "token", "token": "fictional"}
    )
    monkeypatch.setattr(tasks, "linked_tenant", lambda *args: TENANT)
    monkeypatch.setattr(tasks, "Reader", lambda *args: reader)
    monkeypatch.setattr(tasks, "get_neo4j", lambda: "graph")
    monkeypatch.setattr(tasks, "publish", publish)
    monkeypatch.setattr(task, "update_progress", Mock())
    snapshot = fixture()
    read = Mock(return_value=snapshot)
    monkeypatch.setattr(tasks, "collect", read)
    task.run(-7)
    read.assert_called_once_with(reader, "Mobile app")
    publish.assert_called_once_with("graph", -7, CFG, [snapshot], TENANT)
    db.get.side_effect = [platform, None]
    with pytest.raises(ValueError, match="selection changed"):
        task.run(-7)
    publish.assert_called_once()


def test_devops_grid_validates_filters_and_stable_ordering():
    from fastapi import HTTPException

    neo = Mock()
    neo.execute_query.return_value = []
    filters = {
        "hosted": {"filterType": "text", "type": "equals", "filter": "false"},
        "authorized_count": {
            "filterType": "number",
            "type": "greaterThan",
            "filter": 2,
        },
        "unhiro_tags": {"filterType": "tags", "type": "anyOf", "values": ["Demo"]},
    }
    grid = InventoryGridParams(json.dumps(filters), "authorized_count", "desc")
    api.inventory(-7, "pool", "Hosted", 100, 100, neo, grid)
    count, items, _ = neo.execute_query.call_args_list
    for call in (count, items):
        query, params = call.args
        assert "n.hosted = $grid_0" in query and params["grid_0"] is False
        assert "n.authorized_count > $grid_1" in query and params["grid_1"] == 2
        assert "n.unhiro_tags" in query and params["grid_2"] == ["demo"]
        assert params["platform"] == -7 and params["search"] == "hosted"
    assert (
        "ORDER BY n.authorized_count DESC, toLower(n.display_name), n.uid"
        in items.args[0]
    )
    with pytest.raises(HTTPException) as exc:
        api.inventory(
            -7, "pool", "", 0, 100, neo, InventoryGridParams(None, "other", "asc")
        )
    assert exc.value.status_code == 422
