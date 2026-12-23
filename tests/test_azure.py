"""Offline Azure regression tests. No access to CLI sessions or tenant data."""

from unittest.mock import Mock, patch

import httpx
import pytest
from types import SimpleNamespace

from app.api.schemas.credentials import CertificateCredential
from app.integrations.azure import temporary
from app.integrations.azure.neo4j_batch_service import normalize, opaque, parent
from app.integrations.azure.services.access_resolver import ALL, matches, paths, resolve
from app.integrations.azure.services.arm_collector import Arm, Expired, Incomplete
from app.services.microsoft import provider


def test_azure_request_requires_subscriptions():
    from pydantic import ValidationError

    from app.api.schemas.platforms import AzureRequest

    request = {
        "display_name": "Example Azure",
        "config": {"linked_platform_id": 1, "tenant_id": "example-tenant", "subscriptions": []},
    }
    with pytest.raises(ValidationError, match="Select subscriptions"):
        AzureRequest.model_validate(request)
    request["config"]["subscriptions"] = ["00000000-0000-0000-0000-000000000001"]
    assert len(AzureRequest.model_validate(request).config.subscriptions) == 1
    request["config"]["subscriptions"] = []
    request["config"]["all_subscriptions"] = True
    assert AzureRequest.model_validate(request).config.all_subscriptions
    request["config"]["subscriptions"] = ["00000000-0000-0000-0000-000000000001"]
    with pytest.raises(ValidationError, match="Leave subscriptions empty"):
        AzureRequest.model_validate(request)


def test_publish_resources_uses_separate_bounded_transactions():
    from contextlib import nullcontext

    from app.integrations.azure.neo4j_batch_service import publish

    calls = []
    tx = Mock()

    def run(query, **params):
        calls.append((query, params))
        result = Mock()
        result.single.return_value = {"count": 0}
        return result

    tx.run.side_effect = run
    session = Mock()
    session.execute_write.side_effect = lambda callback: callback(tx)
    graph = Mock()
    graph.get_session.return_value = nullcontext(session)
    items = [
        {"id": f"/subscriptions/s/resourceGroups/r/providers/Example/items/{i}"}
        for i in range(1201)
    ]
    assert publish(graph, 1, "s", "resources", "scan", items) == 1201
    chunks = [params["rows"] for query, params in calls if "UNWIND $rows AS row" in query]
    assert [len(chunk) for chunk in chunks] == [500, 500, 201]
    assert session.execute_write.call_count == 5  # three writes, two cleanup checks


def test_partial_neo4j_dataset_does_not_stop_next_dataset(monkeypatch):
    from neo4j.exceptions import TransientError

    from app.integrations.azure.tasks import full_poll as poll
    from app.models.db import Platform, TaskExecution

    records = {}
    execution = TaskExecution(id=42, details={})
    db = Mock()
    db.get.side_effect = lambda table, key: (
        SimpleNamespace(config={"sync_users_and_groups": False})
        if table is Platform else execution if table is TaskExecution else records.get(key)
    )
    db.add.side_effect = lambda record: records.update(
        {(record.platform_id, record.subscription, record.dataset): record}
    )
    graph = Mock()
    monkeypatch.setattr(poll, "get_neo4j", lambda: graph)
    monkeypatch.setattr(poll, "correlate", Mock())
    from app.integrations.azure.services import role_grants
    monkeypatch.setattr(role_grants, "classify", Mock())
    written = []

    def publish_dataset(graph, p, sub, dataset, scan, items):
        written.append(dataset)
        if dataset == "resources":
            raise TransientError("dbms.memory.transaction.total.max threshold reached")
        return len(items)

    monkeypatch.setattr(poll, "publish", publish_dataset)
    arm = Mock()
    arm.pages.return_value = [{"subscriptionId": "s", "tenantId": "t", "state": "Enabled"}]
    arm.collect.return_value = []
    task = Mock()
    task.request.id = "job"
    task.execution = SimpleNamespace(id=42)
    cfg = {
        "tenant_id": "t", "subscriptions": ["s"], "linked_platform_id": 2,
        "management_groups": False, "resources": True, "rbac": False,
        "key_vaults": False, "groups": False, "managed_identities": False,
        "automatic_risk": False,
    }
    report = poll.FullAzurePollTask.scan(task, db, 1, cfg, arm, False, None)
    assert report["subscriptions"]["s"]["datasets"]["resources"] == "Partial"
    assert report["subscriptions"]["s"]["datasets"]["resource-groups"] == "Available"
    assert report["dataset_errors"]["s"]["resources"] == "Neo4j transaction memory limit exceeded"
    assert execution.details["dataset_errors"]["s"]["resources"] == "Neo4j transaction memory limit exceeded"
    assert records[1, "s", "resources"].state == "Partial"
    assert "resource-groups" in written


def test_all_subscriptions_resolves_enabled_and_reconciles_old_coverage(monkeypatch):
    from app.integrations.azure.tasks import full_poll as poll
    from app.models.db import Platform

    records = {}
    db = Mock()
    db.get.side_effect = lambda table, key: (
        SimpleNamespace(config={"sync_users_and_groups": False})
        if table is Platform else records.get(key)
    )
    db.add.side_effect = lambda record: records.update(
        {(record.platform_id, record.subscription, record.dataset): record}
    )
    graph = Mock()
    monkeypatch.setattr(poll, "get_neo4j", lambda: graph)
    monkeypatch.setattr(poll, "correlate", Mock())
    from app.integrations.azure.services import role_grants
    monkeypatch.setattr(role_grants, "classify", Mock())
    monkeypatch.setattr(poll, "publish", Mock(return_value=1))
    arm = Mock()
    arm.pages.return_value = [
        {"subscriptionId": "enabled", "tenantId": "t", "state": "Enabled"},
        {"subscriptionId": "disabled", "tenantId": "t", "state": "Disabled"},
        {"subscriptionId": "other", "tenantId": "other", "state": "Enabled"},
    ]
    task = Mock()
    task.request.id = "job"
    task.execution = None
    cfg = {
        "tenant_id": "t", "subscriptions": [], "all_subscriptions": True,
        "linked_platform_id": 2, "management_groups": False,
        "resources": False, "rbac": False, "key_vaults": False,
        "groups": False, "managed_identities": False, "automatic_risk": False,
    }
    report = poll.FullAzurePollTask.scan(task, db, 1, cfg, arm, False, None)
    assert list(report["subscriptions"]) == ["enabled"]
    assert "disabled" not in records
    assert any(
        call.args[0] == {"state": "Unavailable", "scan": report["scan"]}
        for call in db.query.return_value.filter.return_value.update.call_args_list
    )
    assert any(
        call.args[1] == {"p": 1, "selected": ["enabled"]}
        for call in graph.execute_write.call_args_list
    )


@pytest.mark.parametrize("message", ["Select subscriptions", "No matching subscriptions"])
def test_azure_poll_preserves_validation_error(monkeypatch, message):
    from app.integrations.azure.tasks import full_poll as poll

    db = Mock()
    db.get.return_value = SimpleNamespace(
        enabled=True,
        platform_type="azure",
        config={"linked_platform_id": 2, "tenant_id": "example-tenant"},
    )
    session = Mock()
    session.__enter__ = Mock(return_value=db)
    session.__exit__ = Mock(return_value=False)
    lock = Mock()
    lock.acquire.return_value = True
    lock.owned.return_value = True
    redis = Mock()
    redis.lock.return_value = lock
    monkeypatch.setattr(poll, "SessionLocal", lambda: session)
    monkeypatch.setattr(poll, "linked_tenant", lambda *args: "example-tenant")
    monkeypatch.setattr(poll, "assigned", lambda *args: None)
    monkeypatch.setattr(poll, "provider", lambda *args: None)
    monkeypatch.setattr(poll.temporary, "cache", lambda: redis)
    monkeypatch.setattr(poll, "Arm", lambda *args: Mock())
    monkeypatch.setattr(poll.FullAzurePollTask, "request", SimpleNamespace(id="job"))
    task = poll.FullAzurePollTask()
    task.scan = Mock(side_effect=poll.AzurePollValidationError(message))
    with pytest.raises(poll.AzurePollValidationError, match=message):
        task.run(1)
    lock.release.assert_called_once()


def test_azure_poll_masks_unexpected_error(monkeypatch):
    from app.integrations.azure.tasks import full_poll as poll

    db = Mock()
    db.get.return_value = SimpleNamespace(
        enabled=True,
        platform_type="azure",
        config={"linked_platform_id": 2, "tenant_id": "example-tenant"},
    )
    session = Mock()
    session.__enter__ = Mock(return_value=db)
    session.__exit__ = Mock(return_value=False)
    lock = Mock()
    lock.acquire.return_value = True
    lock.owned.return_value = True
    redis = Mock()
    redis.lock.return_value = lock
    monkeypatch.setattr(poll, "SessionLocal", lambda: session)
    monkeypatch.setattr(poll, "linked_tenant", lambda *args: "example-tenant")
    monkeypatch.setattr(poll, "assigned", lambda *args: None)
    monkeypatch.setattr(poll, "provider", lambda *args: None)
    monkeypatch.setattr(poll.temporary, "cache", lambda: redis)
    monkeypatch.setattr(poll, "Arm", lambda *args: Mock())
    monkeypatch.setattr(poll.FullAzurePollTask, "request", SimpleNamespace(id="job"))
    task = poll.FullAzurePollTask()
    task.scan = Mock(side_effect=ValueError("sensitive SDK content"))
    with pytest.raises(RuntimeError, match="Azure collection interrupted") as exc:
        task.run(1)
    assert "sensitive SDK content" not in str(exc.value)


@pytest.mark.parametrize(
    "kind,implementation",
    [
        ("client_secret", "ClientSecretCredential"),
        ("certificate", "CertificateCredential"),
        ("msi", "ManagedIdentityCredential"),
        ("azure_cli", "AzureCliCredential"),
        ("workload_identity", "WorkloadIdentityCredential"),
    ],
)
def test_provider(kind, implementation, monkeypatch):
    monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", "/fixture")
    with patch("azure.identity." + implementation) as constructor:
        assert (
            provider(
                {
                    "kind": kind,
                    "tenant_id": "t",
                    "client_id": "c",
                    "certificate_pem": "fixture",
                    "client_secret": "fixture",
                }
            )
            is constructor.return_value
        )
        if kind == "msi":
            constructor.assert_called_with(client_id="c")
            provider({"kind": "msi"})
            constructor.assert_called_with()


def test_no_fallback_or_pem_leak():
    with pytest.raises(ValueError):
        provider({"kind": "username_password", "tenant_id": "t", "client_id": "c"})
    credential = CertificateCredential(
        name="test", certificate_pem="private-material", password="test-password"
    )
    public, secret = credential.convert_to_db()
    for value in secret.values():
        assert value not in str(public)
        assert value not in credential.without_secrets().model_dump_json()


def test_bound_temporary(monkeypatch):
    from cryptography.fernet import Fernet

    monkeypatch.setattr(
        temporary.settings, "ENCRYPTION_KEY", Fernet.generate_key().decode()
    )
    redis = Mock()
    with patch.object(temporary, "cache", return_value=redis):
        ref = temporary.submit(1, "arm", "fixture-token")
        key, ttl, value = redis.setex.call_args.args
        assert ttl == 3600 and "fixture-token" not in value and key == "azure:" + ref
        redis.get.return_value = value
        redis.getdel.side_effect = [value, None]
        for args in [(2, "arm"), (1, "graph")]:
            with pytest.raises(ValueError):
                temporary.read(ref, temporary.binding(*args), True)
        binding = temporary.binding(1, "arm")
        assert (
            temporary.read(ref, binding)
            == temporary.read(ref, binding, True)
            == "fixture-token"
        )
        with pytest.raises(ValueError):
            temporary.read(ref, binding, True)


def test_pagination_throttling_expiry(monkeypatch):
    arm = Arm("fixture-token")
    responses = iter(
        [
            httpx.Response(429, headers={"retry-after": "0"}),
            httpx.Response(
                200,
                json={"value": [1], "nextLink": "https://management.azure.com/next"},
            ),
            httpx.Response(200, json={"value": [2]}),
            httpx.Response(401),
        ]
    )
    arm.http.close()
    with httpx.Client(
        transport=httpx.MockTransport(lambda req: next(responses))
    ) as client:
        arm.http = client
        assert list(arm.pages("/fixture")) == [1, 2]
        with pytest.raises(Expired):
            list(arm.pages("/fixture"))
        with pytest.raises(Incomplete):
            arm.request("https://example.org/next")


def test_safe_metadata():
    arm = "/subscriptions/S/resourceGroups/r/providers/Microsoft.KeyVault/vaults/v"
    data = normalize(
        1,
        "s",
        "resources",
        {"id": arm, "properties": {"secret": "no"}, "identity": {"principalId": "P"}},
    )
    assert "secret" not in data and data["identities"] == ["p"]
    assert data["uid"] == opaque(1, arm.lower()) != opaque(2, arm)
    assert parent(data["arm_id"]) == "/subscriptions/s/resourcegroups/r"


def test_role_definitions_are_one_node_per_tenant():
    guid = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
    item = lambda sub: {
        "id": f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}",
        "properties": {"roleName": "Reader", "permissions": [{"actions": ["*/read"]}], "assignableScopes": ["/"]},
    }
    a, b = (normalize(1, sub, "role-definitions", item(sub)) for sub in ("s1", "s2"))
    assert a == b  # same key, same content: MERGE yields one node observed by both
    assert a["arm_id"] == f"/providers/microsoft.authorization/roledefinitions/{guid}"
    assert "subscription" not in a and "parent" not in a
    assert '"roleName": "Reader"' in a["detail"]


def test_blocks():
    assert matches(
        [{"actions": ["*"], "notActions": ["*/write"]}, {"actions": ["x/write"]}],
        "X/write",
        False,
    )
    assert not matches([{"actions": ["*"]}], "x/read", True)
    assert not matches(
        [{"dataActions": ["*"], "notDataActions": ["*/read"]}], "x/read", True
    )


def test_inherited_group_grants_and_denies():
    groups = {"p": ["z", "a"], "z": ["b"], "a": ["b"], "b": ["p"]}
    assert paths("p", groups)["b"] == ["p", "a", "b"]
    roles = {"r": {"roleName": "custom", "permissions": [{"dataActions": ["*"]}]}}
    assignments = [
        {
            "id": "a",
            "scope": "mg",
            "roleDefinitionId": "r",
            "principalId": "b",
            "condition": "unsupported",
        }
    ]
    denies = []

    def read(complete=True):
        facts = resolve(
            "p",
            groups,
            ["mg", "sub", "rg", "vault"],
            "Microsoft.KeyVault/vaults",
            assignments,
            roles,
            denies,
            {"enableRbacAuthorization": True},
            complete,
        )
        return next(f for f in facts if f["capability"] == "can_read_secrets")

    assert read()["status"] == "Potential"
    assignments.append(
        {"id": "b", "scope": "rg", "roleDefinitionId": "r", "principalId": "p"}
    )
    assert read()["status"] == "Granted" and len(read()["grants"]) == 2
    assert read(False)["status"] == "Potential"
    denies.append(
        {
            "id": "d",
            "scope": "sub",
            "principals": [{"id": ALL}],
            "permissions": [{"dataActions": ["*"]}],
        }
    )
    assert read()["status"] == "Denied"
    denies[0]["excludePrincipals"] = [{"id": "a"}]
    assert read()["status"] == "Granted"


def test_vault_authorization_mode():
    vault = {
        "enableRbacAuthorization": False,
        "accessPolicies": [{"objectId": "p", "permissions": {"secrets": ["get"]}}],
    }

    def check():
        return resolve("p", {}, ["v"], "Microsoft.KeyVault/vaults", [], {}, [], vault)

    assert [f["capability"] for f in check()] == ["can_read_secrets"]
    vault["enableRbacAuthorization"] = True
    assert not check()


def test_interrupted_scan_resumes_and_forbidden_never_publishes(monkeypatch):
    from types import SimpleNamespace

    from app.integrations.azure.services import role_grants
    from app.integrations.azure.tasks import full_poll as poll
    from app.models.db import Platform

    records = {}
    db = Mock()
    db.get.side_effect = lambda table, key: (
        SimpleNamespace(config={"sync_users_and_groups": True})
        if table is Platform
        else records.get(key)
    )
    db.add.side_effect = lambda record: records.update(
        {(record.platform_id, record.subscription, record.dataset): record}
    )
    cfg = {
        "tenant_id": "t",
        "subscriptions": ["s"],
        "linked_platform_id": 2,
        "management_groups": True,
        "resources": True,
        "rbac": True,
        "key_vaults": True,
        "managed_identities": True,
        "groups": True,
        "automatic_risk": False,
    }
    graph = Mock()
    graph.execute_query.return_value = []  # no directory coverage yet
    monkeypatch.setattr(poll, "get_neo4j", lambda: graph)
    monkeypatch.setattr(poll, "correlate", Mock())
    monkeypatch.setattr(role_grants, "classify", Mock())
    publish = Mock(return_value=4)
    monkeypatch.setattr(poll, "publish", publish)
    arm = Mock()
    arm.pages.return_value = [{"subscriptionId": "s", "tenantId": "t"}]
    arm.hierarchy.return_value = []
    task = Mock()
    task.request.id = "job"

    def interrupt(sub, dataset, probe):
        if dataset == "role-assignments":
            raise Expired()
        return []

    arm.collect.side_effect = interrupt
    with pytest.raises(Expired):
        poll.FullAzurePollTask.scan(task, db, 1, cfg, arm, False, None)
    checkpoint = records[1, "s", "role-assignments"]
    assert checkpoint.state == "Expired"
    before = records[1, "s", "resources"].last_success
    publish.reset_mock()

    def forbidden(sub, dataset, probe):
        if dataset == "denies":
            raise httpx.HTTPStatusError(
                "forbidden", request=Mock(), response=httpx.Response(403)
            )
        return []

    arm.collect.side_effect = forbidden
    report = poll.FullAzurePollTask.scan(task, db, 1, cfg, arm, False, checkpoint.scan)
    assert report["subscriptions"]["s"]["datasets"]["denies"] == "Unavailable"
    assert records[1, "s", "resources"].last_success == before
    assert [call.args[3] for call in publish.call_args_list] == [
        "role-assignments",
        "role-eligibilities",
        "key-vaults",
    ]


def test_tenant_mismatch_stops_before_publishing(monkeypatch):
    from app.integrations.azure.tasks import full_poll as poll

    graph = Mock()
    monkeypatch.setattr(poll, "get_neo4j", lambda: graph)
    arm = Mock()
    arm.pages.return_value = [{"subscriptionId": "s", "tenantId": "wrong"}]
    with pytest.raises(ValueError):
        poll.FullAzurePollTask.scan(
            Mock(),
            Mock(),
            1,
            {"tenant_id": "t", "subscriptions": ["s"]},
            arm,
            True,
            None,
        )
    graph.execute_write.assert_not_called()
    arm.collect.assert_not_called()


def test_http_token_submission_without_application_login(monkeypatch):
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.integrations.azure import api

    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.platform] = lambda: SimpleNamespace(
        id=1, platform_type="azure"
    )
    submit = Mock(return_value="opaque")
    monkeypatch.setattr(temporary, "submit", submit)
    client = TestClient(app, base_url="http://localhost")
    url = "/auth/temporary?platform_id=1"
    response = client.post(url, content=b"fixture")
    assert response.json() == {"reference": "opaque", "api": "arm"}
    submit.assert_called_once_with(1, "arm", "fixture")


def test_directory_limits_lookups_and_handles_cycles():
    from app.integrations.azure.services.permission_facts import directory

    edges = {"a": ["b"], "b": ["a", "user"]}

    def query(statement, params):
        assert params["linked"] == 2
        assert "UNWIND $ids" in statement
        if "MEMBER_OF" not in statement:
            if "EntraIDGroup" in statement:
                return [{"id": "a", "is_group": True}]
            return []
        return [
            {"root": root, "id": child, "is_group": child != "user"}
            for root in params["ids"]
            for child in edges[root]
        ]

    graph = Mock()
    graph.execute_query.side_effect = query
    nodes, groups = directory(graph, {"linked_platform_id": 2, "groups": True}, ["a"])
    assert set(nodes) == {"a", "b", "user"}
    assert paths("user", groups)["a"] == ["user", "b", "a"]
    assert graph.execute_query.call_count == 5


def test_permission_cache_is_per_snapshot_and_preserves_conditions():
    from app.integrations.azure.services import access_resolver as resolver

    cache = {}
    role = {
        "id": "role",
        "roleName": "writer",
        "permissions": [{"actions": ["*/write"]}],
    }
    assignment = {
        "id": "grant",
        "principalId": "user",
        "scope": "scope",
        "roleDefinitionId": "role",
    }

    def evaluate():
        return resolver.resolve(
            "user",
            {},
            ["scope"],
            "provider/type",
            [assignment],
            {"role": role},
            [],
            permission_cache=cache,
        )

    with patch.object(resolver, "matches", wraps=resolver.matches) as matcher:
        assert evaluate()[0]["status"] == "Granted"
        first = matcher.call_count
        assignment["condition"] = "unknown"
        assert evaluate()[0]["status"] == "Potential"
        assert matcher.call_count == first
        cache.clear()
        role["permissions"] = []
        assert evaluate() == []


def test_azure_refresh_does_not_run_graph_rules_or_global_cleanup():
    from types import SimpleNamespace
    from app.services.risk_engine import RiskEngine

    graph = Mock()
    graph.execute_query.return_value = []
    engine = RiskEngine(Mock(), graph)
    engine._evaluate_rule = Mock(return_value=[])
    engine._aggregate_risk_scores = Mock(return_value=0)
    run = SimpleNamespace(id="fixture",scope="azure")
    azure = SimpleNamespace(id="arm", requires_rule_ids=[],platform_type="azure",
                            builtin=True,name="azure_public_vault")
    entra = SimpleNamespace(id="graph", requires_rule_ids=[],platform_type="entraid",
                            builtin=True,name="entra_fixture")
    with patch("app.services.tagging.apply_all", return_value={}) as tags:
        engine._run_stages(run, [azure, entra])
    assert tags.call_args.kwargs["kinds"] == ("azure",)
    engine._evaluate_rule.assert_called_once_with(azure, set())
    sweeps = [call.args[0] for call in graph.execute_query.call_args_list if "DETACH DELETE" in call.args[0]]
    assert sweeps and all("MATCH (e:AzureRiskTarget)" in query for query in sweeps)
    engine._aggregate_risk_scores.assert_called_once_with(azure_only=True)
    assert run.rules_evaluated == 1


@pytest.mark.skipif(
    __import__("os").getenv("RUN_NEO4J_TESTS") != "1",
    reason="Set RUN_NEO4J_TESTS=1 for rollback-only graph checks",
)
def test_drop_unreferenced_uses_scope_index_and_keeps_assigned_stubs():
    import uuid
    from pathlib import Path

    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j
    from app.integrations.azure.neo4j_batch_service import DROP_UNREFERENCED

    def operators(op):
        details = op.get("args", {}).get("Details") or ""
        yield op["operatorType"].split("@")[0], details
        for child in op.get("children", []):
            yield from operators(child)

    platform = -int(uuid.uuid4().int % 1_000_000_000) - 1
    with get_neo4j().get_session() as session:
        plan = session.run("EXPLAIN " + DROP_UNREFERENCED, p=platform, sub="s").consume().plan
        ops = list(operators(plan))
        # A label scan of role assignments per vanished resource took ~10 min a subscription.
        assert not any(name == "NodeByLabelScan" for name, _ in ops)
        assert any(
            name == "NodeIndexSeek" and "AzureObject(source_platform_id, scope)" in details
            for name, details in ops
        )
        tx = session.begin_transaction()
        try:
            tx.run(
                """CREATE (:AzureObject:AzureResource {source_platform_id:$p,subscription:'s',arm_id:'/kept',incomplete:true})
                CREATE (:AzureObject:AzureResource {source_platform_id:$p,subscription:'s',arm_id:'/gone',incomplete:true})
                CREATE (:AzureObject:AzureResource {source_platform_id:$p,subscription:'s',arm_id:'/live',incomplete:false})
                CREATE (:AzureObject:AzureRoleAssignment {source_platform_id:$p,arm_id:'/a',scope:'/kept'})""",
                p=platform,
            ).consume()
            tx.run(DROP_UNREFERENCED, p=platform, sub="s").consume()
            left = tx.run(
                "MATCH (n:AzureResource {source_platform_id:$p}) RETURN collect(n.arm_id) AS ids",
                p=platform,
            ).single()["ids"]
            assert sorted(left) == ["/kept", "/live"]
        finally:
            tx.rollback()


def test_record_error_finds_execution_by_celery_id():
    from app.services import task_execution_service as service

    execution = Mock(details={})
    db = Mock()
    db.query.return_value.filter.return_value.first.return_value = execution
    with patch.object(service, "SessionLocal", return_value=db), patch.object(service.attributes, "flag_modified"):
        assert service.TaskExecutionService.record_error("job", "boom") is execution
    assert execution.state == "FAILURE" and execution.details["error"] == "boom"
    assert execution.completed_at is not None


def test_reaper_fails_own_started_executions_and_releases_azure_coverage():
    from types import SimpleNamespace

    from app.models.db import Coverage, Task
    from app.services.task_execution_service import TaskExecutionService

    orphan = SimpleNamespace(id=7, task_id=3, state="STARTED", details={"stage": "resources"}, completed_at=None)
    task = SimpleNamespace(task_definition_name="app.integrations.azure.tasks.full_poll.FullAzurePollTask", platform_id=5)
    db = Mock()
    executions = Mock()
    executions.filter.return_value.all.return_value = [orphan]
    coverage = Mock()
    db.query.side_effect = lambda model: coverage if model is Coverage else executions
    db.get.side_effect = lambda model, key: task if model is Task and key == 3 else None

    assert TaskExecutionService.reap_orphaned("dev-worker@host", db) == [7]
    assert orphan.state == "FAILURE" and orphan.completed_at is not None
    assert orphan.details == {"stage": "resources", "error": "Worker restarted before the task finished"}
    coverage.filter_by.assert_called_once_with(platform_id=5, state="Running")
    coverage.filter_by.return_value.update.assert_called_once_with({"state": "Partial"})
    db.commit.assert_called_once()
    db.close.assert_not_called()


def test_workload_secret_rules_are_opt_in():
    from app.db.seed_rules import SEEDS, TUNABLE

    assert "enabled" in TUNABLE
    for name, level in (("read_secrets", "high"), ("modify_secrets", "high"), ("modify_vault_access", "critical")):
        rule = SEEDS["azure_workload_" + name]
        assert rule["enabled"] is False
        assert rule["risk_level"] == level
        assert rule["entity_type"] == "identity"
        assert rule["risk_category"] == "privilege"


def test_roles_record_what_they_allow():
    from app.integrations.azure.services.role_grants import (
        deny_facts, policy_capabilities, role_capabilities, vault_flags)

    types = ["microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines"]
    owner = role_capabilities([{"actions": ["*"]}], types)
    assert {"can_assign_roles", "can_manage_resources", "can_modify_vault_access"} <= set(owner["capabilities"])
    assert "can_read_secrets" not in owner["capabilities"]          # data plane needs dataActions
    assert owner["write_types"] == owner["write_except"] == []
    contributor = role_capabilities([{"actions": ["*"], "notActions": ["Microsoft.Authorization/*/Write", "Microsoft.Compute/*"]}], types)
    assert "can_assign_roles" not in contributor["capabilities"]
    assert contributor["write_except"] == ["microsoft.compute/virtualmachines"]
    storage = role_capabilities([{"actions": ["Microsoft.Storage/*"]}], types)
    assert storage["capabilities"] == [] and storage["write_types"] == ["microsoft.storage/storageaccounts"]
    assert role_capabilities([{"dataActions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action"]}], types)["capabilities"] == ["can_read_secrets"]
    metadata = "Microsoft.KeyVault/vaults/secrets/readMetadata/action"
    assert role_capabilities([{"dataActions": [metadata]}], types)["capabilities"] == ["can_list_secrets"]
    assert policy_capabilities({"permissions": {"secrets": ["List"]}}) == ["can_list_secrets"]
    assert policy_capabilities({"permissions": {"secrets": ["Get"]}}) == ["can_read_secrets"]
    assert vault_flags({"enableRbacAuthorization": False})["legacy"]
    assert not vault_flags({"enableRbacAuthorization": True, "publicNetworkAccess": "Disabled", "enablePurgeProtection": True})["public_network"]
    deny = deny_facts({"permissions": [{"actions": ["*"]}], "principals": [{"id": "00000000-0000-0000-0000-000000000000"}], "excludePrincipals": [{"id": "APP"}]}, types)
    assert deny["everyone"] and deny["excluded"] == ["app"] and not deny["own_scope_only"]


def test_pim_eligible_access_is_potential():
    from app.integrations.azure.neo4j_batch_service import normalize
    from app.integrations.azure.services.access_resolver import resolve

    row = normalize(1, "s", "role-eligibilities", {"id": "/X/1", "properties": {
        "principalId": "P", "scope": "/subscriptions/s", "roleDefinitionId": "r"}})
    assert row["eligible"] and row["principal"] == "p"
    detail = __import__("json").loads(row["detail"])
    role = {"r": {"id": "r", "roleName": "Owner", "permissions": [{"actions": ["*"]}]}}
    facts = resolve("p", {}, ["/subscriptions/s"], "a/b", [detail], role, [])
    assert facts and {f["status"] for f in facts} == {"Potential"}


@pytest.mark.skipif(__import__("os").getenv("RUN_NEO4J_TESTS") != "1", reason="requires live Neo4j")
def test_rules_follow_real_links():
    """Synthetic tenant inside a transaction that is always rolled back."""
    import json
    import uuid

    from app.db.neo4j import get_neo4j
    from app.integrations.azure.rules import RULES
    from app.integrations.azure.services import role_grants

    p = -int(uuid.uuid4().int % 1_000_000_000) - 1
    with get_neo4j().get_session() as session, session.begin_transaction() as tx:
        def run(query, args=None):
            return tx.run(query, args or {}).data()

        try:
            run("""CREATE (mg:AzureObject:AzureManagementGroup {source_platform_id:$p,arm_id:'mg'})
            CREATE (s:AzureObject:AzureSubscription {source_platform_id:$p,arm_id:'/subscriptions/s',uid:$u+'sub',type:'Microsoft.Resources/subscriptions'})
            CREATE (rg:AzureObject:AzureResourceGroup {source_platform_id:$p,arm_id:'/subscriptions/s/resourcegroups/g',uid:$u+'rg',type:'Microsoft.Resources/subscriptions/resourceGroups'})
            CREATE (locked:AzureObject:AzureResourceGroup {source_platform_id:$p,arm_id:'/subscriptions/s/resourcegroups/l',uid:$u+'locked',type:'Microsoft.Resources/subscriptions/resourceGroups'})
            CREATE (v:AzureObject:AzureResource:AzureKeyVault {source_platform_id:$p,arm_id:'v',uid:$u+'vault',type:'Microsoft.KeyVault/vaults',vault:'{"enableRbacAuthorization": true}'})
            CREATE (mg)-[:CONTAINS]->(s)-[:CONTAINS]->(rg)-[:CONTAINS]->(v) CREATE (s)-[:CONTAINS]->(locked)
            WITH * UNWIND [s,rg,locked,v] AS n SET n.coverage='Complete',n.incomplete=false,n.authorization_complete=true
            WITH DISTINCT mg,s,rg,locked
            CREATE (owner:AzureObject:AzureRoleDefinition {source_platform_id:$p,name:'Owner',detail:$owner})
            CREATE (reader:AzureObject:AzureRoleDefinition {source_platform_id:$p,name:'Secrets',detail:$secrets})
            CREATE (team:EntraIDGroup {source_platform_id:$p,object_id:'team'})
            CREATE (inner:EntraIDGroup {source_platform_id:$p,object_id:'inner'})-[:MEMBER_OF]->(team)
            CREATE (:EntraIDUser {source_platform_id:$p,object_id:'guest',user_type:'Guest'})-[:MEMBER_OF]->(inner)
            CREATE (:EntraIDUser {source_platform_id:$p,object_id:'member',user_type:'Member'})-[:MEMBER_OF]->(inner)
            CREATE (pim:EntraIDUser {source_platform_id:$p,object_id:'pim',user_type:'Member'})
            WITH * UNWIND [['owner-mg',team,owner,mg,false],['secrets',team,reader,rg,false],['eligible',pim,owner,s,true],['denied',pim,owner,locked,false]] AS x
            WITH x,locked,x[1] AS who,x[2] AS role,x[3] AS at
            CREATE (who)-[:HAS_AZURE_ASSIGNMENT]->(a:AzureObject:AzureRoleAssignment {source_platform_id:$p,arm_id:x[0],detail:'{}',role:'/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'})-[:GRANTS_ROLE]->(role)
            CREATE (a)-[:AT_SCOPE]->(at) SET a.eligible=CASE WHEN x[4] THEN true END
            WITH DISTINCT locked
            CREATE (:AzureObject:AzureDenyAssignment {source_platform_id:$p,arm_id:'deny',detail:$deny})-[:DENIES_AT]->(locked)""",
                {"p": p, "u": str(p), "owner": json.dumps({"permissions": [{"actions": ["*"]}]}),
                 "secrets": json.dumps({"permissions": [{"dataActions": ["Microsoft.KeyVault/vaults/secrets/*"]}]}),
                 "deny": json.dumps({"permissions": [{"actions": ["*"]}], "principals": [{"id": "00000000-0000-0000-0000-000000000000"}]})})
            graph = SimpleNamespace(execute_query=run, execute_write=run)
            role_grants.classify(graph, p)

            def found(name):
                rule = next(r for r in RULES if r["name"] == "azure_" + name)
                # Keep the rule's own query, limited to this tenant's objects.
                query = rule["condition_query"]
                for label in ("a:AzureRoleAssignment", "n:AzureKeyVault"):
                    query = query.replace(f"MATCH ({label})", f"MATCH ({label} {{source_platform_id:{p}}})", 1)
                return {r["entity_id"].replace(str(p), "") for r in run(query, rule["condition_params"])
                        if r["source_platform_id"] == p}

            assert found("guest_subscription_owner") == {"guest"}           # management group → nested group
            assert found("subscription_role_assignment") == {"team", "inner", "guest", "member"}
            assert found("potential_subscription_role_assignment") == {"pim"}  # PIM is never confirmed
            assert found("guest_secret_read") == {"guest"}                  # inherited by the vault
            assert found("external_secret_read") == {"vault"}
            run("""MATCH (v:AzureKeyVault {source_platform_id:$p}), (inner:EntraIDGroup {source_platform_id:$p,object_id:'inner'})
                SET v.vault_current=true
                CREATE (:EntraIDServicePrincipal {source_platform_id:$p,object_id:'managed',service_principal_type:'ManagedIdentity'})-[:MEMBER_OF]->(inner)
                CREATE (legacy:AzureKeyVault {source_platform_id:$p,legacy:true,vault_current:true,
                    coverage:'Complete',incomplete:false,authorization_complete:true})
                CREATE (legacy)-[:HAS_ACCESS_POLICY]->(:AzureAccessPolicy {capabilities:['can_list_secrets']})
                    -[:GRANTS_TO]->(:EntraIDServicePrincipal {source_platform_id:$p,object_id:'app'})
                CREATE (legacy)-[:HAS_ACCESS_POLICY]->(:AzureAccessPolicy {capabilities:['can_read_secrets']})
                    -[:GRANTS_TO]->(:EntraIDServicePrincipal {source_platform_id:$p,object_id:'get-only'})""", {"p": p})
            assert found("workload_list_secrets") == {"managed", "app"}
            assert found("workload_read_secrets") == {"managed", "get-only"}
            assert found("workload_modify_secrets") == {"managed"}
            run("""MATCH (v:AzureKeyVault {source_platform_id:$p,legacy:true})
                CREATE (:EntraIDServicePrincipal {source_platform_id:$p,object_id:'policy-admin'})
                    -[:HAS_AZURE_ASSIGNMENT]->(a:AzureRoleAssignment)-[:AT_SCOPE]->(v)
                CREATE (a)-[:GRANTS_ROLE]->(:AzureRoleDefinition {capabilities:['can_modify_vault_access']})""", {"p": p})
            assert found("workload_modify_vault_access") == {"managed", "policy-admin"}
            run("""MATCH (a:AzureRoleAssignment {source_platform_id:$p,arm_id:'secrets'})
                SET a.conditional=true""", {"p": p})
            assert found("workload_list_secrets") == {"app"}
            assert found("workload_read_secrets") == {"get-only"}
            assert found("workload_modify_secrets") == set()
            run("""MATCH (a:AzureRoleAssignment {source_platform_id:$p,arm_id:'secrets'})
                SET a.conditional=false""", {"p": p})
            assert found("external_ownership") == {"sub"}
            assert found("group_subscription_owner") == {"team"}
            assert found("external_write") == {"sub"}                      # reported where granted
            rows = run("""MATCH (:AzureRoleAssignment {source_platform_id:$p,arm_id:'denied'}) RETURN 1""", {"p": p})
            assert rows and "locked" not in found("large_group_write") | found("guest_role_assignment")
        finally:
            tx.rollback()


def test_worker_stats_count_executions_by_state():
    from app.api.v1.settings.workers import get_worker_stats

    db = Mock()
    db.query.return_value.group_by.return_value.all.return_value = [("STARTED", 1), ("SUCCESS", 4)]
    db.query.return_value.count.return_value = 5
    db.query.return_value.filter.return_value.count.return_value = 2
    assert get_worker_stats(db) == {
        "by_status": {"STARTED": 1, "SUCCESS": 4}, "total_tasks": 5, "active_workers": 2}


@pytest.mark.skipif(__import__("os").getenv("RUN_NEO4J_TESTS") != "1", reason="requires live Neo4j")
def test_expired_credentials_do_not_make_an_app_risky():
    from app.db.neo4j import get_neo4j
    from app.integrations.azure.rules import HIGH_APP

    with get_neo4j().get_session() as session, session.begin_transaction() as tx:
        try:
            tx.run("""UNWIND [['expired',['app_credential_expired']],['live',['app_long_lived_secret_2y']],
                ['both',['app_credential_expired','app_long_lived_secret_2y']]] AS x
                CREATE (a:EntraIDAppRegistration {application_object_id:x[0],source_platform_id:-77})
                FOREACH (r IN x[1] | CREATE (a)-[:HAS_FINDING]->(:RiskFinding {rule_name:r,risk_level:'high'}))""").consume()
            rows = tx.run(f"""MATCH (app:EntraIDAppRegistration {{source_platform_id:-77}}) WHERE {HIGH_APP}
                RETURN app.application_object_id AS id""").value()
            assert set(rows) == {"live", "both"}
        finally:
            tx.rollback()
