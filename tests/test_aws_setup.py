"""Setup instructions, the connection test, configuration and stored coverage. No database needed."""

import json

import pytest
from pydantic import ValidationError

from app.integrations.aws import setup
from app.integrations.aws.definition import AWSConfig
from app.integrations.aws.probe import principal_of, probe
from app.integrations.aws.resources import TYPES

from .aws.fake import MANAGEMENT, FakeConnection, World

yaml = pytest.importorskip("yaml")


class Loader(yaml.SafeLoader):
    pass


Loader.add_constructor("!Ref", lambda loader, node: {"Ref": node.value})


def test_the_role_can_describe_and_never_read_contents():
    role = yaml.load(setup.template("tools/Unhiro", "abc-123"), Loader)["Resources"]["Role"]["Properties"]
    assert (role["RoleName"], role["Path"]) == ("Unhiro", "/tools/")
    trust = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Condition"] == {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}}
    allowed, denied = role["Policies"][0]["PolicyDocument"]["Statement"]
    assert role["Policies"][0]["PolicyDocument"]["Statement"] == setup.read_policy()["Statement"]
    contents = {c for t in TYPES.values() for c in t.contents}
    assert denied["Effect"] == "Deny" and set(denied["Action"]) == contents
    assert not contents & set(allowed["Action"])
    assert {p for t in TYPES.values() for p in t.permissions} <= set(allowed["Action"])
    writes = [a for a in allowed["Action"] if not a.split(":")[1].startswith(("Get", "List", "Describe", "Simulate"))]
    assert writes == ["iam:GenerateCredentialReport"]


@pytest.mark.parametrize("accounts,role,count", [("one", "", 1), ("one", "Unhiro", 3), ("list", "Unhiro", 3), ("organization", "Unhiro", 4)])
def test_steps(accounts, role, count):
    steps = setup.steps(accounts, role, "abc")
    assert len(steps) == count
    policy = next(line for line in steps[0]["code"].splitlines() if "put-user-policy" in line).split("--policy-document '")[1][:-1]
    json.loads(policy)
    assert len(policy) < 2048  # the limit for inline policies of a user


def test_values_that_end_up_in_commands_are_checked():
    for values in ({"role_name": "x'; rm -rf /"}, {"external_id": 'a"$(id)'}, {"regions": ["eu-west-1;"]}, {"account_ids": ["1"]}):
        with pytest.raises(ValidationError):
            AWSConfig(**values)


def test_probe_names_what_is_missing():
    world = World(12, roles=1, users=1, policies=1, secrets=1)
    world.refused = {"kms:ListKeys", "kms:Decrypt", "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue"}
    organization = AWSConfig(accounts="organization", role_name="Unhiro")
    second = probe(FakeConnection(world), organization)["sample"][1]["account_id"]
    world.fail[second, None, "AssumeRole"] = "AccessDenied"
    found = probe(FakeConnection(world), organization)
    assert found["accounts"] == 12 and len(found["sample"]) == 4
    bad = next(a for a in found["sample"] if a["account_id"] == second)
    assert not bad["ok"] and "Unhiro" in bad["problem"]
    good = next(a for a in found["sample"] if a["ok"])
    assert good["missing"] == ["kms:ListKeys"] and good["reads_contents"] == []
    world.refused = set()
    assert probe(FakeConnection(world), AWSConfig())["sample"][0]["reads_contents"]
    world.fail[None, None, "SimulatePrincipalPolicy"] = "AccessDenied"
    blind = probe(FakeConnection(world), AWSConfig())["sample"][0]
    assert blind["ok"] and not blind["checked"] and blind["missing"] == ["iam:SimulatePrincipalPolicy"]


def test_probe_reports_an_organization_that_cannot_be_listed():
    world = World(2, roles=1, users=1, policies=1, secrets=1)
    world.fail[None, None, "ListRoots"] = "AccessDeniedException"
    found = probe(FakeConnection(world), AWSConfig(accounts="organization", role_name="Unhiro"))
    assert "organizations:ListRoots" in found["problem"] and not found["sample"]
    with pytest.raises(ValueError, match="another AWS account"):
        probe(FakeConnection(world), AWSConfig(account_id="111111111111"))


def test_principal_of_a_session():
    assert principal_of(f"arn:aws:sts::{MANAGEMENT}:assumed-role/Unhiro/session") == f"arn:aws:iam::{MANAGEMENT}:role/Unhiro"
    assert principal_of(f"arn:aws:iam::{MANAGEMENT}:user/x") == f"arn:aws:iam::{MANAGEMENT}:user/x"


def test_the_credential_round_trips():
    from pydantic import TypeAdapter

    from app.api.common import PaginatedResponse
    from app.api.schemas.credentials import AnyCredential, AWSAccessKeyCredential

    row = {"id": 1, "name": "k", "credential_type": "aws_access_key", "access_key_id": "AKIAIOSFODNN7EXAMPLE",
           "secret_access_key": "", "enabled": True}
    parsed = TypeAdapter(AnyCredential).validate_python(row)
    assert isinstance(parsed, AWSAccessKeyCredential)
    page = PaginatedResponse[AnyCredential].create(items=[parsed], total=1, page=1, page_size=10)
    assert page.model_dump()["items"][0]["access_key_id"] == row["access_key_id"]
    public, secret = AWSAccessKeyCredential(**{**row, "secret_access_key": "s3cret"}).convert_to_db()
    assert "s3cret" not in json.dumps(public) and secret["secret_access_key"] == "s3cret"


def test_a_changed_platform_keeps_what_the_first_read_pinned():
    from types import SimpleNamespace

    from app.services.platform_service import PlatformService

    service = PlatformService.__new__(PlatformService)
    before = {"account_id": MANAGEMENT, "organization_id": "o-1", "external_id": "kept"}
    request = SimpleNamespace(platform_type="aws", config=AWSConfig(accounts="organization", role_name="Unhiro"))
    after = service._config(request, before)
    assert (after["account_id"], after["organization_id"], after["external_id"]) == (MANAGEMENT, "o-1", "kept")
