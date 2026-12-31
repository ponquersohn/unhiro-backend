"""What is built on the collected graph: rules, links, lists, coverage and new resource types."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.db.neo4j import get_neo4j
from app.integrations.aws import links
from app.integrations.aws.resources import TYPES, Capability, Column, Item, ResourceType
from app.integrations.aws.rules import RULES
from app.services import people
from app.services.risk_engine import ENTITY_CONFIG, validate_cypher

from .aws import fake
from .aws.fake import MANAGEMENT, World, allow, arn, document, trust
from .aws.support import PLATFORM, connect, needs_neo4j, poll, wipe

pytestmark = needs_neo4j
SMALL = {"roles": 12, "users": 4, "policies": 3, "secrets": 4}
FIRST, SECOND, THIRD = (str(int(MANAGEMENT) + i) for i in range(3))
STRANGER = "999999999999"


@pytest.fixture(scope="module")
def session():
    conn = connect()
    yield conn
    wipe(conn)


@pytest.fixture
def conn(session):
    wipe(session)
    session.execute_query("MATCH (p:Persona) WHERE NOT (p)-[:HAS_IDENTITY]->() DETACH DELETE p")
    return session


@pytest.fixture
def client(conn):
    from app.integrations.aws.api import router

    app = FastAPI()
    app.include_router(router, prefix="/aws")
    app.dependency_overrides[get_neo4j] = lambda: conn
    return TestClient(app)


def matches(conn, name):
    rule = next(r for r in RULES if r["name"] == "aws_" + name)
    rows = conn.execute_query(rule["condition_query"], rule["condition_params"])
    label, key = ENTITY_CONFIG["aws", rule["entity_type"]]
    found = {}
    for row in rows:
        if row["source_platform_id"] == PLATFORM.id:
            node = conn.execute_query(f"MATCH (n:{label} {{{key}: $id}}) RETURN n.arn AS arn", {"id": row["entity_id"]})
            found[node[0]["arn"].split(":", 5)[-1]] = row["evidence"]
    return found


def test_rules_find_what_they_say(conn):
    world, names = World(1, **SMALL), []

    @world.edit(FIRST)
    def change(account):
        for item in [*account.users, *account.roles]:
            item.update(AttachedManagedPolicies=[])
        account.users[0]["AttachedManagedPolicies"] = [{"PolicyArn": fake.ADMIN, "PolicyName": "AdministratorAccess"}]
        account.roles[1]["RolePolicyList"] = [{"PolicyName": "x", "PolicyDocument": document(allow("iam:PutRolePolicy"))}]
        account.roles[2]["AssumeRolePolicyDocument"] = trust("*")
        account.roles[3]["AssumeRolePolicyDocument"] = trust({"AWS": STRANGER})
        account.roles[4]["AssumeRolePolicyDocument"] = document({
            "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
            "Principal": {"Federated": arn("iam", FIRST, "oidc-provider/token.actions.githubusercontent.com")},
            "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}})
        account.roles[5]["RolePolicyList"] = [{"PolicyName": "x", "PolicyDocument": document(
            allow(["secretsmanager:GetSecretValue", "kms:Decrypt"]))}]
        secrets = [s for rows in account.secrets.values() for s in rows]
        everyone = {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}
        account.secret_policies[secrets[0]["ARN"]] = document({**everyone, "Principal": "*"})
        account.secret_policies[secrets[1]["ARN"]] = document({**everyone, "Principal": {"AWS": STRANGER}})
        account.secret_policies[secrets[2]["ARN"]] = document(
            {**everyone, "Principal": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": fake.ORG}}})
        names[:] = [s["ARN"].split(":", 5)[-1] for s in secrets]

    poll(conn, world, accounts="one")
    assert set(matches(conn, "admin_access_key")) == {"user/user0"}
    assert set(matches(conn, "can_become_admin")) == {"role/role1"}
    assert set(matches(conn, "role_trusts_anyone")) == {"role/role2"}
    assert set(matches(conn, "role_trusts_outside_without_external_id")) == {"role/role3"}
    assert set(matches(conn, "oidc_without_subject")) == {"role/role4"}
    assert set(matches(conn, "reads_every_secret")) == {"role/role5"}
    assert set(matches(conn, "resource_open_to_anyone")) == {names[0]}
    assert set(matches(conn, "resource_open_outside")) == {names[1]}
    assert set(matches(conn, "console_without_mfa")) == {"user/user1", "user/user3"}
    assert not matches(conn, "root_access_key") and not matches(conn, "root_without_mfa")
    for name in ("unused_access_key", "old_access_key", "secret_not_rotated"):
        matches(conn, name)


def test_every_rule_is_read_only_and_has_an_entity():
    assert len({r["name"] for r in RULES}) == len(RULES)
    for rule in RULES:
        validate_cypher(rule["condition_query"])
        assert ("aws", rule["entity_type"]) in ENTITY_CONFIG


def test_people_and_workloads(conn):
    world = World(1, **SMALL)

    @world.edit(FIRST)
    def change(account):
        account.users[0].update(UserName="jane@example.com", Arn=arn("iam", FIRST, "user/jane@example.com"))
        account.users[1]["Tags"] = [{"Key": "Email", "Value": "nobody@example.com"}]
        account.roles[0]["Path"] = "/aws-service-role/x/"
        account.roles[1].update(RoleName="AWSReservedSSO_Admin_1", Arn=arn("iam", FIRST, "role/AWSReservedSSO_Admin_1"))

    poll(conn, world, accounts="one")
    conn.execute_query("""MERGE (u:EntraIDUser {object_id: 'jane', source_platform_id: $p})
        SET u.user_principal_name = 'jane@example.com', u.mail = 'jane@example.com', u.user_type = 'Member'""", {"p": PLATFORM.id})
    try:
        people.link(conn)
        links.link(conn)
        rows = {r["name"]: (r["kind"], r["id"]) for r in conn.execute_query(
            """MATCH (n:AWSObject {source_platform_id: $p})<-[:HAS_IDENTITY]-(w:Persona)
            RETURN n.name AS name, w.kind AS kind, w.id AS id""", {"p": PLATFORM.id})}
        assert rows["jane@example.com"] == ("person", "jane@example.com")
        assert rows["user1"][0] == "workload"  # an address nobody else has proves nothing
        assert rows["role2"][0] == "workload"
        assert not {"role0", "AWSReservedSSO_Admin_1"} & set(rows)
        assert len(rows) == 4 + 10
        # An object that another run removes meanwhile reads as empty; it must not stop the rest.
        conn.execute_query("CREATE (:AWSObject:Identity:AWSIAMRole {source_platform_id: $p, arn: 'gone'})", {"p": PLATFORM.id})
        links.link(conn)
        again = conn.execute_query("""MATCH (n:AWSObject {source_platform_id: $p})<-[h:HAS_IDENTITY]-(:Persona)
            RETURN count(h) AS links, count(DISTINCT n) AS nodes""", {"p": PLATFORM.id})[0]
        assert (again["links"], again["nodes"]) == (14, 14)
    finally:
        conn.execute_query("MATCH (u:EntraIDUser {object_id: 'jane', source_platform_id: $p}) DETACH DELETE u", {"p": PLATFORM.id})


def test_lists_and_access_pages(conn, client):
    world = World(3, **SMALL)
    poll(conn, world)

    def objects(**params):
        reply = client.get("/aws/objects", params={"platform_id": PLATFORM.id, **params})
        assert reply.status_code == 200, reply.text
        return reply.json()

    assert objects(type="account")["total"] == 3
    assert objects(type="role", page_size=5)["total"] == 36
    last = objects(type="role", page_size=5, page=8)
    assert (len(last["items"]), last["total"]) == (1, 36)
    assert objects(type="role", page_size=5, page=9)["total"] == 36
    assert objects(type="role", scope=SECOND)["total"] == 12
    assert objects(type="role", scope=world.ou(SECOND))["total"] == 12
    assert objects(type="secret", search="app-1/")["total"] == 3
    assert objects(type="role", filter_model='{"is_admin": {"filterType": "text", "type": "equals", "filter": "true"}}')["total"] == 3
    first = objects(type="secret", sort="read_secret_identities", sort_order="desc")["items"][0]
    assert first["account_name"] and first["read_secret_identities"] >= 1
    for kind in ("user", "group", "policy", "access_key", "identity_provider", "organization", "ou", "kms-key"):
        assert objects(type=kind)["total"], kind
    page = client.get(f"/aws/objects/{first['object_id']}/access", params={"platform_id": PLATFORM.id}).json()
    assert page["view"] == "who_can" and page["entries"]
    who = page["entries"][0]["object_id"]
    reach = client.get(f"/aws/objects/{who}/access", params={"platform_id": PLATFORM.id}).json()
    assert first["arn"] in {r["arn"] for r in reach["resources"]}
    assert {s["kind"] for s in client.get("/aws/scopes", params={"platform_id": PLATFORM.id}).json()} == {"account", "ou"}


def test_a_new_resource_type_needs_only_its_definition(conn, client, monkeypatch):
    from app.integrations.aws import access, graph

    def read(reader):
        name = f"box-{reader.account_id}"
        return [Item(f"arn:aws:box:::{name}", name, {"versioned": True}, policy=None)]

    box = ResourceType(key="box", label="AWSBox", title="Boxes", singular="Box", icon="box", regional=False,
                       permissions=("box:ListBoxes",), read=read, columns=(Column("versioned", "Versioned", "boolean"),),
                       capabilities=(Capability("open_box", "can open the box", "box:OpenBox"),), contents=("box:OpenBox",))
    monkeypatch.setitem(TYPES, "box", box)
    # What importing the registry with the type in it would have done.
    monkeypatch.setitem(graph.LABELS, "box", "AWSResource:AWSBox")
    world = World(1, **SMALL)
    poll(conn, world, accounts="one")
    node = conn.execute_query("MATCH (n:AWSBox {source_platform_id: $p}) RETURN properties(n) AS n", {"p": PLATFORM.id})[0]["n"]
    assert node["open_box_identities"] >= 1 and node["versioned"]
    entries = access.who_can(conn, PLATFORM.id, node, "open_box")["entries"]
    assert arn("iam", FIRST, "role/role0") in {e["arn"] for e in entries}
    assert "box" in {t["key"] for t in client.get("/aws/types").json()}
    assert client.get(f"/aws/objects/{node['object_id']}/access", params={"platform_id": PLATFORM.id}).json()["entries"]
    from app.integrations.aws import setup

    assert "box:ListBoxes" in setup.permissions() and "box:OpenBox" in setup.contents()
