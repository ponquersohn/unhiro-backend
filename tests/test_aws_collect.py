"""Reading an organization into the graph, and the answers that come out of it."""

import pytest

from app.integrations.aws.access import reach_of, who_can
from app.integrations.aws.resources import TYPES

from .aws.fake import MANAGEMENT, World, allow, arn, document, trust
from .aws.support import PLATFORM, MemoryCoverage, connect, needs_neo4j, poll, wipe

pytestmark = needs_neo4j
SMALL = {"roles": 12, "users": 4, "policies": 3, "secrets": 4}
FIRST, SECOND, THIRD = (str(int(MANAGEMENT) + i) for i in range(3))
SECRET = arn("secretsmanager", SECOND, "secret:app-1/db-AbCdEf", "eu-west-1")


@pytest.fixture(scope="module")
def session():
    conn = connect()
    yield conn
    wipe(conn)


@pytest.fixture
def conn(session):
    wipe(session)
    return session


def world(accounts=3, **size):
    return World(accounts, **{**SMALL, **size})


def count(conn, what, **params):
    """Matches of a pattern that ends in or names `n`, an object of this test run."""
    return conn.execute_query(f"MATCH {what} WHERE n.source_platform_id = $p RETURN count(*) AS n", {"p": PLATFORM.id, **params})[0]["n"]


def node(conn, arn):
    return conn.execute_query("MATCH (n:AWSObject {source_platform_id: $p, arn: $arn}) RETURN properties(n) AS n",
                              {"p": PLATFORM.id, "arn": arn})[0]["n"]


def readers(conn, secret=SECRET, **more):
    return {e["arn"]: e for e in who_can(conn, PLATFORM.id, node(conn, secret), "read_secret", **more)["entries"]}


def snapshot(conn):
    return (conn.execute_query("MATCH (n:AWSObject {source_platform_id: $p}) RETURN n.arn AS arn, labels(n) AS labels ORDER BY arn", {"p": PLATFORM.id}),
            conn.execute_query("MATCH (a:AWSObject {source_platform_id: $p})-[r]->(b) RETURN a.arn AS a, type(r) AS r, b.arn AS b ORDER BY a, r, b",
                               {"p": PLATFORM.id}))


def test_reads_every_account_and_a_second_read_changes_nothing(conn):
    fake = world()
    report = poll(conn, fake)
    assert (report["accounts"], report["accounts_failed"], report["units_with_gaps"]) == (3, 0, 0)
    assert count(conn, "(:AWSOrganization)-[:CONTAINS]->(:AWSOrganizationalUnit)-[:CONTAINS]->()-[:CONTAINS]->(n:AWSAccount)") == 3
    assert count(conn, "(:AWSAccount)-[:CONTAINS]->(n:AWSIAMRole)") == 36
    assert count(conn, "(:AWSIAMUser)-[:HAS_CREDENTIAL]->(n:AWSAccessKey)") == 12
    assert count(conn, "(:AWSSecret)-[:ENCRYPTED_BY]->(n:AWSKMSKey)") == 12
    assert count(conn, "(n:AWSPolicy {name: 'AdministratorAccess'})") == 1  # shared by every account
    # Named by other accounts, and read itself: one node, the real one.
    assert node(conn, arn("iam", FIRST, "role/role1"))["object_type"] == "role"
    assert count(conn, "(n:AWSIAMRole:AWSExternalPrincipal)") == 0
    before = snapshot(conn)
    again = poll(conn, fake)
    assert again["removed"] == 0 and snapshot(conn) == before


def test_no_call_returns_contents(conn):
    fake = world(1)
    poll(conn, fake)
    forbidden = {c for t in TYPES.values() for c in t.contents}
    assert fake.calls and not forbidden & set(fake.calls)


def test_what_is_gone_is_removed_only_when_the_unit_was_read(conn):
    fake = world()
    poll(conn, fake)

    @fake.edit(SECOND)
    def fewer(account):
        account.secrets["eu-west-1"] = []
        account.roles = account.roles[:5]

    fake.fail[SECOND, "eu-west-1", "ListSecrets"] = "AccessDeniedException"
    coverage = MemoryCoverage()
    report = poll(conn, fake, coverage)
    assert report["units_with_gaps"] == 1
    row = coverage.rows[SECOND, "eu-west-1", "secret"]
    assert (row["state"], row["missing"]) == ("Denied", "secretsmanager:ListSecrets")
    assert count(conn, "(n:AWSSecret {arn: $a})", a=SECRET) == 1  # not read, so not gone
    assert count(conn, "(n:AWSIAMRole {account_id: $a})", a=SECOND) == 5
    fake.fail.clear()
    poll(conn, fake)
    assert count(conn, "(n:AWSSecret {arn: $a})", a=SECRET) == 0


def test_one_account_that_cannot_be_opened_does_not_stop_the_others(conn):
    fake = world()
    fake.fail[SECOND, None, "AssumeRole"] = "AccessDenied"
    coverage = MemoryCoverage()
    report = poll(conn, fake, coverage)
    assert (report["accounts"], report["accounts_failed"]) == (2, 1)
    assert coverage.rows[SECOND, "global", "account"]["missing"] == "sts:AssumeRole"


def test_a_failed_region_and_a_refused_item(conn):
    fake = world(1)
    fake.fail[None, "us-west-2", "ListKeys"] = "InternalFailure"
    fake.fail[None, "eu-west-1", "GetKeyPolicy"] = "AccessDeniedException"
    coverage = MemoryCoverage()
    poll(conn, fake, coverage, accounts="one")
    assert coverage.rows[FIRST, "us-west-2", "kms-key"]["state"] == "Failed"
    row = coverage.rows[FIRST, "eu-west-1", "kms-key"]
    assert (row["state"], row["issues"]) == ("Partial", {"kms:GetKeyPolicy": 1})
    # A key policy nobody could read leaves the answer open; it is not a no.
    entries = readers(conn, arn("secretsmanager", FIRST, "secret:app-1/db-AbCdEf", "eu-west-1"), chains=False)
    assert entries and {e["result"] for e in entries.values()} == {"unknown"}


def test_an_interrupted_read_continues(conn):
    fake, coverage, seen = world(), MemoryCoverage(), []

    def stop():
        seen.append(1)
        if len(seen) > 25:
            raise RuntimeError("worker lost")

    with pytest.raises(RuntimeError):
        poll(conn, fake, coverage, check=stop)
    finished = {k for k in coverage.done() if k[2] in TYPES}
    calls = fake.calls["secretsmanager:ListSecrets"]
    assert finished
    report = poll(conn, fake, coverage)
    assert report["resumed"] and coverage.scans == 1
    skipped = sum(k[2] == "secret" for k in finished)
    assert fake.calls["secretsmanager:ListSecrets"] - calls == 12 - skipped
    assert count(conn, "(n:AWSSecret)") == 12


def test_accounts_that_leave_are_kept_and_marked(conn):
    fake = world()
    poll(conn, fake)
    fake.accounts.remove(THIRD)
    report = poll(conn, fake)
    assert report["accounts no longer present"] == 1
    assert node(conn, arn("iam", THIRD, "root"))["present"] is False


def test_choosing_accounts(conn):
    fake = world()
    assert poll(conn, fake, include=[fake.ou(SECOND)])["accounts"] == 1
    assert poll(conn, fake, exclude=[SECOND])["accounts"] == 2
    fake.fail[None, None, "ListRoots"] = "AccessDeniedException"
    with pytest.raises(ValueError, match="organizations:ListRoots"):
        poll(conn, fake)
    # One account needs no organization; it only can't tell what limits it.
    assert poll(conn, fake, accounts="one")["accounts"] == 1
    assert who_can(conn, PLATFORM.id, node(conn, arn("secretsmanager", FIRST, "secret:app-1/db-AbCdEf", "eu-west-1")),
                   "read_secret")["limits_known"] is False


def test_who_can_read_a_secret(conn):
    fake = world()
    other = arn("iam", THIRD, "role/role1")
    readable = arn("iam", SECOND, "role/role5")

    @fake.edit(SECOND)
    def share(account):
        account.secret_policies[SECRET] = document(
            {"Effect": "Allow", "Principal": {"AWS": other}, "Action": "secretsmanager:GetSecretValue", "Resource": "*"})
        account.key_policy["Statement"].append(
            {"Effect": "Allow", "Principal": {"AWS": other}, "Action": "kms:Decrypt", "Resource": "*"})
        for role in account.roles:
            role["AttachedManagedPolicies"] = []
        account.roles[5].update(AssumeRolePolicyDocument=trust({"AWS": arn("iam", SECOND, "user/user0")}), RolePolicyList=[
            {"PolicyName": "read", "PolicyDocument": document(allow(["secretsmanager:GetSecretValue", "kms:Decrypt"]))}])
        account.roles[6]["RolePolicyList"] = [
            {"PolicyName": "no-key", "PolicyDocument": document(allow("secretsmanager:GetSecretValue"))}]
        for user in account.users:
            user.update(AttachedManagedPolicies=[], GroupList=[])

    @fake.edit(THIRD)
    def grant(account):
        account.roles[1]["RolePolicyList"] = [
            {"PolicyName": "read", "PolicyDocument": document(allow(["secretsmanager:*", "kms:*"]))}]

    poll(conn, fake)
    found = readers(conn)
    assert {a for a, e in found.items() if not e["via"]} == {readable, other}
    user = arn("iam", SECOND, "user/user0")
    assert found[user]["via"][0]["name"] == "role5" and found[user]["result"] == "allowed"
    reason = found[readable]["reasons"][0]
    assert (reason["layer"], reason["policy_name"]) == ("identity", "read")
    assert found[readable]["needs"][0]["action"] == "kms:Decrypt"
    # The same answer seen from the other account's role.
    reach = reach_of(conn, PLATFORM.id, node(conn, other))
    assert SECRET in {r["arn"] for r in reach["resources"] if r["capability"] == "read_secret"}
    assert node(conn, SECRET)["read_secret_identities"] == 2
    assert node(conn, SECRET)["outside_accounts"] == []  # the same organization is not outside


def test_an_organization_policy_takes_access_away(conn):
    fake = world()
    fake.scps[fake.ou(SECOND)] = document({"Effect": "Deny", "Action": "secretsmanager:*", "Resource": "*"})
    poll(conn, fake)
    assert not readers(conn)
    assert readers(conn, SECRET.replace(SECOND, THIRD))


def test_summaries(conn):
    fake = world(1)

    @fake.edit(FIRST)
    def risky(account):
        account.roles[2]["RolePolicyList"] = [{"PolicyName": "x", "PolicyDocument": document(allow("iam:PutRolePolicy"))}]
        account.roles[3].update(AssumeRolePolicyDocument=trust({"AWS": arn("iam", "999999999999", "root")}))
        account.roles[4].update(AssumeRolePolicyDocument=trust(
            {"AWS": "999999999999"}, Condition={"StringEquals": {"sts:ExternalId": "x"}}))
        account.roles[5].update(AssumeRolePolicyDocument=trust("*"))

    poll(conn, fake, accounts="one")
    role = lambda i: node(conn, arn("iam", FIRST, f"role/role{i}"))  # noqa: E731
    assert role(0)["is_admin"] and role(0)["read_secret_all"] and role(0)["read_secret_count"] == 4
    assert role(2)["can_escalate"] and "iam:PutRolePolicy" in role(2)["escalation"] and not role(2)["is_admin"]
    assert role(3)["outside_accounts_without_external_id"] == ["999999999999"]
    assert role(4)["outside_accounts"] == ["999999999999"] and role(4)["outside_accounts_without_external_id"] == []
    assert role(5)["trusts_anyone"]
