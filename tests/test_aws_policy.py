"""The AWS access engine, against the documented evaluation rules."""

import json
from datetime import datetime, timezone

import pytest

from app.integrations.aws.policy import MAYBE, NO, UNKNOWN, YES, Audience, Grant, Guard, Identity, Policy, Resource, decide

A, B = "111111111111", "222222222222"
SECRET = f"arn:aws:secretsmanager:eu-west-1:{A}:secret:prod/db-AbCdEf"
KEY = f"arn:aws:kms:eu-west-1:{A}:key/1234"
ROLE = f"arn:aws:iam::{A}:role/app/reader"
USER = f"arn:aws:iam::{A}:user/jane"
READ, DECRYPT, ASSUME = "secretsmanager:GetSecretValue", "kms:Decrypt", "sts:AssumeRole"
NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)


def policy(*statements, name="p", version="2012-10-17"):
    return Policy(name, name, json.dumps({"Version": version, "Statement": list(statements)}))


def allow(action=READ, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def deny(action=READ, resource="*", **more):
    return {**allow(action, resource, **more), "Effect": "Deny"}


def principal(who, action=READ, effect="Allow", **more):
    return {"Effect": effect, "Principal": who, "Action": action, "Resource": "*", **more}


def role(*statements, arn=ROLE, account=A, **more):
    more.setdefault("policies", (policy(*statements),) if statements else ())
    return Identity(arn, account, "role", arn.rsplit("/", 1)[1], "AROAEXAMPLE", **more)


def user(*statements, arn=USER, account=A, **more):
    more.setdefault("policies", (policy(*statements),) if statements else ())
    return Identity(arn, account, "user", arn.rsplit("/", 1)[1], "AIDAEXAMPLE", **more)


def secret(*statements, **more):
    return Resource(SECRET, A, "eu-west-1", policy=policy(*statements) if statements else None, **more)


def key(*statements, **more):
    return Resource(KEY, A, "eu-west-1", policy=policy(*statements), closed=True, **more)


def answer(identity, resource=None, action=READ):
    return decide(identity, action, resource or secret(), NOW).answer


ROOT = {"AWS": f"arn:aws:iam::{A}:root"}


@pytest.mark.parametrize("statement,expected", [
    (allow(), YES),
    (allow("*"), YES),
    (allow("secretsmanager:*"), YES),
    (allow("SecretsManager:getsecretvalue"), YES),
    (allow("secretsmanager:Get*"), YES),
    (allow("secretsmanager:ListSecrets"), NO),
    (allow(["s3:GetObject", READ]), YES),
    ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, YES),
    ({"Effect": "Allow", "NotAction": "secretsmanager:*", "Resource": "*"}, NO),
    (allow(resource=SECRET), YES),
    (allow(resource=f"arn:aws:secretsmanager:eu-west-1:{A}:secret:prod/*"), YES),
    (allow(resource=f"arn:aws:secretsmanager:*:{A}:secret:prod/db-??????"), YES),
    (allow(resource=f"arn:aws:secretsmanager:eu-west-1:{A}:secret:PROD/*"), NO),
    (allow(resource=f"arn:aws:secretsmanager:us-*:{A}:secret:*"), NO),
    (allow(resource="arn:aws:secretsmanager:*"), YES),
    (allow(resource=f"arn:aws:secretsmanager:eu-west-1:{A}:secret:test/*"), NO),
    ({"Effect": "Allow", "Action": READ, "NotResource": "arn:aws:secretsmanager:*:*:secret:prod/*"}, NO),
    ({"Effect": "Allow", "Action": READ, "NotResource": "arn:aws:secretsmanager:*:*:secret:test/*"}, YES),
])
def test_action_and_resource(statement, expected):
    assert answer(role(statement)) is expected


TAGGED = {"team": "a", "env": "prod"}


@pytest.mark.parametrize("condition,expected", [
    ({"StringEquals": {"aws:ResourceTag/env": "prod"}}, YES),
    ({"StringEquals": {"secretsmanager:ResourceTag/env": ["test", "prod"]}}, YES),
    ({"StringEquals": {"aws:ResourceTag/env": "test"}}, NO),
    ({"StringEquals": {"aws:ResourceTag/none": "x"}}, NO),
    ({"StringEqualsIfExists": {"aws:ResourceTag/none": "x"}}, YES),
    ({"StringNotEquals": {"aws:ResourceTag/none": "x"}}, YES),
    ({"StringNotEquals": {"aws:ResourceTag/env": ["test", "prod"]}}, NO),
    ({"StringEquals": {"aws:ResourceTag/team": "${aws:PrincipalTag/team}"}}, YES),
    ({"StringEquals": {"aws:ResourceTag/env": "${aws:PrincipalTag/team}"}}, NO),
    ({"StringEquals": {"aws:ResourceTag/team": "${aws:PrincipalTag/none, 'a'}"}}, YES),
    ({"StringEquals": {"aws:ResourceTag/team": "${aws:PrincipalTag/none}"}}, NO),
    ({"Null": {"aws:ResourceTag/env": "true"}}, NO),
    ({"Null": {"aws:ResourceTag/none": "true"}}, YES),
    ({"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/app/*"}}, YES),
    ({"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{A}:role/other"}}, NO),
    ({"ArnNotLike": {"aws:PrincipalArn": f"arn:aws:iam::{A}:role/other"}}, YES),
    ({"StringLike": {"aws:userid": "AROAEXAMPLE:*"}}, YES),
    ({"StringLike": {"aws:userid": "AROAOTHER:*"}}, NO),
    ({"StringEquals": {"aws:userid": "AROAEXAMPLE:bob"}}, MAYBE),
    ({"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}, YES),
    ({"StringEquals": {"aws:RequestedRegion": "us-east-1"}}, NO),
    ({"Bool": {"aws:SecureTransport": "false"}}, NO),
    ({"Bool": {"aws:SecureTransport": True}}, YES),
    ({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, MAYBE),
    ({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, MAYBE),
    ({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}, "StringEquals": {"aws:ResourceTag/env": "test"}}, NO),
    ({"ForAnyValue:StringEquals": {"aws:ResourceTag/env": ["prod"]}}, YES),
    ({"ForAllValues:StringEquals": {"aws:ResourceTag/none": ["prod"]}}, YES),
    ({"ForAnyValue:StringEquals": {"aws:ResourceTag/none": ["prod"]}}, NO),
    ({"DateLessThan": {"aws:CurrentTime": "2020-01-01T00:00:00Z"}}, NO),
    ({"DateLessThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"}}, MAYBE),
    ({"DateGreaterThan": {"aws:CurrentTime": "2020-01-01T00:00:00Z"}}, YES),
    ({"StringEquals": {"vendor:NewKey": "x"}}, UNKNOWN),
    ({"SomeNewOperator": {"aws:ResourceTag/env": "prod"}}, UNKNOWN),
])
def test_conditions(condition, expected):
    who = role(allow(Condition=condition), tags={"team": "a"})
    assert answer(who, secret(tags=TAGGED)) is expected


def test_unreadable_tags_are_not_absent_tags():
    who = role(allow(Condition={"StringEquals": {"aws:ResourceTag/env": "prod"}}))
    assert answer(who, secret(tags=None)) is UNKNOWN


def test_variables():
    path = f"arn:aws:secretsmanager:*:{A}:secret:${{aws:username}}/*"
    mine = Resource(SECRET.replace("prod", "jane"), A, "eu-west-1")
    assert answer(user(allow(resource=path)), mine) is YES
    assert answer(user(allow(resource=path))) is NO
    assert answer(role(allow(resource=path)), mine) is NO  # a role has no user name
    old = user(policies=(policy(allow(resource=path), version="2008-10-17"),))
    assert answer(old, mine) is NO
    # A tag value is text, not a pattern.
    tag = f"arn:aws:secretsmanager:*:{A}:secret:${{aws:PrincipalTag/p}}"
    assert answer(role(allow(resource=tag), tags={"p": "*"})) is NO


def test_session_tags_leave_missing_tags_open():
    rule = allow(Condition={"StringEquals": {"aws:PrincipalTag/team": "a"}})
    assert answer(role(rule)) is NO
    assert answer(role(rule, session_tags=True)) is MAYBE


MFA = {"Bool": {"aws:MultiFactorAuthPresent": "false"}}


def test_deny():
    assert answer(role(allow(), deny())) is NO
    assert answer(role(allow(), deny(resource="arn:aws:secretsmanager:*:*:secret:test/*"))) is YES
    # A deny that depends on the request must not hide access, nor confirm it.
    assert answer(role(allow(), deny(Condition=MFA))) is MAYBE
    assert answer(role(allow(), deny(Condition={"StringEquals": {"vendor:Key": "x"}}))) is UNKNOWN
    assert answer(role(deny(Condition=MFA))) is NO


def test_unreadable_policies():
    assert answer(role(policies=(Policy("x", "x", None),))) is UNKNOWN
    assert answer(role(policies=(Policy("x", "x", "{not json"), policy(allow())))) is UNKNOWN
    assert answer(role(policies=(policy(deny()), Policy("x", "x", None)))) is NO


def scp(*levels):
    return tuple(Guard("scp", (policy(*level),)) for level in levels)


def test_guards():
    full = allow("*")
    assert answer(role(allow(), guards=scp([full], [full]))) is YES
    assert answer(role(allow(), guards=scp([full], [allow("s3:*")]))) is NO
    assert answer(role(allow(), guards=scp([full], [full, deny()]))) is NO
    assert answer(role(guards=scp([full]))) is NO  # a limit never grants
    # Two policies at one level: either may allow.
    level = Guard("scp", (policy(allow("s3:*")), policy(allow(READ))))
    assert answer(role(allow(), guards=(level,))) is YES
    region = {"Effect": "Deny", "NotAction": "iam:*", "Resource": "*",
              "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}}
    assert answer(role(allow(), guards=scp([full, region]))) is NO
    # A resource control policy limits everybody, whatever the resource allows.
    rcp = (Guard("rcp", (policy(full, deny()),)),)
    assert answer(role(allow()), secret(principal({"AWS": ROLE}), guards=rcp)) is NO


def boundary(*statements):
    return (Guard("boundary", (policy(*statements),), limits_named_users=False),)


def test_boundary():
    assert answer(role(allow(), guards=boundary(allow("s3:*")))) is NO
    assert answer(role(allow(), guards=boundary(allow("secretsmanager:*")))) is YES
    # Naming the user in the resource policy passes the boundary; naming the role does not.
    assert answer(user(guards=boundary(allow("s3:*"))), secret(principal({"AWS": USER}))) is YES
    assert answer(role(guards=boundary(allow("s3:*"))), secret(principal({"AWS": ROLE}))) is NO
    # Unless the boundary denies it, or an organization policy does.
    assert answer(user(guards=boundary(deny())), secret(principal({"AWS": USER}))) is NO
    assert answer(user(guards=scp([allow("s3:*")])), secret(principal({"AWS": USER}))) is NO


def test_resource_policy_same_account():
    assert answer(role(), secret(principal({"AWS": ROLE}))) is YES
    assert answer(role(), secret(principal("*"))) is YES
    assert answer(role(), secret(principal(ROOT))) is NO  # leaves it to the identity's own policies
    assert answer(role(allow()), secret(principal(ROOT))) is YES
    assert answer(role(allow()), secret(principal("*", effect="Deny"))) is NO
    assert answer(role(allow()), secret(principal(ROOT, effect="Deny"))) is NO
    assert answer(role(), secret(principal({"AWS": "AROAEXAMPLE"}))) is YES
    assert answer(role(), secret(principal({"Service": "lambda.amazonaws.com"}))) is NO
    session = f"arn:aws:sts::{A}:assumed-role/reader/bob"
    assert answer(role(), secret(principal({"AWS": session}))) is MAYBE
    unreadable = Resource(SECRET, A, "eu-west-1", policy=Policy("x", "x", None))
    assert answer(role(allow()), unreadable) is UNKNOWN


def test_not_principal():
    def rule(*who):
        return {"Effect": "Deny", "NotPrincipal": {"AWS": list(who)}, "Action": READ, "Resource": "*"}
    assert answer(role(allow()), secret(rule(ROLE, ROOT["AWS"]))) is YES
    assert answer(role(allow()), secret(rule(f"arn:aws:iam::{B}:root"))) is NO
    assert answer(role(allow()), secret(rule(ROLE))) is UNKNOWN


def test_cross_account_needs_both_sides():
    other = f"arn:aws:iam::{B}:role/other"
    outside, inside = role(allow(), arn=other, account=B), role(arn=other, account=B)
    for who in ({"AWS": other}, {"AWS": f"arn:aws:iam::{B}:root"}, {"AWS": B}, "*"):
        assert answer(outside, secret(principal(who))) is YES
        assert answer(inside, secret(principal(who))) is NO
    assert answer(outside, secret()) is NO
    same_org = principal("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})
    assert answer(role(allow(), arn=other, account=B, organization_id="o-1"), secret(same_org)) is YES
    assert answer(role(allow(), arn=other, account=B, organization_id="o-2"), secret(same_org)) is NO
    assert answer(outside, secret(same_org)) is UNKNOWN  # organization not known


def test_kms_key_is_closed_unless_its_policy_opens_it():
    can = role(allow(DECRYPT))
    assert answer(can, key(principal(ROOT, "kms:*")), DECRYPT) is YES
    assert answer(role(), key(principal(ROOT, "kms:*")), DECRYPT) is NO
    assert answer(can, key(principal({"AWS": USER}, "kms:*")), DECRYPT) is NO
    assert answer(role(), key(principal({"AWS": ROLE}, "kms:*")), DECRYPT) is YES
    via = {"StringEquals": {"kms:ViaService": "secretsmanager.eu-west-1.amazonaws.com"}}
    rule = key(principal("*", "kms:*", Condition=via))
    assert answer(role(), rule, DECRYPT) is MAYBE
    rule.values = {"kms:ViaService": "secretsmanager.eu-west-1.amazonaws.com"}
    assert answer(role(), rule, DECRYPT) is YES


def test_kms_grants():
    owner = principal({"AWS": USER}, "kms:*")
    grant = Grant("g", ROLE, ("Decrypt",))
    assert answer(role(), key(owner, grants=(grant,)), DECRYPT) is YES
    assert answer(role(), key(owner, grants=(Grant("g", ROLE, ("Encrypt",)),)), DECRYPT) is NO
    assert answer(role(), key(owner, grants=(Grant("g", USER, ("Decrypt",)),)), DECRYPT) is NO
    limited = Grant("g", ROLE, ("Decrypt",), (("SecretARN", SECRET),))
    assert answer(role(), key(owner, grants=(limited,)), DECRYPT) is MAYBE
    assert answer(role(), key(owner, grants=(limited,), values={"kms:EncryptionContext:SecretARN": SECRET}), DECRYPT) is YES
    assert answer(role(), key(owner, grants=(limited,), values={"kms:EncryptionContext:SecretARN": "x"}), DECRYPT) is NO
    assert answer(role(deny(DECRYPT)), key(owner, grants=(grant,)), DECRYPT) is NO


def test_assume_role():
    def target(who, **more):
        trust = {"Effect": "Allow", "Principal": who, "Action": ASSUME, **more}
        return Resource(f"arn:aws:iam::{A}:role/admin", A, policy=policy(trust), closed=True)
    can = role(allow(ASSUME))
    assert answer(can, target(ROOT), ASSUME) is YES
    assert answer(role(), target(ROOT), ASSUME) is NO
    assert answer(role(), target({"AWS": ROLE}), ASSUME) is YES
    assert answer(can, target({"Service": "ec2.amazonaws.com"}), ASSUME) is NO
    assert answer(can, target(ROOT, Condition={"StringEquals": {"sts:ExternalId": "x"}}), ASSUME) is MAYBE


def test_needs_and_explanation():
    who = role(allow(Sid="Read", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
    read = decide(who, READ, secret(), NOW)
    both = read.requiring(decide(who, DECRYPT, key(principal(ROOT, "kms:*")), NOW))
    assert (read.result, both.result) == ("potential", "denied")
    reason = both.to_dict()["reasons"][0]
    assert (reason["layer"], reason["sid"], reason["conditions"][0]["key"]) == ("identity", "Read", "aws:SourceIp")
    assert both.to_dict()["needs"][0]["result"] == "denied"


def test_audience_agrees_with_one_by_one_answers():
    people = [
        role(allow(), arn=f"arn:aws:iam::{A}:role/all{i}") for i in range(3)
    ] + [
        role(allow("s3:*"), arn=f"arn:aws:iam::{A}:role/s3"),
        role(allow(resource="arn:aws:secretsmanager:*:*:secret:${aws:PrincipalTag/env}/*"),
             arn=f"arn:aws:iam::{A}:role/tagged", tags={"env": "prod"}),
        role(allow(resource="arn:aws:secretsmanager:*:*:secret:${aws:PrincipalTag/env}/*"),
             arn=f"arn:aws:iam::{A}:role/tagged2", tags={"env": "test"}),
        role(allow(), deny(), arn=f"arn:aws:iam::{A}:role/denied"),
        role(arn=f"arn:aws:iam::{A}:role/named"),
    ]
    https = principal("*", effect="Deny", Condition={"Bool": {"aws:SecureTransport": "false"}})
    for resource in (secret(), secret(https), secret(principal(ROOT)), secret(principal("*")),
                     secret(https, principal({"AWS": f"arn:aws:iam::{A}:role/named"}))):
        found = {i.arn: d.answer for i, d in Audience(people, READ, NOW).decide(resource)}
        one_by_one = {p.arn: a for p in people if (a := answer(p, resource)) is not NO}
        assert found == one_by_one
