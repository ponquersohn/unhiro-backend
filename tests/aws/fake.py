"""A made-up AWS organization, answering the calls Unhiro makes.

Accounts are generated when asked for, always the same for the same number, and shaped like
a real one: about 20 users, 220 roles and 70 secrets spread over a few regions. Nothing is
kept, so an organization of hundreds of accounts costs no memory here.
"""

import json
import random
import threading
from collections import Counter
from datetime import datetime, timezone

from botocore.exceptions import ClientError

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
REGIONS = ["eu-central-1", "eu-west-1", "us-east-1", "us-west-2"]
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ORG, MANAGEMENT = "o-unhirotest", "100000000000"
PAGE = 100


def error(code, operation="Call"):
    return ClientError({"Error": {"Code": code, "Message": "secret text that must not be logged"}}, operation)


def document(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def trust(principal, **more):
    return document({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **more})


def arn(service, account, rest, region=""):
    return f"arn:aws:{service}:{region}:{account}:{rest}"


class FakeAccount:
    """The contents of one account. Tests change single accounts through `World.edits`."""

    def __init__(self, world, account_id):
        self.id, self.world = account_id, world
        rnd = random.Random(int(account_id))
        roles, users = world.roles, world.users
        self.policies = [{
            "Arn": arn("iam", account_id, f"policy/app-{i}"), "PolicyName": f"app-{i}", "CreateDate": NOW, "UpdateDate": NOW,
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": document(
                allow(["secretsmanager:GetSecretValue", "kms:Decrypt"], [
                    arn("secretsmanager", account_id, f"secret:app-{i}/*", "*"), arn("kms", account_id, "key/*", "*")]),
                allow(["s3:GetObject", "logs:*"], f"arn:aws:s3:::app-{i}-{account_id}/*"))}],
        } for i in range(world.policies)]
        self.policies.append({"Arn": ADMIN, "PolicyName": "AdministratorAccess", "CreateDate": NOW, "UpdateDate": NOW,
                              "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": document(allow("*"))}]})

        def attached(i):
            if i % 40 == 0:
                return [{"PolicyArn": ADMIN, "PolicyName": "AdministratorAccess"}]
            if not world.policies:
                return []
            policy = self.policies[rnd.randrange(world.policies)]
            return [{"PolicyArn": policy["Arn"], "PolicyName": policy["PolicyName"]}]

        self.groups = [{"GroupName": "readers", "GroupId": f"AGPA{account_id}", "Path": "/", "CreateDate": NOW,
                        "Arn": arn("iam", account_id, "group/readers"), "AttachedManagedPolicies": [],
                        "GroupPolicyList": [{"PolicyName": "read-app-0", "PolicyDocument": document(
                            allow("secretsmanager:GetSecretValue", arn("secretsmanager", account_id, "secret:app-0/*", "*")),
                            allow("kms:Decrypt"))}]}]
        self.users = [{"UserName": f"user{i}", "UserId": f"AIDA{account_id}{i}", "Path": "/", "CreateDate": NOW, "Tags": [],
                       "Arn": arn("iam", account_id, f"user/user{i}"), "GroupList": ["readers"] if i % 4 == 0 else [],
                       "UserPolicyList": [], "AttachedManagedPolicies": attached(i + 1)} for i in range(users)]
        principals = [{"Service": "lambda.amazonaws.com"}, {"Service": "ec2.amazonaws.com"},
                      {"AWS": arn("iam", account_id, "root")}, {"AWS": arn("iam", MANAGEMENT, "role/role1")}]
        self.roles = [{"RoleName": f"role{i}", "RoleId": f"AROA{account_id}{i}", "Path": "/", "CreateDate": NOW,
                       "Tags": [{"Key": "team", "Value": f"t{i % 5}"}], "Arn": arn("iam", account_id, f"role/role{i}"),
                       "AssumeRolePolicyDocument": trust(principals[i % 4]), "AttachedManagedPolicies": attached(i),
                       "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": document(
                           allow("dynamodb:*", arn("dynamodb", account_id, f"table/t{i}", "*")))}] if i % 2 else [],
                       "InstanceProfileList": []} for i in range(roles)]
        self.keys = {r: [{"KeyId": f"{r}-key", "KeyArn": arn("kms", account_id, f"key/{r}-key", r)}] for r in REGIONS}
        self.key_policy = document({"Effect": "Allow", "Principal": {"AWS": arn("iam", account_id, "root")},
                                    "Action": "kms:*", "Resource": "*"})
        self.secrets = {r: [{
            "ARN": arn("secretsmanager", account_id, f"secret:app-{i}/db-AbCdEf", r), "Name": f"app-{i}/db", "CreatedDate": NOW,
            "KmsKeyId": self.keys[r][0]["KeyArn"], "Tags": [{"Key": "app", "Value": str(i)}],
        } for i in range(world.secrets) if i % len(REGIONS) == n] for n, r in enumerate(REGIONS)}
        self.secret_policies = {}
        for edit in world.edits.get(account_id, ()):
            edit(self)


class World:
    def __init__(self, accounts=1, roles=220, users=20, policies=60, secrets=70):
        self.roles, self.users, self.policies, self.secrets = roles, users, policies, secrets
        self.accounts = [str(int(MANAGEMENT) + i) for i in range(accounts)]
        self.edits, self.fail, self.calls = {}, {}, Counter()
        self.home = MANAGEMENT
        self.refused = set()  # actions the simulator denies
        self.scps = {}  # target id → documents
        self._lock, self._kept = threading.Lock(), {}

    def edit(self, account_id):
        return lambda change: self.edits.setdefault(account_id, []).append(change)

    def ou(self, account_id):
        return f"ou-test-{int(account_id) % 7:08d}"

    def call(self, account, region, service, operation):
        with self._lock:
            self.calls[f"{service}:{operation}"] += 1
        for key in ((account, region, operation), (account, None, operation), (None, region, operation), (None, None, operation)):
            if key in self.fail:
                raise error(self.fail[key], operation)


class Pages:
    def __init__(self, client, operation):
        self.client, self.operation = client, operation

    def paginate(self, **params):
        params.pop("PaginationConfig", None)
        for page in getattr(self.client, "pages_" + self.operation)(**params):
            self.client.call(self.operation)
            yield page


def paged(key, rows):
    for at in range(0, max(len(rows), 1), PAGE):
        yield {key: rows[at:at + PAGE]}


class Client:
    def __init__(self, world, account, service, region):
        self.world, self.account, self.service, self.region = world, account, service, region

    def call(self, operation):
        self.world.call(self.account.id, self.region, self.service, "".join(p.title() for p in operation.split("_")))

    def get_paginator(self, operation):
        return Pages(self, operation)

    def close(self):
        pass

    # sts, ec2
    def get_caller_identity(self):
        self.call("get_caller_identity")
        return {"Account": self.account.id, "Arn": arn("iam", self.account.id, "user/collector")}

    def describe_regions(self):
        self.call("describe_regions")
        return {"Regions": [{"RegionName": r} for r in REGIONS]}

    # iam
    def pages_get_account_authorization_details(self, Filter):
        a = self.account
        for name, rows in (("UserDetailList", a.users), ("GroupDetailList", a.groups), ("RoleDetailList", a.roles), ("Policies", [p for p in a.policies if p["Arn"] != ADMIN])):
            yield from paged(name, rows)

    def get_policy(self, PolicyArn):
        self.call("get_policy")
        return {"Policy": {"DefaultVersionId": "v1", "CreateDate": NOW, "UpdateDate": NOW}}

    def get_policy_version(self, PolicyArn, VersionId):
        self.call("get_policy_version")
        return {"PolicyVersion": {"Document": document(allow("*"))}}

    def generate_credential_report(self):
        self.call("generate_credential_report")
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        self.call("get_credential_report")
        head = ("user,arn,password_enabled,password_last_used,password_last_changed,mfa_active,access_key_1_active,"
                "access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated")
        lines = [head, f"<root_account>,{arn('iam', self.account.id, 'root')},not_supported,N/A,N/A,true,false,N/A,false,N/A"]
        lines += [f"{u['UserName']},{u['Arn']},{'true' if i % 2 else 'false'},no_information,N/A,false,true,2026-01-01T00:00:00+00:00,false,N/A"
                  for i, u in enumerate(self.account.users)]
        return {"Content": "\n".join(lines).encode()}

    def pages_list_access_keys(self, UserName):
        yield {"AccessKeyMetadata": [{"UserName": UserName, "AccessKeyId": f"AKIA{self.account.id}{UserName}".upper(),
                                      "Status": "Active", "CreateDate": NOW}]}

    def get_access_key_last_used(self, AccessKeyId):
        self.call("get_access_key_last_used")
        return {"AccessKeyLastUsed": {"ServiceName": "s3", "Region": "eu-west-1", "LastUsedDate": NOW}}

    def simulate_principal_policy(self, PolicySourceArn, ActionNames, MaxItems):
        self.call("simulate_principal_policy")
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": "implicitDeny" if a in self.world.refused else "allowed"}
                                      for a in ActionNames]}

    def list_saml_providers(self):
        self.call("list_saml_providers")
        return {"SAMLProviderList": [{"Arn": arn("iam", self.account.id, "saml-provider/corp"), "CreateDate": NOW}]}

    def list_open_id_connect_providers(self):
        self.call("list_open_id_connect_providers")
        return {"OpenIDConnectProviderList": []}

    # secretsmanager
    def pages_list_secrets(self):
        yield from paged("SecretList", self.account.secrets.get(self.region, []))

    def get_resource_policy(self, SecretId):
        self.call("get_resource_policy")
        policy = self.account.secret_policies.get(SecretId)
        return {"ResourcePolicy": json.dumps(policy)} if policy else {}

    # kms
    def pages_list_aliases(self):
        yield {"Aliases": [{"AliasName": "alias/main", "TargetKeyId": k["KeyId"]} for k in self.account.keys.get(self.region, [])]}

    def pages_list_keys(self):
        yield from paged("Keys", self.account.keys.get(self.region, []))

    def describe_key(self, KeyId):
        self.call("describe_key")
        for key in self.account.keys.get(self.region, []):
            if KeyId in (key["KeyId"], key["KeyArn"], "alias/main"):
                return {"KeyMetadata": {"Arn": key["KeyArn"], "KeyManager": "CUSTOMER", "KeyState": "Enabled", "CreationDate": NOW}}
        raise error("NotFoundException", "DescribeKey")

    def get_key_policy(self, KeyId, PolicyName):
        self.call("get_key_policy")
        return {"Policy": json.dumps(self.account.key_policy)}

    def pages_list_resource_tags(self, KeyId):
        yield {"Tags": []}

    def pages_list_grants(self, KeyId):
        yield {"Grants": []}

    # organizations
    def describe_organization(self):
        self.call("describe_organization")
        return {"Organization": {"Id": ORG, "MasterAccountId": MANAGEMENT, "Arn": arn("organizations", MANAGEMENT, f"organization/{ORG}")}}

    def pages_list_roots(self):
        yield {"Roots": [{"Id": "r-test", "Name": "Root", "Arn": arn("organizations", MANAGEMENT, f"root/{ORG}/r-test")}]}

    def pages_list_organizational_units_for_parent(self, ParentId):
        ous = sorted({self.world.ou(a) for a in self.world.accounts}) if ParentId == "r-test" else []
        yield {"OrganizationalUnits": [{"Id": o, "Name": o, "Arn": arn("organizations", MANAGEMENT, f"ou/{ORG}/{o}")} for o in ous]}

    def pages_list_accounts_for_parent(self, ParentId):
        yield from paged("Accounts", [{"Id": a, "Name": f"account-{a[-3:]}", "Status": "ACTIVE"}
                                      for a in self.world.accounts if self.world.ou(a) == ParentId])

    def pages_list_policies(self, Filter):
        if Filter != "SERVICE_CONTROL_POLICY":
            raise error("PolicyTypeNotEnabledException", "ListPolicies")
        yield {"Policies": [{"Id": "p-full", "Name": "FullAWSAccess", "AwsManaged": True, "Arn": "arn:aws:organizations::aws:policy/p-full"}]
               + [{"Id": f"p-{t}", "Name": f"limit {t}", "AwsManaged": False, "Arn": arn("organizations", MANAGEMENT, f"policy/p-{t}")}
                  for t in self.world.scps]}

    def describe_policy(self, PolicyId):
        self.call("describe_policy")
        body = document(allow("*")) if PolicyId == "p-full" else self.world.scps[PolicyId[2:]]
        return {"Policy": {"Content": json.dumps(body)}}

    def pages_list_targets_for_policy(self, PolicyId):
        if PolicyId == "p-full":
            targets = ["r-test", *sorted({self.world.ou(a) for a in self.world.accounts}), *self.world.accounts]
        else:
            targets = [PolicyId[2:]]
        yield {"Targets": [{"TargetId": t, "Type": "ACCOUNT" if t.isdigit() else "ORGANIZATIONAL_UNIT"} for t in targets]}


class Session:
    """Stands in for `services.client.Account`."""

    def __init__(self, world, account_id):
        self.world, self.account = world, FakeAccount(world, account_id)

    def client(self, service, region=None):
        return Client(self.world, self.account, service, region)

    def map(self, function, items):
        return [function(i) for i in items]

    def close(self):
        pass


class FakeConnection:
    def __init__(self, world):
        self.world, self.base = world, Session(world, world.home)

    def identity(self):
        return {"account_id": self.world.home, "arn": "arn:aws:iam::0:user/x", "partition": "aws"}

    def assume(self, role_arn, external_id):
        account_id = role_arn.split(":")[4]
        self.world.call(account_id, None, "sts", "AssumeRole")
        return Session(self.world, account_id)

    def close(self):
        pass
