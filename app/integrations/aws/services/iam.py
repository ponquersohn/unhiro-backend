"""IAM of one account, as graph rows. No AWS calls beyond the `Reader`'s, no database."""

import csv
import io
import json
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..policy.document import as_list
from ..resources.base import Reader

Row = Dict[str, Any]


class Batch:
    """Nodes by kind and edges by relation, ready to write."""

    def __init__(self):
        self.nodes: Dict[str, List[Row]] = {}
        self.edges: Dict[str, List[Row]] = {}

    def node(self, kind: str, arn: str, name: str, **fields) -> None:
        self.nodes.setdefault(kind, []).append({"arn": arn, "name": name, "display_name": name, **fields})

    def edge(self, relation: str, start: str, end: str, **props) -> None:
        self.edges.setdefault(relation, []).append({"start": start, "end": end, "props": props})

    @property
    def count(self) -> int:
        return sum(map(len, self.nodes.values()))


def text(document) -> Optional[str]:
    """botocore decodes IAM documents; the graph and the engine want canonical text."""
    if document is None:
        return None
    return document if isinstance(document, str) else json.dumps(document, sort_keys=True, separators=(",", ":"))


def tags_of(item) -> Dict[str, str]:
    return {t["Key"]: t["Value"] for t in item.get("Tags") or ()}


def principals(document: Optional[str]) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
    """(kind, principal, statement) for everything a policy lets in."""
    try:
        statements = as_list(json.loads(document or "{}").get("Statement", []))
    except (ValueError, AttributeError):
        return
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        who = statement.get("Principal")
        for kind, values in (who.items() if isinstance(who, dict) else [("AWS", who)] if who else ()):
            for value in as_list(values):
                yield kind, str(value), statement


def principal_arn(kind: str, value: str, partition: str) -> str:
    """An account may be written as its number; one node stands for both spellings."""
    if kind == "AWS" and value.isdigit() and len(value) == 12:
        return account_arn(partition, value)
    if kind == "AWS" and value.endswith(":root"):
        return account_arn(partition, value.split(":")[4])
    return value


def account_arn(partition: str, account_id: str) -> str:
    return f"arn:{partition}:iam::{account_id}:root"


def _condition_keys(statement) -> List[str]:
    return sorted({k for block in (statement.get("Condition") or {}).values() for k in block})


def trust_edges(batch: Batch, arn: str, trust: Optional[str], partition: str) -> None:
    found: Dict[str, Row] = {}
    for kind, value, statement in principals(trust):
        end = principal_arn(kind, value, partition)
        keys = _condition_keys(statement)
        props = found.setdefault(end, {"via": kind.lower(), "condition_keys": set(keys), "unconditional": False})
        props["condition_keys"] |= set(keys)
        props["unconditional"] |= not keys
    for end, props in found.items():
        batch.edge("TRUSTS_PRINCIPAL", arn, end, **{**props, "condition_keys": sorted(props["condition_keys"])})


def role_kind(role: Row) -> str:
    if role["Path"].startswith("/aws-service-role/"):
        return "service_linked"
    return "sso" if role["RoleName"].startswith("AWSReservedSSO_") else "role"


def read_iam(reader: Reader) -> Batch:
    batch = Batch()
    partition = reader.partition
    sections: Dict[str, List[Row]] = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in reader.client("iam").get_paginator("get_account_authorization_details").paginate(
        # Not AWS's own policies: AWS is slow to list them, and they are the same everywhere.
        Filter=["User", "Group", "Role", "LocalManagedPolicy"], PaginationConfig={"PageSize": 1000}
    ):
        for name, rows in sections.items():
            rows.extend(page.get(name) or ())

    def policies(owner: str, item: Row, inline: str) -> None:
        for policy in item.get(inline) or ():
            arn = f"{owner}#{policy['PolicyName']}"
            batch.node("policy", arn, policy["PolicyName"], policy_type="inline", aws_managed=False,
                       document=text(policy.get("PolicyDocument")))
            batch.edge("HAS_POLICY", owner, arn)
        for policy in item.get("AttachedManagedPolicies") or ():
            batch.edge("HAS_POLICY", owner, policy["PolicyArn"])
        boundary = (item.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        if boundary:
            batch.edge("HAS_PERMISSIONS_BOUNDARY", owner, boundary)

    for policy in sections["Policies"]:
        version = next((v for v in policy.get("PolicyVersionList") or () if v.get("IsDefaultVersion")), {})
        batch.node("policy", policy["Arn"], policy["PolicyName"], policy_type="managed", aws_managed=False,
                   document=text(version.get("Document")), version=version.get("VersionId"),
                   updated_in_aws=policy.get("UpdateDate"), created_at=policy.get("CreateDate"))
    groups = {}
    for group in sections["GroupDetailList"]:
        groups[group["GroupName"]] = group["Arn"]
        batch.node("group", group["Arn"], group["GroupName"], unique_id=group["GroupId"], path=group["Path"],
                   created_at=group.get("CreateDate"))
        policies(group["Arn"], group, "GroupPolicyList")
    for user in sections["UserDetailList"]:
        arn = user["Arn"]
        batch.node("user", arn, user["UserName"], unique_id=user["UserId"], path=user["Path"],
                   created_at=user.get("CreateDate"), tags=json.dumps(tags_of(user)), email=_address(user))
        policies(arn, user, "UserPolicyList")
        for name in user.get("GroupList") or ():
            if name in groups:
                batch.edge("MEMBER_OF", arn, groups[name])
    for role in sections["RoleDetailList"]:
        arn, trust = role["Arn"], text(role.get("AssumeRolePolicyDocument"))
        used = role.get("RoleLastUsed") or {}
        batch.node("role", arn, role["RoleName"], unique_id=role["RoleId"], path=role["Path"], role_kind=role_kind(role),
                   created_at=role.get("CreateDate"), last_used=used.get("LastUsedDate"), last_used_region=used.get("Region"),
                   tags=json.dumps(tags_of(role)), resource_policy=trust, session_tags="sts:TagSession" in (trust or ""),
                   instance_profile=bool(role.get("InstanceProfileList")))
        policies(arn, role, "RolePolicyList")
        trust_edges(batch, arn, trust, partition)
    used = {e["end"] for r in ("HAS_POLICY", "HAS_PERMISSIONS_BOUNDARY") for e in batch.edges.get(r, ())}
    for name, fields in reader.map(lambda a: _aws_policy(reader, a), sorted(a for a in used if a.split(":")[4] == "aws")):
        batch.node("aws_policy", fields["arn"], name, **{k: v for k, v in fields.items() if k != "arn"})
    return batch


def _aws_policy(reader: Reader, arn: str) -> Tuple[str, Row]:
    """A policy AWS maintains, read once per run."""
    if arn not in reader.shared:
        iam = reader.client("iam")
        about, _ = reader.optional("iam:GetPolicy", lambda: iam.get_policy(PolicyArn=arn)["Policy"], ("NoSuchEntity",))
        version = about and reader.optional("iam:GetPolicyVersion", lambda: iam.get_policy_version(
            PolicyArn=arn, VersionId=about["DefaultVersionId"])["PolicyVersion"], ("NoSuchEntity",))[0]
        found = arn.rsplit("/", 1)[-1], {
            "arn": arn, "policy_type": "managed", "aws_managed": True, "document": text((version or {}).get("Document")),
            "version": (about or {}).get("DefaultVersionId"), "updated_in_aws": (about or {}).get("UpdateDate"),
            "created_at": (about or {}).get("CreateDate"),
        }
        if not version:
            return found  # another account may be allowed to read it
        reader.shared[arn] = found
    return reader.shared[arn]


def _address(user) -> Optional[str]:
    """The user's own mail address, when AWS states one."""
    tags = {k.lower(): v for k, v in tags_of(user).items()}
    for value in (user["UserName"], tags.get("email"), tags.get("mail")):
        if value and value.count("@") == 1 and "." in value.split("@")[1]:
            return value.strip().lower()
    return None


def _date(value: Optional[str]) -> Optional[str]:
    return None if value in (None, "", "N/A", "no_information", "not_supported") else value


def read_credentials(reader: Reader) -> Batch:
    """Passwords, MFA and access keys, from the credential report AWS prepares."""
    batch, iam = Batch(), reader.client("iam")
    for _ in range(30):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(1)
    rows = list(csv.DictReader(io.StringIO(iam.get_credential_report()["Content"].decode())))
    with_keys = []
    for row in rows:
        root = row["user"] == "<root_account>"
        keys = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"
                or _date(row.get(f"access_key_{n}_last_rotated"))]
        facts = {
            "password_enabled": row.get("password_enabled") == "true", "mfa_enabled": row.get("mfa_active") == "true",
            "password_last_used": _date(row.get("password_last_used")), "password_changed": _date(row.get("password_last_changed")),
        }
        if root:
            batch.nodes.setdefault("account_facts", []).append({
                "arn": account_arn(reader.partition, reader.account_id), "root_mfa_enabled": facts["mfa_enabled"],
                "root_active_keys": sum(row.get(f"access_key_{n}_active") == "true" for n in ("1", "2")),
                "root_last_used": facts["password_last_used"],
            })
        else:
            batch.nodes.setdefault("user_facts", []).append({"arn": row["arn"], **facts})
            if keys:
                with_keys.append((row["user"], row["arn"]))

    def keys_of(user):
        name, arn = user
        found = []
        for key in reader.pages("iam", "list_access_keys", "AccessKeyMetadata", UserName=name):
            used, _ = reader.optional("iam:GetAccessKeyLastUsed",
                                      lambda key=key: iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]))
            found.append((arn, name, key, (used or {}).get("AccessKeyLastUsed", {})))
        return found

    for found in reader.map(keys_of, with_keys):
        for arn, name, key, used in found:
            key_arn = f"{arn}#{key['AccessKeyId']}"
            batch.node("access_key", key_arn, key["AccessKeyId"], user_name=name, active=key["Status"] == "Active",
                       created_at=key.get("CreateDate"), last_used=used.get("LastUsedDate"),
                       last_used_service=used.get("ServiceName"), last_used_region=used.get("Region"))
            batch.edge("HAS_CREDENTIAL", arn, key_arn)
    return batch


def read_providers(reader: Reader) -> Batch:
    batch, iam = Batch(), reader.client("iam")
    for provider in iam.list_saml_providers().get("SAMLProviderList") or ():
        batch.node("identity_provider", provider["Arn"], provider["Arn"].split("/", 1)[1], protocol="SAML",
                   created_at=provider.get("CreateDate"), valid_until=provider.get("ValidUntil"))
    for provider in iam.list_open_id_connect_providers().get("OpenIDConnectProviderList") or ():
        arn = provider["Arn"]
        about, _ = reader.optional("iam:GetOpenIDConnectProvider",
                                   lambda arn=arn: iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn))
        batch.node("identity_provider", arn, arn.split("/", 1)[1], protocol="OIDC",
                   audiences=(about or {}).get("ClientIDList"), created_at=(about or {}).get("CreateDate"))
    return batch


# dataset → (reader, permissions it needs)
DATASETS = {
    "iam": (read_iam, ("iam:GetAccountAuthorizationDetails", "iam:GetPolicy", "iam:GetPolicyVersion")),
    "credentials": (read_credentials, ("iam:GenerateCredentialReport", "iam:GetCredentialReport", "iam:ListAccessKeys",
                                       "iam:GetAccessKeyLastUsed")),
    "providers": (read_providers, ("iam:ListSAMLProviders", "iam:ListOpenIDConnectProviders",
                                   "iam:GetOpenIDConnectProvider")),
}
