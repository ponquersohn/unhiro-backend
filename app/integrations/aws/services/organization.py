"""The organization: accounts, OUs and the policies that limit them."""

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .client import DENIED, Account, ClientError, code_of
from .iam import Batch, account_arn, text

POLICY_TYPES = {"SERVICE_CONTROL_POLICY": "scp", "RESOURCE_CONTROL_POLICY": "rcp"}
PERMISSIONS = (
    "organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListOrganizationalUnitsForParent",
    "organizations:ListAccountsForParent", "organizations:ListPolicies", "organizations:DescribePolicy",
    "organizations:ListTargetsForPolicy",
)


@dataclass
class Organization:
    id: Optional[str] = None
    management_account: Optional[str] = None
    accounts: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    batch: Batch = field(default_factory=Batch)
    complete: bool = False  # accounts and OUs were readable
    policies_readable: bool = False
    missing: Optional[str] = None  # the permission that was refused


def _pages(client, operation, key, **params):
    for page in client.get_paginator(operation).paginate(**params):
        yield from page.get(key) or ()


def read_organization(base: Account, partition: str) -> Organization:
    """Whatever the credential may see. A member account sees only that there is one."""
    found, client = Organization(), base.client("organizations")
    try:
        about = client.describe_organization()["Organization"]
    except ClientError as error:
        code = code_of(error)
        if code in DENIED:
            found.missing = "organizations:DescribeOrganization"
        elif code != "AWSOrganizationsNotInUseException":
            raise
        return found
    found.id, found.management_account = about["Id"], about["MasterAccountId"]
    batch = found.batch
    batch.node("organization", about["Arn"], about["Id"], organization_id=found.id, management_account=found.management_account)
    try:
        _tree(client, about["Arn"], partition, found)
        found.complete = True
    except ClientError as error:
        if code_of(error) not in DENIED:
            raise
        found.missing = f"organizations:{error.operation_name}"
        found.accounts.clear()
        return found
    try:
        _policies(client, base, partition, found)
        found.policies_readable = True
    except ClientError as error:
        if code_of(error) not in DENIED:
            raise
        found.missing = f"organizations:{error.operation_name}"
    return found


def _tree(client, organization_arn: str, partition: str, found: Organization) -> None:
    queue = deque()
    for root in _pages(client, "list_roots", "Roots"):
        found.batch.node("ou", root["Arn"], root["Name"], ou_id=root["Id"], path=f"{found.id}/{root['Id']}/", is_root=True)
        found.batch.edge("CONTAINS", organization_arn, root["Arn"])
        queue.append((root["Id"], root["Arn"], f"{found.id}/{root['Id']}/", [root["Id"]]))
    while queue:
        parent, parent_arn, path, chain = queue.popleft()
        for account in _pages(client, "list_accounts_for_parent", "Accounts", ParentId=parent):
            arn = account_arn(partition, account["Id"])
            found.accounts[account["Id"]] = {
                "id": account["Id"], "name": account["Name"], "status": account.get("State") or account.get("Status"),
                "path": path, "ous": chain,
            }
            found.batch.edge("CONTAINS", parent_arn, arn)
        for ou in _pages(client, "list_organizational_units_for_parent", "OrganizationalUnits", ParentId=parent):
            below = f"{path}{ou['Id']}/"
            found.batch.node("ou", ou["Arn"], ou["Name"], ou_id=ou["Id"], path=below, is_root=False)
            found.batch.edge("CONTAINS", parent_arn, ou["Arn"])
            queue.append((ou["Id"], ou["Arn"], below, [*chain, ou["Id"]]))


def _policies(client, base: Account, partition: str, found: Organization) -> None:
    ous = {row["ou_id"]: row["arn"] for row in found.batch.nodes.get("ou", ())}
    for kind, short in POLICY_TYPES.items():
        try:
            listed = list(_pages(client, "list_policies", "Policies", Filter=kind))
        except ClientError as error:
            if code_of(error) in ("PolicyTypeNotEnabledException", "InvalidInputException"):
                continue
            raise

        def details(policy):
            content = client.describe_policy(PolicyId=policy["Id"])["Policy"]["Content"]
            return policy, content, list(_pages(client, "list_targets_for_policy", "Targets", PolicyId=policy["Id"]))

        for policy, content, targets in base.map(details, listed):
            found.batch.node("policy", policy["Arn"], policy["Name"], policy_type=short, document=text(content),
                             aws_managed=bool(policy.get("AwsManaged")), description=policy.get("Description"))
            for target in targets:
                end = account_arn(partition, target["TargetId"]) if target["Type"] == "ACCOUNT" else ous.get(target["TargetId"])
                if end:
                    found.batch.edge("HAS_POLICY", end, policy["Arn"], policy_type=short)


def choose(found: Organization, include: List[str], exclude: List[str]) -> Dict[str, Dict[str, Any]]:
    """Active accounts, within the chosen OUs. A chosen OU covers everything below it."""
    def wanted(account):
        above = {*account["ous"], account["id"]}
        return account["status"] == "ACTIVE" and (not include or above & set(include)) and not above & set(exclude)
    return {k: a for k, a in found.accounts.items() if wanted(a)}
