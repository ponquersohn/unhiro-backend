"""What a customer has to create in AWS, generated from what Unhiro reads."""

import json
from typing import Any, Dict, List, Optional

from .policy.document import as_list
from .resources import TYPES
from .services import iam, organization

USER = "unhiro"
POLICY = "UnhiroRead"
SECURITY_AUDIT = "arn:aws:iam::aws:policy/SecurityAudit"


def permissions(types=()) -> List[str]:
    """Every permission a read uses in one account."""
    found = {"ec2:DescribeRegions", "iam:SimulatePrincipalPolicy", *(p for _, needed in iam.DATASETS.values() for p in needed)}
    found |= {p for t in TYPES.values() if not types or t.key in types for p in t.permissions}
    return sorted(found)


def contents() -> List[str]:
    return sorted({c for t in TYPES.values() for c in t.contents})


def read_policy() -> Dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "Describe", "Effect": "Allow", "Action": permissions(), "Resource": "*"},
        {"Sid": "NeverReadContents", "Effect": "Deny", "Action": contents(), "Resource": "*"},
    ]}


def home_policy(role: str) -> Dict[str, Any]:
    """For the account of the access key: list the organization, and use the role everywhere."""
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "UseReadOnlyRole", "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::*:role/{role}"},
        {"Sid": "ListOrganization", "Effect": "Allow", "Action": sorted(organization.PERMISSIONS), "Resource": "*"},
        {"Sid": "NeverReadContents", "Effect": "Deny", "Action": contents(), "Resource": "*"},
    ]}


def _compact(document) -> str:
    return json.dumps(document, separators=(",", ":"))


def _yaml(statement: Dict[str, Any], indent: int) -> str:
    pad, lines = " " * indent, []
    for i, (key, value) in enumerate(statement.items()):
        lead = pad + ("- " if i == 0 else "  ")
        if isinstance(value, list):
            lines += [f"{lead}{key}:", *(f"{pad}    - {v}" for v in as_list(value))]
        else:
            lines.append(f"{lead}{key}: {json.dumps(value) if value == '*' else value}")
    return "\n".join(lines)


def template(role: str, external_id: str) -> str:
    """CloudFormation for one account, or for a StackSet over the organization."""
    condition = """
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId""" if external_id else ""
    parameter = f"""
  ExternalId:
    Type: String
    Default: {json.dumps(external_id)}
    Description: Unhiro sends this value whenever it uses the role.""" if external_id else ""
    statements = "\n".join(_yaml(s, 14) for s in read_policy()["Statement"])
    path, name = role.rpartition("/")[::2]
    return f"""AWSTemplateFormatVersion: "2010-09-09"
Description: Read-only role for Unhiro. It can describe resources and policies, never read their contents.
Parameters:
  UnhiroPrincipal:
    Type: String
    Description: ARN of the user whose access key Unhiro has, for example arn:aws:iam::111122223333:user/{USER}{parameter}
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      RoleName: {name}
      Path: /{path + '/' if path else ''}
      ManagedPolicyArns:
        - {SECURITY_AUDIT}
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Ref UnhiroPrincipal
            Action: sts:AssumeRole{condition}
      Policies:
        - PolicyName: {POLICY}
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
{statements}
"""


def _user(policy: Dict[str, Any], audit: bool) -> str:
    return "\n".join([
        f"aws iam create-user --user-name {USER}",
        *([f"aws iam attach-user-policy --user-name {USER} --policy-arn {SECURITY_AUDIT}"] if audit else []),
        f"aws iam put-user-policy --user-name {USER} --policy-name {POLICY} --policy-document '{_compact(policy)}'",
        f"aws iam create-access-key --user-name {USER}",
    ])


def steps(accounts: str, role: str, external_id: Optional[str]) -> List[Dict[str, Any]]:
    """What to do, in order. `code` is ready to paste."""
    if accounts == "one" and not role:
        return [{
            "title": "Create a read-only user",
            "text": "Run this in the account, for example in AWS CloudShell. The last command prints the access key.",
            "code": _user(read_policy(), True), "language": "bash",
        }]
    where = ("in the management account or in a delegated administrator account for AWS Organizations"
             if accounts == "organization" else "in the account that will hold the access key")
    result = [{
        "title": "Create the user for Unhiro",
        "text": f"Run this {where}. The user can only list the organization and use the read-only role. "
                "The last command prints the access key.",
        "code": _user(home_policy(role), False), "language": "bash",
    }]
    file = "unhiro-role.yaml"
    result.append({
        "title": "Save the template of the role", "text": f"Save this as {file}.",
        "code": template(role, external_id or ""), "language": "yaml", "file": file,
    })
    principal = f'"$(aws iam get-user --user-name {USER} --query User.Arn --output text)"'
    deploy = (f"aws cloudformation deploy --stack-name unhiro-role --template-file {file} "
              f"--capabilities CAPABILITY_NAMED_IAM --parameter-overrides UnhiroPrincipal={principal}")
    if accounts == "organization":
        result.append({
            "title": "Create the role in every account",
            "text": "Run this in the management account. New accounts get the role by themselves. Replace the user's ARN if the "
                    "user is in another account.",
            "code": "\n".join([
                "ROOT=$(aws organizations list-roots --query 'Roots[0].Id' --output text)",
                f"aws cloudformation create-stack-set --stack-set-name unhiro-role --template-body file://{file} \\",
                "  --capabilities CAPABILITY_NAMED_IAM --permission-model SERVICE_MANAGED \\",
                "  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \\",
                f"  --parameters ParameterKey=UnhiroPrincipal,ParameterValue={principal}",
                "aws cloudformation create-stack-instances --stack-set-name unhiro-role \\",
                "  --deployment-targets OrganizationalUnitIds=$ROOT --regions us-east-1 \\",
                "  --operation-preferences FailureTolerancePercentage=100,MaxConcurrentPercentage=25",
            ]), "language": "bash",
        })
        result.append({
            "title": "Create the role in the management account",
            "text": "A StackSet leaves out the management account, so it needs the role separately.",
            "code": deploy, "language": "bash",
        })
    else:
        result.append({
            "title": "Create the role in each account",
            "text": "Run this in every account to read. Replace the user's ARN when the user is in another account.",
            "code": deploy, "language": "bash",
        })
    return result
