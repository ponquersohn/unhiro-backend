# Required permissions

Unhiro only reads. No collector needs a write permission or a write role. If the app
registration or managed identity you use has `*.ReadWrite.*` permissions or a
contributor role, remove them: Unhiro never uses them.

Permissions below are Microsoft Graph **application** permissions (app roles). They
need admin consent; with a managed identity or workload identity there is no consent
screen, so an administrator assigns each app role to the identity directly.

## Microsoft Entra ID poll

| Permission | Required | Used for |
|---|---|---|
| `Directory.Read.All` | Yes | Users, groups and group members, applications and their owners, service principals, their group memberships and app role assignments, delegated consent grants (`oauth2PermissionGrants`), directory roles and role assignments, the organization, objects created during a poll (`directoryObjects/getByIds`), and directory extension properties. |
| `AuditLog.Read.All` | No | Users' `signInActivity` (last sign-in). Also needs an Entra ID P1 or P2 licence. |
| `User-LifeCycleInfo.Read.All` | No | Users' `employeeLeaveDateTime`. |
| `CustomSecAttributeAssignment.Read.All` | No | Custom security attributes of users and service principals. |

Why `Directory.Read.All` and not narrower permissions: Graph accepts no narrower
application permission for `oauth2PermissionGrants` or `directoryObjects/getByIds`,
and `Directory.Read.All` then covers every other call too. Granting `User.Read.All`,
`Group.Read.All`, `Application.Read.All` or `RoleManagement.Read.Directory` in
addition adds nothing.

The three optional permissions matter only with **Collect additional attributes**
(`collect_attributes`) on. Each optional field is tried once at the start of the
poll; a field the permission or licence does not allow is skipped and reported in
the poll's result, and the rest of the poll continues.

Guest home accounts (`inviteTicket`, Graph beta, undocumented) are read with the same
permission. If Graph refuses them, guests are matched to people by email and UPN only.

Group memberships are read only with **Sync users and groups** and **Sync group
memberships** on. They need no permission beyond `Directory.Read.All`.

## Microsoft Azure poll

| Role | Scope | Used for |
|---|---|---|
| `Reader` | Tenant root management group (or each subscription to collect) | Management groups, subscriptions, resource groups and resources (Azure Resource Graph), role definitions, role assignments, role eligibility (PIM), deny assignments, and Key Vaults with their access policies. |

Assigned at the root management group, `Reader` covers every subscription, including
ones created later. Assigned per subscription, only those subscriptions are collected,
and the management group hierarchy shows as unavailable unless the identity can also
read the management groups.

Role eligibility needs Microsoft Entra ID P2 (or Entra ID Governance) in the tenant.
Without it, that dataset shows as unavailable and only potential (eligible) access is
unknown; everything else is collected.

The Azure poll reads group memberships from its linked Entra ID platform, so Azure
access through groups is complete only when that platform syncs group memberships.

## Sign-in with Entra ID

Signing in to Unhiro with Entra ID requests the delegated `User.Read` permission
only, and can use a different app registration from the polls.

## Amazon Web Services poll

The platform dialog shows ready commands and a CloudFormation template under **Connect**. They are generated from what
the collector calls (`app/integrations/aws/setup.py`), so they are always complete. In each account they give
Unhiro:

| Policy | Used for |
|---|---|
| `SecurityAudit` (by AWS) | Describe and list calls, including those of types added later |
| Allow: the exact calls Unhiro makes | IAM, credential report, secrets (description only), KMS keys, regions, policy simulator |
| Deny: `secretsmanager:GetSecretValue`, `secretsmanager:BatchGetSecretValue`, `kms:Decrypt`, … | Contents can't be read, even if another policy allows it |

`iam:GenerateCredentialReport` is the only call that is not a pure read: AWS prepares a report of passwords and keys.

For an organization, the key belongs to the management account or a delegated administrator account and also needs the
`organizations:` list and describe calls. Without them Unhiro can read single accounts, but not say what
organization policies take away.
