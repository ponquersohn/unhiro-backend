"""Microsoft Graph permission classification sets (Unhiro default policy data).

These sets are not evaluated directly any more: `app/db/seed_permission_statements.py`
turns them into built-in permission risk statements, which the resolver
(`permission_statement_resolver.py`) evaluates per grant edge. Edit a set here to
change the built-in defaults; users customise via statements in the UI.

These severities are Unhiro policy, not Microsoft-assigned risk ratings. Only
catalogued permission IDs for Microsoft Graph are classified. Unreviewed and
custom API permissions stay unknown rather than silently becoming low risk.
Reference: https://learn.microsoft.com/en-us/graph/permissions-reference
"""


GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
POLICY_VERSION = "graph-privilege-v2"

# Keep this explicit: a suffix such as .All alone says nothing about the ability
# to change directory roles, credentials, grants, or read sensitive tenant data.
CRITICAL = {
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "DelegatedPermissionGrant.ReadWrite.All",
}
HIGH = {
    "Directory.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "GroupMember.ReadWrite.All",
    "UserAuthenticationMethod.ReadWrite.All",
    "Policy.ReadWrite.ConditionalAccess",
    "Policy.ReadWrite.AuthenticationMethod",
    "RoleManagementPolicy.ReadWrite.Directory",
    "PrivilegedAccess.ReadWrite.AzureAD",
    "PrivilegedAccess.ReadWrite.AzureADGroup",
    "Domain.ReadWrite.All",
    "DeviceManagementConfiguration.ReadWrite.All",
    "DeviceManagementManagedDevices.PrivilegedOperations.All",
    "Sites.FullControl.All",
    "Sites.ReadWrite.All",
    "Sites.Manage.All",
}
# Application grants operate without a signed-in user. Delegated grants depend
# on the user and are classified separately, never inferred from admin consent.
APPLICATION_HIGH = {
    "Mail.Read",
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.Read.All",
    "Files.ReadWrite.All",
    "Sites.Read.All",
    "Chat.Read.All",
    "Chat.ReadWrite.All",
    "ChannelMessage.Read.All",
    "Application.ReadWrite.OwnedBy",
    "Exchange.ManageAsApp",
}
# Basic directory inventory reads are Low under the configured policy, for
# both application and delegated grants. Content and audit reads stay separate.
BASIC_DIRECTORY_READ = {
    "Directory.Read.All",
    "User.Read.All",
    "Group.Read.All",
    "GroupMember.Read.All",
    "Application.Read.All",
    "Organization.Read.All",
    "Domain.Read.All",
    "Device.Read.All",
    "AdministrativeUnit.Read.All",
    "RoleManagement.Read.Directory",
}
MEDIUM = {"AuditLog.Read.All", "Reports.Read.All"}
DELEGATED_MEDIUM = {
    "Mail.Read",
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.Read.All",
    "Files.ReadWrite.All",
    "Sites.Read.All",
    "Chat.Read",
    "Chat.ReadWrite",
    "ChannelMessage.Read.All",
}
LOW = {"User.Read", "User.ReadBasic.All", "openid", "profile", "email", "offline_access"}
