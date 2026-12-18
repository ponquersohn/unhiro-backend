"""EntraID fact catalog for permission risk statements.

Facts are emitted per grant edge by `permission_statement_resolver`:
  requested   AppRegistration -[REQUESTS_PERMISSION]-> permission
  application ServicePrincipal -[GRANTED_APP_ROLE]-> AppRole
  delegated   DelegatedGrant -[GRANTS_SCOPE]-> OAuthScope (one per consent, with user context)
"""

from app.services.permission_risk.facts import FactDef, register_catalog

MICROSOFT_TENANT_IDS = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
KINDS = ["requested", "application", "delegated"]

ENTRAID_FACTS = [
    # Permission (catalog node)
    FactDef("permission.id", "string", "Permission ID (app role / OAuth scope GUID)"),
    FactDef("permission.name", "string", "Permission value, e.g. User.Read.All"),
    FactDef("permission.api_app_id", "string", "App ID of the API that defines the permission (Microsoft Graph = 00000003-0000-0000-c000-000000000000)"),
    FactDef("permission.api_name", "string", "Display name of the API"),
    FactDef("permission.type", "string", "Application (app role) or Delegated (OAuth scope)", ["Application", "Delegated"]),
    FactDef("permission.admin_consent_required", "bool", "Whether the permission requires admin consent"),
    # Grant (the edge being evaluated)
    FactDef("grant.kind", "string", "requested = declared on the app registration; application = app role granted to the SP; delegated = consented OAuth scope", KINDS),
    FactDef("grant.consent_type", "string", "Delegated consent: tenant-wide (AllPrincipals) or a single user (Principal)", ["AllPrincipals", "Principal"], ["delegated"]),
    FactDef("grant.consent_granted", "bool", "Requested permission: whether a matching grant exists", None, ["requested"]),
    # Principal (service principal holding the grant)
    FactDef("principal.exists", "bool", "A service principal exists for the grant (requested: the app has an SP in this tenant)"),
    FactDef("principal.type", "string", "Service principal type", ["Application", "ManagedIdentity", "Legacy", "SocialIdp"]),
    FactDef("principal.enabled", "bool", "Service principal account is enabled"),
    FactDef("principal.owner_org_id", "string", "Tenant that owns the application (appOwnerOrganizationId)"),
    FactDef("principal.is_own_tenant", "bool", "Application is owned by this tenant (not third-party)"),
    FactDef("principal.is_first_party", "bool", "Application is a Microsoft first-party app"),
    FactDef("principal.assignment_required", "bool", "Users must be assigned to the app (appRoleAssignmentRequired)"),
    # App registration (definition arm, when collected)
    FactDef("app.exists", "bool", "The app registration is collected in this tenant"),
    FactDef("app.sign_in_audience", "string", "App sign-in audience", ["AzureADMyOrg", "AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount", "PersonalMicrosoftAccount"]),
    FactDef("app.is_multitenant", "bool", "Sign-in audience is not limited to this tenant"),
    FactDef("app.publisher_domain", "string", "App publisher domain"),
    # User (delegated, per-user consent)
    FactDef("user.exists", "bool", "The consenting user could be resolved", None, ["delegated"]),
    FactDef("user.user_type", "string", "Member or Guest", ["Member", "Guest"], ["delegated"]),
    FactDef("user.roles_complete", "bool", "Directory-role collection for the tenant is complete", None, ["delegated"]),
    FactDef("user.tenant_wide_role_template_ids", "list", "Directory role template IDs the user holds at tenant scope (/)", None, ["delegated"]),
    FactDef("user.scoped_role_template_ids", "list", "Directory role template IDs the user holds at a narrower scope", None, ["delegated"]),
    FactDef("user.role_names", "list", "Names of the user's directory roles", None, ["delegated"]),
    FactDef("user.has_custom_role", "bool", "The user holds a custom (non built-in) directory role", None, ["delegated"]),
    FactDef("user.owned_apps", "number", "Number of workload identities the user owns", None, ["delegated"]),
    # Platform
    FactDef("platform.id", "number", "Unhiro platform ID"),
    FactDef("platform.type", "string", "Platform type", ["entraid"]),
    FactDef("platform.tenant_id", "string", "Tenant ID of the platform"),
]

register_catalog("entraid", ENTRAID_FACTS)
