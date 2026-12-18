# Delegated consent and user context

A grant is evidence of authorized delegated access. Recent sign-in activity is
not required for it to contribute to risk. `Principal` identifies the authorized
user, who is not necessarily the person who created the consent grant.
`AllPrincipals` authorizes delegation for eligible tenant users; it is not an
active session for every user.

The full EntraID poll now preserves every delegated grant's id, client service
principal, resource service principal, consent type, principal id and scopes.
Permissions are resolved against the actual resource API. Grants are imported
independently of declared application permissions, so undeclared grants are
included. The previous collector discarded individual grants and collapsed API
identity into a Microsoft Graph lookup.

The native graph contains:

- ServicePrincipal → HAS_DELEGATED_GRANT → EntraIDDelegatedGrant
- Grant → FOR_USER → EntraIDUser (individual consent only)
- Grant → TO_RESOURCE → ServicePrincipal (the API)
- Grant → GRANTS_SCOPE → EntraIDOAuthScope
- User → HAS_DIRECTORY_ROLE → EntraIDDirectoryRoleAssignment

Roles come from current `/roleManagement/directory/roleAssignments`, retaining
scope and role definition. Definitions are fetched once; user/group principal
lookups are batched. Unrelated built-in reader roles are excluded, while reviewed
relevant administrator roles and every custom/unresolved role are retained. Group-assigned roles expand current transitive user
membership. Eligible but inactive PIM roles are not treated as current role
assignments. Custom or scoped roles are retained but do not establish tenant-wide
administrative access. This is a policy assessment, not a full effective ACL,
custom-role, application-ownership, or resource authorization solver.

Policy:

- Basic delegated directory reads remain Low.
- Individual consent for reviewed control-plane permissions uses the authorized
  user's role context. Relevant current tenant-wide administrator roles elevate
  to High. Ordinary user-bound control-plane exposure is Medium.
- Tenant-wide consent for reviewed High/Critical capability is High conditional
  exposure, rather than equivalent to an application-only Critical grant.
- Missing user, unsupported capability, or incomplete required role context is
  Unknown. Incomplete activity data is not used to dismiss consent.
- Application grants retain their application-capability ratings. Declared but
  ungranted requests remain Low. Hygiene stays separate.

Each scope stores its effective rating, policy reason and observed role names.
The app drawer exposes user/tenant consent, the API, scopes, roles, collection time
and context completeness. It shows at most 200 scope grants, with the full count
and an explicit truncation notice. Capability risk on a permission catalog entry
is distinct from risk in a particular delegation context.

Snapshot replacement is platform-scoped. Native grants are staged in bounded
batches under a version id; only a published snapshot pointer is visible to
context evaluation and the drawer. Pointer and derived access summaries publish
transactionally, with a concurrent-version check. Failed stages are discarded
and the preceding published snapshot remains visible. Fetch/resolve failures
retain the previous successful snapshot. A complete snapshot removes revoked
consents and rebuilds derived GRANTED_SCOPE summaries. If role collection alone
fails, grants are still retained, the role snapshot is flagged incomplete, and
role-dependent assessments become Unknown rather than using stale roles as proof.
Graph retries are limited to transport errors, throttling and server errors;
authorization failures and deleted objects fail immediately.

Role snapshots are versioned independently and can be refreshed without importing
all consents again (`--roles-only`). Full polls collect consent automatically. A focused refresh can use the platform's
existing full-poll credential without collecting the whole directory:

```sh
PYTHONPATH=. python scripts/sync_delegations.py --platform-id 2 --evaluate
```

This only reads Microsoft Graph. It does not grant consent or change API
permissions. Graph documents Directory.Read.All among supported permissions for
reading grants and directory-role assignments; actual credential access is checked
by collection and never assumed from local configuration.

References:
- https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant
- https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments
- https://learn.microsoft.com/en-us/graph/api/application-update
