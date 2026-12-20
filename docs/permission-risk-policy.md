# Microsoft API permission risk policy

`app/integrations/entraid/services/permission_risk.py` defines Unhiro's first reviewed
permission privilege policy (`graph-privilege-v2`). These are product policy
ratings, not risk ratings published by Microsoft. Capability descriptions come
from the [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference).

Built-in statements match the exact resource app ID, permission name and type.
The additional list in `microsoft_permissions.py` covers Microsoft Graph,
SharePoint, Exchange, legacy Azure AD, Power BI/Fabric, Defender, Azure DevOps,
Azure API Connections, ARM, Storage, Flow and Office 365 Management APIs.
A custom API never inherits a rating by name. Admin consent alone does not determine severity.

- Critical: directory role, application credential, and permission-grant management.
- High: reviewed directory/security administration permissions and broad application
  access to sensitive tenant data (for example, application Mail.Read).
- Medium: audit/report reads and selected delegated data permissions.
- Low: basic sign-in/profile and directory inventory reads, for both application
  and delegated grants. Includes User.Read.All, Group.Read.All, GroupMember.Read.All,
  Directory.Read.All, Application.Read.All, Organization.Read.All, Domain.Read.All,
  Device.Read.All, AdministrativeUnit.Read.All, and RoleManagement.Read.Directory.
- Unknown: anything not reviewed by this policy, including custom API permissions.
  Missing classification must not be interpreted as low risk or proof of safety.

The catalog classification refreshes before a risk evaluation and when permission
nodes are imported. Catalog classifications describe capability, not evidence of
a grant, exploitation, or a complete assessment of the effective authorization
scope (which may have additional resource-specific restrictions).

App-registration request rules use REQUESTS_PERMISSION and report ungranted requests as informational Low findings in a separate requested category. Service-principal rules use observed GRANTED_APP_ROLE and context-scored
GRANTED_SCOPE edges. See [delegated consent](delegated-consent.md) for user-specific
and tenant-wide delegation policy. Delegated grants still depend on a signed-in user and that user's access.

The app Risk field reflects privilege from observed grants on linked service principals, and explicitly tagged privilege
findings. Hygiene has separate `hygiene_risk_level`, `hygiene_risk_score`, and
`hygiene_finding_count` properties. Ownership, expired credentials, and audience
configuration do not inflate privilege risk. Custom app rules must include the
`privilege` tag to contribute to privilege risk; otherwise they affect hygiene.

For example, an ownerless app requesting only delegated User.Read is Low privilege,
while its hygiene findings can be High. Expired credentials do not trigger active
old-secret findings. App privilege scores use the maximum reviewed granted capability or
privilege finding score; additional hygiene findings never add privilege points.
Other entity types retain the existing combined aggregation.

Apps with no observed requested/granted permissions or privilege findings have
`none` / score 0. Requests without observed grants are Low (15), irrespective of their potential capability.
Unknown requested permissions do not inflate privilege risk. An unclassified grant sets a Low floor (15) on the app and workload.
Known higher ratings still apply. The grant remains unknown and the app retains its
unclassified count. Identity reports and inventory show None for absent overall risk.
None means no attributed risk. Missing assessments remain excluded from coverage metrics.

Selected application permissions such as Sites.Selected are rated High for potential
unattended content access. [Selected permissions](https://learn.microsoft.com/en-us/graph/permissions-selected-overview)
also require resource assignments. This rating does not assert access to every site.

Delegated grants now include consent and current user-role context; recent sign-in
activity is not a prerequisite. Only collected relationships can be assessed. This version covers the native
permission request/grant graph, not a complete Azure RBAC, directory-role, or
resource-specific effective authorization assessment.

A failed rule fails the run instead of silently treating its results as empty.
Built-in persona rollups wait for native rules and removal of stale findings.
Single-property entity-ID lookup indexes support finding writes alongside the
existing tenant-aware composite uniqueness constraints.

## Consistent risk state

Only an evaluation changes risk. Pulls and linking leave levels and findings of the
objects they keep alone, but they do remove deleted objects, and an evaluation replaces
findings rule by rule. The graph is therefore never the source for an export. A finished
evaluation copies its result to Postgres in one transaction (`app/services/risk_snapshot.py`);
`GET /risk/export?format=jsonl|csv` reads that copy and `GET /risk/snapshot` says which
evaluation it is. An evaluation that overlapped a pull or a link run is not published,
because it saw part of the changes; another one follows when the graph is quiet.

Table exports on the inventory pages read the live graph and do not have this guarantee.

## Deploying permission catalog changes

The backend wheel includes the definitions indexed by `app/services/known_permissions.py`.
Requests resolve by resource app ID, type and GUID. Delegated consent uses the
resource's published scope ID when available and the catalog's reverse lookup
when that ID is absent. New or custom definitions still use Entra metadata.
Only observed permissions appear in inventory. A known name alone does not
imply that a risk statement exists.

Deploy the same backend release to API and worker processes. Every full risk
evaluation reconciles the catalog before scoring grants, including the evaluation
normally queued after Entra ingestion. Azure-only evaluations skip this step.
For an existing installation, the packaged command can run the upgrade before
the next poll. Use the same database configuration as the backend.

```sh
# Read-only preview of graph metadata changes
unhiro-migrate-permissions

# Reconcile metadata and built-ins and run a full evaluation synchronously
unhiro-migrate-permissions --apply
```

From a source checkout, use `python -m app.db.permission_catalog_migration`
with the same options. The preview does not calculate risk changes. Applying
always evaluates policy, even if the metadata preview is empty. The migration
uses one Neo4j transaction for permission repairs. An unexpected relationship
on a duplicate scope prevents deletion and rolls back that transaction. Built-in
statement refresh and risk evaluation are separate steps. If interrupted,
rerun the command. Custom statements and disabled built-ins are retained.

### Maintaining the catalog

Update the Graph definitions in `app/services/permission_catalog.py` or the
additional Microsoft API definitions in `app/services/microsoft_permission_data.py`.
Keep historical Power BI scopes in `powerbi_scopes.py`. Increment
`CATALOG_VERSION` when shipping changes. Preserve the resource, type and GUID
when changing a name. Update the corresponding risk policy names separately.
The migration corrects stored metadata and joins legacy `apiId:scopeName`
records with known GUIDs. Removing a catalog entry leaves collected evidence
intact. A change to a real GUID or resource identity needs an explicit mapping
and a migration test before release.
