# Unhiro Identity Graph — Design Model

> Status: agreed design, not yet implemented. This document is the reference for a
> future refactor of the existing Neo4j model. It describes **intent, vocabulary,
> contracts, per-platform reference models, and usage paths** — deliberately **no code**.

## 1. Why this design exists

The current graph is two layers: a genuinely platform-agnostic identity anchor
(`Principal` + `HAS_PERSONA` + the `Persona` mixin), and **everything else shaped around
EntraID** — node labels (`EntraIDUser`, `EntraIDServicePrincipal`, `EntraIDPermission`)
and a relationship vocabulary (`REQUIRES_PERMISSION`, `DEFINED_BY`, `OWNED_BY`,
`HAS_CERTIFICATE`, `HAS_SECRET`) built around Azure's OAuth/AppRegistration world.

To add AWS and GitHub (and eventually Azure resource RBAC), three structural gaps must
be closed:

1. **No resources/assets** — the graph models identities, credentials, and a permission
   catalog, but not the things identities have access *to*. "Who can reach this bucket?"
   is unanswerable today.
2. **The permission model doesn't generalize** — `EntraIDPermission` is a global OAuth
   scope catalog; AWS is policy *documents* over string actions; GitHub is fixed *roles*.
   These are genuinely different and must not be forced into one vocabulary.
3. **Access is modeled one-hop, but real authorization is a path** — including
   cross-platform trust (GitHub Actions OIDC → AWS role; Azure federated credential →
   GitHub repo), which is impossible to express today.

The resolving idea is **federation, not unification**: each platform keeps a *native*
subgraph that models its own relationships faithfully; the only things shared across
platforms are a thin identity **spine** and a few **cross-cutting mixin labels**. The
generalization of *permissions* happens through the **risk layer**, never by
homogenizing permission mechanics.

## 2. Core principles

- **Unify by concern, not by structure.** The parts that genuinely span platforms are
  *identity* and *risk*. Permission mechanics do not span platforms — do not generalize
  them.
- **The waterline.** Above it: a small generic spine + mixins. Below the per-platform
  `Identity` node: native, platform-specific structure, allowed to be as idiosyncratic
  as the platform actually is.
- **Inject a mixin label exactly where a cross-platform query or rule needs uniformity —
  and nowhere else.** Today that is risk and credential-expiry. Resist adding more
  preemptively.
- **Browse the concrete; correlate with the abstract.** The rich per-platform account is
  what a user browses; the thin anchor is a grouping/dedup overlay behind it.
- **Model real objects and real edges; let categories emerge from which edges exist**
  (rather than from discriminator flags).

## 3. The spine (generic, shared across all platforms)

Two node concepts, one edge. (The previous `Principal` name is **retired** — see §3.3.)

### 3.1 `Persona` — the correlation anchor

- One node per **real-world subject**. Thin, attribute-light, durable.
- Its only job: tie together the per-platform accounts that are "the same thing."
- `kind: person | workload`.
- **`kind` is classified by signals/assertion, not inferred from the platform object
  type.** An AD *user* object used as a service identity is a `workload`, even though it
  surfaces as a "user." (Inferring kind from which API a record came from is the latent
  bug in the current model — it would mark such a service-user as `person`.)
- **Identifier:** a *synthetic stable id* (e.g. a uuid). Email / UPN / login / app_id /
  arn are **match attributes**, not the primary key. (Today `Principal.id = email`
  conflates identifier with match key and breaks when email changes, orphaning
  everything attached.)
- The anchor is **not browsed directly**; it is the dedup/grouping lens. Its display
  "face" is **derived** from its identities (see §7, display-face rule), never stored as
  copied-down attributes.

### 3.2 `Identity` — the per-platform account

- Many per `Persona`. Concrete, rich — **this is what users browse.**
- **What earns the `:Identity` label:** a per-platform thing that **authenticates and
  holds access** (a "security principal" in the platform's own sense).
- Examples: `EntraUser`, `EntraServicePrincipal`, managed identity (the SP),
  `AWSIAMUser`, `AWSIAMRole`, `GitHubUser`, `GitHubApp` installation.
- **Not Identities:** definitions (AppRegistration), credential material
  (ClientSecret/Certificate/AccessKey — these are `:Credential`), and containers
  (Group/Team — they don't authenticate).
- Concrete nodes carry both their platform label and the shared label, e.g.
  `(:EntraServicePrincipal:Identity)`, `(:AWSIAMUser:Identity)`.

### 3.3 Edge and naming decisions

- Spine edge: **`HAS_IDENTITY`** — `(:Persona)-[:HAS_IDENTITY]->(:Identity)`.
- **`Principal` is retired entirely.** Reason: in Azure/AWS' own vocabulary "principal"
  means *the account* (service principal, security principal, the policy `Principal`
  element). Keeping it for the anchor would mean our node name means the opposite of the
  platform data we ingest. `Persona` has no such collision; `Identity` matches how the
  platforms already speak ("managed identity", "AWS identity").

## 4. Cross-cutting mixin labels (orthogonal to the spine)

Mixins are **secondary labels** stamped on whatever nodes carry the concern. They are
never levels in the `Persona`/`Identity` hierarchy — they decorate nodes across it.

### 4.1 `:RiskObject`

- Stamped by the **risk engine** on any node it scores (Identity, AppRegistration,
  Credential, Resource, even a Persona for rolled-up risk).
- Carries: `risk_level`, `risk_score`, `risk_finding_count`, `last_risk_evaluated_at`.
- `RiskFinding` nodes attach via `HAS_FINDING` (already platform-agnostic today — keep).
- **Consolidates** the current duplicated per-label risk indexes
  (`entraid_user_risk_score`, `entraid_sp_risk_score`, `principal_risk_score`, …) into a
  single `:RiskObject` index set.
- **This is the generalization layer for permissions.** Platform-native rules detect
  "dangerous access" in each platform's own terms, then stamp `:RiskObject` + a finding.
  The generic risk view unifies the *verdicts*; the permission *mechanics* stay native.

### 4.2 `:Credential`

- Stamped on all secret material: client secret, certificate, federated credential,
  AWS access key, GitHub PAT / deploy key / App key, Actions secret.
- Carries a uniform `expires_at` so one query sweeps every platform's expiring secrets.

> Discipline: add a third mixin only when a concrete cross-platform query demands it.

## 5. The federation contract (the waterline)

**Above / at the waterline — generic, shared:**
`Persona`, `Identity`, `HAS_IDENTITY`; the `:RiskObject` and `:Credential` mixins.

**Below the `Identity` — native, platform-unique, unconstrained:**
each platform models its real objects and relationships with zero compromise. Permission
mechanics, definitions, account/scope boundaries, and cross-platform trust edges all live
here.

**The contract a platform integration must honor is intentionally tiny:**
1. Expose its authenticatable accounts as `:Identity` nodes.
2. Attach them under a `Persona` via `HAS_IDENTITY` (the resolution task wires this).
3. Tag risk via `:RiskObject` (+ `RiskFinding`) and secrets via `:Credential`.

Everything beneath the `Identity` is free. "Unique to platform X" below the waterline is
the **correct** outcome, not a smell.

### 5.1 Account / scope boundaries are nodes (decided)

Tenant / AWS account / GitHub org — and the deeper Azure hierarchy (management group →
subscription → resource group) — are **first-class low-cardinality nodes**, not the old
`source_platform_id` property. They form a scope tree via `CONTAINS`, and identities /
resources sit inside it. A shared `:Scope` notion (`:CloudAccount` for the top boundary)
lets cross-cutting queries treat them uniformly while each keeps its native label
(`:Tenant`, `:AWSAccount`, `:GitHubOrg`, `:AzureSubscription`, `:ResourceGroup`).

- **Why it's cheap:** these are *structural, low-cardinality* nodes (a handful of
  accounts / subscriptions / orgs), not leaf objects — negligible cost, and it makes
  cross-account / cross-tenant trust traversable as edges.
- **Retires `source_platform_id` as a correlation property** in favour of an edge.
- **We do not materialize everything.** The cheap part is the boundary/scope *skeleton*.
  Individual leaf **resources** (every S3 object, every repo file) remain a separate
  **granularity decision** (§14) — ingested only where they carry signal.

## 6. Two kinds of binding (keep strictly separate)

1. **"Is" — same subject across platforms → the spine (`HAS_IDENTITY`).**
   One `Persona` fans out to several `Identity` nodes that *are the same subject*
   (a human's Entra user + AWS IAM user + GitHub user; or one app's per-tenant SPs).
   This is the correlation/dedup capability.

2. **"Can reach" — one identity can obtain access to another → a trust edge
   (`TRUSTS` / `CAN_ASSUME`).**
   Lives below the waterline; may cross platforms (AWS role trust policy federating to an
   Azure workload). The two endpoints are **not** the same identity — this is an
   escalation/attack path.

Conflating `HAS_IDENTITY` ("is") with `TRUSTS` ("can reach") is the central modeling
mistake this design exists to prevent.

## 7. Entra reference model (native subgraph below the waterline)

### 7.1 Nodes

- `(:EntraServicePrincipal:Identity)` — the per-tenant account that authenticates and
  holds grants. Managed identities are SPs with `sp_type = "ManagedIdentity"`.
- `(:EntraUser:Identity)` — human account. Enumerated **directory-wide** (the full
  `/users` list), not only the handful that surface as app owners.
- `(:EntraGroup)` — container, **not** an Identity. Enumerated directory-wide via
  `/groups/delta`, which also yields membership inline (see `MEMBER_OF`, §7.3).
- `(:EntraAppRegistration)` — the app **definition**, **not** an Identity. Home-tenant
  scoped. Holds declared permissions and is the credential anchor.
- `(:EntraAppRole)` — application-permission / app-role target (catalog node, e.g.
  `Mail.Send`).
- `(:OAuthScope)` — delegated-scope target (catalog node, e.g. `User.Read`).
- `(:ClientSecret:Credential)`, `(:Certificate:Credential)`,
  `(:FederatedCredential:Credential)`.

### 7.2 The workload Persona has two **independent, optional arms**

```
(:Persona {kind:"workload", app_id})
   ├─HAS_REGISTRATION→ (:EntraAppRegistration)        0..1  (the definition)
   └─HAS_IDENTITY→ (:EntraServicePrincipal:Identity)  0..N  (per-tenant instances)
```

Each arm can exist without the other. The anchor is always constructible because both
SP and AppReg carry `app_id`.

### 7.3 Edges

- `HAS_REGISTRATION` — `Persona → EntraAppRegistration` (the definition arm).
- `HAS_IDENTITY` — `Persona → SP` (the instance arm).
- `REALIZES` — `SP → EntraAppRegistration` (same-tenant link when both are present).
- `HAS_CREDENTIAL` — `EntraAppRegistration → (secret|certificate|federated credential)`;
  an SP may also hold its own credentials.
- `REQUESTS_PERMISSION` — `EntraAppRegistration → (EntraAppRole|OAuthScope)`; the
  **declared/requested** permissions (`requiredResourceAccess`). Property
  `consent_granted: false` until consented. Carries `type: application|delegated`.
- `GRANTED_APP_ROLE` — `SP → EntraAppRole`; **realized** application permission
  (appRoleAssignment).
- `GRANTED_SCOPE` — `SP → OAuthScope`; **realized** delegated grant
  (oauth2PermissionGrant). (Open question §14: reify as a node to carry the
  on-behalf-of-which-user dimension.)
- `OWNED_BY` — `SP|AppRegistration → (EntraUser|SP)`.
- `MEMBER_OF` — `(EntraUser|EntraGroup) → EntraGroup`; directory group membership,
  including nested group→group. Native container structure (a `Group` is not an
  `:Identity`), so this stays below the waterline and is **not** generalized — though it
  is the same edge name AWS/GitHub use for their own native containers (§8.2, §9.3).
  **Supernode caveat:** real tenants have groups with 100k+ direct members; local
  lookups stay fast (indexed endpoint + native adjacency), but path/closure queries must
  avoid fanning out *through* these hubs (cap/filter, don't traverse blindly).
- `TRUSTS` — `FederatedCredential → external subject` (e.g. a GitHub repo); the
  cross-platform bridge.
- `USES_IDENTITY` — `AzureResource → SP` (a managed identity assigned to compute).
- `REPRESENTS` — `AzureResource(userAssignedIdentity) → SP`.

### 7.4 Requested vs granted — and the delta as a signal

- **Requested** permissions live on the **AppRegistration** (declared intent; exist with
  no SP, no consent).
- **Granted** permissions live on the **SP** (realized, per tenant, require consent).
- Both point at the **same** catalog node (`EntraAppRole` / `OAuthScope`); the **edge
  type** distinguishes requested vs granted.
- The **delta** is itself risk signal: "requested but never granted" = dormant attack
  surface; "granted but not declared" = anomalous / possibly tampered.

### 7.5 The three workload cases — categories emerge from edges, not flags

| Case | Reads as |
|---|---|
| **Owned app** (you registered it) | `HAS_REGISTRATION` present **and** `HAS_IDENTITY` SP with `REALIZES` |
| **Managed identity** | SP `sp_type="ManagedIdentity"`, **no** `REALIZES`, **no** visible `HAS_CREDENTIAL`, `USES_IDENTITY` from a resource (system-assigned = exactly one; user-assigned = a `REPRESENTS` resource + many `USES_IDENTITY`) |
| **Foreign / multi-tenant app** | SP `:Identity` with **no** `REALIZES` in this tenant (AppReg lives in an unsynced home tenant) |
| **AppReg, not yet consented** | `HAS_REGISTRATION` present, **no** `HAS_IDENTITY` yet; permissions exist only as `REQUESTS_PERMISSION` |

### 7.6 Display-face rule

The workload Persona's display face = **the AppRegistration when present, else the (home)
SP's `display_name`.** Never empty, never requires the AppReg. Implemented by reference
(derive at query time, or a `PRIMARY_IDENTITY`/primary-definition pointer) — **never** by
copying AppReg attributes onto the anchor (which is what the current folding does).

## 8. AWS reference model (native subgraph below the waterline)

Built. Setup, access engine and how to add a resource type: `docs/aws.md`.

### 8.1 Nodes

Every node is an `:AWSObject`, keyed by ARN and platform. Objects without an ARN of their own hang off their
owner's (`<owner>#<name>`).

- `(:AWSOrganization:Scope)`, `(:AWSOrganizationalUnit:Scope)`, `(:AWSAccount:Scope:CloudAccount)` — boundaries,
  **not** Identities.
- `(:AWSIAMUser:Identity)` — long-lived principal; holds access keys.
- `(:AWSIAMRole:Identity)` — assumable identity. It authenticates (via assume), so it is an `:Identity`. Its trust
  policy is the property `resource_policy`.
- `(:AWSIAMGroup)` — container, **not** an Identity.
- `(:AWSPolicy)` — managed, inline or organization policy (`policy_type`) with its document. A policy that AWS
  maintains is one node for all accounts and has no `account_id`.
- `(:AWSAccessKey:Credential)`, `(:AWSIdentityProvider)`.
- `(:AWSResource:AWSSecret)`, `(:AWSResource:AWSKMSKey)`, … — one label per registered resource type.
- `(:AWSExternalPrincipal)` — named in a policy, not read. Reading its account turns the same node into the real one.

### 8.2 Edges

- `CONTAINS` — organization → OU → account → (user|role|group|policy|resource).
- `HAS_IDENTITY` — spine, `Persona → (AWSIAMUser|AWSIAMRole)`. Service-linked and Identity Center roles have none.
- `HAS_CREDENTIAL` — `AWSIAMUser → AWSAccessKey` (reuses the generic mixin edge).
- `MEMBER_OF` — `AWSIAMUser → AWSIAMGroup`.
- `HAS_POLICY` — `(user|group|role|account|OU) → AWSPolicy`.
- `HAS_PERMISSIONS_BOUNDARY` — `(user|role) → AWSPolicy`.
- `TRUSTS_PRINCIPAL` — `AWSIAMRole → principal` its trust policy names (account, user, role, service, SAML or OIDC
  provider). `TRUSTS` keeps its Active Directory meaning.
- `ALLOWS_PRINCIPAL` — `AWSResource → principal` its own policy or a grant names.
- `ENCRYPTED_BY` — resource → `AWSKMSKey`.

**There is no `CAN_ASSUME` or "can read" edge.** Naming a principal is not access: other policies, conditions and
limits decide too. Access is worked out when asked for; only counts are stored on the nodes.

## 9. GitHub reference model (native subgraph below the waterline)

GitHub validates the design: its app model is the **same shape as Entra's** — a *GitHub
App* is a definition (like an AppRegistration) and an *installation* is the per-org
instance that authenticates and holds granted permissions (like a ServicePrincipal). The
requested-vs-granted split recurs (manifest declares, installation grants) — without us
forcing any shared vocabulary.

### 9.1 Nodes

- `(:GitHubUser:Identity)` — human account; keyed by login / node_id.
- `(:GitHubAppInstallation:Identity)` — the per-org installation that authenticates
  (mints installation tokens) and holds granted permissions. **This is the workload
  Identity.**
- `(:GitHubApp)` — the App **definition** (declares requested permissions in its
  manifest). **Not** an Identity — the installation is.
- `(:GitHubOrganization)` — boundary / scope node (a `:Scope`/`:CloudAccount`-tier node,
  §5.1). **Not** an Identity.
- `(:GitHubTeam)` — container (members + nestable). **Not** an Identity.
- `(:GitHubRepository)` — resource (and itself a scope: repo → environment).
- `(:GitHubEnvironment)` — under a repo (deployment gates + scoped secrets).
- `(:GitHubPAT:Credential)`, `(:GitHubDeployKey:Credential)`,
  `(:GitHubAppPrivateKey:Credential)`, `(:GitHubActionsSecret:Credential)`,
  `(:GitHubSSHKey:Credential)`.

### 9.2 The workload Persona has the same two arms as Entra

```
(:Persona {kind:"workload"})
   ├─HAS_REGISTRATION→ (:GitHubApp)                        0..1  (the definition)
   └─HAS_IDENTITY→ (:GitHubAppInstallation:Identity)       0..N  (per-org installs)
```

### 9.3 Edges

- `CONTAINS` — `GitHubOrganization → (team|repo)`; `GitHubRepository → GitHubEnvironment`
  (the scope tree).
- `HAS_IDENTITY` — spine: `Persona → GitHubUser`, `Persona{workload} → GitHubAppInstallation`.
- `MEMBER_OF` — `GitHubUser → GitHubTeam`, `GitHubUser → GitHubOrganization` (org
  membership, `role` on the edge), team nesting.
- `HAS_ROLE_ON` — `(GitHubUser|GitHubTeam) → GitHubRepository`, property
  `role: read|triage|write|maintain|admin`. The `(who, role, where)` ternary (same
  reification question as §14).
- `REALIZES` — `GitHubAppInstallation → GitHubApp` (install realizes the definition;
  parallel to Entra `SP → AppRegistration`).
- `REQUESTS_PERMISSION` — `GitHubApp → permission` (manifest, declared).
- `GRANTED_PERMISSION` — `GitHubAppInstallation → permission` (granted at install, on
  specific repos). Same requested-vs-granted delta signal as Entra (§7.4).
- `HAS_CREDENTIAL` — `GitHubUser → PAT`; `GitHubRepository → DeployKey`;
  `GitHubApp → AppPrivateKey`; `(org|repo|environment) → ActionsSecret`.
- `OWNED_BY` — `GitHubRepository → (GitHubOrganization|GitHubUser)`.
- `TRUSTS` — `GitHubRepository → AWSIAMRole` (Actions OIDC; conditions like
  `sub = repo:org/name:ref:...` as edge properties). The repo is the **hub of
  cross-platform trust** — both a `TRUSTS` *source* (Actions → AWS role) and a `TRUSTS`
  *target* (Entra `FederatedCredential → TRUSTS → GitHubRepository`, §7.3).

## 10. Cross-platform binding example (Azure ↔ AWS)

```
═══════════ GENERIC SPINE (above the waterline) ═══════════

(:Persona {kind:"person"})                     (:Persona {kind:"workload", app_id:"CID"})
   ├─HAS_IDENTITY→ (:EntraUser:Identity)          ├─HAS_REGISTRATION→ (:EntraAppRegistration)
   │                «Azure tenant T1»             └─HAS_IDENTITY→ (:EntraServicePrincipal:Identity) «T1»
   └─HAS_IDENTITY→ (:AWSIAMUser:Identity)
                    «AWS acct 1111»

══════════════════════ waterline ══════════════════════════
 AZURE native                          AWS native
  EntraAppRegistration:RiskObject       AWSAccount(1111) ─CONTAINS→ …
   ├HAS_CREDENTIAL→ ClientSecret:Cred    AWSIAMUser:Identity (jane)
   └REQUESTS_PERMISSION {consent:false}→  ├HAS_CREDENTIAL→ AWSAccessKey:Credential (old)
        EntraAppRole(Mail.Send)           ├MEMBER_OF→ AWSIAMGroup(devs)
  EntraServicePrincipal:Identity          └HAS_POLICY→ AWSPolicy ─ALLOWS{s3:*}→ S3Bucket
   └GRANTED_APP_ROLE {consent:true}→     AWSIAMRole:Identity:RiskObject (AdminRole)
        EntraAppRole(Mail.Send)           ├HAS_POLICY→ AWSPolicy(AdministratorAccess)
                                          └TRUSTS {via:"OIDC", sub:"CID"}→ (the Azure SP:Identity)
                                             ↑ cross-cloud escalation path (NOT same identity)
```

- **Binding 1 (is):** Jane's `Persona{person}` → her Entra user **and** her AWS user.
- **Binding 2 (can reach):** the AWS `AdminRole` `TRUSTS` the Azure workload SP — an
  attack path, not an identity equivalence.

## 11. Usage paths (what the model must answer)

1. **Browse identities (concrete, per platform).**
   `MATCH (i:Identity) WHERE i:EntraServicePrincipal RETURN i` — every column populated
   from the real account. Per-platform lists ("Service Principals", "IAM Roles") are
   `:Identity` filtered by platform label.
2. **Collapse / dedup by Persona.**
   `MATCH (p:Persona)-[:HAS_IDENTITY]->(i:Identity) RETURN p, collect(i)` — multi-tenant
   SPs of one app, or one human's accounts across clouds, fold into a single row. The
   anchor supplies the grouping + rolled-up risk; the display face per §7.6.
3. **Credential expiry sweep (mixin, cross-platform).**
   `MATCH (c:Credential) WHERE c.expires_at < datetime() + duration('P30D')` — Azure
   secrets/certs **and** AWS access keys **and** GitHub tokens, uniformly.
4. **Risk view (mixin, cross-platform).**
   `MATCH (r:RiskObject) WHERE r.risk_level = 'critical'` — spans every platform even
   though permission mechanics share no structure.
5. **Cross-cloud attack path.**
   Traverse `TRUSTS` / `CAN_ASSUME` from an identity to high-privilege roles/resources,
   including across the waterline ("which Azure workloads can assume an AWS admin role?").
6. **Requested-vs-granted delta (Entra).**
   Compare `REQUESTS_PERMISSION` (on AppReg) against `GRANTED_APP_ROLE`/`GRANTED_SCOPE`
   (on SP) to surface dormant or anomalous permissions.
7. **Display-face resolution.**
   For any Persona, resolve a non-empty face via §7.6 without denormalising onto the
   anchor.

## 12. Identity resolution & lifecycle (the "System platform")

The **System platform** is the home for the generic layer: the spine schema, the mixin
definitions, the generic entities, and the **system tasks** that maintain cross-platform
structure. Built so far: the resolution task for people, `LinkTask` (`app/services/linking.py`),
with the kind of match on `HAS_IDENTITY.matched_by`; it already respects `manual` links, but
nothing creates them yet. Concretely it owns:

- **The resolution task** (post-sync): inspect all `:Identity` nodes, stitch them onto
  `Persona` anchors via `HAS_IDENTITY` using match attributes (email/UPN, app_id, arn,
  login). Platform integrations only *emit* identities; they do **not** do correlation.
- **Kind classification**: decide `person | workload` from signals/assertion — **not**
  from which API the record came from (the AD-service-user lesson, §3.1).
- **Provenance & confidence** on `HAS_IDENTITY`: how the match was made
  (IDM-authoritative vs. email-heuristic vs. manual assertion) + confidence. An IDM/HR/AD
  source, when present, is authoritative; email correlation is the fallback.
- **Manual assertion path**: an analyst can declare "these identities are the same
  subject" (or split a wrong join).
- **Evidence sources are pluggable.** Beyond directory email-match and authoritative IDM
  (Okta / AD), a future evidence source is **activity logs** — e.g. correlating Okta
  sign-in logs with AWS CloudTrail assume-role events to join an Okta human to the AWS
  principals they actually used. **Non-email and cross-platform correlation (humans *and*
  workloads) is deferred to this evidence-based mechanism**; nothing is auto-merged
  without a reliable shared key or such evidence.
- **Lifecycle (v1 = append-only)**: only add `HAS_IDENTITY` edges automatically; offer
  manual merge/split; defer automatic merge/split until the heuristic's error rate is
  known.
- **Auto-join keys vs. additive grouping.** The task auto-creates `HAS_IDENTITY` only on
  a *reliable shared key* — human email, Azure `appId` across tenants. **All broader
  grouping** (cross-platform humans, cross-platform workloads, same-role-name across AWS
  accounts, logical-service rollups) **is evidence-driven and purely additive** — extra
  `HAS_IDENTITY` edges on an existing Persona, never a schema change — so it can be added
  later with no rework. See §14 (a)/(b).

## 13. Migration intent (current → target) — high level, no code

- `Principal` (anchor) → **`Persona`** (anchor). `kind` stays but is reclassified by
  signal, not by source API. Move off `id = email` to a synthetic stable id with email as
  a match attribute.
- `EntraIDUser`, `EntraIDServicePrincipal` (today's "personas") → gain the **`:Identity`**
  label; keep their platform labels. `HAS_PERSONA` → **`HAS_IDENTITY`**.
- AppRegistration properties currently **folded onto `Principal`** → extracted into a
  first-class `(:EntraAppRegistration)` node attached via `HAS_REGISTRATION`; the
  workload Persona derives its face per §7.6.
- Per-node risk properties + duplicated indexes → consolidated under the **`:RiskObject`**
  mixin.
- `HAS_CERTIFICATE` / `HAS_SECRET` → **`HAS_CREDENTIAL`** with the **`:Credential`** mixin.
- `REQUIRES_PERMISSION` (one edge `Principal → EntraIDPermission` carrying
  `admin_consent_granted`) → split into **`REQUESTS_PERMISSION`** (on AppRegistration,
  declared) and **`GRANTED_APP_ROLE`/`GRANTED_SCOPE`** (on SP, realized).
- `EntraIDPermission` → split by kind into `EntraAppRole` (application) and `OAuthScope`
  (delegated) catalog nodes. `DEFINED_BY` (permission → API SP) preserved as native.

## 14. Open questions (deferred, to settle before/while coding)

- **Reify delegated grants?** A delegated grant is a `(SP, scope, on-behalf-of-user)`
  triple — does it need a reified node rather than a `GRANTED_SCOPE` edge?
- **Effective access materialization.** Keep only structural edges and traverse, or also
  precompute a flattened `(:Identity)-[:CAN_ACCESS {actions}]->(:Resource)` edge? Decided
  **later**, once query patterns and graph size are known. Note: `:RiskObject` covers
  *entity* risk; *path* risk needs this decision.
- **(DECIDED — see §5.1)** Account/scope boundaries are first-class nodes forming a
  `CONTAINS` scope tree; only **leaf-resource granularity** remains open below.
- **Permission catalog nodes vs. edge strings** for AWS actions / GitHub permissions
  (catalog nodes enable "who can do dangerous action X anywhere?" cheaply, at node-count
  cost).
- **AWS policy/statement granularity** — how finely to model `ALLOWS`/`DENIES`
  (per-action catalog vs. statement bag).
- **Resource-level permissions** for Azure (ARM RBAC: `RoleAssignment → RoleDefinition`
  over the mgmt-group→subscription→resource-group→resource scope hierarchy) — the generic
  Resource/Role/scope shape must accommodate this when it lands.
- **(a) AWS same-role-name-across-accounts auto-join** — is "same role name in N accounts"
  a reliable enough key to fold into one workload Persona (like `appId` across tenants),
  or evidence-tier? *Default until decided: evidence-tier — each gets its own Persona per
  account.* Deferred until we're working with real multi-account data.
- **(b) Logical-service grouping in the UX** — one roof over a service's Azure app + AWS
  role + GitHub App. *If wanted, implement as additive `HAS_IDENTITY` edges on one
  Persona, not a third "Service" tier above Persona (keep the spine two-tier).* Deferred
  until the use case is concrete.
