# Integration Graph Contract — rules for adding a platform

> The prescriptive companion to [identity-graph-model.md](identity-graph-model.md).
> That document is the **design and rationale** (deliberately no code). This one is
> the **contract**: the concrete, code-anchored rules a new integration (AWS, GitHub,
> Okta, …) must follow so it slots into the federated graph without rework.
>
> Status: reflects the implemented EntraID integration — use it as the reference shape.

## 0. The mental model in one paragraph

A thin generic **spine** (`Persona` → `HAS_IDENTITY` → `:Identity`) plus a few
cross-cutting **mixin labels** is all that spans platforms. Everything below the
`:Identity` node is **native** to your platform and may be as idiosyncratic as the
platform really is. You **unify by concern** (identity, risk, credential-expiry,
scope) — never by forcing platforms into a shared permission vocabulary. "Unique to
platform X below the waterline" is the **correct** outcome, not a smell.

## 1. The waterline — what is shared vs native

**Shared (above / at the waterline — do not reinvent):**

| Concept | Where it lives | Rule |
|---|---|---|
| `Persona` anchor | `app/models/graph/persona.py` | One node per real-world subject. `kind: person\|workload`. Thin. You attach to it; you don't create new anchor types. |
| `HAS_IDENTITY` edge | same | `(:Persona)-[:HAS_IDENTITY]->(:Identity)`. The "is the same subject" binding. |
| `Identity` mixin | `app/models/graph/identity.py` | Your authenticatable accounts inherit it + carry the `:Identity` label. |
| Mixin labels | `app/models/graph/labels.py` | `:RiskObject`, `:Credential`, `:Scope`, `:CloudAccount`. Stamp, don't redefine. |
| Generic edges | `labels.py` | `CONTAINS` (scope tree), `HAS_FINDING` (risk). |

**Native (below the `:Identity` — yours, unconstrained):** node labels, permission
mechanics, definitions, trust edges, account/scope structure. Prefix every native
label with the platform name in PascalCase (`AWSIAMRole`, `GitHubAppInstallation`).

## 2. The five rules every integration MUST honor

1. **Expose authenticatable accounts as `:Identity`.** A thing that *authenticates and
   holds access* (user, service principal, IAM role, App installation) gets the
   `:Identity` mixin label. Definitions (AppRegistration, GitHub App), credential
   material, and containers (Group, Team) are **not** Identities.
2. **Anchor identities under a `Persona` via `HAS_IDENTITY`.** Use the reliable shared
   key as the Persona id (v1): human **email/UPN** → `kind=person`; workload
   **app_id / client id** → `kind=workload`. (See §6 for what's deferred.)
3. **Tag risk via `:RiskObject` + `RiskFinding`.** Don't add per-label risk
   properties/indexes — the risk engine stamps `:RiskObject` and the consolidated
   index set covers you.
4. **Tag secrets via `:Credential` with a uniform `expires_at`.** One query then sweeps
   every platform's expiring secrets.
5. **Model account/scope boundaries as `:Scope` nodes** (top boundary also `:CloudAccount`)
   with a `CONTAINS` tree. Keep `source_platform_id` only as a merge-key disambiguator,
   **not** as a correlation property.

> Discipline: do **not** add a sixth shared mixin or generalize permissions across
> platforms preemptively. Add a shared concept only when a concrete cross-platform
> query demands it. The generalization of *permissions* happens through the risk
> layer (verdicts unify; mechanics stay native).

## 3. Keep two bindings strictly separate

- **"Is" — same subject → the spine (`HAS_IDENTITY`).** Dedup/correlation.
- **"Can reach" — one identity can obtain access to another → a trust edge
  (`TRUSTS` / `CAN_ASSUME`), below the waterline, may cross platforms.** The two
  endpoints are **not** the same identity — it's an escalation/attack path.

Conflating these is the central mistake the model exists to prevent.

## 4. File layout for a new integration

```
app/integrations/<name>/
  models/graph/
    constants.py   # NODE_* and REL_* string constants (all native labels/edges)
    base.py        # <Name>Node(GraphNode): adds platform/tenant tracking via _build_node_data()
    nodes.py       # concrete node classes; account nodes also inherit Identity
  <name>_batch_service.py   # UNWIND+MERGE bulk writers (see EntraID for the pattern)
  tasks/                    # the poll task that drives collection → batch persist
  services/                 # collectors / resolvers
  api/v1/                   # read endpoints (optional)
```

### Node class rules (`nodes.py`)

- Inherit the integration base (`<Name>Node(GraphNode)`); declare `label`, `merge_keys`,
  and `from_*()` factory returning `GraphNodeData`.
- Account nodes that authenticate: also inherit `Identity` and set
  `mixin_labels = (LABEL_IDENTITY,)` + implement `normalize_identity_key(raw) -> str|None`.
- Credential nodes: `mixin_labels = (LABEL_CREDENTIAL,)` and populate `expires_at`.
- The boundary node: `mixin_labels = (LABEL_SCOPE, LABEL_CLOUD_ACCOUNT)`.
- Mixin labels are applied automatically by `neo4j_service` (`SET n:Mixin…`) from
  `GraphNodeData.mixin_labels`; batch writers must `SET n:Mixin` in their MERGE Cypher.

### `kind` classification rule

Classify `person | workload` from **signals/assertion, not the source API**. An AD
*user* object used as a service identity is a `workload`. (Inferring kind from which
API a record came from is the latent bug the model removes.)

## 5. Wiring checklist (do these in order)

1. `constants.py` — `NODE_<NAME>_*` labels, `REL_*` edge types.
2. `base.py` — base node class; platform/tenant tracking if multi-tenant.
3. `nodes.py` — concrete nodes; `:Identity` on accounts, `:Credential` on secrets,
   `:Scope:CloudAccount` on the boundary.
4. `<name>_batch_service.py` — bulk MERGE writers, stamping mixin labels.
5. Poll task — collect → upsert nodes → native edges → `CONTAINS` scope tree. Write only
   this platform's objects and the edges between them. **Anything that needs a second
   platform, including a person `Persona`, belongs to the link run** (`app/services/linking.py`):
   store the raw match values (email, UPN, SID, foreign object ID) on your nodes and add the
   matching there. It runs after every successful poll and is followed by the risk
   evaluation; `PlatformTask.on_success` asks for it. Workload `Persona`s keyed by your own
   app ID are still written by the poll.
6. `app/db/neo4j.py` — unique constraints + indexes for new native labels. **Do not**
   add per-label risk/credential indexes — the shared `:RiskObject` / `:Credential`
   indexes already exist.
7. `app/services/risk_engine.py` — add `(platform_type, entity_type) → (label, id_field)`
   rows to `ENTITY_CONFIG` for any entity your risk rules target.
8. `app/db/seed_rules.py` — native risk rules. Detect "dangerous access" in the
   platform's own terms; the engine stamps `:RiskObject` + a `RiskFinding`.
   **Rules return `entity_id` matching the `id_field` in `ENTITY_CONFIG`**, and
   `evidence` as a map (stored JSON-serialized — readers parse it back).

9. **Permission risk statements** (`app/services/permission_risk/`). Permission risk is
   decided **per grant edge**, never on the permission node:
   - register a fact catalog (`facts.register_catalog("<platform>", [...])`) — every
     attribute a statement may test (`permission.*`, `grant.*`, `principal.*`, …);
   - write a resolver (model: `entraid/services/permission_statement_resolver.py`) that
     builds facts per native permission-bearing edge, evaluates the enabled statements
     (`StatementIndex`) and writes `effective_risk_level` / `risk_score` /
     `risk_statement_ids` / `risk_reasons` **on the edge**; call it from
     `RiskEngine.execute`;
   - ship default policy as built-in statements (model: `app/db/seed_permission_statements.py`,
     reconciled by `refresh_seeds`).
   Rules and aggregation read the edge's `effective_risk_level`. The permission node's
   `risk_level` is only the observed max across its edges (catalog display).

> Gotcha: `seed_builtin_rules` is **insert-only** — it won't overwrite an existing
> rule row. If you change a built-in rule's Cypher, refresh the DB row explicitly.

## 6. What is deferred (don't build it preemptively)

- **Synthetic Persona id + identity resolution.** v1 keys Personas by the reliable
  shared key (email / app_id). Cross-platform humans, cross-platform workloads,
  same-role-name-across-accounts, and logical-service rollups are **evidence-driven,
  purely additive** (extra `HAS_IDENTITY` edges on an existing Persona) — they need
  no schema change, so add them later with zero rework. See design doc §12.
- **Effective-access materialization, leaf-resource granularity, permission-catalog
  vs edge-strings.** Open questions — see design doc §14. Model structural edges and
  traverse; defer flattening until query patterns are known.

## 7. Reference: the EntraID shape (study this before writing yours)

- Spine + mixins applied: `EntraIDServicePrincipal:Identity`, `EntraIDUser:Identity`,
  `EntraIDCertificate:Credential`, `EntraIDClientSecret:Credential`,
  `EntraIDTenant:Scope:CloudAccount`.
- Definition vs instance: `Persona{workload} -HAS_REGISTRATION-> EntraIDAppRegistration`
  (the definition) and `Persona{workload} -HAS_IDENTITY-> EntraIDServicePrincipal`
  (the instances); `SP -REALIZES-> AppRegistration` links them in-tenant.
- Requested vs granted: `AppRegistration -REQUESTS_PERMISSION-> (EntraIDAppRole |
  EntraIDOAuthScope)` (declared) vs `SP -GRANTED_APP_ROLE|GRANTED_SCOPE-> …` (realized).
  The delta is risk signal.
- Directory membership: `(EntraIDUser|EntraIDGroup) -MEMBER_OF-> EntraIDGroup`
  (native container structure; `Group` is not an `:Identity`). Populated by the
  **opt-in directory sync** in `full_poll.py`, gated by the platform-config flags
  `sync_users_and_groups` / `sync_group_memberships` (off by default — owner-only scan
  otherwise). It enumerates the whole directory via streamed, **chunked** writes
  (`_run_count_chunked`), pulls membership inline from a tokenless `/groups/delta`
  (`members@delta`), and stale-sweeps by `scan_marker` on success.
- Files: `app/integrations/entraid/models/graph/{constants,base,nodes}.py`,
  `app/integrations/entraid/neo4j_batch_service.py`,
  `app/integrations/entraid/tasks/full_poll.py`.

> Scale note (real tenant): a full directory sync produced ~400k `EntraIDUser`,
> ~270k `EntraIDGroup`, and ~16M+ `MEMBER_OF` edges (~1.2 GB store). It fits in page
> cache and point lookups stay single-digit ms, but some groups have 100k+ members
> (**supernodes**) — write membership-path queries to cap/filter rather than fan out
> through these hubs. When the store outgrows pagecache, raise
> `NEO4J_server_memory_pagecache_size` (set in `.devcontainer/docker-compose.devcontainer.yml`).
