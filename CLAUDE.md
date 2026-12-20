# Unhiro Backend

FastAPI server + Celery worker (started together via `python run-backend.py` from the
`unhiro-dev` dev wrapper). Postgres, Neo4j, and Redis run as sidecars.

## Architecture

Folder structure and conventions: see `../BACKEND.md` (lives in the `unhiro-dev`
wrapper repo). In short: `app/{api,core,db,integrations,models,services,workers}`;
integration-specific code is self-contained under `app/integrations/<name>/`.

## Identity graph — read before touching the graph or adding an integration

The Neo4j layer uses a **federation** model: a thin generic spine
(`Persona -[:HAS_IDENTITY]-> :Identity`) plus cross-cutting mixin labels
(`:RiskObject`, `:Credential`, `:Scope`/`:CloudAccount`) shared across platforms;
each platform keeps a **native** subgraph below the "waterline". Permission mechanics
are never generalized across platforms — they stay native; only risk *verdicts* unify.

Two governing docs:

- **[docs/identity-graph-model.md](docs/identity-graph-model.md)** — design & rationale
  (the "why"; no code).
- **[docs/integration-graph-contract.md](docs/integration-graph-contract.md)** — the
  prescriptive rules + wiring checklist for a new integration (the "how"). **Start here
  when adding AWS / GitHub / Okta / etc.**

Generic spine lives in `app/models/graph/{persona,identity,node,labels}.py`. EntraID is
the reference implementation under `app/integrations/entraid/` — study its
`models/graph/`, `neo4j_batch_service.py`, and `tasks/full_poll.py` before writing a new
platform.

## Gotchas worth knowing

- **Neo4j schema** is defined in `app/db/neo4j.py` (`init_constraints`, applied at
  startup). Per-label risk/credential indexes are **consolidated** under the
  `:RiskObject` / `:Credential` mixins — don't add per-label ones.
- **`RiskFinding.evidence`** is stored JSON-serialized (Neo4j can't store maps as
  properties); `risk_service` parses it back on read.
- **Built-in rules / example searches reconcile on startup** via
  `db/refresh_seeds.py` (`refresh_all`, called from `run-backend.py`): it upserts every
  row in `BUILTIN_RULES` / `EXAMPLE_QUERIES` by name and deletes retired built-ins, so
  edited Cypher propagates. User content (`builtin=False`, `is_example=False`) is never
  touched. The legacy `seed_builtin_rules` / `seed_example_queries` are insert-only — do
  not rely on them to push edits.
- **All graph temporals are native zoned Neo4j `DateTime`.** The credential batch writers
  (`neo4j_batch_service`) and the app-reg writer coerce incoming MS Graph ISO strings via
  `datetime(...)` on write, so `expires_at` / `start_datetime` / `end_datetime` /
  `created_datetime` compare and sort directly — rules and saved queries do NOT wrap them
  (e.g. `c.expires_at < datetime()`, not `datetime(c.expires_at) < datetime()`). The
  invariant lives at the write boundary: add any new temporal property the same way —
  coerce on write, never store the raw string — or comparisons silently return nothing.
- **Permission risk lives on the grant edge, not the permission node.** The permission
  statement resolver (run at the start of every risk evaluation) writes
  `effective_risk_level` / `risk_reasons` on `REQUESTS_PERMISSION`, `GRANTED_APP_ROLE`,
  `GRANTS_SCOPE` (per consent) and the rolled-up `GRANTED_SCOPE`. Rules, app
  aggregation and APIs must read the **edge**; `p.risk_level` on a permission node is
  only the observed max across its edges. Default policy = built-in statements in
  `app/db/seed_permission_statements.py` (generated from the sets in
  `entraid/services/permission_risk.py` / `delegated_risk.py`); users add statements in
  the UI. `tests/test_permission_statement_parity.py` pins built-ins to the legacy policy
  (`tests/legacy_policy.py`); `scripts/permission_statement_diff.py` dry-runs against the
  live graph.
- **Polls read, the link run connects.** A poll writes one platform. `app/services/linking.py`
  (task `LinkTask` on the System platform) then connects platforms from the graph alone:
  people (`app/services/people.py`), Active Directory domains (`active_directory/links.py`) and
  Azure access (`link_principals`). Order: poll → link → risk evaluation. Polls that finish
  together share one link run. Never write a person `Persona` or a cross-platform edge in a poll.
- **One place decides who an account belongs to:** `people.match`, in the order manual, SID,
  guest home ID, email, UPN. `HAS_IDENTITY.matched_by` says which one applied. The home ID comes
  from `inviteTicket` (Graph **beta**, undocumented), stored by `entraid/services/guest_links.py`.
- **Risk rules** return `entity_id` matching the `id_field` in
  `risk_engine.ENTITY_CONFIG` for that `(platform_type, entity_type)`; add a config row
  for any new entity type a rule targets.
- The Celery worker runs under `watchmedo auto-restart` — editing any `.py` SIGTERMs the
  worker and **kills in-flight tasks** (e.g. a long tenant scan). Avoid editing while a
  large poll is running. On restart, the `worker_ready` reaper
  (`TaskExecutionService.reap_orphaned`) marks that worker's leftover `STARTED`
  executions `FAILURE` and turns Azure coverage rows stuck in `Running` into `Partial`.
- **Azure Cypher: match `:AzureObject` when filtering by an indexed property.** The
  Azure indexes (`scope`, `subscription`, `principal`, …) live on `:AzureObject`, so
  `MATCH (a:AzureRoleAssignment {…}) WHERE a.scope = …` label-scans every assignment.
  Write `MATCH (a:AzureObject {source_platform_id:$p, scope:…}) WHERE a:AzureRoleAssignment`
  instead (see `DROP_UNREFERENCED` in `azure/neo4j_batch_service.py`).
