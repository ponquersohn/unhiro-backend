# Relationship risk rollout

The Risk Rules screen manages all policies. The six control policies ship disabled. Run the normal PostgreSQL migration and built-in refresh before starting new workers. Migration 006 is repeatable. Rule IDs, configured severity, scores, parameters, explicit dependencies and enabled flags survive a refresh.

## Evidence and readiness

- An Entra poll enumerates every page of owners. Each complete snapshot replaces that registration's owner edges. A failed or unresolved page keeps the last snapshot and marks it stale or unknown. An empty successful page clears owners. A pre-upgrade edge has no confirmation record.
- Azure assessments come from the existing resolver, including group paths, assignment conditions and denies. Administrative control requires both effective resource modification and role assignment authority. The new defaults also require complete coverage. Directory and membership synchronization remain opt-in. The directory coverage record is published after a successful scan. An older scan without a coverage record cannot qualify as confirmed Azure control.
- Run a normal collection before enabling policies. Review **Controlled by** and **Controls**, then use **Preview parameters** in the rule editor. Preview runs in a rollback-only transaction, with a five-second timeout and a maximum of 20 sample rows. The sample size is not a total match count. Preview uses the saved query and current materialized direct assessments. A High threshold also matches Critical sources. Evaluation suppresses equivalent High findings for identities that qualify for the Critical policy.
- Confirm the sources, source platforms, scopes, capabilities, confidence and timestamps against the collected records. Enable the validated policies and run a full evaluation. Disabling a rule removes its findings on the next full evaluation.

## Execution

Direct rules run before the privilege snapshot. Relationship rules use that snapshot, then summary rules read current findings. Application privilege excludes hygiene. Application overall scoring preserves the existing separate hygiene score. Persona dimensions reflect linked accounts and registrations. Control findings use the target platform and entity ID as a pair. A custom tenant-specific query should return both `entity_id` and `source_platform_id`. An ambiguous match without a source is skipped.

A PostgreSQL advisory lock serializes publishers. The latest run reports stage times, coverage, per-rule counts and timings, new and removed findings, and process peak resident memory in KiB. The existing findings_created field counts findings written, including refreshes. The new_findings statistic counts inserts. Cancellation is cooperative at stage, rule and write-batch boundaries. Graph writes already committed are retained. Run a full evaluation after an interrupted evaluation.

The Azure scope reuses existing Entra assessments and scores the union of previous Azure targets, new targets and linked personas. It still executes the Azure rule queries across collected Azure evidence. Custom Cypher or explicit dependencies fall back to a full run. Entra collection and the generic incremental scope currently use full evaluation.

## Verification

Run the following from the backend directory with the development environment loaded.

```sh
RUN_NEO4J_TESTS=1 python -m pytest -q
python -m scripts.check_control_rules
python -m scripts.benchmark_risk
```

The graph tests use rollback-only fixtures. The benchmark reads actual inventory and entity handlers and measures the second call. Run it outside a collection or evaluation to avoid measuring contention. The frontend type check is available through `npm run type-check`.

## Development validation on 2026-12-14

The graph contained 18,181 application registrations, including 10 Critical registrations with 12 distinct user owners. All ownership snapshots predate confirmation metadata. All 115 Azure subscriptions had partial coverage. All six previews returned zero qualifying rows. The new rules remain disabled. No Microsoft collection was triggered.

| Repeat evaluation | Rules | Entities scored | Findings written | Inserted | Removed | Wall time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full | 48 | 82,515 | 86,320 | 0 | 0 | 488.77 s |
| Azure | 27 | 3,352 | 0 | 0 | 0 | 13.71 s |

The worker peaked at 216,596 KiB across both runs. Before streaming permission reads the worker peaked at 905,132 KiB. Permission preparation took 270.91 s for 311,732 delegated, 25,600 requested and 1,738 application edges. The graph retained 71,821 direct findings, 14,499 summary findings and 8,887 stale Azure findings. The last pre-migration run reported 23 rules and 79,131 entities. The staged baseline includes the existing Azure catalog, so the two totals cover different rule sets. The repeat run verified stability with the same catalog.

| Warm operation | Latency |
| --- | ---: |
| Users, 50 rows | 25 ms |
| App registrations, 50 rows | 158 ms |
| Azure resources, 50 rows | 841 ms |
| Identities, 50 rows via HTTP | 139 ms |
| Application detail | 534 ms |
| User detail | 94 ms |
| Controlled by | 16 ms |
| Controls | 9 ms |
| Six individual control previews | 10–104 ms |

These are single warm samples, not percentiles. During concurrent evaluation, the Azure page and app detail reached 1,057 ms and 1,050 ms. Column filters that scan all users or groups took several seconds under load. Validate nonempty previews, live ownership changes and complete Azure authorizations before activation.
