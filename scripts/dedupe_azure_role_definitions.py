"""Collapse per-subscription Azure role definition copies into one node per GUID.

ARM lists every role definition under each subscription's path, so older scans
stored one copy per subscription (127k nodes for ~1.3k definitions). Collection
now keys definitions by ``/providers/microsoft.authorization/roledefinitions/<guid>``
(see ``neo4j_batch_service.role_definition_id``); the next Azure poll converges
on its own. This script does it immediately: for each GUID it creates the
shared node, moves every ``OBSERVED`` (subscription) and ``GRANTS_ROLE``
(assignment) edge onto it, and deletes the copies. Copies whose content differs
are reported and left alone.

Run from the backend directory:
    python -m scripts.dedupe_azure_role_definitions            # dry run
    python -m scripts.dedupe_azure_role_definitions --apply
"""

import argparse
import json
from collections import defaultdict

from app.db.neo4j import get_neo4j
from app.integrations.azure.neo4j_batch_service import opaque, role_definition_id

BATCH = 50
DROP = {"subscription", "parent", "arm_id", "uid", "detail"}


def content(detail: str) -> str:
    data = json.loads(detail or "{}")
    data.pop("id", None)
    return json.dumps(data, sort_keys=True)


def plan(neo, platform):
    copies = defaultdict(list)
    for row in neo.execute_query(
        """MATCH (r:AzureObject:AzureRoleDefinition {source_platform_id:$p})
        WHERE r.arm_id STARTS WITH '/subscriptions/'
        RETURN r.arm_id AS arm, r.detail AS detail""",
        {"p": platform},
    ):
        copies[role_definition_id(row["arm"])].append(row)
    merge, conflicts = {}, {}
    for shared, rows in copies.items():
        variants = {content(r["detail"]) for r in rows}
        (merge if len(variants) == 1 else conflicts)[shared] = [r["arm"] for r in rows]
    return merge, conflicts


def apply(neo, platform, merge):
    items = list(merge.items())
    for start in range(0, len(items), BATCH):
        batch = items[start : start + BATCH]
        with neo.get_session() as session:
            tx = session.begin_transaction()
            try:
                samples = {
                    r["arm"]: r["props"]
                    for r in tx.run(
                        """UNWIND $arms AS arm
                        MATCH (r:AzureObject:AzureRoleDefinition {source_platform_id:$p,arm_id:arm})
                        RETURN arm, properties(r) AS props""",
                        p=platform, arms=[olds[0] for _, olds in batch],
                    ).data()
                }
                rows = []
                for shared, olds in batch:
                    props = {k: v for k, v in samples[olds[0]].items() if k not in DROP}
                    detail = json.loads(samples[olds[0]].get("detail") or "{}")
                    detail["id"] = shared
                    props.update(uid=opaque(platform, shared), detail=json.dumps(detail))
                    rows.append({"arm": shared, "olds": olds, "props": props})
                tx.run(
                    """UNWIND $rows AS row
                    MERGE (n:AzureObject {source_platform_id:$p,arm_id:row.arm})
                    SET n:AzureRoleDefinition, n += row.props
                    WITH n, row
                    UNWIND row.olds AS arm
                    MATCH (old:AzureObject:AzureRoleDefinition {source_platform_id:$p,arm_id:arm})
                    CALL (n, old) {
                        MATCH (s:AzureSubscription)-[:OBSERVED]->(old) MERGE (s)-[:OBSERVED]->(n)
                    }
                    CALL (n, old) {
                        MATCH (a:AzureRoleAssignment)-[:GRANTS_ROLE]->(old) MERGE (a)-[:GRANTS_ROLE]->(n)
                    }
                    DETACH DELETE old""",
                    p=platform, rows=rows,
                ).consume()
                tx.commit()
            except Exception:
                tx.rollback()
                raise
        done = min(start + BATCH, len(items))
        print(f"  {done}/{len(items)} definitions merged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apply", action="store_true", help="write changes (default: dry run)")
    args = parser.parse_args()
    neo = get_neo4j()
    platforms = [r["p"] for r in neo.execute_query(
        "MATCH (r:AzureRoleDefinition) RETURN DISTINCT r.source_platform_id AS p")]
    for platform in platforms:
        merge, conflicts = plan(neo, platform)
        copies = sum(len(v) for v in merge.values())
        print(f"platform {platform}: {copies} copies -> {len(merge)} definitions; {len(conflicts)} with differing content")
        for shared, olds in list(conflicts.items())[:10]:
            print(f"  differing content, left as is: {shared} ({len(olds)} copies)")
        if args.apply and merge:
            apply(neo, platform, merge)
    if not args.apply:
        print("Dry run. Re-run with --apply to write.")


if __name__ == "__main__":
    main()
