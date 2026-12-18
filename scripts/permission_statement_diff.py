"""Dry-run the permission statement resolver against the live graph and diff it
with what is stored now (legacy policy). Writes nothing.

Run from the backend root: PYTHONPATH=. python scripts/permission_statement_diff.py [--from-db]
  --from-db   use enabled statements from Postgres instead of the built-in seed list
For REQUESTS_PERMISSION and GRANTED_APP_ROLE edges (never written by the legacy code) the baseline is
the permission's legacy capability level (p.risk_level).
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env")


def main(from_db: bool):
    from app.db.neo4j import get_neo4j
    from app.db.seed_permission_statements import BUILTIN_PERMISSION_STATEMENTS
    from app.integrations.entraid.services import permission_statement_resolver as resolver
    from app.services.permission_risk.engine import CompiledStatement

    neo4j = get_neo4j()
    if from_db:
        from app.db.postgres import SessionLocal
        with SessionLocal() as db:
            statements = resolver.load_statements(db)
    else:
        statements = [CompiledStatement.from_row(s) for s in BUILTIN_PERMISSION_STATEMENTS]

    # Requested edges: compare to legacy capability instead of the (empty) edge value.
    capability = {r["id"]: r["level"] for r in neo4j.execute_query(
        "MATCH (p) WHERE p:EntraIDAppRole OR p:EntraIDOAuthScope RETURN p.permission_id AS id, p.risk_level AS level")}
    summary = resolver.resolve(neo4j, statements=statements, dry_run=True)
    diffs = Counter()
    samples = {}
    for change in summary["changes"]:
        before = change["before"]
        if change["kind"] in ("requested", "application"):
            before = capability.get(change["permission_id"]) or "unknown"
            if before == change["after"]:
                continue
        if change["kind"] == "delegated" and before is None:
            before = "<unset>"
        key = (change["kind"], before, change["after"])
        diffs[key] += 1
        samples.setdefault(key, (change["permission_name"], change["reasons"][:1]))
    for change in summary.get("scope_changes", []):
        key = ("granted_scope", change["before"] or "<unset>", change["after"])
        diffs[key] += 1
    print(json.dumps({"edges": summary["edges"], "scope_rollups": summary["scope_rollups"]}, indent=2))
    print("\nDifferences vs current graph (kind, before → after: count, sample):")
    for (kind, before, after), n in sorted(diffs.items(), key=lambda x: -x[1]):
        print(f"  {kind:14} {before:>9} → {after:<9} {n:>7}  {samples.get((kind, before, after), '')}")
    if not diffs:
        print("  none — identical")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--from-db", action="store_true")
    main(parser.parse_args().from_db)
