"""Runs the rules over all sources' facts and stores one result per account and persona."""

import logging
import uuid
from collections import Counter
from typing import Any, Dict, List

from app.services.blast_radius import rules as rule_engine
from app.services.blast_radius.sources import all_sources, facts_from_properties

logger = logging.getLogger(__name__)

RESULT = ("level", "reasons", "sources", "evaluated_at", "run")
BATCH = 2000
_REMOVE = ", ".join(f"n.data_blast_radius_{name}" for name in RESULT)


def calculate(neo4j, db) -> Dict[str, int]:
    """Recalculate every account. Returns the number of accounts per level."""
    from app.integrations.azure.temporary import cache

    # Two sources may finish together; the later one must see the earlier facts.
    with cache().lock("blast-radius-calculation", timeout=900, blocking_timeout=900):
        return _calculate(neo4j, rule_engine.load(db))


def _calculate(neo4j, rules: List[rule_engine.Rule]) -> Dict[str, int]:
    run = str(uuid.uuid4())
    sources = all_sources().values()
    has_facts = " OR ".join(f"a.{s.prop('run')} IS NOT NULL" for s in sources)
    wanted = ", ".join(f".{name}" for s in sources for name in s.properties)
    levels: Counter = Counter()
    rows: List[Dict[str, Any]] = []
    for row in neo4j.execute_query(
        f"MATCH (a:Identity) WHERE {has_facts} RETURN elementId(a) AS id, a {{{wanted}}} AS properties"
    ):
        facts = facts_from_properties(row["properties"])
        result = rule_engine.evaluate(rules, facts)
        if result.level:
            levels[result.level] += 1
            rows.append({"id": row["id"], "level": result.level, "reasons": result.reasons, "sources": sorted(facts)})

    for start in range(0, len(rows), BATCH):
        neo4j.execute_query(
            """
            UNWIND $rows AS row
            MATCH (n:Identity) WHERE elementId(n) = row.id
            SET n.data_blast_radius_level = row.level, n.data_blast_radius_reasons = row.reasons,
                n.data_blast_radius_sources = row.sources, n.data_blast_radius_evaluated_at = datetime(),
                n.data_blast_radius_run = $run
            """,
            {"rows": rows[start : start + BATCH], "run": run},
        )
    stale = "WHERE n.data_blast_radius_run IS NOT NULL AND n.data_blast_radius_run <> $run REMOVE " + _REMOVE
    neo4j.execute_query(f"MATCH (n:Identity) {stale}", {"run": run})
    neo4j.execute_query(
        """
        MATCH (n:Persona)-[:HAS_IDENTITY]->(a:Identity)
        WHERE a.data_blast_radius_run = $run
        WITH n, max([i IN range(0, size($levels) - 1) WHERE $levels[i] = a.data_blast_radius_level][0]) AS highest
        SET n.data_blast_radius_level = $levels[highest], n.data_blast_radius_evaluated_at = datetime(),
            n.data_blast_radius_run = $run
        """,
        {"run": run, "levels": list(rule_engine.LEVELS)},
    )
    neo4j.execute_query(f"MATCH (n:Persona) {stale}", {"run": run})
    logger.info("Data blast radius: %s", dict(levels))
    return dict(levels)
