"""Writes one source's facts on accounts. A source only touches its own properties."""

from typing import Any, Dict, Iterable, List, Mapping

from app.services.blast_radius.sources import Source

BATCH = 2000


def _remove(source: Source) -> str:
    return ", ".join(f"a.{name}" for name in source.properties)


def save(neo4j, source: Source, platform_id: int, run: str, accounts: Mapping[str, Mapping[str, Any]]) -> None:
    """Store a COMPLETE import, then clear this platform's facts it did not mention.

    `accounts` maps element ID to facts. Call it only after collection finished;
    a partial import must not reach this function.
    """
    allowed = {f.name for f in source.facts}
    rows: List[Dict[str, Any]] = []
    for element_id, facts in accounts.items():
        if unknown := set(facts) - allowed:
            raise ValueError(f"Unregistered {source.key} facts: {sorted(unknown)}")
        # A null removes a fact the source no longer reports.
        rows.append({"id": element_id, "facts": {source.prop(n): facts.get(n) for n in allowed}})
    for start in range(0, len(rows), BATCH):
        neo4j.execute_query(
            f"""
            UNWIND $rows AS row
            MATCH (a:Identity) WHERE elementId(a) = row.id
            SET a += row.facts, a.{source.prop('run')} = $run,
                a.{source.prop('platform_id')} = $platform,
                a.{source.prop('observed_at')} = datetime()
            """,
            {"rows": rows[start : start + BATCH], "run": run, "platform": platform_id},
        )
    neo4j.execute_query(
        f"""
        MATCH (a:Identity)
        WHERE a.{source.prop('platform_id')} = $platform AND a.{source.prop('run')} <> $run
        REMOVE {_remove(source)}
        """,
        {"platform": platform_id, "run": run},
    )


def clear_platform(neo4j, sources: Iterable[Source], platform_id: int) -> None:
    """Remove everything a deleted platform wrote."""
    for source in sources:
        neo4j.execute_query(
            f"MATCH (a:Identity) WHERE a.{source.prop('platform_id')} = $platform REMOVE {_remove(source)}",
            {"platform": platform_id},
        )
