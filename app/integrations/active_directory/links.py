"""Connect domains that were read separately.

Reading a domain leaves an `ADExternalPrincipal` for every account of another
domain it refers to. Once that domain is in the graph too, everything that points
at the placeholder belongs to the real object.
"""

from typing import Dict

from .graph import KEYS, RELATIONS

BATCH = 2000
KNOWN = """MATCH (e:ADExternalPrincipal) WHERE e.sid STARTS WITH 'S-1-5-21-'
CALL (e) {
    MATCH (c:ADObject {sid: e.sid}) WHERE NOT c:ADExternalPrincipal
    RETURN c ORDER BY c.source_platform_id LIMIT 1
}
RETURN elementId(e) AS placeholder, elementId(c) AS real"""


def move(relation: str, outgoing: bool) -> str:
    old, new = ("(e)-[r:%s]->(x)", "(c)-[n:%s {%s}]->(x)") if outgoing else ("(x)-[r:%s]->(e)", "(x)-[n:%s {%s}]->(c)")
    keys = ", ".join(f"{key}: r.{key}" for key in ("source_platform_id", *KEYS.get(relation, ())))
    return f"""UNWIND $rows AS row
        MATCH (e) WHERE elementId(e) = row.placeholder
        MATCH (c) WHERE elementId(c) = row.real
        MATCH {old % relation}
        MERGE {new % (relation, keys)}
        SET n += properties(r)
        DELETE r
        RETURN count(r) AS count"""


def link(conn) -> Dict[str, int]:
    rows = conn.execute_query(KNOWN)
    moved = 0
    for start in range(0, len(rows), BATCH):
        params = {"rows": rows[start:start + BATCH]}
        for relation in RELATIONS:
            for outgoing in (True, False):
                moved += conn.execute_query(move(relation, outgoing), params)[0]["count"]
        # Only now is nothing left that points at the placeholders.
        conn.execute_query("""UNWIND $rows AS row
            MATCH (e:ADExternalPrincipal) WHERE elementId(e) = row.placeholder
            OPTIONAL MATCH (e)-[:HAS_FINDING]->(f:RiskFinding)
            DETACH DELETE f, e""", params)
    return {"placeholders replaced": len(rows), "relationships moved": moved}
