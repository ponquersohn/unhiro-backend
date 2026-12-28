"""Workload identities for AWS users and roles that are not a person.

People are matched in `services/people.py`, before this runs. Roles that AWS or Identity
Center create are left out: they are neither a workload of the organization nor a person.
"""

from typing import Dict

PREFIX = "aws:"


def link(conn) -> Dict[str, int]:
    with conn.get_session() as session:
        def run(query):
            return session.run(query, prefix=PREFIX).consume().counters

        run("""MATCH (w:Persona {kind: 'workload'})-[r:HAS_IDENTITY]->(i:AWSIAMUser)
            WHERE EXISTS { (:Persona {kind: 'person'})-[:HAS_IDENTITY]->(i) } DELETE r""")
        added = run("""MATCH (i:AWSIAMUser|AWSIAMRole)
            WHERE coalesce(i.role_kind, 'role') = 'role' AND NOT EXISTS { (:Persona)-[:HAS_IDENTITY]->(i) }
            CALL (i) {
                // A read of the platform may have removed the object since it was matched.
                UNWIND [i.object_id] AS id
                WITH id WHERE id IS NOT NULL
                MERGE (p:Persona {id: $prefix + id})
                ON CREATE SET p.kind = 'workload', p.created_at = datetime()
                SET p.updated_at = datetime()
                MERGE (p)-[:HAS_IDENTITY]->(i)
            } IN TRANSACTIONS OF 2000 ROWS""").relationships_created
        gone = "MATCH (p:Persona {kind: 'workload'}) WHERE p.id STARTS WITH $prefix AND NOT (p)--(:AWSObject) "
        run(gone + """MATCH (p)-[:HAS_FINDING]->(f:RiskFinding)
            CALL (f) { DETACH DELETE f } IN TRANSACTIONS OF 1000 ROWS""")
        removed = run(gone + "CALL (p) { DETACH DELETE p } IN TRANSACTIONS OF 1000 ROWS").nodes_deleted
    return {"workloads": added, "workloads removed": removed}
