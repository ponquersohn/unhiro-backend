"""Maintain sortable names so inventory expands only the requested page."""


def refresh_identity_names(graph):
    graph.execute_write("""
        MATCH (p:Persona)
        CALL {
            WITH p
            OPTIONAL MATCH (p)-[:HAS_IDENTITY|HAS_REGISTRATION]->(n)
            WHERE trim(n.display_name) <> ''
            WITH p, min(CASE WHEN n:EntraIDAppRegistration THEN trim(n.display_name) END) AS registration,
                 min(trim(n.display_name)) AS account
            SET p.inventory_name=coalesce(registration,account,p.id),
                p.inventory_order=CASE p.kind WHEN 'workload' THEN 0 ELSE 1 END
        } IN TRANSACTIONS OF 2000 ROWS
    """)
