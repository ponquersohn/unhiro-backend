"""Resolve a collected identity for an AskAI graph action."""

from app.db.neo4j import get_neo4j


def resolve_graph_identity(name_or_id: str) -> dict:
    term = name_or_id.strip() if isinstance(name_or_id, str) else ""
    if not term or len(term) > 200:
        return {"error": "Provide the identity's exact display name or Unhiro identity ID."}

    graph = get_neo4j()
    exact_id = graph.read_query(
        "MATCH (p:Persona {id: $term}) RETURN p.id AS id LIMIT 2", {"term": term}, timeout=6,
    )
    matches = exact_id or graph.read_query(
        """
        MATCH (p:Persona)
        WHERE p.id IS NOT NULL AND (
            toLower(p.inventory_name) = $name OR EXISTS {
                MATCH (p)-[:HAS_IDENTITY|HAS_REGISTRATION]->(account)
                WHERE toLower(account.display_name) = $name OR toLower(account.user_principal_name) = $name
            }
        )
        RETURN DISTINCT p.id AS id LIMIT 2
        """,
        {"name": term.lower()}, timeout=6,
    )
    if not matches:
        return {"error": "No match. Ask for the exact display name or Unhiro identity ID."}
    if len(matches) > 1:
        return {"error": "Multiple identities match. Ask for the Unhiro identity ID before adding one."}
    return matches[0]
