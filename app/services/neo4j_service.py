"""
Neo4j service for managing nodes and relationships.

This service handles creating, updating, and querying nodes and relationships
in Neo4j with proper timestamp tracking for change detection.
"""

import logging
from typing import Any, Dict, List, Optional

from app.db.neo4j import Neo4jConnection
from app.models.graph.base import get_base_properties
from app.models.graph.node import GraphNodeData

logger = logging.getLogger(__name__)


def _mixin_clause(var: str, mixin_labels) -> str:
    """Build a ``SET var:Mixin1:Mixin2`` clause (empty string when none)."""
    if not mixin_labels:
        return ""
    return f"SET {var}" + "".join(f":{m}" for m in mixin_labels)


class Neo4jService:
    """Service for Neo4j operations."""

    def __init__(self, neo4j_conn: Neo4jConnection):
        self.conn = neo4j_conn

    def create_or_update_node(
        self,
        node_or_label,
        composite_key: Dict[str, Any] = None,
        properties: Dict[str, Any] = None,
    ) -> bool:
        """
        Create or update any node.

        Preferred call form:
            is_new = service.create_or_update_node(node)   # node: GraphNodeData

        Legacy call form (still accepted):
            is_new = service.create_or_update_node(label, composite_key, properties)
        """
        mixin_labels: tuple = ()
        if isinstance(node_or_label, GraphNodeData):
            node = node_or_label
            label = node.label
            composite_key = node.composite_key
            properties = node.properties
            mixin_labels = node.mixin_labels
        else:
            label = node_or_label

        existing = self._get_node_by_composite_key(label, composite_key)
        if existing:
            properties.update(get_base_properties(existing))
            self._update_node_by_composite_key(label, composite_key, properties, mixin_labels)
            return False
        self._create_node(label, properties, mixin_labels)
        return True

    def create_relationship(
        self,
        from_label: str,
        from_property: str,
        from_value: str,
        rel_type: str,
        to_label: str,
        to_property: str,
        to_value: str,
        rel_props: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Create a relationship between two nodes (single-property MATCH on each side)."""
        props = rel_props or {}
        props.update(get_base_properties())

        query = f"""
        MATCH (a:{from_label} {{{from_property}: $from_value}})
        MATCH (b:{to_label} {{{to_property}: $to_value}})
        MERGE (a)-[r:{rel_type}]->(b)
        SET r += $props
        """

        self.conn.execute_write(
            query,
            {
                "from_value": from_value,
                "to_value": to_value,
                "props": props,
            },
        )

    def _get_node_by_property(self, label: str, property_name: str, property_value: str) -> Optional[Dict[str, Any]]:
        """Get a node by a specific property."""
        query = f"""
        MATCH (n:{label} {{{property_name}: $value}})
        RETURN n
        """
        results = self.conn.execute_query(query, {"value": property_value})

        if results and len(results) > 0:
            return results[0].get("n", {})

        return None

    def _create_node(self, label: str, properties: Dict[str, Any], mixin_labels=()) -> None:
        """Create a new node, stamping any cross-cutting mixin labels."""
        mixin = _mixin_clause("n", mixin_labels)
        query = f"""
        CREATE (n:{label})
        SET n = $props
        {mixin}
        """
        self.conn.execute_write(query, {"props": properties})

    def _update_node(
        self,
        label: str,
        property_name: str,
        property_value: str,
        properties: Dict[str, Any],
    ) -> None:
        """Update an existing node."""
        query = f"""
        MATCH (n:{label} {{{property_name}: $value}})
        SET n += $props
        """
        self.conn.execute_write(query, {"value": property_value, "props": properties})

    def _get_node_by_composite_key(self, label: str, key_properties: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Get a node by composite key (for multi-tenant lookups)."""
        where_clauses = [f"n.{key} = ${key}" for key in key_properties.keys()]
        where_clause = " AND ".join(where_clauses)

        query = f"""
        MATCH (n:{label})
        WHERE {where_clause}
        RETURN n
        """

        results = self.conn.execute_query(query, key_properties)

        if results and len(results) > 0:
            return results[0].get("n", {})

        return None

    def _update_node_by_composite_key(
        self, label: str, key_properties: Dict[str, Any], properties: Dict[str, Any], mixin_labels=()
    ) -> None:
        """Update a node identified by composite key, (re-)stamping mixin labels."""
        where_clauses = [f"n.{key} = ${key}" for key in key_properties.keys()]
        where_clause = " AND ".join(where_clauses)
        mixin = _mixin_clause("n", mixin_labels)

        query = f"""
        MATCH (n:{label})
        WHERE {where_clause}
        SET n += $props
        {mixin}
        """

        params = {**key_properties, "props": properties}
        self.conn.execute_write(query, params)
