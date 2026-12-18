"""
Common query parameters and utilities for REST API endpoints.

Provides reusable pagination, filtering, and sorting parameters.
"""

import logging
from typing import Generic, List, Optional, TypeVar

from fastapi import Query
from neo4j.exceptions import Neo4jError
from pydantic import BaseModel

from app.core.auth import actor
from app.core.config import settings

logger = logging.getLogger(__name__)

T = TypeVar("T")


class PaginationParams(BaseModel):
    """Common pagination parameters."""

    page: int = Query(1, ge=1, description="Page number (starting from 1)")
    page_size: int = Query(50, ge=1, le=100, description="Items per page (max 100)")

    @property
    def skip(self) -> int:
        """Calculate skip value for database query."""
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        """Get limit value for database query."""
        return self.page_size


class SortParams(BaseModel):
    """Common sorting parameters."""

    sort: Optional[str] = Query(None, description="Field to sort by")
    sort_order: str = Query("asc", pattern="^(asc|desc)$", description="Sort order: asc or desc")

    def get_cypher_order(self, node_alias: str = "n") -> str:
        """
        Get Cypher ORDER BY clause.

        Args:
            node_alias: Alias of the node in Cypher query

        Returns:
            Cypher ORDER BY clause or empty string
        """
        if not self.sort:
            return ""

        direction = "DESC" if self.sort_order.lower() == "desc" else "ASC"
        return f"ORDER BY {node_alias}.{self.sort} {direction}"


class FilterParams(BaseModel):
    """Common filtering parameters."""

    search: Optional[str] = Query(None, description="Search text (case-insensitive)")
    risk_level: Optional[str] = Query(
        None,
        pattern="^(critical|high|medium|low)$",
        description="Filter by risk level: critical, high, medium, low",
    )
    risk_score_min: Optional[float] = Query(None, ge=0, le=100, description="Minimum risk score (0-100)")
    risk_score_max: Optional[float] = Query(None, ge=0, le=100, description="Maximum risk score (0-100)")

    def build_cypher_where_clauses(self, node_alias: str = "n", search_fields: Optional[List[str]] = None) -> List[str]:
        """
        Build Cypher WHERE clauses from filter parameters.

        Args:
            node_alias: Alias of the node in Cypher query
            search_fields: List of fields to search in (e.g., ['display_name', 'app_id'])

        Returns:
            List of WHERE clause strings
        """
        clauses = []

        # Search filter
        if self.search and search_fields:
            search_conditions = [f"toLower({node_alias}.{field}) CONTAINS toLower($search)" for field in search_fields]
            clauses.append(f"({' OR '.join(search_conditions)})")

        # Risk level filter
        if self.risk_level:
            clauses.append(f"{node_alias}.risk_level = $risk_level")

        # Risk score filters
        if self.risk_score_min is not None:
            clauses.append(f"{node_alias}.risk_score >= $risk_score_min")

        if self.risk_score_max is not None:
            clauses.append(f"{node_alias}.risk_score <= $risk_score_max")

        return clauses

    def get_cypher_parameters(self) -> dict:
        """
        Get parameters dictionary for Cypher query.

        Returns:
            Dictionary of parameters
        """
        params = {}

        if self.search:
            params["search"] = self.search
        if self.risk_level:
            params["risk_level"] = self.risk_level
        if self.risk_score_min is not None:
            params["risk_score_min"] = self.risk_score_min
        if self.risk_score_max is not None:
            params["risk_score_max"] = self.risk_score_max

        return params


class PaginatedResponse(BaseModel, Generic[T]):
    """Paginated response wrapper for list endpoints."""

    items: List[T]
    total: int
    page: int
    page_size: int
    total_pages: int

    @classmethod
    def create(cls, items: List[T], total: int, page: int, page_size: int):
        """
        Create paginated response.

        Args:
            items: List of items for current page
            total: Total number of items
            page: Current page number
            page_size: Items per page

        Returns:
            PaginatedResponse instance
        """
        total_pages = (total + page_size - 1) // page_size if total > 0 else 0

        return cls(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
        )


def build_cypher_query(
    match_clause: str,
    where_clauses: List[str],
    return_clause: str,
    order_clause: str = "",
    skip: int = 0,
    limit: int = 50,
) -> str:
    """
    Build complete Cypher query with filters, sorting, and pagination.

    Args:
        match_clause: MATCH clause
        where_clauses: List of WHERE conditions
        return_clause: RETURN clause
        order_clause: ORDER BY clause (optional)
        skip: Number of records to skip
        limit: Number of records to return

    Returns:
        Complete Cypher query string
    """
    query_parts = [match_clause]

    if where_clauses:
        query_parts.append("WHERE " + " AND ".join(where_clauses))

    query_parts.append(return_clause)

    if order_clause:
        query_parts.append(order_clause)

    query_parts.append(f"SKIP {skip} LIMIT {limit}")

    return "\n".join(query_parts)


def build_count_query(match_clause: str, where_clauses: List[str]) -> str:
    """
    Build Cypher count query.

    Args:
        match_clause: MATCH clause
        where_clauses: List of WHERE conditions

    Returns:
        Count query string
    """
    query_parts = [match_clause]

    if where_clauses:
        query_parts.append("WHERE " + " AND ".join(where_clauses))

    query_parts.append("RETURN COUNT(*) as count")

    return "\n".join(query_parts)
    return "\n".join(query_parts)


def query_error_message(exc: Exception) -> str:
    """What a query endpoint may tell the caller about a failed user query.

    With UNHIRO_DETAILED_ERRORS the full text is returned. Otherwise only
    errors about the caller's own Cypher (Neo4j client errors and our own
    ValueErrors) are described; anything else is logged and referenced by
    request id.
    """
    if settings.UNHIRO_DETAILED_ERRORS:
        return str(exc)
    if isinstance(exc, Neo4jError) and (exc.code or "").startswith("Neo.ClientError."):
        first = ((exc.message or "").strip().splitlines() or [""])[0]
        return f"{exc.code}: {first}"
    if isinstance(exc, ValueError):
        return str(exc)
    logger.error("Query failed", exc_info=exc)
    return f"Query failed (request {actor.get()[2] or 'unknown'})"
