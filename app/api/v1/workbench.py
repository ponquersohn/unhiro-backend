"""
Workbench API routes for executing custom Neo4j queries.
"""

import logging
import re
import time
from typing import Any, Optional

from app.api.common import query_error_message
from app.api.schemas.workbench import (QueryRequest, QueryResponse,
                                       SavedQueriesListResponse,
                                       SavedQueryCreate, SavedQueryResponse,
                                       SavedQueryUpdate)
from app.db.neo4j import Neo4jConnection, get_neo4j
from app.db.postgres import get_db
from app.models.db.savedquery import SavedQuery
from app.services.graph.elements import from_workbench_rows
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

router = APIRouter()

# Keywords that indicate write operations. This is only an early, friendly
# error: the real control is that queries run in a READ transaction
# (Neo4jConnection.read_query), which Neo4j enforces.
WRITE_KEYWORDS = [
    "CREATE",
    "DELETE",
    "SET",
    "REMOVE",
    "MERGE",
    "DETACH",
    "DROP",
    "ALTER",
    "RENAME",
]

# Maximum number of rows to return
MAX_RESULT_ROWS = 1000

# Query timeout in seconds
QUERY_TIMEOUT_SECONDS = 10


def is_read_only_query(query: str) -> bool:
    """
    Check if a Cypher query is read-only.

    Args:
        query: The Cypher query to validate

    Returns:
        True if the query appears to be read-only, False otherwise
    """
    query_upper = query.upper()

    # Check for write operations
    for keyword in WRITE_KEYWORDS:
        # Use word boundaries to avoid false positives
        # (e.g., "CREATE" in a string shouldn't trigger)
        pattern = r"\b" + keyword + r"\b"
        if re.search(pattern, query_upper):
            return False

    return True


def format_query_result_value(value: Any) -> Any:
    """
    Format a Neo4j result value for JSON serialization.

    Args:
        value: The value to format

    Returns:
        JSON-serializable value
    """
    if value is None:
        return None

    # Handle Neo4j DateTime objects
    if hasattr(value, "iso_format"):
        # Neo4j DateTime has iso_format() method
        return value.iso_format()

    # Handle Python datetime objects
    if hasattr(value, "isoformat"):
        return value.isoformat()

    # Handle Neo4j node objects
    if hasattr(value, "__class__") and "Node" in value.__class__.__name__:
        # Convert node to dict of properties, recursively formatting values
        return {k: format_query_result_value(v) for k, v in dict(value).items()}

    # Handle Neo4j relationship objects
    if hasattr(value, "__class__") and "Relationship" in value.__class__.__name__:
        return {
            "type": value.type,
            "properties": {k: format_query_result_value(v) for k, v in dict(value).items()},
        }

    # Handle lists recursively
    if isinstance(value, list):
        return [format_query_result_value(v) for v in value]

    # Handle dicts recursively
    if isinstance(value, dict):
        return {k: format_query_result_value(v) for k, v in value.items()}

    # Return primitive types as-is
    return value


@router.post("/execute", response_model=QueryResponse)
def execute_query(request: QueryRequest) -> QueryResponse:
    """
    Execute a custom Cypher query against the Neo4j database.

    This endpoint allows users to run read-only Cypher queries for ad-hoc analysis.
    Write operations are blocked for security.

    Args:
        request: Query request containing the Cypher query

    Returns:
        Query results with columns and rows

    Raises:
        HTTPException: If query validation fails or execution errors occur
    """
    neo4j = get_neo4j()

    # Validate query is not empty
    if not request.query or not request.query.strip():
        raise HTTPException(status_code=400, detail="Query cannot be empty")

    # Validate query is read-only
    if not is_read_only_query(request.query):
        raise HTTPException(
            status_code=400,
            detail=f"Only read-only queries are allowed. The following operations are blocked: {', '.join(WRITE_KEYWORDS)}",
        )

    # Add LIMIT clause if not present (prevent accidental large result sets)
    query = request.query.strip()
    query_upper = query.upper()
    if "LIMIT" not in query_upper:
        logger.warning(f"Query missing LIMIT clause, adding LIMIT {MAX_RESULT_ROWS}")
        query = f"{query} LIMIT {MAX_RESULT_ROWS}"

    try:
        # Execute query and measure time
        start_time = time.time()
        results = neo4j.read_query(
            query,
            request.parameters or {},
            timeout=QUERY_TIMEOUT_SECONDS,
            include_node_metadata=True,
        )
        execution_time_ms = (time.time() - start_time) * 1000

        # Handle empty results
        if not results:
            return QueryResponse(
                success=True,
                columns=[],
                rows=[],
                row_count=0,
                execution_time_ms=execution_time_ms,
                query=query,
            )

        # Extract column names from first result
        columns = list(results[0].keys())

        # Convert results to list of lists, formatting complex types
        rows = []
        for result in results:
            row = []
            for col in columns:
                value = result.get(col)
                formatted_value = format_query_result_value(value)
                row.append(formatted_value)
            rows.append(row)

        logger.info(f"Query executed successfully: {len(rows)} rows in {execution_time_ms:.2f}ms")

        graph = from_workbench_rows(results)

        return QueryResponse(
            success=True,
            columns=columns,
            rows=rows,
            row_count=len(rows),
            execution_time_ms=execution_time_ms,
            query=query,
            graph=graph if graph["nodes"] else None,
        )

    except Exception as e:
        logger.warning("Workbench query failed: %s", type(e).__name__)
        return QueryResponse(
            success=False,
            columns=[],
            rows=[],
            row_count=0,
            execution_time_ms=0,
            query=query,
            error=query_error_message(e),
        )


@router.get("/queries", response_model=SavedQueriesListResponse)
async def get_saved_queries(
    category: Optional[str] = Query(None, description="Filter by category"),
    is_example: Optional[bool] = Query(None, description="Filter by example status"),
    db: Session = Depends(get_db),
) -> SavedQueriesListResponse:
    """
    Get a list of saved Cypher queries (includes examples and user queries).

    Args:
        category: Optional filter by category
        is_example: Optional filter by example status (True=examples only, False=user queries only)
        db: Database session

    Returns:
        List of saved queries organized by category
    """
    query_filter = db.query(SavedQuery)

    if category:
        query_filter = query_filter.filter(SavedQuery.category == category)

    if is_example is not None:
        query_filter = query_filter.filter(SavedQuery.is_example == is_example)

    # Order by: examples first (alphabetically), then user queries (most recent first)
    queries = query_filter.order_by(SavedQuery.is_example.desc(), SavedQuery.category, SavedQuery.name).all()

    return SavedQueriesListResponse(queries=queries)


@router.post("/queries", response_model=SavedQueryResponse, status_code=201)
async def create_saved_query(query_data: SavedQueryCreate, db: Session = Depends(get_db)) -> SavedQueryResponse:
    """
    Create a new saved query.

    Args:
        query_data: Query data to create
        db: Database session

    Returns:
        Created query
    """
    new_query = SavedQuery(
        name=query_data.name,
        description=query_data.description,
        query=query_data.query,
        category=query_data.category,
        is_example=False,  # User queries are never examples
    )

    db.add(new_query)
    db.commit()
    db.refresh(new_query)

    logger.info(f"Created new saved query: {new_query.name} (ID: {new_query.id})")

    return new_query


@router.put("/queries/{query_id}", response_model=SavedQueryResponse)
async def update_saved_query(
    query_id: int, query_data: SavedQueryUpdate, db: Session = Depends(get_db)
) -> SavedQueryResponse:
    """
    Update an existing saved query.

    Args:
        query_id: Query ID to update
        query_data: Query data to update
        db: Database session

    Returns:
        Updated query

    Raises:
        HTTPException: If query not found or is an example (read-only)
    """
    saved_query = db.query(SavedQuery).filter(SavedQuery.id == query_id).first()

    if not saved_query:
        raise HTTPException(status_code=404, detail=f"Query with ID {query_id} not found")

    if saved_query.is_example:
        raise HTTPException(status_code=403, detail="Cannot modify example queries")

    # Update fields if provided
    if query_data.name is not None:
        saved_query.name = query_data.name
    if query_data.description is not None:
        saved_query.description = query_data.description
    if query_data.query is not None:
        saved_query.query = query_data.query
    if query_data.category is not None:
        saved_query.category = query_data.category

    db.commit()
    db.refresh(saved_query)

    logger.info(f"Updated saved query: {saved_query.name} (ID: {saved_query.id})")

    return saved_query


@router.delete("/queries/{query_id}", status_code=204)
async def delete_saved_query(query_id: int, db: Session = Depends(get_db)):
    """
    Delete a saved query.

    Args:
        query_id: Query ID to delete
        db: Database session

    Raises:
        HTTPException: If query not found or is an example (read-only)
    """
    saved_query = db.query(SavedQuery).filter(SavedQuery.id == query_id).first()

    if not saved_query:
        raise HTTPException(status_code=404, detail=f"Query with ID {query_id} not found")

    if saved_query.is_example:
        raise HTTPException(status_code=403, detail="Cannot delete example queries")

    db.delete(saved_query)
    db.commit()

    logger.info(f"Deleted saved query: {saved_query.name} (ID: {saved_query.id})")
