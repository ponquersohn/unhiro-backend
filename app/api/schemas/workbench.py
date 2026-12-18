"""
Schemas for the Neo4j query workbench.
"""

from datetime import datetime
from typing import Any, List, Optional

from pydantic import BaseModel, Field, field_validator


class QueryRequest(BaseModel):
    """Request model for executing a Cypher query."""

    query: str = Field(..., description="Cypher query to execute")
    parameters: Optional[dict[str, Any]] = Field(
        default=None, description="Optional parameters for the query"
    )


class QueryResponse(BaseModel):
    """Response model for query execution results."""

    success: bool = Field(..., description="Whether the query executed successfully")
    columns: List[str] = Field(..., description="Column names from the query results")
    rows: List[List[Any]] = Field(..., description="Result rows as list of lists")
    row_count: int = Field(..., description="Number of rows returned")
    execution_time_ms: float = Field(
        ..., description="Query execution time in milliseconds"
    )
    query: str = Field(..., description="The executed query (for reference)")
    error: Optional[str] = Field(
        default=None, description="Error message if query failed"
    )
    graph: Optional[dict[str, Any]] = Field(
        default=None,
        description="Nodes, relationships and paths in the rows as graph elements (see app/services/graph)",
    )


# Saved Query Schemas
class SavedQueryBase(BaseModel):
    """Base schema for saved queries."""

    name: str = Field(..., description="Display name for the query", max_length=200)
    description: Optional[str] = Field(
        None, description="Description of what the query does"
    )
    query: str = Field(..., description="The Cypher query")
    category: str = Field(
        ..., description="Category (e.g., 'Apps', 'Permissions', 'My Queries')"
    )


class SavedQueryCreate(SavedQueryBase):
    """Schema for creating a new saved query."""



class SavedQueryUpdate(BaseModel):
    """Schema for updating a saved query."""

    name: Optional[str] = Field(
        None, description="Display name for the query", max_length=200
    )
    description: Optional[str] = Field(
        None, description="Description of what the query does"
    )
    query: Optional[str] = Field(None, description="The Cypher query")
    category: Optional[str] = Field(None, description="Category")


class SavedQueryResponse(SavedQueryBase):
    """Response schema for a saved query."""

    id: int = Field(..., description="Query ID")
    is_example: bool = Field(
        ..., description="Whether this is an example query (read-only)"
    )
    created_at: datetime = Field(..., description="When the query was created")
    updated_at: datetime = Field(..., description="When the query was last updated")

    class Config:
        from_attributes = True


class SavedQueriesListResponse(BaseModel):
    """Response containing list of saved queries."""

    queries: List[SavedQueryResponse] = Field(..., description="List of saved queries")
