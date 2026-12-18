from typing import Optional

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response model for health check."""

    status: str
    postgres_connected: bool
    neo4j_connected: bool
    message: Optional[str] = None


class ErrorResponse(BaseModel):
    """Response model for errors."""

    error: str
    detail: Optional[str] = None
