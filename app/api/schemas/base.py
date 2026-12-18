"""Base schemas with common fields."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class AuditableSchema(BaseModel):
    """Audit fields mixin (read-only, set by database)."""

    created_at: Optional[datetime] = Field(None, description="Read-only: creation timestamp")
    updated_at: Optional[datetime] = Field(None, description="Read-only: last update timestamp")
    created_by: Optional[int] = Field(None, description="Read-only: user ID who created this")
    updated_by: Optional[int] = Field(None, description="Read-only: user ID who last updated this")
