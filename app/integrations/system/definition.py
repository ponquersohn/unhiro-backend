"""System platform definition - built-in platform for system operations."""

from typing import Any, Dict, List, Literal, Optional

from app.api.schemas.base import AuditableSchema
from app.integrations.base import PlatformDefinition, PlatformTask
from app.integrations.system.tasks import \
    available_tasks as system_available_tasks
from fastapi import FastAPI
from pydantic import BaseModel, Field


class SystemPlatformConfig(BaseModel):
    """System platform configuration.

    System platform is built-in and doesn't require configuration.
    """

    class Config:
        from_attributes = True


class SystemPlatform(AuditableSchema):
    """System platform instance schema (built-in)."""

    id: int
    name: str
    display_name: str
    platform_type: Literal["system"] = Field("system", description="Platform type identifier")
    enabled: bool
    config: SystemPlatformConfig = Field(default_factory=SystemPlatformConfig)
    credential_assignment_mode: str = "basic"

    class Config:
        from_attributes = True

    def to_db(self) -> Dict[str, Any]:
        """Convert platform config to dict for database storage."""
        return self.config.model_dump(exclude_none=False)

    @classmethod
    def from_db(cls, config_dict: Dict[str, Any]) -> "SystemPlatformConfig":
        """Hydrate platform config from database dict."""
        if not config_dict:
            return SystemPlatformConfig()
        return SystemPlatformConfig(**config_dict)


class SystemDefinition(PlatformDefinition):
    """System platform definition - empty platform for system operations."""

    relationship_labels = ("Persona",)
    relationships = {
        "HAS_IDENTITY": "HAS_ACCOUNT",
        "HAS_FINDING": "HAS_FINDING",
    }

    platform_type: str = "system"
    display_name: str = "System"
    version: str = "1.0.0"
    description: str = "Built-in system platform for system operations and configuration"
    supports_test_connection: bool = False
    supports_default_task: bool = False
    default_task: Optional[PlatformTask] = None
    available_tasks: List[PlatformTask] = system_available_tasks

    @classmethod
    def register_routes(cls, app: FastAPI):
        """Register all API routes with the FastAPI application."""
        # System platform has no routes
