from typing import Any, Dict, List, Literal, Optional

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import Access, PlatformDefinition, PlatformTask
from app.integrations.entraid.api.v1.apps import router as apps
from app.integrations.entraid.api.v1.entities import router as entities
from app.integrations.entraid.api.v1.credentials import router as credentials
from app.integrations.entraid.api.v1.groups import router as groups
from app.integrations.entraid.api.v1.overview import router as overview
from app.integrations.entraid.api.v1.permissions import router as permissions
from app.integrations.entraid.api.v1.service_principals import \
    router as service_principals
from app.integrations.entraid.api.v1.users import router as users
from app.integrations.entraid.tasks.full_poll import FullEntraPollTask
from fastapi import FastAPI
from pydantic import BaseModel, Field


class EntraIdConfig(BaseModel):
    """Azure EntraID platform configuration.

    The client ID and secret come from the assigned credential; the tenant they
    are used against is set here.

    Directory-sync flags gate the optional, expensive full enumeration of users
    and groups inside FullEntraPollTask (off by default — existing platforms keep
    the fast owner-only behavior until an operator opts in).
    """

    tenant_id: Optional[str] = None
    sync_users_and_groups: bool = Field(
        False,
        description="Enumerate ALL directory users and groups (not just app owners).",
    )
    sync_group_memberships: bool = Field(
        True,
        description="Pull group memberships (MEMBER_OF edges); only when "
        "sync_users_and_groups is enabled.",
    )
    collect_attributes: bool = Field(False, description=(
        "Keep additional Entra attributes. Sign-in activity, leave dates and custom security attributes "
        "also need AuditLog.Read.All, User-LifeCycleInfo.Read.All and CustomSecAttributeAssignment.Read.All; "
        "each is skipped without it."))
    attribute_names: List[str] = Field(default_factory=list, description="Graph names to keep; empty keeps all.")

    class Config:
        """Allow extra fields for backward compatibility with old configs."""
        extra = "allow"


class EntraIDPlatform(AuditableSchema):
    """Azure EntraID platform instance schema."""

    id: int
    name: str
    display_name: str
    platform_type: Literal["entraid"] = Field("entraid", description="Platform type identifier")
    enabled: bool
    config: EntraIdConfig = Field(default_factory=EntraIdConfig)
    credential_assignment_mode: str = "basic"

    class Config:
        from_attributes = True

    def to_db(self) -> Dict[str, Any]:
        """Convert platform config to dict for database storage."""
        return self.config.model_dump(exclude_none=False)

    @classmethod
    def from_db(cls, config_dict: Dict[str, Any]) -> "EntraIdConfig":
        """Hydrate platform config from database dict."""
        if not config_dict:
            return EntraIdConfig()
        return EntraIdConfig(**config_dict)


class EntraIdDefinition(PlatformDefinition):
    """Azure EntraID platform definition."""

    relationship_labels = ("EntraIDTenant", "EntraIDUser", "EntraIDGroup", "EntraIDServicePrincipal", "EntraIDAppRegistration", "EntraIDDelegatedGrant")
    relationships = {
        "CONTAINS": "CONTAINS",
        "HAS_REGISTRATION": "HAS_DEFINITION",
        "REALIZES": "INSTANCE_OF",
        "MEMBER_OF": "MEMBER_OF",
        "OWNED_BY": "OWNS",
        "HAS_CREDENTIAL": "HAS_CREDENTIAL",
        "REQUESTS_PERMISSION": "REQUESTS_PERMISSION",
        "GRANTED_APP_ROLE": "GRANTED_PERMISSION",
        "GRANTED_SCOPE": "GRANTED_PERMISSION",
        "HAS_DELEGATED_GRANT": "HAS_GRANT",
        "FOR_USER": "AUTHORIZED_BY",
        "GRANTS_SCOPE": "GRANTS_PERMISSION",
        "TO_RESOURCE": "TARGETS",
        "HAS_DIRECTORY_ROLE": "HAS_GRANT",
        "DEFINED_BY": "PERMISSION_DEFINED_BY",
    }
    reach_provider = "app.integrations.entraid.reach"

    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "inventory.view live_details.view collection.execute")[1]

    platform_type: str = "entraid"
    display_name: str = "Azure EntraID"
    version: str = "1.0.0"
    description: str = "Users, groups, applications and their access in one Microsoft Entra ID tenant."
    access = (
        Access("Directory.Read.All", "Users, groups, applications, owners, consent, directory roles and role assignments."),
        Access("AuditLog.Read.All", "Last sign-in of users, with Collect additional attributes. Also needs Entra ID P1 or P2.", False),
        Access("User-LifeCycleInfo.Read.All", "Leave date of employees, with Collect additional attributes.", False),
        Access("CustomSecAttributeAssignment.Read.All", "Custom security attributes, with Collect additional attributes.", False),
    )
    access_note = ("Grant these as Microsoft Graph application permissions, not delegated ones, and give admin consent. "
                   "Unhiro only reads and never needs a ReadWrite permission. Without an optional permission, only its fields are left out.")
    default_task: Optional[PlatformTask] = FullEntraPollTask()
    available_tasks: List[PlatformTask] = [FullEntraPollTask()]

    @classmethod
    def register_routes(cls, app: FastAPI):
        """Register all API routes with the FastAPI application."""

        app.include_router(entities, prefix=f"{settings.API_PREFIX}/entraid", tags=["Entity Details"])
        app.include_router(overview, prefix=f"{settings.API_PREFIX}/entraid", tags=["Overview"])
        app.include_router(apps, prefix=f"{settings.API_PREFIX}/entraid", tags=["Apps"])
        app.include_router(permissions, prefix=f"{settings.API_PREFIX}/entraid", tags=["Permissions"])
        app.include_router(
            service_principals,
            prefix=f"{settings.API_PREFIX}/entraid",
            tags=["Service Principals"],
        )
        app.include_router(users, prefix=f"{settings.API_PREFIX}/entraid", tags=["Users"])
        app.include_router(groups, prefix=f"{settings.API_PREFIX}/entraid", tags=["Groups"])
        app.include_router(credentials, prefix=f"{settings.API_PREFIX}/entraid", tags=["Credentials"])
