from typing import ClassVar, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import PlatformDefinition

from .tasks.full_poll import FullAzurePollTask


class AzureConfig(BaseModel):
    linked_platform_id: int
    tenant_id: str = ""
    subscriptions: list[UUID] = Field(default_factory=list)
    all_subscriptions: bool = False
    management_groups: bool = True
    resources: bool = True
    rbac: bool = True
    key_vaults: bool = True
    groups: bool = True
    managed_identities: bool = True
    automatic_risk: bool = True

    @field_validator("subscriptions")
    @classmethod
    def unique_subscriptions(cls, values):
        return list(dict.fromkeys(values))


class AzurePlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    platform_type: Literal["azure"] = "azure"
    enabled: bool
    config: AzureConfig
    credential_assignment_mode: str = "basic"


class AzureDefinition(PlatformDefinition):
    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "inventory.view collection.execute")[1]

    platform_type = "azure"
    display_name = "Microsoft Azure"
    version = "1.0.0"
    description = "Azure Resource Manager inventory and access"
    default_task = FullAzurePollTask()
    available_tasks: ClassVar = [default_task]

    @classmethod
    def register_routes(cls, app):
        from .api import router

        app.include_router(
            router, prefix=settings.API_PREFIX + "/azure", tags=["Azure"]
        )
