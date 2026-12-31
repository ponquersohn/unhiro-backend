from typing import ClassVar, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import Access, PlatformDefinition

from .tasks.full_poll import FullAzurePollTask


def _collect(title: str, description: str):
    return Field(True, title=title, description=description, json_schema_extra={"ui": {"section": "What to collect"}})


class AzureConfig(BaseModel):
    linked_platform_id: int = Field(
        title="Linked Entra tenant", description="Azure principals are matched to the accounts of this tenant. It cannot change later.",
        json_schema_extra={"ui": {"platform_type": "entraid", "required": True, "immutable": True}},
    )
    tenant_id: str = Field("", title="Tenant ID", json_schema_extra={"ui": {"hidden": True}})
    all_subscriptions: bool = Field(
        False, title="All enabled subscriptions", description="Find the tenant's subscriptions at the start of every run.",
        json_schema_extra={"ui": {"section": "Subscriptions"}},
    )
    subscriptions: list[UUID] = Field(
        default_factory=list, title="Subscription IDs", description="One per line, or separated by commas.",
        json_schema_extra={"ui": {"section": "Subscriptions", "required": True, "when": {"all_subscriptions": False}}},
    )
    management_groups: bool = _collect("Management groups", "The hierarchy above subscriptions and access inherited from it.")
    resources: bool = _collect("Resources", "Resource groups and resources.")
    rbac: bool = _collect("Roles and assignments", "Role definitions, assignments, eligibilities and denies.")
    key_vaults: bool = _collect("Key vaults", "Vaults and their access policies.")
    groups: bool = _collect("Access through groups", "Follow group memberships of the linked tenant when resolving access.")
    managed_identities: bool = _collect("Managed identities", "Link managed identities to their service principals.")
    automatic_risk: bool = Field(
        True, title="Evaluate risk after collection", json_schema_extra={"ui": {"section": "After collection"}},
    )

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
    relationship_labels = ("AzureObject",)
    relationships = {
        "AZURE_CLUSTER_ADMIN": "HAS_GRANT",
        "CONTAINS": "CONTAINS",
        "HAS_AZURE_ASSIGNMENT": "HAS_GRANT",
        "GRANTS_ROLE": "GRANTS_ROLE",
        "AT_SCOPE": "SCOPED_TO",
        "DENIES_AT": "DENIES_AT",
        "HAS_ACCESS_POLICY": "HAS_POLICY",
        "GRANTS_TO": "HAS_GRANT",
        "USES_MANAGED_IDENTITY": "RUNS_AS",
        "OBSERVED": "OBSERVED_IN",
    }
    reach_provider = "app.integrations.azure.reach"

    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "inventory.view collection.execute")[1]

    platform_type = "azure"
    display_name = "Microsoft Azure"
    version = "1.0.0"
    description = "Azure subscriptions, resources, and who has access to them."
    access = (
        Access("Reader", "Azure role on the tenant root management group, or on each subscription to collect."),
    )
    access_note = ("At the root management group, Reader also covers subscriptions created later. Unhiro only reads and never needs "
                   "Contributor or Owner. Eligible access (PIM) can only be read if the tenant has Entra ID P2 or Entra ID Governance.")
    default_task = FullAzurePollTask()
    available_tasks: ClassVar = [default_task]

    @classmethod
    def register_routes(cls, app):
        from .api import router

        app.include_router(
            router, prefix=settings.API_PREFIX + "/azure", tags=["Azure"]
        )
