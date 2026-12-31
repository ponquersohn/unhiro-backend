from typing import ClassVar, Literal

from pydantic import BaseModel, Field, field_validator

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import Access, PlatformDefinition

from .graph import LINKS, NATIVE
from .tasks import DevOpsPollTask


class DevOpsConfig(BaseModel):
    organization: str = Field(
        title="Organization",
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,49}$",
        description="Organization name from dev.azure.com. Fixed after creation.",
        json_schema_extra={"ui": {"required": True, "immutable": True}},
    )
    projects: list[str] = Field(
        title="Projects",
        min_length=1,
        description="Project names or IDs, one per line. Only these projects will be read.",
        json_schema_extra={"ui": {"required": True}},
    )
    linked_platform_id: int = Field(
        title="Linked Entra tenant",
        json_schema_extra={
            "ui": {"platform_type": "entraid", "required": True, "immutable": True}
        },
    )
    tenant_id: str = Field(
        "", title="Tenant ID", json_schema_extra={"ui": {"hidden": True}}
    )

    @field_validator("projects")
    @classmethod
    def validate_projects(cls, values):
        names = [v.strip() for v in values]
        if any(not v or v in (".", "..") or "/" in v or "\\" in v for v in names):
            raise ValueError("Enter project names or IDs")
        return list({v.casefold(): v for v in names}.values())


class DevOpsPlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    enabled: bool
    platform_type: Literal["azure_devops"] = "azure_devops"
    config: DevOpsConfig
    credential_assignment_mode: str = "basic"


class DevOpsDefinition(PlatformDefinition):
    platform_type = "azure_devops"
    display_name = "Azure DevOps"
    description = "Projects, repositories and pipelines, and the Azure access pipelines can use."
    access = (
        Access("Project and Team: Read", "Projects (vso.project)."),
        Access("Graph: Read", "Groups and members (vso.graph)."),
        Access("Identity: Read", "Accounts (vso.identity)."),
        Access("Build: Read", "Pipelines (vso.build)."),
        Access("Code: Read", "Repositories and branch policies (vso.code)."),
        Access("Service Connections: Read", "Service connections (vso.serviceendpoint)."),
        Access("Agent Pools: Read", "Agent pools (vso.agentpools)."),
        Access("Variable Groups: Read", "Names of variable groups; values are never kept (vso.variablegroups_read)."),
        Access("Member Entitlement Management: Read", "Users of the organization (vso.memberentitlementmanagement)."),
    )
    access_note = ("These are the scopes of a personal access token (PAT), which also has the limits of its user. An app registration or "
                   "managed identity has no scopes: add it to the organization and give it read access to each project. "
                   "What the credential cannot read is shown as missing coverage.")
    version = "1.0.0"
    default_task = DevOpsPollTask()
    available_tasks: ClassVar = [default_task]
    supports_test_connection = False
    relationship_labels = ("ADOObject",)
    relationships: ClassVar = {
        **NATIVE,
        **LINKS,
        "ADO_AZURE_ACCESS": "HAS_GRANT",
        "ADO_PREVIOUS": "OBSERVED_IN",
    }
    reach_provider = "app.integrations.azure_devops.reach"

    @classmethod
    def security(cls):
        from app.security.registry import integration

        return integration(cls.platform_type, "inventory.view collection.execute")[1]

    @classmethod
    def register_routes(cls, app):
        from .api import router

        app.include_router(router, prefix=settings.API_PREFIX, tags=["Azure DevOps"])
