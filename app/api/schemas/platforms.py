"""
Pydantic schemas for platform management.

Schema Hierarchy:
- PlatformConfigRequest (base) -> EntraIDConfigRequest, SystemConfigRequest
- BasePlatformRequest (base) -> EntraIDPlatformRequest, SystemPlatformRequest
"""

from typing import Annotated, List, Literal, Optional, Union, get_args

from app.integrations.entraid.definition import EntraIDPlatform
from app.integrations.system.definition import SystemPlatform
from pydantic import BaseModel, Field, model_validator

# =============================================================================
# Response Schemas (for API responses - existing platform definitions)
# =============================================================================

from app.integrations.active_directory.definition import ActiveDirectoryConfig, ActiveDirectoryPlatform
from app.integrations.anthropic.definition import AnthropicConfig, AnthropicPlatform
from app.integrations.aws.definition import AWSConfig, AWSPlatform
from app.integrations.azure_devops.definition import DevOpsConfig, DevOpsPlatform
from app.integrations.azure.definition import AzureConfig, AzurePlatform
from app.integrations.cyera.definition import CyeraConfig, CyeraPlatform

AnyPlatform = Union[
    ActiveDirectoryPlatform,
    AWSPlatform,
    AnthropicPlatform,
    AzurePlatform,
    DevOpsPlatform,
    CyeraPlatform,
    EntraIDPlatform,
    SystemPlatform,
]

AllPlatforms = {cls.model_fields["platform_type"].default: cls for cls in get_args(AnyPlatform)}


# =============================================================================
# Config Request Schemas (for API requests)
# =============================================================================


class PlatformConfigRequest(BaseModel):
    """Base configuration request schema.

    Platform-specific config requests inherit from this.
    Can contain common validation logic in the future.
    """

    class Config:
        # Allow extra fields for backwards compatibility
        extra = "ignore"


class EntraIDConfigRequest(PlatformConfigRequest):
    """EntraID-specific configuration request.

    Authentication is handled via the credential system; these fields gate the
    optional (and expensive) full-directory sync inside the full poll task.
    """

    tenant_id: Optional[str] = Field(
        None, title="Tenant ID", description="The Entra tenant to read. It cannot change later.",
        json_schema_extra={"ui": {"required": True, "immutable": True}},
    )
    sync_users_and_groups: bool = Field(
        False, title="Sync all users and groups",
        description="Read the whole directory, not only application owners. Slow on large tenants.",
        json_schema_extra={"ui": {"section": "Directory"}},
    )
    sync_group_memberships: bool = Field(
        True, title="Sync group memberships",
        description="Read who belongs to each group, so access through groups can be resolved.",
        json_schema_extra={"ui": {"section": "Directory", "when": {"sync_users_and_groups": True}}},
    )
    collect_attributes: bool = Field(
        False, title="Collect additional attributes",
        description="Extra standard fields, last sign-in, on-premises extension attributes 1-15, directory extensions "
        "and custom security attributes of service principals and app registrations, and of users and groups when "
        "the whole directory is read. Saved on each object as extra_<name>. Custom security attributes need "
        "CustomSecAttributeAssignment.Read.All, last sign-in AuditLog.Read.All.",
        json_schema_extra={"ui": {"section": "Attributes"}},
    )
    attribute_names: List[str] = Field(
        default_factory=list, title="Only these attributes",
        description="Graph names, one per line, for example employeeType, extensionAttribute1, signInActivity, "
        "customSecurityAttributes.Security or extension_<app id>_costCenter. A name keeps everything under it. "
        "Leave empty for all.",
        json_schema_extra={"ui": {"section": "Attributes", "when": {"collect_attributes": True}}},
    )



class SystemConfigRequest(PlatformConfigRequest):
    """System platform configuration request.

    System platform is built-in and has no configuration options.
    """



# =============================================================================
# Platform Request Schemas (for API requests)
# =============================================================================


class BasePlatformRequest(BaseModel):
    """Base request schema for creating/updating platforms.

    Contains common fields shared by all platform types.
    Platform-specific requests inherit from this and add typed config.
    """

    display_name: str = Field(..., description="User-friendly name for the platform")
    enabled: bool = Field(True, description="Whether the platform is enabled")
    credential_assignment_mode: str = Field(
        "basic", description="Credential assignment mode (basic, per_task, etc.)"
    )
    credential_id: Optional[int] = Field(
        None, description="Credential ID when using basic assignment mode"
    )

    class Config:
        # Allow extra fields for backwards compatibility with frontend
        extra = "ignore"


class EntraIDPlatformRequest(BasePlatformRequest):
    """Request schema for creating/updating EntraID platform."""

    platform_type: Literal["entraid"] = Field(
        "entraid", description="Platform type identifier"
    )
    config: EntraIDConfigRequest = Field(
        default_factory=EntraIDConfigRequest,
        description="EntraID-specific configuration",
    )


class SystemPlatformRequest(BasePlatformRequest):
    """Request schema for creating/updating System platform."""

    platform_type: Literal["system"] = Field(
        "system", description="Platform type identifier"
    )
    config: SystemConfigRequest = Field(
        default_factory=SystemConfigRequest,
        description="System platform configuration",
    )


# Union type for accepting any platform request
class DevOpsRequest(BasePlatformRequest):
    platform_type: Literal["azure_devops"] = "azure_devops"
    config: DevOpsConfig


class AzureRequest(BasePlatformRequest):
    platform_type: Literal["azure"] = "azure"
    config: AzureConfig

    @model_validator(mode="after")
    def selected_subscriptions(self):
        if self.config.all_subscriptions and self.config.subscriptions:
            raise ValueError("Leave subscriptions empty when collecting all subscriptions")
        if not self.config.all_subscriptions and not self.config.subscriptions:
            raise ValueError("Select subscriptions")
        return self


class CyeraRequest(BasePlatformRequest):
    platform_type: Literal["cyera"] = "cyera"
    config: CyeraConfig = Field(default_factory=CyeraConfig)


class ActiveDirectoryRequest(BasePlatformRequest):
    platform_type: Literal["active_directory"] = "active_directory"
    config: ActiveDirectoryConfig


class AWSRequest(BasePlatformRequest):
    platform_type: Literal["aws"] = "aws"
    config: AWSConfig = Field(default_factory=AWSConfig)


class AnthropicRequest(BasePlatformRequest):
    platform_type: Literal["anthropic"] = "anthropic"
    config: AnthropicConfig


# The discriminator keeps validation errors to the platform type that was sent.
AnyPlatformRequest = Annotated[
    Union[EntraIDPlatformRequest, SystemPlatformRequest, AzureRequest, DevOpsRequest, AWSRequest, CyeraRequest, ActiveDirectoryRequest, AnthropicRequest],
    Field(discriminator="platform_type"),
]

def config_schema(platform_type: str) -> dict:
    """JSON Schema of a platform's settings; the settings form is built from it.

    A property may carry `ui` hints: `section`, `required`, `immutable` (fixed
    after creation), `hidden` (derived by the server), `when` (shown only while
    other settings have these values) and `platform_type` (pick a platform).
    """
    request = AllPlatformRequests[platform_type]
    return request.model_fields["config"].annotation.model_json_schema()


# Mapping from platform_type to request class for dynamic instantiation
AllPlatformRequests = {
    "active_directory": ActiveDirectoryRequest,
    "aws": AWSRequest,
    "azure": AzureRequest,
    "azure_devops": DevOpsRequest,
    "anthropic": AnthropicRequest,
    "cyera": CyeraRequest,
    "entraid": EntraIDPlatformRequest,
    "system": SystemPlatformRequest,
}
