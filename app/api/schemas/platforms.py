"""
Pydantic schemas for platform management.

Schema Hierarchy:
- PlatformConfigRequest (base) -> EntraIDConfigRequest, SystemConfigRequest
- BasePlatformRequest (base) -> EntraIDPlatformRequest, SystemPlatformRequest
"""

from typing import Literal, Optional, Union, get_args

from app.integrations.entraid.definition import EntraIDPlatform
from app.integrations.system.definition import SystemPlatform
from pydantic import BaseModel, Field, model_validator

# =============================================================================
# Response Schemas (for API responses - existing platform definitions)
# =============================================================================

from app.integrations.azure.definition import AzureConfig, AzurePlatform
from app.integrations.cyera.definition import CyeraConfig, CyeraPlatform

AnyPlatform = Union[
    AzurePlatform,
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

    tenant_id: Optional[str] = None
    sync_users_and_groups: bool = Field(
        False,
        description="Enumerate ALL directory users and groups (not just app owners). "
        "Heavy at scale — off by default.",
    )
    sync_group_memberships: bool = Field(
        True,
        description="Pull group memberships (MEMBER_OF edges). Only applies when "
        "sync_users_and_groups is enabled.",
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


AnyPlatformRequest = Union[EntraIDPlatformRequest, SystemPlatformRequest, AzureRequest, CyeraRequest]

# Mapping from platform_type to request class for dynamic instantiation
AllPlatformRequests = {
    "azure": AzureRequest,
    "cyera": CyeraRequest,
    "entraid": EntraIDPlatformRequest,
    "system": SystemPlatformRequest,
}
