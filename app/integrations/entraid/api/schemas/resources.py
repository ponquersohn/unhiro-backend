"""
Pydantic schemas for REST API resource responses.

Defines response models for apps, permissions, users, groups, etc.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, field_validator

# App Registration Schemas


class DelegatedGrantSummary(BaseModel):
    grant_id: str
    consent_type: str
    user_id: Optional[str] = None
    user_display_name: Optional[str] = None
    user_principal_name: Optional[str] = None
    resource_id: str
    api_name: Optional[str] = None
    permission_id: str
    permission_name: Optional[str] = None
    capability_risk_level: Optional[str] = None
    effective_risk_level: str
    risk_reason: Optional[str] = None
    role_names: List[str] = []
    collected_at: Optional[str] = None
    roles_complete: Optional[bool] = None


class AppRegistrationBase(BaseModel):
    """Base schema for app registration."""
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None

    app_id: str
    object_id: str
    display_name: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    hygiene_risk_level: Optional[str] = None
    hygiene_risk_score: Optional[float] = None
    hygiene_finding_count: Optional[int] = None
    unclassified_permission_count: Optional[int] = None
    created_datetime: Optional[str] = None
    publisher_domain: Optional[str] = None
    sign_in_audience: Optional[str] = None
    description: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    last_seen_at: Optional[str] = None

    # Multi-tenant platform tracking
    source_platform_id: Optional[int] = None
    source_platform_name: Optional[str] = None
    source_platform_type: Optional[str] = None
    source_tenant_id: Optional[str] = None

    @field_validator(
        "created_datetime", "created_at", "updated_at", "last_seen_at", mode="before"
    )
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        # Neo4j DateTime objects have iso_format() method
        if hasattr(value, "iso_format"):
            return value.iso_format()
        # Already a string
        if isinstance(value, str):
            return value
        # Python datetime
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class AppRegistrationSummary(BaseModel):
    unhiro_tags: List[str] = []
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    """Summary schema for app list responses."""

    app_id: str
    object_id: str
    display_name: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    hygiene_risk_level: Optional[str] = None
    hygiene_risk_score: Optional[float] = None
    hygiene_finding_count: Optional[int] = None
    unclassified_permission_count: Optional[int] = None
    permission_count: Optional[int] = None
    owner_count: Optional[int] = None
    has_service_principal: Optional[bool] = None
    active_credential_count: Optional[int] = None
    expired_credential_count: Optional[int] = None
    admin_consent_granted: Optional[bool] = None
    last_seen_at: Optional[str] = None

    # Multi-tenant platform tracking
    source_platform_id: Optional[int] = None
    source_platform_name: Optional[str] = None
    source_tenant_id: Optional[str] = None

    @field_validator("last_seen_at", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class AppRegistrationDetail(AppRegistrationBase):
    """Detailed schema with nested resources."""

    # Additional Entra attributes ({name, value}), when the platform collects them.
    attributes: List[Dict[str, Any]] = []

    permissions: Optional[List["PermissionSummary"]] = None
    owners: Optional[List["OwnerSummary"]] = None
    credentials: Optional[List["CredentialSummary"]] = None
    service_principal: Optional["ServicePrincipalSummary"] = None
    delegated_grants: List[DelegatedGrantSummary] = []
    delegated_grants_total: int = 0


# Permission Schemas


class PermissionBase(BaseModel):
    """
    Base schema for permission (GLOBAL).

    Permissions are now global entities identified by permission_id.
    The same permission exists across all tenants (same UUID).
    Tenant-specific metadata (like consent) is stored on relationships.
    """

    permission_id: str  # Global UUID
    api_name: str
    api_app_id: Optional[str] = None  # App ID of API that defines this permission
    permission_name: str
    permission_type: str
    description: Optional[str] = None
    admin_consent_required: Optional[bool] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

    # NOTE: No source_platform_id - permissions are GLOBAL!

    @field_validator("created_at", "updated_at", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class PermissionSummary(BaseModel):
    """
    Summary schema for permission list responses (GLOBAL view).

    Shows cross-tenant usage - how many apps total use this permission.
    """

    permission_id: str
    api_name: str
    permission_name: str
    permission_type: str
    description: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    # risk_level on the catalog view = observed max across all grants/requests.
    # App-local context: effective level of this app's grant (requested-only → low)
    # and the matched permission-risk-statement reasons behind it.
    effective_risk_level: Optional[str] = None
    risk_reasons: Optional[List[str]] = None
    requested_risk_level: Optional[str] = None
    unclassified_edge_count: Optional[int] = None
    api_app_id: Optional[str] = None
    admin_consent_required: Optional[bool] = None

    # Cross-tenant statistics
    app_count: Optional[int] = None  # Total apps across all tenants
    tenant_count: Optional[int] = None  # How many tenants use this permission

    # Per-app consent state — populated when this summary describes a specific
    # app's requested permission (the REQUESTS_PERMISSION edge's consent_granted).
    # Null in the global catalog view, where consent is per-app, not per-permission.
    admin_consent_granted: Optional[bool] = None

    # NOTE: No source_platform_id - permissions are GLOBAL!
    # Use app_count and tenant_count to see cross-tenant usage


class PermissionDetail(PermissionBase):
    """Detailed permission schema."""

    app_count: Optional[int] = None
    apps_using: Optional[List["AppRegistrationSummary"]] = None
    admin_consent_required: Optional[bool] = None
    category: Optional[str] = None


# Service Principal Schemas


class ServicePrincipalBase(BaseModel):
    """Base schema for service principal."""
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    hygiene_risk_level: Optional[str] = None
    source_platform_id: Optional[int] = None

    object_id: str
    app_id: Optional[str] = None
    display_name: Optional[str] = None
    service_principal_type: Optional[str] = None
    account_enabled: Optional[bool] = None
    app_role_assignment_required: Optional[bool] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    last_seen_at: Optional[str] = None

    @field_validator("created_at", "updated_at", "last_seen_at", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class ServicePrincipalFacts(BaseModel):
    """Computed from the graph, not properties of the service principal."""

    origin: Optional[str] = None
    identity_risk_level: Optional[str] = None
    app_permission_count: int = 0
    delegated_permission_count: int = 0
    azure_access_count: int = 0


class ServicePrincipalFinding(BaseModel):
    name: Optional[str] = None
    risk_level: Optional[str] = None
    category: Optional[str] = None
    from_app: bool = False


class ServicePrincipalPermission(BaseModel):
    name: Optional[str] = None
    api_name: Optional[str] = None
    risk_level: Optional[str] = None
    grant_type: str


class ServicePrincipalOwner(BaseModel):
    object_id: str
    display_name: Optional[str] = None
    user: bool
    account_enabled: Optional[bool] = None


class ServicePrincipalSummary(ServicePrincipalFacts):
    unhiro_tags: List[str] = []
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    """Summary schema for service principal."""

    object_id: str
    app_id: Optional[str] = None
    display_name: Optional[str] = None
    account_enabled: Optional[bool] = None
    service_principal_type: Optional[str] = None
    app_role_assignment_required: Optional[bool] = None
    source_platform_id: Optional[int] = None


class ServicePrincipalDetail(ServicePrincipalFacts, ServicePrincipalBase):
    """Detailed service principal schema."""

    # Additional Entra attributes ({name, value}), when the platform collects them.
    attributes: List[Dict[str, Any]] = []

    app_owner_organization_id: Optional[str] = None
    identity_id: Optional[str] = None
    findings: List[ServicePrincipalFinding] = []
    top_permissions: List[ServicePrincipalPermission] = []
    owners: List[ServicePrincipalOwner] = []
    owner_count: int = 0
    used_by_count: int = 0
    credential_count: int = 0
    expired_credential_count: int = 0

    app: Optional[AppRegistrationSummary] = None


# User Schemas


class UserDirectoryFields(BaseModel):
    """Directory fields the sync stores on every user, and the Data Blast Radius."""

    user_type: Optional[str] = None
    account_enabled: Optional[bool] = None
    department: Optional[str] = None
    job_title: Optional[str] = None
    created_datetime: Optional[str] = None
    last_password_change_datetime: Optional[str] = None
    on_premises_sync_enabled: Optional[bool] = None
    data_blast_radius_level: Optional[str] = None


class UserBase(UserDirectoryFields):
    """Base schema for user."""
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    hygiene_risk_level: Optional[str] = None
    source_platform_id: Optional[int] = None

    object_id: str
    user_principal_name: Optional[str] = None
    display_name: Optional[str] = None
    mail: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    last_seen_at: Optional[str] = None

    @field_validator("created_at", "updated_at", "last_seen_at", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class UserSummary(UserDirectoryFields):
    unhiro_tags: List[str] = []
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    """Summary schema for user."""

    object_id: str
    user_principal_name: Optional[str] = None
    display_name: Optional[str] = None
    mail: Optional[str] = None
    source_platform_id: Optional[int] = None


class UserDetail(UserBase):
    """Detailed user schema."""

    # Additional Entra attributes ({name, value}), when the platform collects them.
    attributes: List[Dict[str, Any]] = []

    data_blast_radius_reasons: Optional[List[str]] = None
    data_blast_radius_evaluated_at: Optional[str] = None
    group_count: int = 0
    directory_role_count: int = 0
    azure_assignment_count: int = 0

    @field_validator("data_blast_radius_evaluated_at", mode="before")
    @classmethod
    def serialize_evaluated_at(cls, value: Any) -> Optional[str]:
        return value if value is None or isinstance(value, str) else value.iso_format()

    owned_apps_count: Optional[int] = None
    owned_apps: Optional[List[AppRegistrationSummary]] = None


# Group Schemas


class GroupBase(BaseModel):
    """Base schema for group."""
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    hygiene_risk_level: Optional[str] = None
    source_platform_id: Optional[int] = None

    object_id: str
    display_name: Optional[str] = None
    mail: Optional[str] = None
    mail_enabled: Optional[bool] = None
    security_enabled: Optional[bool] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    last_seen_at: Optional[str] = None

    @field_validator("created_at", "updated_at", "last_seen_at", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


class GroupSummary(BaseModel):
    unhiro_tags: List[str] = []
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    risk_level: Optional[str] = None
    """Summary schema for group."""

    object_id: str
    display_name: Optional[str] = None
    mail: Optional[str] = None
    source_platform_id: Optional[int] = None


class GroupDetail(GroupBase):
    """Detailed group schema."""

    # Additional Entra attributes ({name, value}), when the platform collects them.
    attributes: List[Dict[str, Any]] = []

    owned_apps_count: Optional[int] = None
    owned_apps: Optional[List[AppRegistrationSummary]] = None


# Owner Schema (polymorphic - can be User or Group)


class OwnerSummary(BaseModel):
    """Summary schema for owner (User or Group)."""

    object_id: str
    display_name: Optional[str] = None
    type: str  # User, Group or Service principal
    user_principal_name: Optional[str] = None  # Only for users
    mail: Optional[str] = None


# Credential Schemas


class CredentialSummary(BaseModel):
    """Summary schema for credentials (certificates and secrets)."""

    key_id: str
    credential_type: str  # "Certificate" or "ClientSecret"
    display_name: Optional[str] = None
    start_datetime: Optional[str] = None
    end_datetime: Optional[str] = None
    days_until_expiration: Optional[int] = None
    is_expired: bool

    @field_validator("start_datetime", "end_datetime", mode="before")
    @classmethod
    def serialize_datetime(cls, value: Any) -> Optional[str]:
        """Convert Neo4j DateTime to ISO format string."""
        if value is None:
            return None
        if hasattr(value, "iso_format"):
            return value.iso_format()
        if isinstance(value, str):
            return value
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)


# Update forward references
AppRegistrationDetail.update_forward_refs()
PermissionDetail.update_forward_refs()
ServicePrincipalDetail.update_forward_refs()
UserDetail.update_forward_refs()
GroupDetail.update_forward_refs()
