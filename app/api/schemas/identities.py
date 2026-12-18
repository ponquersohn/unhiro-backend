"""Pydantic schemas for the cross-platform identity browser endpoints."""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel

IdentityKind = Literal["person", "workload"]


class PersonaRef(BaseModel):
    id: str
    label: str
    display_name: Optional[str] = None
    upn: Optional[str] = None


class IdentityRow(BaseModel):
    direct_risk_level: Optional[str] = None
    inherited_risk_level: Optional[str] = None
    exposure_risk_level: Optional[str] = None
    risk_coverage: Optional[str] = None
    data_blast_radius_level: Optional[str] = None
    id: str
    display_name: str
    kind: IdentityKind
    risk_level: str
    risk_score: float
    personas: List[PersonaRef]
    props: Dict[str, Any]


class IdentityListResponse(BaseModel):
    items: List[IdentityRow]
    skip: int
    limit: int


class OwnerRef(BaseModel):
    id: str
    display_name: Optional[str] = None
    upn: Optional[str] = None


class PermissionRef(BaseModel):
    id: str
    name: Optional[str] = None
    api_name: Optional[str] = None
    permission_type: Optional[str] = None
    risk_level: Optional[str] = None
    risk_score: Optional[float] = None
    admin_consent_required: Optional[bool] = None
    granted: Optional[bool] = None


class CredentialRef(BaseModel):
    key_id: str
    display_name: Optional[str] = None
    start_datetime: Optional[str] = None
    end_datetime: Optional[str] = None
    expires_at: Optional[str] = None
    hint: Optional[str] = None


class LinkedSpRef(BaseModel):
    object_id: str
    display_name: Optional[str] = None
    service_principal_type: Optional[str] = None
    account_enabled: Optional[bool] = None
    source_tenant_id: Optional[str] = None
    source_platform_id: Optional[int] = None
    app_owner_organization_id: Optional[str] = None


class RegistrationRef(BaseModel):
    """The workload's app-definition (EntraIDAppRegistration), when present."""

    application_object_id: Optional[str] = None
    app_id: Optional[str] = None
    display_name: Optional[str] = None
    publisher_domain: Optional[str] = None
    sign_in_audience: Optional[str] = None
    description: Optional[str] = None
    redirect_uris: Optional[List[str]] = None
    created_datetime: Optional[str] = None
    home_tenant_id: Optional[str] = None


class IdentityDetail(BaseModel):
    owners: List[OwnerRef] = []
    permissions: List[PermissionRef] = []
    secrets: List[CredentialRef] = []
    certificates: List[CredentialRef] = []
    linked_sps: List[LinkedSpRef] = []
    # The app-definition arm (workload Personas only); null for persons / SP-only.
    registration: Optional[RegistrationRef] = None
