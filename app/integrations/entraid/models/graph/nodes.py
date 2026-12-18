from typing import Any, ClassVar, Dict, Optional, Tuple

from app.models.graph.base import convert_ms_graph_datetime, get_base_properties
from app.models.graph.identity import Identity
from app.models.graph.labels import LABEL_CLOUD_ACCOUNT, LABEL_CREDENTIAL, LABEL_IDENTITY, LABEL_SCOPE
from app.models.graph.node import GraphNodeData

from .base import EntraIDNode
from .constants import (
    NODE_APP_REGISTRATION,
    NODE_APP_ROLE,
    NODE_CERTIFICATE,
    NODE_CLIENT_SECRET,
    NODE_GROUP,
    NODE_OAUTH_SCOPE,
    NODE_SERVICE_PRINCIPAL,
    NODE_TENANT,
    NODE_USER,
)


def application_registration_props(app_data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract EntraIDAppRegistration node properties from a Graph Application.

    The AppRegistration is a first-class node (the app *definition*), separate
    from the workload Persona anchor and from the per-tenant service principals.
    Accepts both camelCase (raw SDK) and snake_case (collector-serialized).
    """
    redirect_uris: list = []
    web = app_data.get("web") or {}
    spa = app_data.get("spa") or {}
    if isinstance(web, dict) and web.get("redirectUris"):
        redirect_uris.extend(web["redirectUris"])
    if isinstance(spa, dict) and spa.get("redirectUris"):
        redirect_uris.extend(spa["redirectUris"])
    redirect_uris.extend(app_data.get("web_redirect_uris") or [])
    redirect_uris.extend(app_data.get("spa_redirect_uris") or [])

    return {
        "application_object_id": app_data.get("id") or app_data.get("object_id"),
        "app_id": app_data.get("appId") or app_data.get("app_id"),
        "display_name": app_data.get("displayName") or app_data.get("display_name"),
        "publisher_domain": app_data.get("publisherDomain") or app_data.get("publisher_domain"),
        "sign_in_audience": app_data.get("signInAudience") or app_data.get("sign_in_audience"),
        "description": app_data.get("description") or "",
        "redirect_uris": redirect_uris or None,
        "created_datetime": convert_ms_graph_datetime(
            app_data.get("createdDateTime") or app_data.get("created_datetime")
        ),
    }


class EntraIDAppRegistrationNode(EntraIDNode):
    """The application *definition* (requiredResourceAccess, credentials anchor).

    Home-tenant scoped, **not** an Identity. The workload Persona attaches to it
    via HAS_REGISTRATION; the same-tenant service principal links via REALIZES.
    """

    label: ClassVar[str] = NODE_APP_REGISTRATION
    merge_keys: ClassVar[Tuple[str, ...]] = ("application_object_id", "source_platform_id")

    @classmethod
    def from_application_data(
        cls,
        app_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        properties = {
            **application_registration_props(app_data),
            "home_tenant_id": tenant_id,
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDServicePrincipalNode(EntraIDNode, Identity):
    """The actual security principal in a tenant — holds permissions, role
    assignments, OAuth2 grants. An :Identity keyed by app_id (rolls up across
    tenants under one workload Persona)."""

    label: ClassVar[str] = NODE_SERVICE_PRINCIPAL
    merge_keys: ClassVar[Tuple[str, ...]] = ("object_id", "source_platform_id")
    mixin_labels: ClassVar[Tuple[str, ...]] = (LABEL_IDENTITY,)

    @classmethod
    def normalize_identity_key(cls, raw_data: Dict[str, Any]) -> Optional[str]:
        return raw_data.get("appId") or raw_data.get("app_id") or None

    @classmethod
    def from_graph_data(
        cls,
        sp_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        properties = {
            "object_id": sp_data.get("id"),
            "app_id": sp_data.get("appId") or sp_data.get("app_id"),
            "display_name": sp_data.get("displayName") or sp_data.get("display_name"),
            "service_principal_type": sp_data.get("servicePrincipalType")
                or sp_data.get("service_principal_type"),
            "account_enabled": sp_data.get("accountEnabled", sp_data.get("account_enabled", True)),
            "app_role_assignment_required": sp_data.get(
                "appRoleAssignmentRequired",
                sp_data.get("app_role_assignment_required", False),
            ),
            "app_owner_organization_id": sp_data.get("appOwnerOrganizationId")
                or sp_data.get("app_owner_organization_id"),
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDUserNode(EntraIDNode, Identity):
    label: ClassVar[str] = NODE_USER
    merge_keys: ClassVar[Tuple[str, ...]] = ("object_id", "source_platform_id")
    mixin_labels: ClassVar[Tuple[str, ...]] = (LABEL_IDENTITY,)

    @classmethod
    def normalize_identity_key(cls, raw_data: Dict[str, Any]) -> Optional[str]:
        from app.integrations.entraid.person import person_key
        return person_key(raw_data)

    @classmethod
    def from_graph_data(
        cls,
        user_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        properties = {
            "object_id": user_data.get("id"),
            "user_principal_name": user_data.get("userPrincipalName"),
            "display_name": user_data.get("displayName"),
            "mail": user_data.get("mail", ""),
            "user_type": user_data.get("userType", "Member"),
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDGroupNode(EntraIDNode):
    """Container node — not an Identity. Members are linked via HAS_MEMBER edges."""

    label: ClassVar[str] = NODE_GROUP
    merge_keys: ClassVar[Tuple[str, ...]] = ("object_id", "source_platform_id")

    @classmethod
    def from_graph_data(
        cls,
        group_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        properties = {
            "object_id": group_data.get("id"),
            "display_name": group_data.get("displayName"),
            "mail": group_data.get("mail", ""),
            "mail_enabled": group_data.get("mailEnabled", False),
            "security_enabled": group_data.get("securityEnabled", False),
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDTenantNode(EntraIDNode):
    """The tenant boundary — a :Scope:CloudAccount node. Identities, app
    registrations and credentials sit inside it via CONTAINS edges."""

    label: ClassVar[str] = NODE_TENANT
    merge_keys: ClassVar[Tuple[str, ...]] = ("tenant_id",)
    mixin_labels: ClassVar[Tuple[str, ...]] = (LABEL_SCOPE, LABEL_CLOUD_ACCOUNT)

    @classmethod
    def from_platform_context(
        cls,
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        properties = {
            "tenant_id": tenant_id,
            "display_name": platform_name,
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDCertificateNode(EntraIDNode):
    label: ClassVar[str] = NODE_CERTIFICATE
    merge_keys: ClassVar[Tuple[str, ...]] = ("key_id", "source_platform_id")
    mixin_labels: ClassVar[Tuple[str, ...]] = (LABEL_CREDENTIAL,)

    @classmethod
    def from_credential_data(
        cls,
        cert_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        key_id = cert_data.get("keyId")
        if key_id and hasattr(key_id, "__str__"):
            key_id = str(key_id)

        end_datetime = convert_ms_graph_datetime(cert_data.get("endDateTime"))
        properties = {
            "key_id": key_id,
            "thumbprint": cert_data.get("customKeyIdentifier", ""),
            "display_name": cert_data.get("displayName", ""),
            "start_datetime": convert_ms_graph_datetime(cert_data.get("startDateTime")),
            "end_datetime": end_datetime,
            "expires_at": end_datetime,  # uniform :Credential expiry field
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


class EntraIDClientSecretNode(EntraIDNode):
    label: ClassVar[str] = NODE_CLIENT_SECRET
    merge_keys: ClassVar[Tuple[str, ...]] = ("key_id", "source_platform_id")
    mixin_labels: ClassVar[Tuple[str, ...]] = (LABEL_CREDENTIAL,)

    @classmethod
    def from_credential_data(
        cls,
        secret_data: Dict[str, Any],
        platform_id: Optional[int] = None,
        platform_name: Optional[str] = None,
        platform_type: str = "azure",
        tenant_id: Optional[str] = None,
    ) -> GraphNodeData:
        key_id = secret_data.get("keyId")
        if key_id and hasattr(key_id, "__str__"):
            key_id = str(key_id)

        end_datetime = convert_ms_graph_datetime(secret_data.get("endDateTime"))
        properties = {
            "key_id": key_id,
            "display_name": secret_data.get("displayName", ""),
            "start_datetime": convert_ms_graph_datetime(secret_data.get("startDateTime")),
            "end_datetime": end_datetime,
            "expires_at": end_datetime,  # uniform :Credential expiry field
            "hint": secret_data.get("hint", ""),
        }
        return cls._build_node_data(properties, platform_id, platform_name, platform_type, tenant_id)


# Map a raw requiredResourceAccess type / resolved permission_type to its
# catalog node label. "Application"/"Role" → AppRole; "Delegated"/"Scope" → OAuthScope.
def permission_node_label(permission_type: str) -> str:
    if (permission_type or "").lower() in ("application", "role"):
        return NODE_APP_ROLE
    return NODE_OAUTH_SCOPE


class EntraIDPermissionNode(EntraIDNode):
    """Permission catalog node (global UUID, not tenant-specific).

    Split by kind into two labels: ``EntraIDAppRole`` (application permission)
    and ``EntraIDOAuthScope`` (delegated scope). The label is chosen from
    ``permission_type``; both keep ``permission_id`` as the global merge key.
    """

    merge_keys: ClassVar[Tuple[str, ...]] = ("permission_id",)

    @classmethod
    def from_permission_data(
        cls,
        api_name: str,
        permission_name: str,
        permission_type: str,
        permission_id: str,
        api_app_id: str,
        description: str = "",
        admin_consent_required: bool = True,
        risk_score: float = 0.0,
        risk_level: str = "low",
    ) -> GraphNodeData:
        label = permission_node_label(permission_type)
        properties = {
            "permission_id": permission_id,
            "api_name": api_name,
            "api_app_id": api_app_id,
            "permission_name": permission_name,
            "permission_type": permission_type,
            "description": description,
            "admin_consent_required": admin_consent_required,
            "risk_score": risk_score,
            "risk_level": risk_level,
            **get_base_properties(),
        }
        return GraphNodeData(label=label, merge_keys=cls.merge_keys, properties=properties)
