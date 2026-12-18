"""
Azure EntraID permission resolution helpers.

The active ingestion pipeline lives in tasks/full_poll.py (batch UNWINDs via
Neo4jBatchService). This module provides the per-permission resolution logic
that pipeline depends on: turning a (resource_app_id, permission_id) pair into a
named permission, and deciding whether admin consent was granted.
"""

import logging
from typing import Any, Dict, Optional, Tuple

from app.integrations.entraid.services.powerbi_scopes import POWER_BI_APP_ID
from app.services.known_permissions import Definition as ResolvedPermission
from app.services.known_permissions import by_id

logger = logging.getLogger(__name__)


# Permission type mapping (requiredResourceAccess "type" → our permission_type)
PERMISSION_TYPE_MAP = {
    "Role": "Application",
    "Scope": "Delegated",
    "Role,Scope": "Application",  # Default to Application if both
}

# Common API ID to name mappings
API_ID_TO_NAME = {
    "00000003-0000-0000-c000-000000000000": "Microsoft Graph",
    "00000002-0000-0000-c000-000000000000": "Azure Active Directory Graph",
    POWER_BI_APP_ID: "Power BI Service",
    "797f4846-ba00-4fd7-ba43-dac1f8f63013": "Azure Service Management",
}


class EntraIdProcessor:
    """Resolves Azure EntraID permissions and admin-consent state."""

    def __init__(
        self,
        neo4j_service,
        collector,
        db_session,
        platform_context: Dict[str, Any],
    ):
        self.neo4j_service = neo4j_service
        self.collector = collector
        self.db_session = db_session
        self.platform_context = platform_context
        self._service_principal_cache: Dict[str, Dict] = {}

        # Consent maps (populated by full_poll in Phase 2):
        # OAuth2 grants: (client_sp_id, resource_sp_id, permission_name) -> True
        self._oauth2_admin_consent_map: Dict[Tuple[str, str, str], bool] = {}
        # App role assignments: (principal_sp_id, app_role_id) -> True
        self._app_role_assignment_map: Dict[Tuple[str, str], bool] = {}

        self._known_apis = dict(API_ID_TO_NAME)

    def check_admin_consent(
        self,
        app_id: str,
        permission_id: str,
        permission_name: str,
        permission_type: str,
        service_principals: Dict[str, Dict[str, Any]],
        resource_app_id: str = "00000003-0000-0000-c000-000000000000",
    ) -> bool:
        """Return True if admin consent has been granted for a permission."""
        sp_data = service_principals.get(app_id)
        if not sp_data:
            return False

        sp_object_id = sp_data.get("object_id")
        if not sp_object_id:
            return False

        if permission_type == "Delegated":
            key = (sp_object_id, resource_app_id, permission_name)
            return key in self._oauth2_admin_consent_map

        elif permission_type == "Application":
            key = (sp_object_id, permission_id)
            return key in self._app_role_assignment_map

        return False

    async def _resolve_permission(
        self, resource_app_id: str, permission_id: str, permission_type: str
    ) -> ResolvedPermission:
        """Resolve by resource and type, then query Entra for uncatalogued IDs."""
        permission_id_str = str(permission_id) if not isinstance(permission_id, str) else permission_id
        resource_app_id_str = str(resource_app_id) if not isinstance(resource_app_id, str) else resource_app_id

        known = by_id(resource_app_id_str, PERMISSION_TYPE_MAP.get(permission_type), permission_id_str)
        if known:
            return known

        cache_key = resource_app_id_str
        if cache_key in self._service_principal_cache:
            sp_data = self._service_principal_cache[cache_key]
        else:
            sp_data = await self.collector.get_service_principal_for_app(resource_app_id_str)
            if sp_data:
                self._service_principal_cache[cache_key] = sp_data
        if not sp_data:
            sp_data = {}

        if permission_type in ["Role", "Role,Scope"]:
            permission_data = self._find_in_app_roles(sp_data, permission_id_str)
        else:
            permission_data = self._find_in_scopes(sp_data, permission_id_str)

        api_name = sp_data.get("displayName") or self._known_apis.get(
            resource_app_id_str, f"API:{resource_app_id_str[:8]}"
        )

        if not permission_data:
            return ResolvedPermission(
                permission_id=permission_id_str,
                permission_name=f"Unknown:{permission_id_str[:8]}",
                permission_type=PERMISSION_TYPE_MAP.get(permission_type, "Application"),
                api_app_id=resource_app_id_str,
                api_name=api_name,
                description=(f"Permission ID not found in {api_name}" if sp_data else f"Service principal not found for {api_name}"),
                admin_consent_required=False,
            )

        return ResolvedPermission(
            permission_id=permission_id_str,
            permission_name=permission_data["name"],
            permission_type=PERMISSION_TYPE_MAP.get(permission_type, "Application"),
            api_app_id=resource_app_id_str,
            api_name=api_name,
            description=permission_data["description"],
            admin_consent_required=permission_data["admin_consent_required"],
        )

    def _find_in_app_roles(self, sp_data: Dict, permission_id: str) -> Optional[Dict]:
        """Find permission in appRoles."""
        for role in sp_data.get("appRoles", []):
            if str(role.get("id")) == str(permission_id):
                return {
                    "name": role.get("value"),
                    "description": role.get("description", ""),
                    "admin_consent_required": True,  # App roles always require admin consent
                }
        return None

    def _find_in_scopes(self, sp_data: Dict, permission_id: str) -> Optional[Dict]:
        """Find permission in oauth2PermissionScopes."""
        for scope in sp_data.get("oauth2PermissionScopes", []):
            if str(scope.get("id")) == str(permission_id):
                return {
                    "name": scope.get("value"),
                    "description": scope.get("adminConsentDescription") or scope.get("userConsentDescription", ""),
                    "admin_consent_required": scope.get("type") == "Admin",
                }
        return None
