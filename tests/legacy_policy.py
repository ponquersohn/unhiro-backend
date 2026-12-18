"""Frozen copy of the pre-statement hardcoded policy — the parity reference.

Do not use from app code. The built-in permission risk statements must keep
producing exactly these results (tests/test_permission_statement_parity.py).
"""

from app.integrations.entraid.services.delegated_risk import PERMISSION_ROLES
from app.integrations.entraid.services.permission_risk import (  # noqa: F401
    APPLICATION_HIGH, BASIC_DIRECTORY_READ, CRITICAL, DELEGATED_MEDIUM, GRAPH_APP_ID, HIGH, LOW, MEDIUM,
)
from app.services.permission_catalog import permission_catalog

LEVEL_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def classify_permission(permission_id, api_app_id, permission_type):
    info = permission_catalog.lookup_permission(permission_id)
    if api_app_id != GRAPH_APP_ID or info is None or info.permission_type != permission_type:
        return None
    name = info.name
    if name in CRITICAL:
        return "critical"
    if name in HIGH or (permission_type == "Application" and name in APPLICATION_HIGH):
        return "high"
    if name in MEDIUM or (permission_type == "Delegated" and name in DELEGATED_MEDIUM):
        return "medium"
    if name in LOW or name in BASIC_DIRECTORY_READ:
        return "low"
    return None


def delegated_risk(permission, consent_type, user=None, roles=(), roles_complete=False, owned_apps=0):
    """Return an explainable policy estimate, not a complete effective ACL solver.

    Role assignments must include scope. Eligible PIM roles are not active roles.
    Unmapped/custom/scoped roles never establish absence of privilege.
    """
    base = permission.get("risk_level")
    name = permission.get("permission_name")
    if base not in LEVEL_ORDER:
        return "unknown", "Permission capability has not been reviewed"
    if name in BASIC_DIRECTORY_READ or name in LOW or base == "low":
        return "low", "Basic delegated access under the configured policy"
    if consent_type == "AllPrincipals":
        return (
            "high" if base in ("critical", "high") else "medium"
        ), "Tenant-wide consent; access remains dependent on each user"
    if consent_type != "Principal" or user is None:
        return "unknown", "The authorized user could not be resolved"
    relevant = PERMISSION_ROLES.get(name)
    if relevant:
        if not roles_complete:
            return "unknown", "Directory-role collection is incomplete"
        if any(r.get("template_id") in relevant and r.get("scope") == "/" for r in roles):
            return "high", "Authorized user holds a relevant active tenant-wide administrator role"
        if any(
            not r.get("is_builtin", False) or (r.get("template_id") in relevant and r.get("scope") != "/")
            for r in roles
        ):
            return "unknown", "Custom or scoped role needs a more detailed authorization assessment"
        if name == "Application.ReadWrite.All" and owned_apps:
            return "medium", "Authorized user owns applications; access may affect those applications"
        # Absence of an admin role does not prove absence of resource-specific or
        # ownership permissions. Keep a bounded user-context exposure estimate.
        return "medium", "Consented user-bound access; no relevant tenant-wide admin role observed"
    return (
        "medium" if base in ("high", "critical") else base
    ), "Consented access is limited by the user and resource permissions"
