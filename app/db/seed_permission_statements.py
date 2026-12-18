"""Built-in permission risk statements (Unhiro default policy).

Generated from `permission_risk.py`, `microsoft_permissions.py` and the
delegated user-context policy (`delegated_risk.py`), so the defaults stay
reviewable as code. Reconciled into Postgres on startup by
`refresh_seeds.refresh_builtin_permission_statements` (upsert by name, delete
retired built-ins). Users can disable a built-in or duplicate it into an
editable statement; they cannot edit it in place.

Combination is "all matching statements fire, highest wins", so the delegated
statements below are written to be mutually exclusive per grant — the original
function's first-return order is expressed with explicit negations.
"""

from typing import Dict, List, Optional

from app.integrations.entraid.services.delegated_risk import PERMISSION_ROLES
from app.integrations.entraid.services.microsoft_permissions import MICROSOFT_CAPABILITIES
from app.integrations.entraid.services.permission_risk import (
    APPLICATION_HIGH,
    BASIC_DIRECTORY_READ,
    CRITICAL,
    DELEGATED_MEDIUM,
    GRAPH_APP_ID,
    HIGH,
    LOW,
    MEDIUM,
)
from app.services.permission_risk.engine import DEFAULT_SCORES


def graph_capability(name: str, permission_type: str) -> Optional[str]:
    """Capability class of a Graph permission (same precedence as the legacy classifier)."""
    if name in CRITICAL:
        return "critical"
    if name in HIGH or (permission_type == "Application" and name in APPLICATION_HIGH):
        return "high"
    if name in MEDIUM or (permission_type == "Delegated" and name in DELEGATED_MEDIUM):
        return "medium"
    if name in LOW or name in BASIC_DIRECTORY_READ:
        return "low"
    return None


def _fact(fact: str, op: str, value=None) -> Dict:
    node = {"fact": fact, "op": op}
    if value is not None:
        node["value"] = value
    return node


KIND = lambda *kinds: _fact("grant.kind", "in", list(kinds)) if len(kinds) > 1 else _fact("grant.kind", "eq", kinds[0])  # noqa: E731
TENANT_WIDE = _fact("grant.consent_type", "eq", "AllPrincipals")
RESOLVED_USER = {"all": [_fact("grant.consent_type", "eq", "Principal"), _fact("user.exists", "eq", True)]}
UNRESOLVED = {"all": [{"not": TENANT_WIDE}, {"not": RESOLVED_USER}]}


def _statement(name: str, perm: str, ptype: str, level: str, reason: str, condition: Dict, display: str,
               api: str = GRAPH_APP_ID) -> Dict:
    return {
        "name": name,
        "display_name": display,
        "reason": reason,
        "platform_type": "entraid",
        "platform_id": None,
        "api_app_id": api,
        "permission_id": None,
        "permission_name_pattern": perm,
        "permission_type": ptype,
        "condition": condition,
        "risk_level": level,
        "score": DEFAULT_SCORES.get(level, 0) if level != "unknown" else None,
        "enabled": True,
        "builtin": True,
    }


def _delegated_statements(perm: str, base: str, key: str, api: str) -> List[Dict]:
    slug = f"{key}.delegated.{perm}"
    s = lambda suffix, level, reason, *conds: _statement(  # noqa: E731
        f"{slug}.{suffix}", perm, "Delegated", level, reason,
        {"all": [KIND("delegated"), *conds]}, f"{perm} (delegated) — {suffix.replace('_', ' ')}", api,
    )
    if base == "low":
        return [s("consented", "low", "Basic delegated access under the configured policy")]
    out = [
        s("tenant_wide", "high" if base in ("critical", "high") else "medium",
          "Tenant-wide consent; access remains dependent on each user", TENANT_WIDE),
        s("unresolved_user", "unknown", "The authorized user could not be resolved", UNRESOLVED),
    ]
    roles = PERMISSION_ROLES.get(perm) if api == GRAPH_APP_ID else None
    if not roles:
        out.append(s("user", "medium", "Consented access is limited by the user and resource permissions", RESOLVED_USER))
        return out
    roles = sorted(roles)
    complete = _fact("user.roles_complete", "eq", True)
    admin = _fact("user.tenant_wide_role_template_ids", "intersects", roles)
    custom_or_scoped = {"any": [_fact("user.has_custom_role", "eq", True), _fact("user.scoped_role_template_ids", "intersects", roles)]}
    out += [
        s("roles_incomplete", "unknown", "Directory-role collection is incomplete", RESOLVED_USER, {"not": complete}),
        s("admin_user", "high", "Authorized user holds a relevant active tenant-wide administrator role", RESOLVED_USER, complete, admin),
        s("custom_or_scoped_role", "unknown", "Custom or scoped role needs a more detailed authorization assessment",
          RESOLVED_USER, complete, {"not": admin}, custom_or_scoped),
    ]
    plain_user = [RESOLVED_USER, complete, {"not": admin}, {"not": custom_or_scoped}]
    if perm == "Application.ReadWrite.All":
        owns = _fact("user.owned_apps", "gt", 0)
        out += [
            s("app_owner", "medium", "Authorized user owns applications; access may affect those applications", *plain_user, owns),
            s("user", "medium", "Consented user-bound access; no relevant tenant-wide admin role observed", *plain_user, {"not": owns}),
        ]
    else:
        out.append(s("user", "medium", "Consented user-bound access; no relevant tenant-wide admin role observed", *plain_user))
    return out


def build_builtin_statements() -> List[Dict]:
    names = sorted(CRITICAL | HIGH | APPLICATION_HIGH | MEDIUM | DELEGATED_MEDIUM | LOW | BASIC_DIRECTORY_READ)
    capabilities = [
        ("graph", GRAPH_APP_ID, ptype, level, (perm,))
        for ptype in ("Application", "Delegated")
        for perm in names
        if (level := graph_capability(perm, ptype))
    ]
    statements: List[Dict] = []
    for key, api, ptype, level, permissions in [*capabilities, *MICROSOFT_CAPABILITIES]:
        kinds = ("application", "requested") if ptype == "Application" else ("requested",)
        what = "granted or requested" if ptype == "Application" else "requested"
        for perm in permissions:
            statements.append(_statement(
                f"{key}.{ptype.lower()}.{perm}.capability", perm, ptype, level,
                f"Unhiro {key} policy: {level} capability ({ptype.lower()} permission, {what})",
                KIND(*kinds), f"{perm} ({ptype.lower()}) — capability", api,
            ))
            if ptype == "Delegated":
                statements += _delegated_statements(perm, level, key, api)
    return statements


BUILTIN_PERMISSION_STATEMENTS: List[Dict] = build_builtin_statements()
