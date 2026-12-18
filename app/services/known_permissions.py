"""Packaged Entra permission definitions, separate from per-grant risk policy."""

from dataclasses import dataclass

from app.integrations.entraid.services.permission_risk import GRAPH_APP_ID
from app.integrations.entraid.services.powerbi_scopes import (
    LEGACY_SCOPES,
    POWER_BI_APP_ID,
)
from app.services.microsoft_permission_data import DEFINITIONS
from app.services.permission_catalog import permission_catalog

CATALOG_VERSION = 1


@dataclass(frozen=True)
class Definition:
    api_app_id: str
    api_name: str
    permission_type: str
    permission_id: str
    permission_name: str
    admin_consent_required: bool
    description: str = ""


def _definitions():
    # Keep the two Graph indexes separate: some GUIDs exist in both types.
    for index in (permission_catalog.GRAPH_APP_PERMISSIONS, permission_catalog.GRAPH_DELEGATED_PERMISSIONS):
        for p in index.values():
            yield Definition(GRAPH_APP_ID, "Microsoft Graph", p.permission_type, p.permission_id,
                             p.name, p.admin_consent_required, p.description)
    for guid, name in LEGACY_SCOPES.items():
        yield Definition(POWER_BI_APP_ID, "Power BI Service", "Delegated", guid, name, False)
    for api, label, kind, rows in DEFINITIONS:
        for guid, name, admin in rows:
            yield Definition(api, label, kind, guid, name, admin)


BY_ID: dict[tuple[str, str, str], Definition] = {}
BY_NAME: dict[tuple[str, str, str], Definition] = {}
for entry in _definitions():
    key = (entry.api_app_id, entry.permission_type)
    if (*key, entry.permission_id) in BY_ID or (*key, entry.permission_name) in BY_NAME:
        raise ValueError(f"Duplicate permission in {entry.api_name}: {entry.permission_name}")
    BY_ID[*key, entry.permission_id] = entry
    BY_NAME[*key, entry.permission_name] = entry


def by_id(api, kind, guid):
    return BY_ID.get((str(api).lower(), kind, str(guid).lower()))


def by_name(api, kind, name):
    return BY_NAME.get((str(api).lower(), kind, name))
