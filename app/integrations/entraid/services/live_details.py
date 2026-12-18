"""Microsoft Entra details of one user, read live."""

from typing import Any, Dict, Mapping, Optional

import httpx

from app.integrations.entraid.services.graph_http import GRAPH_BASE_URL, GRAPH_SCOPE
from app.services.live_details import LiveDetailsError, LiveSource, connected, register
from app.services.microsoft import assigned, provider

TASK = "app.integrations.entraid.tasks.full_poll.FullEntraPollTask"
FIELDS = {
    "account_enabled": "accountEnabled",
    "employee_id": "employeeId",
    "employee_type": "employeeType",
    "company_name": "companyName",
    "office_location": "officeLocation",
    "country": "country",
    "usage_location": "usageLocation",
    "on_premises_domain_name": "onPremisesDomainName",
    "on_premises_last_sync_datetime": "onPremisesLastSyncDateTime",
    "password_policies": "passwordPolicies",
}


def read(client: httpx.Client, object_id: str) -> Dict[str, Any]:
    def get(path: str, missing_ok: bool = False) -> Optional[Dict[str, Any]]:
        try:
            response = client.get(f"/users/{object_id}{path}")
        except httpx.TransportError:
            raise LiveDetailsError("Microsoft Entra did not answer") from None
        if response.status_code == 404 and missing_ok:
            return None
        if response.status_code == 404:
            raise LiveDetailsError("This user no longer exists in Microsoft Entra")
        if not response.is_success:
            raise LiveDetailsError(f"Microsoft Entra answered with HTTP {response.status_code}")
        return response.json()

    user = get("?$select=" + ",".join(FIELDS.values()))
    manager = get("/manager?$select=id,displayName,userPrincipalName", missing_ok=True)
    licenses = get("/licenseDetails?$select=skuPartNumber")
    return {
        **{name: user.get(field) for name, field in FIELDS.items()},
        "manager": manager and {
            "object_id": manager.get("id"),
            "display_name": manager.get("displayName"),
            "user_principal_name": manager.get("userPrincipalName"),
        },
        "licenses": sorted(x["skuPartNumber"] for x in licenses["value"] if x.get("skuPartNumber")),
    }


def load(db, account: Mapping[str, Any]) -> Dict[str, Any]:
    try:
        token = provider(assigned(db, account["source_platform_id"], TASK)).get_token(GRAPH_SCOPE).token
    except Exception as error:  # noqa: BLE001 - identity errors can quote the request
        raise LiveDetailsError("Could not log in to Microsoft Entra") from error
    with httpx.Client(
        base_url=GRAPH_BASE_URL, headers={"Authorization": "Bearer " + token}, timeout=30.0
    ) as client:
        return read(client, account["object_id"])


def available(db, account: Mapping[str, Any]) -> bool:
    return any(p.id == account["source_platform_id"] for p in connected(db, ["entraid"], TASK))


ENTRA = register(
    LiveSource("entra", "Entra profile", "Manager, office, licenses and sync state from Microsoft Entra", load, available)
)
