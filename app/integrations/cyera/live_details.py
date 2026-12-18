"""What one user can reach according to Cyera, read live. Works for every user,
not only those above the import's limit."""

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Mapping, Optional

from app.integrations.cyera.client import IDENTITIES, PAGE, Cyera, CyeraError
from app.integrations.cyera.collect import FILTER, PARALLEL
from app.services.live_details import LiveDetailsError, LiveSource, connected, register
from app.services.microsoft import assigned

TASK = "app.integrations.cyera.tasks.import_facts.CyeraImportTask"
MAX_PAGES = 10  # 1,000 stores; a page takes about six seconds
LARGEST = 10
REACH_TTL = 86400  # the same shared stores come back for most users


def _level_records(store: Mapping[str, Any], level: str) -> int:
    return int((store.get("recordCountBySensitivity") or {}).get(level) or 0)


def read(api: Cyera, account: Mapping[str, Any], redis=None) -> Optional[Dict[str, Any]]:
    """None when Cyera has no very sensitive data for this user, or does not know them."""
    identity = None
    for name in dict.fromkeys(filter(None, (account.get("user_principal_name"), account.get("mail")))):
        # A comma separates values in this filter, so such a name cannot be looked up.
        if "," in name:
            continue
        rows = api.get(IDENTITIES, {**FILTER, "identityIdentifier": name, "limit": PAGE})["results"]
        same = [
            r for r in rows
            if not r.get("isDeleted")
            and (r.get("scopeId") or "").lower() == (account.get("source_tenant_id") or "").lower()
        ]
        if len(same) > 1:
            raise LiveDetailsError("Cyera has more than one identity for this user")
        if same:
            identity = same[0]
            break
    if identity is None:
        return None

    path = f"/v1/identities/{identity['uid']}/datastores"

    def page(number: int) -> Dict[str, Any]:
        return api.get(path, {"sensitivities": "VerySensitive", "limit": PAGE, "offset": number * PAGE})

    first = page(0)
    total = int(first["total"])
    pages = min(-(-total // PAGE), MAX_PAGES)
    stores = {s["uid"]: s for s in first["results"]}
    with ThreadPoolExecutor(PARALLEL) as pool:
        for data in pool.map(page, range(1, pages)):
            stores.update({s["uid"]: s for s in data["results"]})
        largest = sorted(stores.values(), key=lambda s: -_level_records(s, "VerySensitive"))[:LARGEST]
    # Up to ten seconds each, so all at once; these calls are far below their rate limit.
    with ThreadPoolExecutor(LARGEST) as pool:
        reach = list(pool.map(lambda s: _reach(api, s["uid"], redis), largest))
    return {
        "records": int(identity.get("sensitiveRecords") or 0),
        "trust_level": identity.get("trustLevel"),
        "stale": identity.get("isStale"),
        "stores_total": total,
        "stores_read": len(stores),
        "stores": [
            {
                "uid": s["uid"],
                "name": s.get("name"),
                "type": s.get("infrastructure"),
                "records": _level_records(s, "VerySensitive"),
                "owner": bool(s.get("isDatastoreOwner")),
                "identities": count,
            }
            for s, count in zip(largest, reach)
        ],
    }


def _reach(api: Cyera, uid: str, redis=None) -> Optional[int]:
    """How many identities reach a store. Not personal data, so it is cached as is."""
    key = f"cyera-store-identities:{uid}"
    if redis is not None and (stored := redis.get(key)) is not None:
        return int(stored)
    try:
        count = int(api.get(f"/v1/datastores/{uid}/identities", {"limit": 1})["total"])
    except CyeraError:
        return None  # extra information
    if redis is not None:
        redis.setex(key, REACH_TTL, count)
    return count


def load(db, account: Mapping[str, Any]) -> Dict[str, Any]:
    from app.integrations.azure.temporary import cache
    from app.integrations.cyera.definition import CyeraConfig

    platforms = connected(db, ["cyera"], TASK)
    if not platforms:
        raise LiveDetailsError("Cyera is not connected")
    for platform in platforms:
        try:
            credential = assigned(db, platform.id, TASK)
        except Exception as error:  # noqa: BLE001 - not a message for the user
            raise LiveDetailsError("The Cyera platform has no usable credential") from error
        region = CyeraConfig(**(platform.config or {})).region
        # One attempt: a person is waiting, and an import may be using the rate limit.
        api = Cyera(credential["client_id"], credential["client_secret"], region, attempts=1)
        try:
            found = read(api, account, cache())
        except CyeraError as error:
            if error.status == 429:
                raise LiveDetailsError("Cyera is busy, try again in a minute") from None
            raise LiveDetailsError("Cyera could not answer") from error
        finally:
            api.close()
        if found:
            return {"found": True, **found}
    return {"found": False}


def available(db, account: Mapping[str, Any]) -> bool:
    return bool(connected(db, ["cyera"], TASK))


CYERA_LIVE = register(
    LiveSource("cyera", "Cyera data access", "The largest sensitive data stores this user can reach", load, available)
)
