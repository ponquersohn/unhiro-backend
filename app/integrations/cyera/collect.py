"""Reads the most exposed Entra users from Cyera.

Cyera returns users ordered by very sensitive records, highest first. Most users
share the same few widely open stores, so the count of the user in the middle of
the list is treated as the shared amount and subtracted. Reading stops where the
rest is below `min_records`.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from app.integrations.cyera.client import IDENTITIES, PAGE, Cyera, CyeraError
from app.services.blast_radius.accounts import Reference

FILTER = {
    "identityTypes": "User",
    "identityProviders": "MicrosoftEntraId",
    "classificationSensitivities": "VerySensitive",
}
PARALLEL = 3
SHARED_STORES = 10
Progress = Callable[[int, str], None]


@dataclass
class Collected:
    total: int = 0  # users who can reach any very sensitive data
    shared_records: int = 0
    deleted: int = 0
    references: List[Reference] = field(default_factory=list)
    facts: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # Cyera uid → facts
    shared_stores: List[Dict[str, Any]] = field(default_factory=list)


def _records(row: Dict[str, Any]) -> int:
    return int(row.get("sensitiveRecords") or 0)


def collect(api: Cyera, min_records: int, progress: Progress = lambda read, message: None) -> Collected:
    result = Collected()

    def page(offset: int, limit: int = PAGE) -> Dict[str, Any]:
        return api.get(IDENTITIES, {**FILTER, "limit": limit, "offset": offset})

    result.total = int(page(0, 1)["total"])
    if not result.total:
        return result
    middle = page(result.total // 2, 1)["results"]
    if not middle:
        raise CyeraError("Cyera returned no user in the middle of the list")
    result.shared_records = _records(middle[0])
    cutoff = result.shared_records + min_records

    previous: Optional[int] = None
    offset, done = 0, False
    with ThreadPoolExecutor(PARALLEL) as pool:
        while not done and offset < result.total:
            offsets = range(offset, min(offset + PARALLEL * PAGE, result.total), PAGE)
            for data in pool.map(page, offsets):
                rows = data["results"]
                if not rows:
                    # The list shrank while reading; nothing follows an empty page.
                    done = True
                    break
                for row in rows:
                    records = _records(row)
                    # Stopping early is only right while the order holds.
                    if previous is not None and records > previous * 1.01:
                        raise CyeraError("Cyera's user list is no longer ordered by sensitive records")
                    previous = records
                    if records < cutoff:
                        done = True
                        break
                    _add(result, row, records)
                if done:
                    break
            offset += PARALLEL * PAGE
            progress(min(offset, result.total), f"Read {len(result.facts):,} users above the shared amount")

    result.shared_stores = _shared_stores(api, middle[0]["uid"])
    return result


def _add(result: Collected, row: Dict[str, Any], records: int) -> None:
    uid = row["uid"]
    if uid in result.facts:
        return  # the list moved between two pages
    if row.get("isDeleted"):
        result.deleted += 1
        return
    result.facts[uid] = {
        "records": records,
        "records_above_shared": records - result.shared_records,
        "trust_level": row.get("trustLevel"),
        "stale": row.get("isStale"),
        "enabled": row.get("isEnabled"),
    }
    result.references.append(
        Reference(uid, row.get("scopeNamespace") or "", row.get("scopeId") or "", row.get("identityIdentifier") or "")
    )


def _shared_stores(api: Cyera, uid: str) -> List[Dict[str, Any]]:
    """The largest stores behind the shared amount, with how many identities reach each.

    Store names are left out: a OneDrive is named after its owner.
    """
    stores: Dict[str, Dict[str, Any]] = {}
    offset = 0
    while True:
        data = api.get(
            f"/v1/identities/{uid}/datastores", {"sensitivities": "VerySensitive", "limit": PAGE, "offset": offset}
        )
        for row in data["results"]:
            stores[row["uid"]] = {
                "uid": row["uid"],
                "type": row.get("infrastructure"),
                "records": int((row.get("recordCountBySensitivity") or {}).get("VerySensitive") or 0),
            }
        offset += PAGE
        if offset >= data["total"] or not data["results"]:
            break
    largest = sorted(stores.values(), key=lambda s: -s["records"])[:SHARED_STORES]

    def reach(store: Dict[str, Any]) -> Dict[str, Any]:
        try:
            count = int(api.get(f"/v1/datastores/{store['uid']}/identities", {"limit": 1})["total"])
        except CyeraError:
            count = None  # extra information; not worth failing the import
        return {**store, "identities": count}

    with ThreadPoolExecutor(PARALLEL) as pool:
        return list(pool.map(reach, largest))
