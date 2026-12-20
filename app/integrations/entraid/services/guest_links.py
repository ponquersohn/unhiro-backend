"""Read the home account of external (B2B guest) users; `app/services/people.py` links them.

Graph v1.0 does not say which home account a guest belongs to. The beta API does:
for an accepted guest, `inviteTicket` holds the object ID of the user in the home
tenant. That is undocumented, so this step is additive: if the read fails or the
home tenant is not collected, guests are matched by email.
"""
import asyncio
import logging
import uuid
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

GUESTS_PATH = "/users?$filter=userType eq 'Guest'&$select=id,externalUserState,inviteTicket&$top=999"


def home_object_id(guest: Dict[str, Any]) -> Optional[str]:
    """Home-tenant object ID of an accepted guest, or None if absent or ambiguous."""
    # Pending invitations also carry a GUID, but its meaning there is unverified.
    if (guest.get("externalUserState") or "").lower() != "accepted":
        return None
    tickets = guest.get("inviteTicket") or []
    if isinstance(tickets, dict):
        tickets = [tickets]
    ids = set()
    for ticket in tickets:
        try:
            ids.add(str(uuid.UUID(str(ticket.get("ticket")))))
        except ValueError:
            continue
    return ids.pop() if len(ids) == 1 else None


# Null removes the property, so an ID Entra no longer reports is cleared.
STORE_GUESTS = """
UNWIND $rows AS row
MATCH (u:EntraIDUser {object_id:row.id, source_platform_id:$platform})
SET u.external_user_state = row.state, u.home_object_id = row.home
RETURN count(u) AS count
"""

async def collect_homes(connector, conn, platform_id: int) -> Dict[str, Any]:
    """Read this tenant's guests and store their home IDs."""
    summary: Dict[str, Any] = {"guests": 0, "with_home_id": 0}
    beta = connector.graph.base_url.rsplit("/", 1)[0] + "/beta"
    try:
        rows: List[Dict[str, Any]] = []
        async for page in connector.graph.pages(beta + GUESTS_PATH):
            rows.extend({"id": g["id"], "state": g.get("externalUserState"), "home": home_object_id(g)} for g in page)
        for i in range(0, len(rows), 5_000):
            await asyncio.to_thread(conn.execute_query, STORE_GUESTS, {"rows": rows[i:i + 5_000], "platform": platform_id})
        summary.update(guests=len(rows), with_home_id=sum(r["home"] is not None for r in rows))
    except Exception as exc:
        # Beta data is a bonus: keep the poll going on email matches and stored IDs.
        logger.warning("Guest home IDs unavailable for platform %s: %s", platform_id, exc)
        summary["error"] = str(exc)[:300]
    logger.info("Guest homes: %s", summary)
    return summary
