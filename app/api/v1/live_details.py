"""On-demand details of one account (see `app/services/live_details.py`)."""

import logging

from fastapi import Request, APIRouter, Depends, HTTPException

from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.services import live_details

logger = logging.getLogger(__name__)
router = APIRouter()


def user_account(object_id: str, platform_id: int, neo=Depends(get_neo4j)):
    # Only known accounts are looked up; the ID is never passed on unchecked.
    rows = neo.execute_query(
        """
        MATCH (u:EntraIDUser {object_id: $id, source_platform_id: $platform})
        RETURN u { .object_id, .source_platform_id, .source_tenant_id, .user_principal_name, .mail } AS account
        """,
        {"id": object_id, "platform": platform_id},
    )
    if not rows:
        raise HTTPException(404, "User not found")
    return rows[0]["account"]


@router.get("/live-details/users/{object_id}")
def list_live_sources(request: Request, account=Depends(user_account), db=Depends(get_db)):
    """The sources connected for this user. Reads nothing from them."""
    available = live_details.sources()
    granted = set(request.state.user["capabilities"])
    return [s for s in live_details.offered(db, account) if available[s["key"]].required_capabilities <= granted]


@router.get("/live-details/users/{object_id}/{source}")
def get_live_details(source: str, refresh: bool = False, account=Depends(user_account), db=Depends(get_db)):
    found = live_details.sources().get(source)
    if not found:
        raise HTTPException(404, "Unknown source")
    try:
        return live_details.get(db, found, account, refresh)
    except live_details.LiveDetailsError as error:
        logger.warning("Live details from %s failed: %s", source, type(error.__cause__ or error).__name__)
        raise HTTPException(502, str(error)) from None
