"""Tenant overview for Inventory -> Microsoft Entra ID -> Overview."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.integrations.entraid.services import overview as _builder  # noqa: F401  (registers the builder)
from app.models.db import Platform
from app.services import overview as overviews

router = APIRouter()


@router.get("/overview")
def overview(
    platform_id: Optional[int] = Query(None, description="Entra ID platform; omit for every tenant"),
    refresh: bool = False,
    db=Depends(get_db),
    graph=Depends(get_neo4j),
):
    if platform_id is None:
        return overviews.get(graph, "entraid", overviews.ALL, refresh)
    platform = db.get(Platform, platform_id)
    if not platform or platform.platform_type != "entraid":
        raise HTTPException(404, "Entra ID platform not found")
    return overviews.get(graph, "entraid", platform_id, refresh)
