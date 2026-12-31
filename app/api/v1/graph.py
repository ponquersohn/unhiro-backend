"""Graph explorer endpoints.

Every graph in the UI is built from these: ``seed`` starts a graph at any entity
(lifting accounts and registrations into their identity card), ``expand`` adds one
hop around a node (large relation buckets come back as group nodes), and
``group`` pages through a group's members. Elements are Cytoscape-ready
(``{data: {...}}``); see ``app/services/graph/``.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.db.neo4j import get_neo4j
from app.services.graph import explore

from app.services.graph.catalog import Filters

router = APIRouter()


@router.get("/seed")
def graph_seed(kind: str, id: str, platform_id: Optional[int] = None, neo=Depends(get_neo4j)):
    result = explore.seed(neo, kind, id, platform_id)
    if "choices" in result:
        raise HTTPException(409, detail={"message": "Select a platform first", "choices": result["choices"]})
    return result


@router.get("/expand")
def graph_expand(
    node: str = Query(..., max_length=200, description="elementId of the node to expand"),
    relation: Optional[str] = Query(None, max_length=100),
    outgoing: Optional[bool] = None,
    filters: Filters = Depends(),
    neo=Depends(get_neo4j),
):
    result = explore.expand(neo, node, relation, outgoing, filters)
    if result.pop("missing", False):
        raise HTTPException(404, "This object is no longer in the graph.")
    return result


@router.get("/group")
def graph_group(
    anchor: str = Query(..., max_length=200),
    relation: str = Query(..., max_length=100),
    outgoing: bool = Query(...),
    kind: str = Query(..., max_length=50),
    key: Optional[str] = Query(None, max_length=300),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    search: str = Query("", max_length=200),
    filters: Filters = Depends(),
    neo=Depends(get_neo4j),
):
    return explore.group_page(neo, anchor, relation, outgoing, kind, key, offset, limit, search, filters)
