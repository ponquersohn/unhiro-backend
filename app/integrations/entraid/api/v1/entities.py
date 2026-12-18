"""Uniform read-only pages for native inventory entities and their references."""

from fastapi import APIRouter, Depends, Query, HTTPException
from app.db.neo4j import get_neo4j
from app.integrations.entraid.services.entity_details import entity_details, locate, relationship_page
from app.services.graph.finding import finding_graph

router = APIRouter()


@router.get("/entity-details")
def get_entity_details(kind: str, id: str, platform_id: int | None = None, neo=Depends(get_neo4j)):
    return entity_details(neo, kind, id, platform_id)


@router.get("/entity-finding-graph")
def get_entity_finding_graph(kind: str, id: str, finding_id: str, platform_id: int | None = None, neo=Depends(get_neo4j)):
    return finding_graph(neo, kind, id, finding_id, platform_id)


@router.get("/entity-relationships")
def get_entity_relationships(
    kind: str,
    id: str,
    platform_id: int | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    search: str = Query("", max_length=200),
    relation: str = Query("", max_length=100),
    neo=Depends(get_neo4j),
):
    entity, choices = locate(neo, kind, id, platform_id)
    if not entity:
        raise HTTPException(409, detail={"message": "Select a platform first", "choices": choices})
    return relationship_page(neo, entity, offset, limit, search, relation)
