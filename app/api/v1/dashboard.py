"""Read-only dashboard aggregates for the homepage."""

from typing import List

from app.db.neo4j import get_neo4j
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class IdentitiesByPlatformRow(BaseModel):
    label: str
    count: int


class PersonasByTypeRow(BaseModel):
    label: str
    count: int


# Generic/mixin/scope labels that are never the "type" we group by.
_GENERIC_LABELS = "['Persona', 'Identity', 'RiskObject', 'RiskFinding', 'Credential', 'Scope', 'CloudAccount', 'AWSObject', 'AWSResource', 'ADOObject']"

IDENTITIES_BY_PLATFORM_QUERY = f"""
MATCH (i:Persona)-[:HAS_IDENTITY]->(p)
WITH head([l IN labels(p) WHERE NOT l IN {_GENERIC_LABELS}]) AS identity_label, i
RETURN identity_label AS label, count(DISTINCT i) AS count
ORDER BY count DESC
"""

PERSONAS_BY_TYPE_QUERY = f"""
MATCH (p)
WITH p, [l IN labels(p) WHERE NOT l IN {_GENERIC_LABELS}] AS native_labels
WHERE size(native_labels) > 0
RETURN head(native_labels) AS label, count(p) AS count
ORDER BY count DESC
"""


@router.get("/dashboard/identities-by-platform", response_model=List[IdentitiesByPlatformRow])
def identities_by_platform():
    """Distinct identity counts grouped by the platform of their first persona."""
    rows = get_neo4j().execute_query(IDENTITIES_BY_PLATFORM_QUERY)
    return [
        IdentitiesByPlatformRow(label=r.get("label") or "unknown", count=int(r.get("count") or 0))
        for r in rows
    ]


@router.get("/dashboard/personas-by-type", response_model=List[PersonasByTypeRow])
def personas_by_type():
    """Native node counts grouped by primary label, excluding the generic
    spine/mixin/scope labels (Persona, Identity, RiskObject, Credential, …)."""
    rows = get_neo4j().execute_query(PERSONAS_BY_TYPE_QUERY)
    return [
        PersonasByTypeRow(label=r.get("label") or "unknown", count=int(r.get("count") or 0))
        for r in rows
    ]
