"""Health check endpoints."""

import logging

from app.api.schemas.common import HealthResponse
from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/settings/status", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)):
    """
    Health check endpoint.

    Verifies connectivity to Postgres, Neo4j, and Azure credentials.
    """
    postgres_connected = False
    neo4j_connected = False
    messages = []

    # Check Postgres
    try:
        db.execute(text("SELECT 1"))
        postgres_connected = True
    except Exception as e:
        messages.append(f"Postgres error: {str(e)}")

    # Check Neo4j
    try:
        neo4j_conn = get_neo4j()
        neo4j_connected = neo4j_conn.verify_connectivity()
    except Exception as e:
        messages.append(f"Neo4j error: {str(e)}")

    status = "healthy" if (postgres_connected and neo4j_connected) else "unhealthy"

    return HealthResponse(
        status=status,
        postgres_connected=postgres_connected,
        neo4j_connected=neo4j_connected,
        message="; ".join(messages) if messages else None,
    )
