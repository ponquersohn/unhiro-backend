"""Celery task: apply tag rules right after one changes, without a whole risk evaluation."""

import logging

from sqlalchemy import text

from app.workers.worker_config import app as celery_app

logger = logging.getLogger(__name__)
# The risk engine's lock: tags are not written while an evaluation writes them.
EVALUATION_LOCK = 72609412


@celery_app.task(name="app.integrations.risk.tasks.tagging.apply_tags", max_retries=0)
def apply_tags() -> dict:
    from app.db.neo4j import get_neo4j
    from app.db.postgres import SessionLocal
    from app.services.tagging import apply_all

    with SessionLocal() as db:
        with db.get_bind().connect() as lock:
            if not lock.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": EVALUATION_LOCK}).scalar():
                # An evaluation is running and applies tags itself; wait and try once more.
                apply_tags.apply_async(countdown=60)
                return {"deferred": True}
            try:
                return apply_all(db, get_neo4j())
            finally:
                lock.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": EVALUATION_LOCK})
