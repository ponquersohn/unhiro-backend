"""Celery task: risk evaluation."""

import logging

from app.workers.worker_config import app as celery_app

logger = logging.getLogger(__name__)
SETTLE_SECONDS = 300


def _evaluate_again(db) -> None:
    from redis import Redis

    from app.core.config import settings
    from app.services.risk_service import EVALUATE_AGAIN, enqueue_evaluation

    try:
        scope = Redis.from_url(settings.REDIS_URL, decode_responses=True).getdel(EVALUATE_AGAIN)
        if scope:
            enqueue_evaluation(db, scope=scope)
    except Exception as exc:
        logger.error(f"[risk] could not queue the next evaluation: {exc}")


@celery_app.task(name="app.integrations.risk.tasks.risk_evaluation.evaluate_when_settled")
def evaluate_when_settled(since: str) -> None:
    """Evaluate again once nothing is writing to the graph, unless that already happened.

    A pull that succeeds does this by itself; one that fails or is cancelled does not."""
    from datetime import datetime, timezone

    from app.db.postgres import SessionLocal
    from app.services.risk_service import enqueue_evaluation
    from app.services.risk_snapshot import overlapping, published_after

    with SessionLocal() as db:
        if published_after(db, datetime.fromisoformat(since)):
            return
        if overlapping(db, datetime.now(timezone.utc)) or not enqueue_evaluation(db):
            evaluate_when_settled.apply_async((since,), countdown=SETTLE_SECONDS)


@celery_app.task(
    name="app.integrations.risk.tasks.risk_evaluation.evaluate_risk",
    bind=True,
    max_retries=0,
)
def evaluate_risk(self, run_id: str) -> dict:
    from app.db.neo4j import get_neo4j
    from app.db.postgres import SessionLocal
    from app.models.db.risk_evaluation_run import RiskEvaluationRun
    from app.services.risk_engine import RiskEngine
    from app.services.risk_snapshot import publish

    db = SessionLocal()
    try:
        run = db.query(RiskEvaluationRun).filter(RiskEvaluationRun.id == run_id).first()
        if not run:
            logger.error(f"RiskEvaluationRun {run_id} not found")
            return {"error": "run not found"}

        if run.status not in ("running", "cancelling"):
            # Redelivered: the worker was stopped after the result was saved.
            logger.info(f"[risk] run={run_id} is already finished ({run.status})")
            return {"run_id": run_id, "status": run.status}

        logger.info(f"[risk] Starting evaluation run={run_id} scope={run.scope}")
        graph = get_neo4j()
        RiskEngine(db, graph).execute(run, lambda since: publish(SessionLocal, graph, run_id, since))
        if run.status == "success" and not run.statistics.get("published"):
            logger.info(f"[risk] run={run_id} overlapped a pull; its result is not published")
            evaluate_when_settled.apply_async((run.started_at.isoformat(),), countdown=SETTLE_SECONDS)
        # Overviews summarise findings and risk levels; refresh them while the
        # worker is warm so the next page view is instant.
        try:
            from app.services.overview import rebuild_all

            rebuild_all(db, get_neo4j())
        except Exception as exc:
            logger.warning(f"[risk] overview refresh failed: {exc}")
        logger.info(
            f"[risk] Completed run={run_id}: "
            f"{run.rules_evaluated} rules, {run.findings_created} findings, {run.entities_scored} entities"
        )
        return {
            "run_id": run_id,
            "status": run.status,
            "rules_evaluated": run.rules_evaluated,
            "findings_created": run.findings_created,
            "entities_scored": run.entities_scored,
        }
    finally:
        _evaluate_again(db)
        db.close()
