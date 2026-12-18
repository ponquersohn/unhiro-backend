"""Celery task: risk evaluation."""

import logging

from app.workers.worker_config import app as celery_app

logger = logging.getLogger(__name__)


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

    db = SessionLocal()
    try:
        run = db.query(RiskEvaluationRun).filter(RiskEvaluationRun.id == run_id).first()
        if not run:
            logger.error(f"RiskEvaluationRun {run_id} not found")
            return {"error": "run not found"}

        logger.info(f"[risk] Starting evaluation run={run_id} scope={run.scope}")
        RiskEngine(db, get_neo4j()).execute(run)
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
        db.close()
