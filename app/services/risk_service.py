"""CRUD operations for risk rules, evaluation runs, and findings."""

import json
import logging
import re
from uuid import uuid4
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.db.neo4j import Neo4jConnection
from app.models.db.risk_evaluation_run import RiskEvaluationRun
from app.models.db.rule_definition import RuleDefinition
from app.services.risk_engine import topological_sort, validate_cypher
from app.db.control_rules import CAPABILITIES
from app.db.seed_rules import SEEDS, TUNABLE
from neo4j.exceptions import Neo4jError
from redis import Redis
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Seconds. The slowest built-in rules need about 20 on a large tenant.
TEST_TIMEOUT = 60
# The graph changed during an evaluation, so its result is already out of date.
EVALUATE_AGAIN = "risk:evaluate-again"


def _parse_evidence(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """RiskFinding.evidence is stored as a JSON string (Neo4j can't store maps).

    Parse it back to a dict for API responses. Tolerates legacy map/None values.
    """
    for r in rows:
        ev = r.get("evidence")
        if isinstance(ev, str):
            try:
                r["evidence"] = json.loads(ev)
            except (ValueError, TypeError):
                r["evidence"] = {}
        elif ev is None:
            r["evidence"] = {}
    return rows


class RuleService:
    def __init__(self, db: Session):
        self.db = db

    def list_rules(
        self,
        platform_type: Optional[str] = None,
        entity_type: Optional[str] = None,
        enabled: Optional[bool] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> Tuple[List[RuleDefinition], int]:
        q = self.db.query(RuleDefinition)
        if platform_type is not None:
            q = q.filter(RuleDefinition.platform_type == platform_type)
        if entity_type is not None:
            q = q.filter(RuleDefinition.entity_type == entity_type)
        if enabled is not None:
            q = q.filter(RuleDefinition.enabled == enabled)
        total = q.count()
        rules = (
            q.order_by(RuleDefinition.risk_level, RuleDefinition.name)
            .offset(skip)
            .limit(limit)
            .all()
        )
        return rules, total

    def get_rule(self, rule_id: str) -> Optional[RuleDefinition]:
        return (
            self.db.query(RuleDefinition).filter(RuleDefinition.id == rule_id).first()
        )

    def create_rule(self, data: Dict[str, Any]) -> RuleDefinition:
        validate_cypher(data["condition_query"])
        all_rules = self.db.query(RuleDefinition).all()
        rule = RuleDefinition(**data)
        rule.id = str(uuid4())
        self._validate(rule, all_rules)
        self.db.add(rule)
        self.db.commit()
        self.db.refresh(rule)
        return rule

    def update_rule(
        self, rule_id: str, data: Dict[str, Any]
    ) -> Optional[RuleDefinition]:
        rule = self.get_rule(rule_id)
        if not rule:
            return None
        if rule.builtin and "control" in (rule.tags_applied or []):
            # The engine pairs the critical and high tier of these rules by tag and stage.
            for field in ("tags_applied", "evaluation_stage"):
                if data.get(field, getattr(rule, field)) != getattr(rule, field):
                    raise ValueError("The tags and stage of this rule cannot be changed")
        for field in ("display_name", "condition_query"):
            if field in data and not data[field].strip():
                raise ValueError("A rule needs a name and a query")
        if "condition_query" in data:
            validate_cypher(data["condition_query"])
        all_rules = (
            self.db.query(RuleDefinition).filter(RuleDefinition.id != rule_id).all()
        )
        candidate = RuleDefinition(
            **{
                column.name: data.get(column.name, getattr(rule, column.name))
                for column in RuleDefinition.__table__.columns
            }
        )
        self._validate(candidate, all_rules)
        for key, value in data.items():
            setattr(rule, key, value)
        if seed := SEEDS.get(rule.name) if rule.builtin else None:
            rewritten = {f for f in data if f in seed and f not in TUNABLE and data[f] != seed[f]}
            rule.customized_fields = sorted((set(rule.customized_fields or []) - set(data)) | rewritten)
        self.db.commit()
        self.db.refresh(rule)
        return rule

    def restore_rule(self, rule_id: str) -> Optional[RuleDefinition]:
        """Undo every change to a built-in rule, except whether it is enabled."""
        rule = self.get_rule(rule_id)
        if not rule:
            return None
        seed = SEEDS.get(rule.name) if rule.builtin else None
        if not seed:
            raise ValueError("Only built-in rules have an original to restore")
        for field, value in seed.items():
            if field != "enabled":
                setattr(rule, field, value)
        rule.customized_fields = []
        self.db.commit()
        self.db.refresh(rule)
        return rule

    @staticmethod
    def _validate(rule, others):
        if set(rule.requires_rule_ids or []) - {str(r.id) for r in others}:
            raise ValueError("Invalid prerequisite")
        topological_sort([*others, rule])
        if rule.risk_level not in ("critical", "high", "medium", "low", "none"):
            raise ValueError("Invalid severity")
        if rule.builtin and "control" in (rule.tags_applied or []):
            params = rule.condition_params or {}
            caps = params.get("capabilities")
            if (
                not isinstance(caps, list)
                or not caps
                or not all(isinstance(c, str) and c in CAPABILITIES for c in caps)
                or not isinstance(params.get("require_confirmation"), bool)
                or params.get("minimum_severity")
                not in ("low", "medium", "high", "critical")
            ):
                raise ValueError(
                    "Invalid control capabilities, confirmation or minimum severity"
                )

    def delete_rule(self, rule_id: str) -> bool:
        rule = self.get_rule(rule_id)
        if not rule:
            return False
        if rule.builtin:
            raise ValueError("Built-in rules cannot be deleted — disable them instead")
        if any(
            rule_id in (r.requires_rule_ids or [])
            for r in self.db.query(RuleDefinition).all()
        ):
            raise ValueError("Remove dependent rules first")
        self.db.delete(rule)
        self.db.commit()
        return True


class RunService:
    def __init__(self, db: Session):
        self.db = db

    def create_run(
        self, triggered_by: Optional[int] = None, scope: str = "full"
    ) -> RiskEvaluationRun:
        run = RiskEvaluationRun(triggered_by=triggered_by, scope=scope)
        self.db.add(run)
        self.db.commit()
        self.db.refresh(run)
        return run

    def get_run(self, run_id: str) -> Optional[RiskEvaluationRun]:
        return (
            self.db.query(RiskEvaluationRun)
            .filter(RiskEvaluationRun.id == run_id)
            .first()
        )

    def list_runs(
        self, status: Optional[str] = None, skip: int = 0, limit: int = 50
    ) -> Tuple[List[RiskEvaluationRun], int]:
        q = self.db.query(RiskEvaluationRun)
        if status:
            q = q.filter(RiskEvaluationRun.status == status)
        total = q.count()
        runs = (
            q.order_by(RiskEvaluationRun.started_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )
        return runs, total


def enqueue_evaluation(
    db: Session,
    *,
    scope: str = "full",
    triggered_by: Optional[int] = None,
    skip_if_active: bool = True,
    again_if_active: bool = False,
) -> Optional[RiskEvaluationRun]:
    """Create a RiskEvaluationRun and queue the evaluate_risk Celery task.

    Returns the run, or None if skip_if_active and one is already running. With
    again_if_active, the running one is then followed by another.
    Raises on queue failure (after marking the run failed), matching the
    /risk/evaluate endpoint's behavior.
    """
    if skip_if_active:
        active = (
            db.query(RiskEvaluationRun)
            .filter(RiskEvaluationRun.status.in_(("running", "cancelling")))
            .first()
        )
        if active:
            if again_if_active:
                Redis.from_url(settings.REDIS_URL).set(EVALUATE_AGAIN, scope, ex=86400)
            logger.info(
                f"Risk evaluation already running (id={active.id}); skipping new run"
            )
            return None

    run = RunService(db).create_run(triggered_by=triggered_by, scope=scope)
    try:
        from app.workers.worker_config import app as celery_app

        celery_app.send_task(
            "app.integrations.risk.tasks.risk_evaluation.evaluate_risk",
            kwargs={"run_id": str(run.id)},
        )
    except Exception as exc:
        run.status = "failed"
        run.error_message = f"Failed to queue task: {exc}"
        db.commit()
        raise

    return run


class FindingService:
    def __init__(self, neo4j: Neo4jConnection):
        self.neo4j = neo4j

    def get_entity_findings(
        self, entity_id: str, platform_id=None
    ) -> List[Dict[str, Any]]:
        return _parse_evidence(
            self.neo4j.execute_query(
                """
            MATCH (entity)-[:HAS_FINDING]->(f:RiskFinding)
            WHERE (entity.object_id = $entity_id OR entity.id = $entity_id
                  OR entity.uid = $entity_id OR entity.application_object_id = $entity_id)
                  AND ($platform IS NULL OR entity.source_platform_id=$platform)
            RETURN f.id AS id,
                   f.rule_id AS rule_id,
                   f.evaluation_stage AS evaluation_stage,
                   entity.source_platform_id AS source_platform_id,
                   f.coverage AS coverage,
                   f.rule_name AS rule_name,
                   f.rule_display AS rule_display,
                   f.risk_level AS risk_level,
                   f.risk_category AS risk_category,
                   f.score AS score,
                   f.evidence AS evidence,
                   f.evaluated_at AS evaluated_at
            ORDER BY f.risk_level DESC, f.rule_name
            """,
                {"entity_id": entity_id, "platform": platform_id},
            )
        )

    def list_findings(
        self,
        rule_name: Optional[str] = None,
        risk_level: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        filters = []
        params: Dict[str, Any] = {"limit": limit}
        if rule_name:
            filters.append("f.rule_name = $rule_name")
            params["rule_name"] = rule_name
        if risk_level:
            filters.append("f.risk_level = $risk_level")
            params["risk_level"] = risk_level
        where = ("WHERE " + " AND ".join(filters)) if filters else ""
        return _parse_evidence(
            self.neo4j.execute_query(
                f"""
            MATCH (entity)-[:HAS_FINDING]->(f:RiskFinding)
            {where}
            RETURN f.id AS id,
                   f.rule_id AS rule_id,
                   f.evaluation_stage AS evaluation_stage,
                   entity.source_platform_id AS source_platform_id,
                   f.coverage AS coverage,
                   f.rule_name AS rule_name,
                   f.risk_level AS risk_level,
                   f.risk_category AS risk_category,
                   f.score AS score,
                   f.evidence AS evidence,
                   f.evaluated_at AS evaluated_at,
                   coalesce(entity.object_id, entity.id, entity.application_object_id, entity.uid) AS entity_id,
                   head([l IN labels(entity) WHERE l <> 'RiskObject' AND l <> 'Identity' AND l <> 'Credential' AND l <> 'AWSObject' AND l <> 'AWSResource' AND l <> 'Scope' AND l <> 'CloudAccount']) AS entity_label
            ORDER BY f.risk_level DESC, f.evaluated_at DESC
            LIMIT $limit
            """,
                params,
            )
        )

    def get_summary(self) -> Dict[str, Any]:
        counts = self.neo4j.execute_query(
            "MATCH ()-[:HAS_FINDING]->(f:RiskFinding) RETURN f.risk_level AS level, count(f) AS count ORDER BY count DESC"
        )
        top_entities = self.neo4j.execute_query(
            """
            MATCH (entity)-[:HAS_FINDING]->(f:RiskFinding)
            WITH entity, count(f) AS finding_count, entity.risk_level AS risk_level
            WHERE risk_level IN ['critical', 'high']
            RETURN coalesce(entity.display_name, entity.object_id, entity.id, entity.application_object_id, entity.uid) AS name,
                   head([l IN labels(entity) WHERE l <> 'RiskObject' AND l <> 'Identity' AND l <> 'Credential' AND l <> 'AWSObject' AND l <> 'AWSResource' AND l <> 'Scope' AND l <> 'CloudAccount']) AS entity_label,
                   coalesce(entity.object_id, entity.id, entity.application_object_id, entity.uid) AS entity_id,
                   risk_level, finding_count
            ORDER BY CASE risk_level WHEN 'critical' THEN 0 ELSE 1 END, finding_count DESC
            LIMIT 10
            """
        )
        top_rules = self.neo4j.execute_query(
            """
            MATCH ()-[:HAS_FINDING]->(f:RiskFinding)
            RETURN f.rule_name AS rule_name, f.rule_display AS rule_display,
                   f.risk_level AS risk_level,
                   f.risk_category AS risk_category, count(f) AS entity_count
            ORDER BY entity_count DESC LIMIT 10
            """
        )
        return {
            "counts_by_level": {row["level"]: row["count"] for row in counts},
            "top_risky_entities": top_entities,
            "top_firing_rules": top_rules,
        }

    def check_query(self, query: str, params: Dict[str, Any], needs_source: bool) -> None:
        """Raise ValueError if the query could not run in an evaluation, where one
        broken rule stops all of them."""
        validate_cypher(query)
        missing = set(re.findall(r"\$(\w+)", query)) - set(params) - {"prerequisite_entity_ids"}
        if missing:
            raise ValueError(f"Missing parameters: {', '.join(sorted(missing))}")
        with self.neo4j.get_session(read_only=True) as session:
            try:
                columns = set(session.run("EXPLAIN\n" + query, {"prerequisite_entity_ids": [], **params}).keys())
            except Neo4jError as exc:
                # Keep what is wrong and where, not the list of every allowed keyword.
                message = (exc.message or "").splitlines()[0]
                # The query starts on the second line, after EXPLAIN.
                message = re.sub(r"\(line (\d+), column (\d+).*", lambda m: f"(line {int(m[1]) - 1}, column {m[2]})", message)
                message = re.sub(r": expected .*?(?= \(line |$)", "", message)
                raise ValueError(f"The query is not valid. {message}")
        required = {"entity_id", "evidence"} | ({"source_platform_id"} if needs_source else set())
        if absent := required - columns:
            raise ValueError(f"The query must also return {', '.join(sorted(absent))}")

    def dry_run_rule(
        self, condition_query: str, condition_params: Dict[str, Any], limit: int = 20
    ) -> List[Dict]:
        """Execute rule Cypher without writing findings. Returns sample matches."""
        validate_cypher(condition_query)
        from app.integrations.entraid.services.entity_details import serial

        return serial(
            self.neo4j.read_query(
                condition_query, condition_params, timeout=TEST_TIMEOUT, fetch=limit, max_retries=1
            )
        )
