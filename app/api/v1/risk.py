"""Risk engine API — rules, evaluation runs, findings, and summary."""

import logging
from typing import Literal, Any, Dict, List, Optional

from app.api.common import PaginatedResponse, PaginationParams, query_error_message
from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.db.postgres import engine, get_db
from app.db.seed_rules import differs_from_seed
from app.models.db.risk_evaluation_run import RiskEvaluationRun
from app.models.db.rule_definition import RuleDefinition
from app.services.rule_insights import (
    describe_sample,
    locate_rule,
    rule_insights,
    rule_match,
    rule_matches,
)
from app.services.risk_service import (
    TEST_TIMEOUT,
    FindingService,
    RunService,
    RuleService,
    enqueue_evaluation,
)
from app.services import risk_snapshot
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)
router = APIRouter()


# ── Schemas ────────────────────────────────────────────────────────────────

Stage = Literal["direct", "relationship", "summary"]
Category = Literal["privilege", "hygiene", "security", "inherited", "exposure"]


class RuleResponse(BaseModel):
    evaluation_stage: Stage
    risk_category: Category
    id: str
    name: str
    display_name: str
    description: Optional[str]
    remediation: Optional[str]
    platform_type: Optional[str]
    entity_type: str
    condition_type: str
    condition_query: str
    condition_params: Dict[str, Any]
    risk_level: str
    score: int
    tags_applied: List[str]
    requires_rule_ids: List[str]
    enabled: bool
    builtin: bool
    # A built-in rule that differs from the version Unhiro ships.
    modified: bool


class RuleCreateRequest(BaseModel):
    evaluation_stage: Stage = "direct"
    risk_category: Category = "security"
    name: str
    display_name: str
    description: Optional[str] = None
    remediation: Optional[str] = None
    platform_type: Optional[str] = None
    entity_type: str
    condition_query: str
    condition_params: Dict[str, Any] = Field(default_factory=dict)
    risk_level: str
    score: int = Field(ge=0, le=100)
    tags_applied: List[str] = Field(default_factory=list)
    requires_rule_ids: List[str] = Field(default_factory=list)
    enabled: bool = True


class RuleUpdateRequest(BaseModel):
    evaluation_stage: Optional[Stage] = None
    risk_category: Optional[Category] = None
    display_name: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    condition_query: Optional[str] = None
    condition_params: Optional[Dict[str, Any]] = None
    risk_level: Optional[str] = None
    score: Optional[int] = Field(None, ge=0, le=100)
    tags_applied: Optional[List[str]] = None
    requires_rule_ids: Optional[List[str]] = None
    enabled: Optional[bool] = None


class RuleTestRequest(BaseModel):
    """Unsaved changes to try. Drafts without a saved rule also supply the target."""

    platform_type: Optional[str] = None
    entity_type: Optional[str] = None

    condition_query: Optional[str] = None
    condition_params: Optional[Dict[str, Any]] = None


class RunResponse(BaseModel):
    statistics: Dict[str, Any]
    id: str
    triggered_by: Optional[int]
    scope: str
    status: str
    rules_evaluated: int
    findings_created: int
    entities_scored: int
    started_at: Any
    completed_at: Any
    error_message: Optional[str]


class EvaluateRequest(BaseModel):
    scope: str = "full"
    triggered_by: Optional[int] = None


def _rule_to_response(rule: RuleDefinition) -> RuleResponse:
    return RuleResponse(
        id=str(rule.id),
        evaluation_stage=rule.evaluation_stage,
        risk_category=rule.risk_category,
        name=rule.name,
        display_name=rule.display_name,
        description=rule.description,
        remediation=rule.remediation,
        platform_type=rule.platform_type,
        entity_type=rule.entity_type,
        condition_type=rule.condition_type,
        condition_query=rule.condition_query,
        condition_params=rule.condition_params or {},
        risk_level=rule.risk_level,
        score=rule.score,
        tags_applied=rule.tags_applied or [],
        requires_rule_ids=rule.requires_rule_ids or [],
        enabled=rule.enabled,
        builtin=rule.builtin,
        modified=differs_from_seed(rule),
    )


def _run_to_response(run: RiskEvaluationRun) -> RunResponse:
    return RunResponse(
        id=str(run.id),
        triggered_by=run.triggered_by,
        statistics=run.statistics or {},
        scope=run.scope,
        status=run.status,
        rules_evaluated=run.rules_evaluated,
        findings_created=run.findings_created,
        entities_scored=run.entities_scored,
        started_at=run.started_at.isoformat() if run.started_at else None,
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
        error_message=run.error_message,
    )


# ── Rule endpoints ─────────────────────────────────────────────────────────


@router.get("/risk/relationships")
def relationship_paths():
    """Only physical relationship names can appear in editable Cypher."""
    from app.services.graph.catalog import ACCESS_LABELS, catalog
    from app.services.risk_engine import ENTITY_CONFIG

    return {
        "capabilities": sorted(ACCESS_LABELS),
        "targets": [
            {"platform": platform or "", "entity": entity, "label": label, "key": key}
            for (platform, entity), (label, key) in ENTITY_CONFIG.items()
        ],
        "relationships": [
            {"type": name, "kinds": sorted({kind for _, kind in owners.values()})}
            for name, owners in sorted(catalog().mappings.items())
        ],
    }


@router.get("/risk/rules", response_model=PaginatedResponse[RuleResponse])
def list_rules(
    db=Depends(get_db),
    pagination: PaginationParams = Depends(),
    platform_type: Optional[str] = Query(None),
    entity_type: Optional[str] = Query(None),
    enabled: Optional[bool] = Query(None),
):
    rules, total = RuleService(db).list_rules(
        platform_type=platform_type,
        entity_type=entity_type,
        enabled=enabled,
        skip=pagination.skip,
        limit=pagination.limit,
    )
    return PaginatedResponse.create(
        items=[_rule_to_response(r) for r in rules],
        total=total,
        page=pagination.page,
        page_size=pagination.page_size,
    )


@router.post("/risk/rules", response_model=RuleResponse, status_code=201)
def create_rule(request: RuleCreateRequest, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    try:
        FindingService(neo4j).check_query(request.condition_query, request.condition_params, needs_source=False)
        rule = RuleService(db).create_rule(request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _rule_to_response(rule)


@router.get("/risk/rules/{rule_id}", response_model=RuleResponse)
def get_rule(rule_id: str, db=Depends(get_db)):
    rule = RuleService(db).get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return _rule_to_response(rule)


@router.get("/risk/rules/{rule_id}/insights")
def get_rule_insights(rule_id: str, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    """Everything the rule page shows besides the matches: the rule, its reach and its history."""
    rule = locate_rule(db, rule_id)
    return {"rule": _rule_to_response(rule), **rule_insights(neo4j, db, rule)}


@router.get("/risk/rules/{rule_id}/matches", response_model=PaginatedResponse[Dict[str, Any]])
def list_rule_matches(
    rule_id: str,
    grid: InventoryGridParams = Depends(),
    pagination: PaginationParams = Depends(),
    search: str = Query("", max_length=200),
    platform_id: Optional[int] = Query(None),
    type: str = Query("", max_length=200),
    db=Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    items, total = rule_matches(
        neo4j,
        db,
        locate_rule(db, rule_id),
        grid,
        skip=pagination.skip,
        limit=pagination.limit,
        search=search,
        platform_id=platform_id,
        type_key=type,
    )
    return PaginatedResponse.create(
        items=items, total=total, page=pagination.page, page_size=pagination.page_size
    )


@router.get("/risk/rules/{rule_id}/matches/{finding_id}")
def get_rule_match(rule_id: str, finding_id: str, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    return rule_match(neo4j, db, locate_rule(db, rule_id), finding_id)


@router.put("/risk/rules/{rule_id}", response_model=RuleResponse)
def update_rule(rule_id: str, request: RuleUpdateRequest, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    # Only the texts can be emptied; null elsewhere means "leave as is".
    data = {
        k: v
        for k, v in request.model_dump(exclude_unset=True).items()
        if v is not None or k in ("description", "remediation")
    }
    service = RuleService(db)
    try:
        current = service.get_rule(rule_id)
        if current and {"condition_query", "condition_params"} & set(data):
            FindingService(neo4j).check_query(
                data.get("condition_query", current.condition_query),
                data.get("condition_params", current.condition_params or {}),
                needs_source=current.builtin and current.platform_type is not None,
            )
        rule = service.update_rule(rule_id, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return _rule_to_response(rule)


@router.post("/risk/rules/{rule_id}/restore", response_model=RuleResponse)
def restore_rule(rule_id: str, db=Depends(get_db)):
    try:
        rule = RuleService(db).restore_rule(rule_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return _rule_to_response(rule)


@router.delete("/risk/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: str, db=Depends(get_db)):
    try:
        if not RuleService(db).delete_rule(rule_id):
            raise HTTPException(status_code=404, detail="Rule not found")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/risk/rules/{rule_id}/test")
def test_rule(
    rule_id: str,
    request: Optional[RuleTestRequest] = None,
    db=Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    draft = request or RuleTestRequest()
    if rule_id == "draft" and draft.condition_query and draft.entity_type:
        from app.services.risk_engine import ENTITY_CONFIG

        if (draft.platform_type or None, draft.entity_type) not in ENTITY_CONFIG:
            raise HTTPException(422, "Select a supported risk target")
        rule = RuleDefinition(platform_type=draft.platform_type or None, entity_type=draft.entity_type,
                              requires_rule_ids=[], condition_params={})
    else:
        rule = RuleService(db).get_rule(rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
    try:
        condition_query = draft.condition_query or rule.condition_query
        values = dict(rule.condition_params or {}) if draft.condition_params is None else draft.condition_params
        FindingService(neo4j).check_query(condition_query, values, needs_source=False)
        if "$prerequisite_entity_ids" in condition_query:
            values["prerequisite_entity_ids"] = [
                row["id"]
                for row in neo4j.execute_query(
                    """MATCH (e)-[:HAS_FINDING]->(f:RiskFinding) WHERE f.rule_id IN $ids
                RETURN DISTINCT coalesce(e.object_id,e.application_object_id,e.uid,e.id) AS id""",
                    {"ids": rule.requires_rule_ids},
                )
            ]
        results = FindingService(neo4j).dry_run_rule(condition_query, values)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        if "TransactionTimedOut" in str(getattr(exc, "code", "")):
            raise HTTPException(
                status_code=504,
                detail=f"The query took longer than {TEST_TIMEOUT} seconds. An evaluation has no such limit.",
            )
        raise HTTPException(status_code=400, detail=f"Rule execution error: {query_error_message(exc)}")
    return {"rule_id": rule_id, "matches": len(results), "sample": describe_sample(neo4j, db, rule, results)}


# ── Evaluation endpoints ───────────────────────────────────────────────────


@router.post("/risk/evaluate", response_model=RunResponse, status_code=202)
def trigger_evaluation(request: EvaluateRequest, db=Depends(get_db)):
    if request.scope not in ("full", "incremental", "azure"):
        raise HTTPException(status_code=400, detail="Unknown evaluation scope")

    try:
        run = enqueue_evaluation(
            db,
            scope=request.scope,
            triggered_by=request.triggered_by,
            skip_if_active=True,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    if run is None:
        active = (
            db.query(RiskEvaluationRun)
            .filter(RiskEvaluationRun.status.in_(("running", "cancelling")))
            .first()
        )
        detail = (
            f"An evaluation is already running (id={active.id})"
            if active
            else "An evaluation is already running"
        )
        raise HTTPException(status_code=409, detail=detail)

    return _run_to_response(run)


@router.get("/risk/runs", response_model=PaginatedResponse[RunResponse])
def list_runs(
    db=Depends(get_db),
    pagination: PaginationParams = Depends(),
    status: Optional[str] = Query(None),
):
    runs, total = RunService(db).list_runs(
        status=status, skip=pagination.skip, limit=pagination.limit
    )
    return PaginatedResponse.create(
        items=[_run_to_response(r) for r in runs],
        total=total,
        page=pagination.page,
        page_size=pagination.page_size,
    )


@router.post("/risk/runs/{run_id}/cancel", response_model=RunResponse)
def cancel_run(run_id: str, db=Depends(get_db)):
    run = db.query(RiskEvaluationRun).filter_by(id=run_id).with_for_update().first()
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    if run.status == "running":
        run.status = "cancelling"
        db.commit()
    return _run_to_response(run)


@router.get("/risk/runs/{run_id}", response_model=RunResponse)
def get_run(run_id: str, db=Depends(get_db)):
    run = RunService(db).get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return _run_to_response(run)


@router.get("/risk/snapshot")
def published_snapshot(db=Depends(get_db)):
    """Which evaluation the export describes; null before the first one."""
    snapshot = risk_snapshot.current(db)
    return snapshot and {c.name: getattr(snapshot, c.name) for c in snapshot.__table__.columns}


@router.get("/risk/export")
def export_risk(format: Literal["jsonl", "csv"] = "jsonl"):
    """Every scored object with its findings, exactly as the last complete evaluation
    left them, whatever pulls or evaluations are doing now."""
    result = risk_snapshot.export(engine, format)
    if result is None:
        raise HTTPException(status_code=409, detail="No risk evaluation has been published yet")
    snapshot, chunks = result
    name = f"risk-{snapshot.evaluated_at:%Y%m%d-%H%M}.{format}"
    return StreamingResponse(
        chunks,
        media_type="text/csv" if format == "csv" else "application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Risk-Run": snapshot.run_id},
    )


# ── Findings endpoints ─────────────────────────────────────────────────────


@router.get("/risk/entities/{entity_id}/findings")
def entity_findings(
    entity_id: str, platform_id: Optional[int] = None, neo4j=Depends(get_neo4j)
):
    return FindingService(neo4j).get_entity_findings(entity_id, platform_id)


@router.get("/risk/findings")
def list_findings(
    neo4j=Depends(get_neo4j),
    rule_name: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    limit: int = Query(100, le=500),
):
    return FindingService(neo4j).list_findings(
        rule_name=rule_name, risk_level=risk_level, limit=limit
    )


@router.get("/risk/summary")
def risk_summary(neo4j=Depends(get_neo4j)):
    return FindingService(neo4j).get_summary()
