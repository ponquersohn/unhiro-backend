"""Tags: the ones in use, tag rules, and tags set by hand on one object."""

import logging
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.models.db.tag import TagRule
from app.services import tagging
from app.services.tagging import TagError

logger = logging.getLogger(__name__)
router = APIRouter()

CYPHER = "tags.rules.cypher"
EDITABLE = ("display_name", "description", "entity_kind", "condition_type", "conditions", "condition_query", "tag_template")


class Condition(BaseModel):
    attribute: str = Field(..., max_length=200)
    operator: str = Field(..., max_length=40)
    value: Any = None


class RuleBody(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=4000)
    entity_kind: str
    condition_type: Literal["match", "cypher"] = "match"
    conditions: List[Condition] = Field(default_factory=list, max_length=30)
    condition_query: Optional[str] = Field(None, max_length=20000)
    tag_template: str = Field(..., min_length=1, max_length=200)
    enabled: bool = True


class RuleUpdate(BaseModel):
    display_name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=4000)
    entity_kind: Optional[str] = None
    condition_type: Optional[Literal["match", "cypher"]] = None
    conditions: Optional[List[Condition]] = Field(None, max_length=30)
    condition_query: Optional[str] = Field(None, max_length=20000)
    tag_template: Optional[str] = Field(None, min_length=1, max_length=200)
    enabled: Optional[bool] = None


class TagChange(BaseModel):
    kind: str
    id: str = Field(..., min_length=1, max_length=500)
    platform_id: Optional[int] = None
    add: List[str] = Field(default_factory=list, max_length=50)
    remove: List[str] = Field(default_factory=list, max_length=50)


class Spec:
    """A rule as the service reads it, for previews of rules not yet saved."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


def _response(rule: TagRule) -> Dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "display_name": rule.display_name,
        "description": rule.description,
        "entity_kind": rule.entity_kind,
        "condition_type": rule.condition_type,
        "conditions": rule.conditions or [],
        "condition_query": rule.condition_query,
        "tag_template": rule.tag_template,
        "enabled": rule.enabled,
        "builtin": rule.builtin,
        "customized_fields": rule.customized_fields or [],
        "updated_at": rule.updated_at,
    }


def _needs_cypher(request: Request, condition_type: Optional[str]) -> None:
    if condition_type == "cypher" and CYPHER not in request.state.user["capabilities"]:
        raise HTTPException(403, "Writing Cypher conditions needs the 'Write Cypher tag rules' capability")


def _check(spec) -> None:
    try:
        tagging.check_rule(spec)
    except TagError as exc:
        raise HTTPException(400, str(exc))


def _queue_apply() -> None:
    try:
        from app.workers.worker_config import app as celery_app

        celery_app.send_task("app.integrations.risk.tasks.tagging.apply_tags")
    except Exception as exc:  # the next evaluation applies them anyway
        logger.warning(f"[tags] could not queue tag rules: {exc}")


def _name(display_name: str, db) -> str:
    import re

    base = re.sub(r"[^a-z0-9]+", "_", display_name.lower()).strip("_")[:60] or "rule"
    name, n = "custom_" + base, 1
    while db.query(TagRule).filter_by(name=name).first():
        n += 1
        name = f"custom_{base}_{n}"
    return name


@router.get("/tags")
def list_tags(neo4j=Depends(get_neo4j)):
    """Every tag in use, per kind of object."""
    return {"items": tagging.tag_counts(neo4j)}


@router.get("/tags/catalog")
def catalog():
    """What rules can target and test, for the rule form."""
    return {
        "kinds": [{"kind": k, "name": tagging.KIND_NAMES[k], "label": v[0], "id_field": v[1]} for k, v in tagging.KINDS.items()],
        "operators": [{"operator": k, "name": v} for k, v in tagging.OPERATORS.items()],
    }


@router.get("/tags/attributes")
def attributes(kind: str = Query(...), neo4j=Depends(get_neo4j)):
    """Property names seen on a sample of objects of one kind, for the builder."""
    try:
        label = tagging.require_kind(kind)[0]
    except TagError as exc:
        raise HTTPException(400, str(exc))
    rows = neo4j.execute_query(
        f"MATCH (n:{label}) WITH n LIMIT 500 UNWIND keys(n) AS k RETURN DISTINCT k ORDER BY k"
    )
    hidden = set(tagging.PROPS) | {"unhiro_tags_stamp"}
    return {"items": [r["k"] for r in rows if r["k"] not in hidden]}


@router.get("/tags/rules")
def list_rules(db=Depends(get_db)):
    rules = db.query(TagRule).order_by(TagRule.builtin.desc(), TagRule.display_name).all()
    return {"items": [_response(r) for r in rules]}


@router.post("/tags/rules", status_code=201)
def create_rule(body: RuleBody, request: Request, db=Depends(get_db)):
    _needs_cypher(request, body.condition_type)
    data = body.model_dump()
    _check(Spec(**data))
    rule = TagRule(name=_name(body.display_name, db), builtin=False, customized_fields=[], **data)
    db.add(rule)
    db.commit()
    _queue_apply()
    return _response(rule)


@router.post("/tags/rules/preview")
def preview_rule(body: RuleBody, request: Request, neo4j=Depends(get_neo4j)):
    _needs_cypher(request, body.condition_type)
    spec = Spec(**body.model_dump())
    _check(spec)
    try:
        return tagging.preview(neo4j, spec)
    except TagError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(400, f"The condition could not run: {str(exc)[:500]}")


@router.put("/tags/rules/{rule_id}")
def update_rule(rule_id: str, body: RuleUpdate, request: Request, db=Depends(get_db)):
    rule = db.get(TagRule, rule_id)
    if not rule:
        raise HTTPException(404, "Tag rule not found")
    data = body.model_dump(exclude_unset=True)
    data = {k: v for k, v in data.items() if v is not None or k == "description"}
    changes = {k: v for k, v in data.items() if getattr(rule, k) != v}
    # Changing a Cypher rule, or making one, needs the Cypher capability; switching it on or off does not.
    if set(changes) - {"enabled"}:
        _needs_cypher(request, rule.condition_type)
        _needs_cypher(request, changes.get("condition_type"))
    merged = {f: changes.get(f, getattr(rule, f)) for f in EDITABLE}
    _check(Spec(**merged))
    for field, value in changes.items():
        setattr(rule, field, value)
    if rule.builtin:
        rule.customized_fields = sorted(set(rule.customized_fields or []) | (set(changes) & set(EDITABLE)))
    db.commit()
    if changes:
        _queue_apply()
    return _response(rule)


@router.post("/tags/rules/{rule_id}/restore")
def restore_rule(rule_id: str, db=Depends(get_db)):
    from app.db.seed_tag_rules import BUILTIN_TAG_RULES

    rule = db.get(TagRule, rule_id)
    if not rule:
        raise HTTPException(404, "Tag rule not found")
    seed = next((r for r in BUILTIN_TAG_RULES if r["name"] == rule.name), None)
    if not rule.builtin or seed is None:
        raise HTTPException(400, "Only built-in rules can be restored")
    for field, value in seed.items():
        setattr(rule, field, value)
    rule.customized_fields = []
    db.commit()
    _queue_apply()
    return _response(rule)


@router.delete("/tags/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: str, request: Request, db=Depends(get_db)):
    rule = db.get(TagRule, rule_id)
    if not rule:
        raise HTTPException(404, "Tag rule not found")
    if rule.builtin:
        raise HTTPException(400, "Built-in rules cannot be deleted; switch them off instead")
    _needs_cypher(request, rule.condition_type)
    db.delete(rule)
    db.commit()
    _queue_apply()


@router.post("/tags/apply", status_code=202)
def apply_rules():
    """Apply every tag rule now instead of at the next risk evaluation."""
    _queue_apply()
    return {"queued": True}


@router.get("/tags/entity")
def get_entity_tags(
    kind: str = Query(...),
    id: str = Query(..., min_length=1, max_length=500),
    platform_id: Optional[int] = Query(None),
    db=Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    try:
        items = tagging.entity_tags(db, neo4j, kind, platform_id, id)
    except TagError as exc:
        raise HTTPException(400, str(exc))
    if items is None:
        raise HTTPException(404, "Object not found")
    return {"items": items}


@router.post("/tags/entity")
def change_entity_tags(body: TagChange, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    try:
        items = tagging.change_manual(db, neo4j, body.kind, body.platform_id, body.id, body.add, body.remove)
    except TagError as exc:
        raise HTTPException(400, str(exc))
    if items is None:
        raise HTTPException(404, "Object not found")
    return {"items": items}
