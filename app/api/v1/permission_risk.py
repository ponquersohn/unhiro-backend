"""Permission risk statements API — CRUD, fact catalog, preview (dry run) and explain."""

import logging
import re
from collections import Counter
from typing import Any, Dict, List, Optional

from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.models.db.permission_risk_statement import PermissionRiskStatement
from app.services.permission_risk.conditions import OPERATORS_BY_TYPE, validate
from app.services.permission_risk.engine import LEVEL_ORDER, LEVELS, CompiledStatement, explain, highest_level
from app.services.permission_risk.facts import catalog_for_validation, get_catalog
from app.services.risk_service import enqueue_evaluation
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)
router = APIRouter()

PREFIX = "/risk/permission-statements"


# ── Schemas ────────────────────────────────────────────────────────────────
class StatementBody(BaseModel):
    name: Optional[str] = None
    display_name: str
    reason: Optional[str] = None
    platform_type: Optional[str] = "entraid"
    platform_id: Optional[int] = None
    api_app_id: Optional[str] = None
    permission_id: Optional[str] = None
    permission_name_pattern: Optional[str] = None
    permission_type: Optional[str] = None
    condition: Dict[str, Any] = Field(default_factory=dict)
    risk_level: str
    score: Optional[int] = Field(default=None, ge=0, le=100)
    enabled: bool = True


class StatementUpdate(BaseModel):
    display_name: Optional[str] = None
    reason: Optional[str] = None
    platform_type: Optional[str] = None
    platform_id: Optional[int] = None
    api_app_id: Optional[str] = None
    permission_id: Optional[str] = None
    permission_name_pattern: Optional[str] = None
    permission_type: Optional[str] = None
    condition: Optional[Dict[str, Any]] = None
    risk_level: Optional[str] = None
    score: Optional[int] = Field(default=None, ge=0, le=100)
    enabled: Optional[bool] = None
    # Explicitly clear these matcher fields (PUT can't express null otherwise).
    clear: List[str] = Field(default_factory=list)


class PreviewRequest(BaseModel):
    statement: StatementBody
    # When editing: the statement being replaced (excluded from the current set).
    replaces_id: Optional[str] = None
    # Optional: delete preview (statement=ignored).
    delete: bool = False


class ExplainRequest(BaseModel):
    permission_id: str
    app_id: str
    platform_id: Optional[int] = None


MATCHER_FIELDS = ("platform_type", "platform_id", "api_app_id", "permission_id", "permission_name_pattern", "permission_type")


def _to_dict(s: PermissionRiskStatement, matched_by: Optional[str] = None) -> Dict[str, Any]:
    return {
        "id": s.id, "name": s.name, "display_name": s.display_name, "reason": s.reason,
        **{f: getattr(s, f) for f in MATCHER_FIELDS},
        "condition": s.condition or {}, "risk_level": s.risk_level, "score": s.score,
        "enabled": s.enabled, "builtin": s.builtin,
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
        **({"matched_by": matched_by} if matched_by else {}),
    }


def _validate(data: Dict[str, Any]) -> None:
    errors = []
    if data.get("risk_level") not in LEVELS:
        errors.append(f"risk_level must be one of {', '.join(LEVELS)}")
    if data.get("permission_type") not in (None, "", "Application", "Delegated"):
        errors.append("permission_type must be Application or Delegated")
    errors += validate(data.get("condition") or {}, catalog_for_validation(data.get("platform_type")))
    if not any(data.get(f) for f in ("api_app_id", "permission_id", "permission_name_pattern")) and not data.get("condition"):
        errors.append("A statement needs a matcher (API, permission or name pattern) or a condition")
    if errors:
        raise HTTPException(status_code=400, detail=errors)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:120] or "statement"


def _queue_evaluation(db) -> Dict[str, Any]:
    try:
        run = enqueue_evaluation(db, scope="full", skip_if_active=True)
    except Exception as exc:  # queue down — the statement is saved anyway
        logger.warning("Could not queue risk evaluation: %s", exc)
        return {"evaluation_queued": False, "evaluation_message": f"Could not queue evaluation: {exc}"}
    if run is None:
        return {"evaluation_queued": False,
                "evaluation_message": "An evaluation is already running; re-run it to apply this change."}
    return {"evaluation_queued": True, "evaluation_run_id": str(run.id)}


def _permission_facts(neo4j, permission_id: str) -> Optional[Dict[str, Any]]:
    rows = neo4j.execute_query(
        """MATCH (p) WHERE (p:EntraIDAppRole OR p:EntraIDOAuthScope) AND p.permission_id = $id
        RETURN p.permission_id AS id, p.permission_name AS name, p.api_app_id AS api_app_id,
               p.api_name AS api_name, p.permission_type AS type LIMIT 1""",
        {"id": permission_id},
    )
    return rows[0] if rows else None


# ── Catalog ────────────────────────────────────────────────────────────────
@router.get("/risk/permission-facts")
def permission_facts(platform_type: str = Query("entraid")):
    return {
        "platform_type": platform_type,
        "facts": [f.to_dict() for f in get_catalog(platform_type).values()],
        "operators": OPERATORS_BY_TYPE,
        "levels": list(LEVELS),
    }


# ── CRUD ───────────────────────────────────────────────────────────────────
@router.get(PREFIX)
def list_statements(
    permission_id: Optional[str] = Query(None, description="Only statements whose matcher applies to this permission"),
    builtin: Optional[bool] = None,
    search: Optional[str] = None,
    db=Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    query = db.query(PermissionRiskStatement)
    if builtin is not None:
        query = query.filter(PermissionRiskStatement.builtin == builtin)
    rows = query.order_by(PermissionRiskStatement.builtin, PermissionRiskStatement.name).all()
    permission = None
    if permission_id:
        permission = _permission_facts(neo4j, permission_id)
        if permission is None:
            raise HTTPException(status_code=404, detail="Permission not found")
    out = []
    for row in rows:
        compiled = CompiledStatement.from_row(row)
        if permission is not None:
            # Platform scope is not a permission property: ignore it for "applies to".
            if not compiled.matches_permission(permission, {"type": compiled.platform_type, "id": compiled.platform_id}):
                continue
        if search and search.lower() not in f"{row.name} {row.display_name} {row.reason or ''}".lower():
            continue
        out.append(_to_dict(row, compiled.matcher_specificity()))
    return {"items": out, "total": len(out), "permission": permission}


@router.get(PREFIX + "/{statement_id}")
def get_statement(statement_id: str, db=Depends(get_db)):
    row = db.get(PermissionRiskStatement, statement_id)
    if not row:
        raise HTTPException(status_code=404, detail="Statement not found")
    return _to_dict(row, CompiledStatement.from_row(row).matcher_specificity())


@router.post(PREFIX, status_code=201)
def create_statement(body: StatementBody, db=Depends(get_db)):
    data = body.model_dump()
    _validate(data)
    base = data.pop("name") or f"user.{_slug(data['display_name'])}"
    name, n = base, 2
    while db.query(PermissionRiskStatement).filter(PermissionRiskStatement.name == name).first():
        name, n = f"{base}-{n}", n + 1
    row = PermissionRiskStatement(name=name, builtin=False, **data)
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"statement": _to_dict(row), **_queue_evaluation(db)}


@router.put(PREFIX + "/{statement_id}")
def update_statement(statement_id: str, body: StatementUpdate, db=Depends(get_db)):
    row = db.get(PermissionRiskStatement, statement_id)
    if not row:
        raise HTTPException(status_code=404, detail="Statement not found")
    changes = {k: v for k, v in body.model_dump(exclude={"clear"}).items() if v is not None}
    if row.builtin and set(changes) - {"enabled"}:
        raise HTTPException(status_code=400, detail="Built-in statements can only be enabled or disabled — duplicate it to customise.")
    for field in body.clear:
        if field in MATCHER_FIELDS:
            changes[field] = None
    merged = {**_to_dict(row), **changes}
    _validate(merged)
    for field, value in changes.items():
        setattr(row, field, value)
    db.commit()
    db.refresh(row)
    return {"statement": _to_dict(row), **_queue_evaluation(db)}


@router.delete(PREFIX + "/{statement_id}", status_code=200)
def delete_statement(statement_id: str, db=Depends(get_db)):
    row = db.get(PermissionRiskStatement, statement_id)
    if not row:
        raise HTTPException(status_code=404, detail="Statement not found")
    if row.builtin:
        raise HTTPException(status_code=400, detail="Built-in statements cannot be deleted — disable them instead.")
    db.delete(row)
    db.commit()
    return {"deleted": statement_id, **_queue_evaluation(db)}


@router.post(PREFIX + "/{statement_id}/duplicate", status_code=201)
def duplicate_statement(statement_id: str, db=Depends(get_db)):
    """Copy a (built-in) statement into an editable user statement — disabled, so
    it doesn't double-count until the user edits it and turns it on."""
    row = db.get(PermissionRiskStatement, statement_id)
    if not row:
        raise HTTPException(status_code=404, detail="Statement not found")
    base, n = f"user.{row.name}", 2
    name = base
    while db.query(PermissionRiskStatement).filter(PermissionRiskStatement.name == name).first():
        name, n = f"{base}-{n}", n + 1
    copy = PermissionRiskStatement(
        name=name, display_name=f"{row.display_name} (copy)", reason=row.reason,
        **{f: getattr(row, f) for f in MATCHER_FIELDS},
        condition=row.condition, risk_level=row.risk_level, score=row.score, enabled=False, builtin=False,
    )
    db.add(copy)
    db.commit()
    db.refresh(copy)
    return {"statement": _to_dict(copy)}


# ── Preview (dry run) ──────────────────────────────────────────────────────
def _matching_permission_ids(neo4j, statements: List[CompiledStatement]) -> List[str]:
    permissions = neo4j.execute_query(
        """MATCH (p) WHERE p:EntraIDAppRole OR p:EntraIDOAuthScope
        RETURN p.permission_id AS id, p.permission_name AS name, p.api_app_id AS api_app_id, p.permission_type AS type"""
    )
    return [
        p["id"] for p in permissions
        if any(s.matches_permission(p, {"type": s.platform_type, "id": s.platform_id}) for s in statements)
    ]


@router.post(PREFIX + "/preview")
def preview_statement(body: PreviewRequest, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    from app.integrations.entraid.services.permission_statement_resolver import resolve

    current = db.query(PermissionRiskStatement).filter(PermissionRiskStatement.enabled == True).all()  # noqa: E712
    replaced_row = db.get(PermissionRiskStatement, body.replaces_id) if body.replaces_id else None
    statements = [CompiledStatement.from_row(r) for r in current if r.id != body.replaces_id]
    touched: List[CompiledStatement] = []
    if replaced_row is not None:
        touched.append(CompiledStatement.from_row(replaced_row))
    if not body.delete:
        data = body.statement.model_dump()
        _validate(data)
        draft = CompiledStatement.from_row({**data, "id": "__draft__", "name": data.get("name") or "draft"})
        touched.append(draft)
        if data.get("enabled", True):
            statements.append(draft)
    permission_ids = _matching_permission_ids(neo4j, touched)
    if not permission_ids:
        return {"permission_count": 0, "edges": {}, "changes": [], "change_counts": [], "apps": []}

    summary = resolve(neo4j, statements=statements, permission_ids=permission_ids, dry_run=True)
    counts = Counter((c["kind"], c["before"] or "unset", c["after"]) for c in summary["changes"])
    scope_counts = Counter(("granted_scope", c["before"] or "unset", c["after"]) for c in summary.get("scope_changes", []))
    change_counts = [{"kind": k, "before": b, "after": a, "count": n} for (k, b, a), n in (counts + scope_counts).most_common()]

    # App impact: recompute each affected SP's highest grant level with the new levels.
    new_levels: Dict[tuple, str] = {}
    for c in summary["changes"]:
        if c["kind"] == "application" and c.get("sp_id"):
            new_levels[(c["sp_id"], c["platform_id"], c["permission_id"], "GRANTED_APP_ROLE")] = c["after"]
    for c in summary.get("scope_changes", []):
        new_levels[(c["sp_id"], c["platform_id"], c["permission_id"], "GRANTED_SCOPE")] = c["after"]
    apps = []
    if new_levels:
        sp_keys = list({(k[0], k[1]) for k in new_levels})
        rows = neo4j.execute_query(
            """UNWIND $sps AS sp
            MATCH (s:EntraIDServicePrincipal {object_id: sp[0], source_platform_id: sp[1]})
            OPTIONAL MATCH (s)-[g:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)
            OPTIONAL MATCH (a:EntraIDAppRegistration)<-[:REALIZES]-(s)
            RETURN s.object_id AS sp_id, s.source_platform_id AS platform_id, s.display_name AS sp_name,
                   s.app_id AS app_id, head(collect(DISTINCT a.risk_level)) AS app_risk_level,
                   collect({permission_id: p.permission_id, rel: type(g), level: g.effective_risk_level}) AS grants""",
            {"sps": [list(k) for k in sp_keys]},
        )
        for row in rows:
            grants = [g for g in row["grants"] if g.get("permission_id")]
            before = highest_level(g["level"] or "unknown" for g in grants) if grants else "none"
            after = highest_level(
                new_levels.get((row["sp_id"], row["platform_id"], g["permission_id"], g["rel"]), g["level"] or "unknown")
                for g in grants
            ) if grants else "none"
            if before != after:
                apps.append({"sp_id": row["sp_id"], "app_id": row["app_id"], "name": row["sp_name"],
                             "platform_id": row["platform_id"], "app_risk_level": row["app_risk_level"],
                             "grant_level_before": before, "grant_level_after": after})
        apps.sort(key=lambda a: -LEVEL_ORDER.get(a["grant_level_after"], 2.5))
    return {
        "permission_count": len(permission_ids),
        "edges": summary["edges"],
        "change_counts": change_counts,
        "changes": summary["changes"][:50],
        "apps": apps[:200],
        "apps_total": len(apps),
    }


# ── Explain ("try it") ─────────────────────────────────────────────────────
@router.post(PREFIX + "/explain")
def explain_permission(body: ExplainRequest, db=Depends(get_db), neo4j=Depends(get_neo4j)):
    from app.integrations.entraid.services.permission_statement_resolver import build_facts, collect_edges, load_statements

    statements = load_statements(db)
    out = []
    for kind in ("requested", "application", "delegated"):
        rows = collect_edges(neo4j, kind, body.platform_id, [body.permission_id], body.app_id)
        groups: Dict[tuple, Dict[str, Any]] = {}
        for row in rows:
            facts = build_facts(kind, row)
            result = explain(statements, facts)
            fired = tuple(s["id"] for s in result["statements"] if s["fired"])
            group = groups.get((result["level"], fired))
            if group is None:
                groups[(result["level"], fired)] = {
                    "kind": kind, "level": result["level"], "score": result["score"], "reasons": result["reasons"],
                    "statements": result["statements"], "facts": facts, "count": 1,
                    "stored_level": row.get("before"),
                }
            else:
                group["count"] += 1
        out += sorted(groups.values(), key=lambda g: -g["count"])
    return {"permission_id": body.permission_id, "app_id": body.app_id, "results": out}
