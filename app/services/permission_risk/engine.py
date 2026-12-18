"""Statement matching + evaluation for a single grant edge.

Combination rule: every matching statement fires; the highest level wins.
`unknown` follows the existing delegated semantics — it beats anything below
`high` (an unassessed grant must not look safe), but a known high/critical wins.
An edge no statement matches is `unknown` (unclassified).
"""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from app.services.permission_risk.conditions import evaluate as evaluate_condition

LEVEL_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVELS = ("critical", "high", "medium", "low", "none", "unknown")
DEFAULT_SCORES = {"critical": 100, "high": 65, "medium": 40, "low": 15, "none": 0}


def highest_level(levels: Iterable[Optional[str]]) -> str:
    """Combine levels: max known level, but `unknown` wins over anything below high."""
    levels = [lvl for lvl in levels if lvl]
    if not levels:
        return "unknown"
    highest = max((v for v in levels if v in LEVEL_ORDER), key=LEVEL_ORDER.get, default="none")
    if "unknown" in levels and LEVEL_ORDER[highest] < 3:
        return "unknown"
    return highest


@dataclass
class CompiledStatement:
    id: str
    name: str
    reason: str
    risk_level: str
    score: int
    condition: Dict[str, Any]
    platform_type: Optional[str] = None
    platform_id: Optional[int] = None
    api_app_id: Optional[str] = None
    permission_id: Optional[str] = None
    permission_name_pattern: Optional[str] = None
    permission_type: Optional[str] = None

    @classmethod
    def from_row(cls, row: Any) -> "CompiledStatement":
        get = row.get if isinstance(row, Mapping) else (lambda k, d=None: getattr(row, k, d))
        level = get("risk_level")
        score = get("score")
        return cls(
            id=str(get("id") or get("name")),
            name=get("name"),
            reason=get("reason") or get("display_name") or get("name"),
            risk_level=level,
            score=int(score) if score is not None else DEFAULT_SCORES.get(level, 0),
            condition=get("condition") or {},
            platform_type=get("platform_type"),
            platform_id=get("platform_id"),
            api_app_id=get("api_app_id"),
            permission_id=get("permission_id"),
            permission_name_pattern=get("permission_name_pattern"),
            permission_type=get("permission_type"),
        )

    def matches_permission(self, permission: Mapping[str, Any], platform: Mapping[str, Any]) -> bool:
        """Static matcher (no grant context) — cheap pre-filter, cacheable per permission+platform."""
        if self.platform_type and platform.get("type") != self.platform_type:
            return False
        if self.platform_id is not None and platform.get("id") != self.platform_id:
            return False
        if self.api_app_id and permission.get("api_app_id") != self.api_app_id:
            return False
        if self.permission_id and permission.get("id") != self.permission_id:
            # Keep custom matchers for historical API:name scopes working after GUID migration.
            if permission.get("type") != "Delegated" or ":" not in self.permission_id:
                return False
            from app.services.known_permissions import by_id

            api = permission.get("api_app_id")
            entry = by_id(api, "Delegated", permission.get("id"))
            if not entry or self.permission_id != f"{api}:{entry.permission_name}":
                return False
        if self.permission_type and permission.get("type") != self.permission_type:
            return False
        if self.permission_name_pattern and not fnmatchcase(permission.get("name") or "", self.permission_name_pattern):
            return False
        return True

    def matcher_specificity(self) -> str:
        if self.permission_id:
            return "permission"
        if self.permission_name_pattern and not any(c in self.permission_name_pattern for c in "*?["):
            return "name"
        if self.permission_name_pattern:
            return "pattern"
        if self.api_app_id:
            return "api"
        return "global"


@dataclass
class EdgeResult:
    level: str
    score: Optional[int]
    statement_ids: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


UNCLASSIFIED_REASON = "No risk statement matches this permission in this context"


class StatementIndex:
    """Caches the permission-level matcher result per (permission, platform)."""

    def __init__(self, statements: Sequence[CompiledStatement]):
        self.statements = list(statements)
        self._cache: Dict[tuple, List[CompiledStatement]] = {}

    def candidates(self, permission: Mapping[str, Any], platform: Mapping[str, Any]) -> List[CompiledStatement]:
        key = (permission.get("id"), permission.get("name"), permission.get("api_app_id"), permission.get("type"),
               platform.get("id"), platform.get("type"))
        hit = self._cache.get(key)
        if hit is None:
            hit = [s for s in self.statements if s.matches_permission(permission, platform)]
            self._cache[key] = hit
        return hit

    def evaluate(self, facts: Mapping[str, Any]) -> EdgeResult:
        matched = [
            s for s in self.candidates(facts.get("permission") or {}, facts.get("platform") or {})
            if evaluate_condition(s.condition, facts)
        ]
        return combine(matched)


def combine(matched: Sequence[CompiledStatement]) -> EdgeResult:
    if not matched:
        return EdgeResult(level="unknown", score=None, reasons=[UNCLASSIFIED_REASON])
    level = highest_level(s.risk_level for s in matched)
    winners = [s for s in matched if s.risk_level == level] or list(matched)
    scores = [s.score for s in winners if s.risk_level in DEFAULT_SCORES]
    return EdgeResult(
        level=level,
        score=max(scores) if scores else None,
        statement_ids=[s.id for s in matched],
        reasons=[s.reason for s in winners],
    )


def explain(statements: Sequence[CompiledStatement], facts: Mapping[str, Any]) -> Dict[str, Any]:
    """Per-statement match detail for 'try it'."""
    permission, platform = facts.get("permission") or {}, facts.get("platform") or {}
    rows, matched = [], []
    for s in statements:
        applies = s.matches_permission(permission, platform)
        fired = applies and evaluate_condition(s.condition, facts)
        if fired:
            matched.append(s)
        if applies:
            rows.append({"id": s.id, "name": s.name, "risk_level": s.risk_level, "reason": s.reason,
                         "matched_by": s.matcher_specificity(), "fired": fired})
    result = combine(matched)
    return {"statements": rows, "level": result.level, "score": result.score, "reasons": result.reasons}
