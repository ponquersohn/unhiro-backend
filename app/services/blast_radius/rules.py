"""Rules: facts → level. Every matching rule fires and the highest level wins."""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional

from app.services.permission_risk.conditions import evaluate as evaluate_condition

LEVELS = ("none", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    name: str
    reason: str
    level: str
    condition: Mapping[str, Any]


@dataclass
class Result:
    level: Optional[str] = None  # None: no rule matched
    reasons: List[str] = field(default_factory=list)


def load(db) -> List[Rule]:
    from app.models.db.blast_radius_rule import BlastRadiusRule

    rows = db.query(BlastRadiusRule).filter(BlastRadiusRule.enabled.is_(True)).order_by(BlastRadiusRule.name)
    return [Rule(r.name, r.reason or r.display_name, r.level, r.condition or {}) for r in rows]


def evaluate(rules: Iterable[Rule], facts: Mapping[str, Dict[str, Any]]) -> Result:
    # An empty condition is true for every account, so it is never a usable rule.
    matched = [r for r in rules if r.condition and evaluate_condition(r.condition, facts)]
    if not matched:
        return Result()
    level = max((r.level for r in matched), key=LEVELS.index)
    return Result(level, [r.reason for r in matched if r.level == level])
