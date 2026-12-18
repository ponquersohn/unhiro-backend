"""Summary of one import. Holds counts only, never user names."""

from collections import Counter
from typing import Any, Dict, Iterable

from app.integrations.cyera.collect import Collected
from app.integrations.cyera.facts import CYERA
from app.services.blast_radius.accounts import Matches
from app.services.blast_radius.rules import Rule, evaluate


def summarize(collected: Collected, matches: Matches, rules: Iterable[Rule]) -> Dict[str, Any]:
    rules = list(rules)
    levels: Counter = Counter()
    by_rule: Counter = Counter()
    for uid in matches.accounts:
        facts = {CYERA.key: {k: v for k, v in collected.facts[uid].items() if v is not None}}
        levels[evaluate(rules, facts).level or "none"] += 1
        by_rule.update(r.name for r in rules if evaluate([r], facts).level)
    return {
        "users_with_very_sensitive_access": collected.total,
        "shared_records": collected.shared_records,
        "users_read": len(collected.facts),
        "deleted_skipped": collected.deleted,
        "matched": len(matches.accounts),
        "matching": dict(matches.counts),
        "levels": dict(levels),
        "rules": dict(by_rule),
        "shared_stores": collected.shared_stores,
    }
