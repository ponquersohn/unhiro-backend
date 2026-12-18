"""Built-in Data Blast Radius rules, reconciled on startup by `refresh_seeds`."""

ABOVE = "cyera.records_above_shared"
# External, public or stale accounts that still work are easier to misuse unnoticed.
EXPOSED = [
    {"fact": "cyera.enabled", "op": "eq", "value": True},
    {"any": [
        {"fact": "cyera.trust_level", "op": "in", "value": ["External", "ExternalTrusted", "Public"]},
        {"fact": "cyera.stale", "op": "eq", "value": True},
    ]},
]


def _rule(name, title, reason, level, minimum, extra=()):
    return {
        "name": name,
        "display_name": title,
        "reason": reason,
        "level": level,
        "condition": {"all": [{"fact": ABOVE, "op": "gte", "value": minimum}, *extra]},
        "enabled": True,
        "builtin": True,
    }


BUILTIN_BLAST_RADIUS_RULES = [
    _rule("cyera_records_critical", "1 billion or more very sensitive records",
          "Can reach at least 1 billion very sensitive records beyond data shared with most users",
          "critical", 1_000_000_000),
    _rule("cyera_records_high", "100 million or more very sensitive records",
          "Can reach at least 100 million very sensitive records beyond data shared with most users",
          "high", 100_000_000),
    _rule("cyera_records_medium", "1 million or more very sensitive records",
          "Can reach at least 1 million very sensitive records beyond data shared with most users",
          "medium", 1_000_000),
    _rule("cyera_exposed_critical", "100 million or more records, external or stale account",
          "External or stale account that can reach at least 100 million very sensitive records",
          "critical", 100_000_000, EXPOSED),
    _rule("cyera_exposed_high", "1 million or more records, external or stale account",
          "External or stale account that can reach at least 1 million very sensitive records",
          "high", 1_000_000, EXPOSED),
]
