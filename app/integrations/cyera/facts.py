"""What Cyera contributes to the Data Blast Radius."""

from app.services.blast_radius.sources import Source, register
from app.services.permission_risk.facts import FactDef

CYERA = register(
    Source(
        key="cyera",
        label="Cyera",
        facts=(
            FactDef("records", "number", "Very sensitive records the account can reach"),
            FactDef("records_above_shared", "number", "The same, minus the amount most users can reach"),
            FactDef("trust_level", "string", "Trust level in Cyera",
                    ["Trusted", "ExternalTrusted", "External", "Public"]),
            FactDef("stale", "bool", "Not active in the last 90 days"),
            FactDef("enabled", "bool", "Account is enabled"),
        ),
    )
)
