"""Match a source's accounts to ours: provider, then tenant, then name.

Never guesses. Each provider lists the fields to try in order; a row that finds
no account, or more than one, is counted and left out.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Tuple

# provider → (label, tenant property, name properties in order of trust)
PROVIDERS: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "MicrosoftEntraId": ("EntraIDUser", "source_tenant_id", ("user_principal_name", "mail")),
}


@dataclass(frozen=True)
class Reference:
    key: str  # the source's own ID
    provider: str
    tenant: str
    name: str


@dataclass
class Matches:
    accounts: Dict[str, str] = field(default_factory=dict)  # source key → element ID
    counts: Counter = field(default_factory=Counter)


def match(neo4j, references: Iterable[Reference]) -> Matches:
    result = Matches()
    by_provider: Dict[str, List[Reference]] = defaultdict(list)
    for ref in references:
        if ref.provider not in PROVIDERS:
            result.counts["unsupported_provider"] += 1
        elif not ref.tenant or not ref.name:
            result.counts["no_identifier"] += 1
        else:
            by_provider[ref.provider].append(ref)

    used: Dict[str, List[Reference]] = defaultdict(list)
    for provider, refs in by_provider.items():
        label, tenant_property, name_properties = PROVIDERS[provider]
        known = {
            row["tenant"]
            for row in neo4j.execute_query(
                f"MATCH (a:{label}) WHERE a.{tenant_property} IS NOT NULL "
                f"RETURN DISTINCT toLower(a.{tenant_property}) AS tenant"
            )
        }
        pending = []
        for ref in refs:
            if ref.tenant.lower() in known:
                pending.append(ref)
            else:
                result.counts["other_tenant"] += 1
        for name_property in name_properties:
            if not pending:
                break
            found: Dict[Tuple[str, str], List[str]] = defaultdict(list)
            for row in neo4j.execute_query(
                f"""
                MATCH (a:{label})
                WHERE toLower(a.{tenant_property}) IN $tenants AND toLower(a.{name_property}) IN $names
                RETURN toLower(a.{tenant_property}) AS tenant, toLower(a.{name_property}) AS name,
                       elementId(a) AS id
                """,
                {
                    "tenants": sorted({r.tenant.lower() for r in pending}),
                    "names": sorted({r.name.lower() for r in pending}),
                },
            ):
                found[(row["tenant"], row["name"])].append(row["id"])
            unmatched = []
            for ref in pending:
                ids = found.get((ref.tenant.lower(), ref.name.lower()), [])
                if len(ids) == 1:
                    used[ids[0]].append(ref)
                    result.counts[f"matched_{name_property}"] += 1
                elif ids:
                    result.counts["ambiguous"] += 1
                else:
                    unmatched.append(ref)
            pending = unmatched
        result.counts["not_found"] += len(pending)

    for element_id, refs in used.items():
        if len(refs) == 1:
            result.accounts[refs[0].key] = element_id
        else:
            # Two source accounts claim one of ours: neither is certain.
            result.counts["conflicting"] += len(refs)
    return result
