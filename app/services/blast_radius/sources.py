"""Registry of fact sources.

Adding a source: register it here, add its import to `_ensure_loaded`, and write
its facts with `store.save`. Facts describe impact (what could be reached). How
likely an account is to be compromised is a different question and not a fact here.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Tuple

from app.services.permission_risk.facts import FactDef

PREFIX = "blast_"
# Bookkeeping next to the facts: which run and platform wrote them, and when.
INTERNAL = ("run", "platform_id", "observed_at")


@dataclass(frozen=True)
class Source:
    key: str
    label: str
    facts: Tuple[FactDef, ...]  # names without the source prefix

    def prop(self, fact: str) -> str:
        return f"{PREFIX}{self.key}_{fact}"

    @property
    def properties(self) -> List[str]:
        """Every property this source owns on an account."""
        return [self.prop(name) for name in (*(f.name for f in self.facts), *INTERNAL)]


_SOURCES: Dict[str, Source] = {}


def register(source: Source) -> Source:
    # Property names are placed in Cypher text, so they must be plain identifiers.
    for name in (source.key, *(f.name for f in source.facts)):
        if not name.isidentifier():
            raise ValueError(f"Invalid blast radius name: {name!r}")
    _SOURCES[source.key] = source
    return source


def _ensure_loaded() -> None:
    import app.integrations.cyera.facts  # noqa: F401


def all_sources() -> Dict[str, Source]:
    _ensure_loaded()
    return dict(_SOURCES)


def catalog() -> Dict[str, dict]:
    """Facts by the dotted name rules use, e.g. `cyera.records`."""
    return {
        f"{source.key}.{fact.name}": {**fact.to_dict(), "name": f"{source.key}.{fact.name}"}
        for source in all_sources().values()
        for fact in source.facts
    }


def facts_from_properties(properties: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Account properties → the nested facts rules read: {source: {fact: value}}."""
    result: Dict[str, Dict[str, Any]] = {}
    for source in all_sources().values():
        if properties.get(source.prop("run")) is None:
            continue
        result[source.key] = {
            f.name: properties[source.prop(f.name)]
            for f in source.facts
            if properties.get(source.prop(f.name)) is not None
        }
    return result
