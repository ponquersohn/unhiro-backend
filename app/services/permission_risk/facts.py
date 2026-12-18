"""Fact catalog registry: which facts a platform exposes to permission statements.

Each integration registers its catalog (name → type/description/allowed values).
The catalog drives save-time validation and the UI condition builder. Adding a
fact = add it here + emit it from the integration's resolver; existing
statements are unaffected.
"""

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class FactDef:
    name: str
    type: str  # string | bool | number | list
    description: str
    allowed_values: Optional[List[str]] = None
    # Which grant kinds populate this fact (None = all).
    kinds: Optional[List[str]] = field(default=None)

    def to_dict(self) -> dict:
        return asdict(self)


_CATALOGS: Dict[str, Dict[str, FactDef]] = {}


def register_catalog(platform_type: str, facts: List[FactDef]) -> None:
    _CATALOGS[platform_type] = {f.name: f for f in facts}


def _ensure_loaded() -> None:
    # Integrations register on import; import the known ones lazily so the API
    # and the engine see a populated registry without import-order coupling.
    if "entraid" not in _CATALOGS:
        import app.integrations.entraid.services.permission_facts  # noqa: F401


def get_catalog(platform_type: str) -> Dict[str, FactDef]:
    _ensure_loaded()
    return _CATALOGS.get(platform_type, {})


def catalog_for_validation(platform_type: Optional[str]) -> Optional[Dict[str, dict]]:
    """Catalog as plain dicts, or None (skip fact-name checks) when platform is unset."""
    if not platform_type:
        _ensure_loaded()
        merged: Dict[str, dict] = {}
        for catalog in _CATALOGS.values():
            merged.update({k: v.to_dict() for k, v in catalog.items()})
        return merged
    return {k: v.to_dict() for k, v in get_catalog(platform_type).items()}
