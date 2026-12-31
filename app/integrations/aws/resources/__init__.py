"""Every resource type Unhiro reads. Explicit registration only."""

from typing import Dict, Tuple

from .base import Capability, Column, Item, Need, Reader, ResourceType
from .kms_key import KMS_KEY
from .secret import SECRET

TYPES: Dict[str, ResourceType] = {t.key: t for t in (SECRET, KMS_KEY)}


def capabilities() -> Dict[str, Tuple[ResourceType, Capability]]:
    return {c.key: (t, c) for t in TYPES.values() for c in t.capabilities}


def selected(keys) -> Tuple[ResourceType, ...]:
    """The types to read; all of them when nothing is chosen."""
    return tuple(t for t in TYPES.values() if not keys or t.key in keys)


__all__ = ["TYPES", "Capability", "Column", "Item", "Need", "Reader", "ResourceType", "capabilities", "selected"]
