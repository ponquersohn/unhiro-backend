from typing import Any, Dict, Optional

from .labels import LABEL_IDENTITY

__all__ = ["Identity", "LABEL_IDENTITY"]


class Identity:
    """
    Mixin for per-platform account nodes that authenticate and hold access.

    Any node class representing a "security principal" on a specific platform
    (a human user, a service principal, an IAM role, a GitHub App installation)
    inherits this mixin, declares ``mixin_labels = (LABEL_IDENTITY,)`` so it
    carries the shared ``:Identity`` label, and implements
    ``normalize_identity_key()``. The sync layer uses that key to anchor the
    account under a ``:Persona`` via a ``HAS_IDENTITY`` edge — email/UPN for a
    person, app_id for a workload.

    ``normalize_identity_key()`` returns None when the key cannot be determined
    (rare — e.g. malformed source data); the sync layer skips anchoring it.
    """

    @classmethod
    def normalize_identity_key(cls, raw_data: Dict[str, Any]) -> Optional[str]:
        raise NotImplementedError
