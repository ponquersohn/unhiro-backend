"""Details about one account, read from its source when somebody asks and kept for an hour.

Use it for data only needed while looking at one account. Anything that lists
filter on or rules read must be stored by a sync instead.

A sync does not clear this cache: cached data came straight from the source, so
it is never older than the TTL, and every answer carries its own time.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping

from app.services.credential_service import CredentialManager

TTL = 3600


class LiveDetailsError(Exception):
    """The message is shown to the user, so it must not contain response bodies."""


@dataclass(frozen=True)
class LiveSource:
    key: str

    @property
    def required_capabilities(self):
        owner = "entraid" if self.key == "entra" else self.key
        return {"live_details.view", f"{owner}.live_details.view"}

    label: str
    description: str
    load: Callable[[Any, Mapping[str, Any]], Dict[str, Any]]  # (db, account) → details
    available: Callable[[Any, Mapping[str, Any]], bool]  # is it connected for this account?


_SOURCES: Dict[str, LiveSource] = {}


def register(source: LiveSource) -> LiveSource:
    _SOURCES[source.key] = source
    return source


def sources() -> Dict[str, LiveSource]:
    import app.integrations.cyera.live_details  # noqa: F401
    import app.integrations.entraid.services.live_details  # noqa: F401

    return dict(_SOURCES)


def connected(db, platform_types: List[str], task: str) -> List[Any]:
    """Enabled platforms of these types whose task has a credential to read with."""
    from app.models.db import Platform, Task

    return (
        db.query(Platform)
        .join(Task, Task.platform_id == Platform.id)
        .filter(
            Platform.platform_type.in_(platform_types),
            Platform.enabled.is_(True),
            Task.task_definition_name == task,
            Task.credential_id.isnot(None),
        )
        .order_by(Platform.id)
        .all()
    )


def offered(db, account: Mapping[str, Any]) -> List[Dict[str, str]]:
    """What the UI may offer for this account. Depends only on connected platforms."""
    return [
        {"key": s.key, "label": s.label, "description": s.description}
        for s in sources().values()
        if s.available(db, account)
    ]


def _key(source: str, account: Mapping[str, Any]) -> str:
    identity = f"{account['source_platform_id']}:{account['object_id']}"
    return f"live-details:{source}:{hashlib.sha256(identity.encode()).hexdigest()}"


def get(db, source: LiveSource, account: Mapping[str, Any], refresh: bool = False, redis=None) -> Dict[str, Any]:
    if redis is None:
        from app.integrations.azure.temporary import cache

        redis = cache()
    manager = CredentialManager(None)  # personal data, so it is encrypted at rest
    key = _key(source.key, account)
    if not refresh and (stored := redis.get(key)):
        return {**manager.decrypt_value(stored), "cached": True}
    # A failed refresh raises here and leaves the previous copy in place.
    result = {"fetched_at": datetime.now(timezone.utc).isoformat(), "data": source.load(db, account)}
    redis.setex(key, TTL, manager.encrypt_value(result))
    return {**result, "cached": False}
