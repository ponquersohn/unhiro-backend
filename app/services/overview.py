"""Shared plumbing for the inventory Overview endpoints (Azure, Entra ID).

An overview is a handful of aggregate queries over large labels (hundreds of
thousands of nodes), several seconds cold. The numbers only move when a poll
or a risk evaluation finishes, so the payload lives in Redis: the worker
rebuilds it at the end of every risk evaluation, and the API rebuilds only when
the entry is missing or the user asks for a refresh.
"""

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from redis import Redis

from app.core.config import settings

logger = logging.getLogger(__name__)

# Safety net only; normally replaced long before by the post-evaluation rebuild.
TTL_SECONDS = 24 * 3600

ALL = "all"

# platform_type -> build(graph, platform_id) -> dict. Integrations register here.
# platform_id may be ALL where a builder supports aggregating every source.
BUILDERS = {}


def register(platform_type: str):
    def wrap(fn):
        BUILDERS[platform_type] = fn
        return fn

    return wrap


def _redis():
    return Redis.from_url(settings.REDIS_URL, decode_responses=True)


def _key(platform_type: str, platform_id) -> str:
    return f"overview:v2:{platform_type}:{platform_id}"


def run_parallel(graph, queries: dict[str, str], params: dict) -> dict[str, list]:
    """Execute named Cypher queries concurrently; returns name -> rows."""
    with ThreadPoolExecutor(max_workers=min(8, len(queries))) as pool:
        futures = {name: pool.submit(graph.execute_query, cypher, params) for name, cypher in queries.items()}
        return {name: future.result() for name, future in futures.items()}


def rebuild(graph, platform_type: str, platform_id) -> dict:
    data = BUILDERS[platform_type](graph, platform_id)
    data["generated_at"] = datetime.now(timezone.utc).isoformat()
    try:
        _redis().setex(_key(platform_type, platform_id), TTL_SECONDS, json.dumps(data, default=str))
    except Exception as exc:  # cache is an optimisation; never fail the request
        logger.warning("overview cache write failed: %s", exc)
    return data


def get(graph, platform_type: str, platform_id, refresh: bool = False) -> dict:
    if not refresh:
        try:
            hit = _redis().get(_key(platform_type, platform_id))
            if hit:
                return json.loads(hit)
        except Exception as exc:
            logger.warning("overview cache read failed: %s", exc)
    return rebuild(graph, platform_type, platform_id)


def rebuild_all(db, graph) -> None:
    """Refresh every enabled platform's overview (called after risk evaluation)."""
    from app.models.db import Platform

    _load_builders()
    targets = [
        (p.platform_type, p.id)
        for p in db.query(Platform).filter(Platform.enabled.is_(True)).all()
        if p.platform_type in BUILDERS
    ]
    # Aggregate views (e.g. every Entra ID tenant) are the default page.
    targets += [(type, ALL) for type in ("entraid", "active_directory", "aws") if any(t == type for t, _ in targets)]
    for platform_type, platform_id in targets:
        try:
            rebuild(graph, platform_type, platform_id)
        except Exception as exc:
            logger.warning("overview rebuild failed for %s %s: %s", platform_type, platform_id, exc)


def _load_builders():
    # Importing registers the builders; the API imports them through its routers.
    import app.integrations.active_directory.services.overview  # noqa: F401
    import app.integrations.aws.services.overview  # noqa: F401
    import app.integrations.azure.services.overview  # noqa: F401
    import app.integrations.entraid.services.overview  # noqa: F401
