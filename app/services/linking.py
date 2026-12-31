"""Connect what was read from different platforms.

Reading a platform writes its own objects and the relationships between them.
Everything that needs a second platform happens here, from the graph alone, so the
order in which platforms are read does not matter and this can run at any time.

Every successful read asks for a link run, which is followed by a risk evaluation.
Requests that arrive while one is waiting share it; one that arrives during a run
causes another.
"""

import logging
from typing import Any, Callable, Dict, Optional, Set

from redis import Redis

from app.core.config import settings

logger = logging.getLogger(__name__)

LINK_TASK = "app.integrations.system.tasks.LinkTask"
REQUESTED = "linking:requested"  # risk evaluations wanted afterwards: full, azure or none
SCOPES = ("full", "azure")


def _redis() -> Redis:
    return Redis.from_url(settings.REDIS_URL, decode_responses=True)


def request(db, scope: Optional[str] = "full") -> None:
    """Queue a link run, followed by a risk evaluation of this scope unless None."""
    from app.models.db import Task
    from app.services.scheduler_service import deliver_queued, queue_run

    # Asked before queueing: a run that is just ending then sees the request.
    _redis().sadd(REQUESTED, scope or "none")
    task = db.query(Task).filter_by(task_definition_name=LINK_TASK).first()
    if task is None:
        raise RuntimeError("The link task is missing; restart the application to create it")
    if queue_run(db, task) is None:
        logger.info("A link run is already waiting or running")
    deliver_queued()


def take_requests() -> Set[str]:
    pipe = _redis().pipeline(transaction=True)
    pipe.smembers(REQUESTED)
    pipe.delete(REQUESTED)
    return set(pipe.execute()[0])


def restore(requests: Set[str]) -> None:
    if requests:
        _redis().sadd(REQUESTED, *requests)


def pending() -> bool:
    return bool(_redis().exists(REQUESTED))


def describe(counts) -> str:
    """One report step as a log line; nested values are flattened, never trusted to be numbers."""
    def parts(values, prefix=""):
        for name, n in (values or {}).items():
            if isinstance(n, dict):
                yield from parts(n, f"{prefix}{name} ")
            elif isinstance(n, (int, float)) and not isinstance(n, bool):
                yield f"{n:,} {prefix}{name}"
            else:
                yield f"{prefix}{name}: {n}"
    if not isinstance(counts, dict):
        return str(counts)
    return ", ".join(parts(counts)) or "no change"


def scope_of(requests: Set[str]) -> Optional[str]:
    """The widest evaluation asked for. A run started by hand has no request and evaluates everything."""
    if not requests:
        return "full"
    return next((scope for scope in SCOPES if scope in requests), None)


def link_all(db, conn, progress: Callable[[str, int, str], None]) -> Dict[str, Any]:
    from app.integrations.active_directory import links as directory
    from app.integrations.aws import links as aws
    from app.integrations.azure.neo4j_batch_service import link_principals
    from app.integrations.azure.services import authorization
    from app.models.db import Platform
    from app.services import people
    from app.services.blast_radius import calculate as blast_radius
    from app.services.identity_inventory import refresh_identity_names

    report: Dict[str, Any] = {}
    progress("domains", 5, "Connecting Active Directory domains")
    report["domains"] = directory.link(conn)
    progress("people", 25, "Matching accounts to people")
    report["people"] = people.link(conn)
    if report["people"].get("moved"):
        # A person has the highest level of their accounts.
        blast_radius.calculate(conn, db)
    progress("workloads", 65, "Connecting AWS users and roles")
    report["aws"] = aws.link(conn)
    progress("azure", 70, "Connecting Azure access to Entra accounts")
    azure = db.query(Platform).filter_by(platform_type="azure", enabled=True).all()
    totals = {"platforms": len(azure), "subscriptions": 0, "authorized": 0}
    for platform in azure:
        link_principals(conn, platform.id, platform.config["linked_platform_id"], platform.config["managed_identities"])
        # An Entra poll may have completed (or lost) the group memberships the
        # Azure access flags depend on: set them again from stored coverage.
        for key, n in authorization.refresh(db, conn, platform).items():
            totals[key] += n
    report["azure"] = totals
    from app.integrations.azure_devops import graph as devops

    progress("azure_devops", 85, "Linking Azure DevOps accounts and service connections")
    report["azure_devops"] = devops.link(conn)
    progress("names", 90, "Updating identity names")
    refresh_identity_names(conn)
    return report
