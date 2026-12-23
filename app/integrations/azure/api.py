import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.api.inventory_query import InventoryGridParams
from app.db.neo4j import get_neo4j
from app.db.postgres import get_db
from app.models.db import Coverage, Platform, Task
from app.services import overview as overviews
from app.services.task_execution_service import TaskExecutionService
from app.workers.worker_config import app as celery

from . import temporary
from .neo4j_batch_service import LABELS
from .services import overview as _azure_overview  # noqa: F401  (registers the builder)
from .services.permission_facts import access


router = APIRouter()


def platform(platform_id: int, db=Depends(get_db)):
    item = db.get(Platform, platform_id)
    if not item or not item.enabled or item.platform_type not in ("entraid", "azure"):
        raise HTTPException(404, "Platform unavailable")
    return item


def azure(item=Depends(platform)):
    if item.platform_type != "azure":
        raise HTTPException(400, "Select an Azure platform")
    return item


def owner(item):
    return temporary.binding(
        item.id, "arm" if item.platform_type == "azure" else "graph"
    )


@router.post("/auth/temporary")
async def submit(request: Request, item=Depends(platform)):
    body = await request.body()
    if (
        not 0 < len(body) <= 65536
        or not body.isascii()
        or any(b <= 32 or b >= 127 for b in body)
    ):
        raise HTTPException(400, "Invalid token format")
    api = "arm" if item.platform_type == "azure" else "graph"
    return {
        "reference": temporary.submit(item.id, api, body.decode()),
        "api": api,
    }


class Run(BaseModel):
    reference: str | None = None
    resume: UUID | None = None


@router.post("/test-connection")
@router.post("/collect")
def start(
    request: Request,
    run: Run,
    item=Depends(platform),
    db=Depends(get_db),
):
    probe = request.url.path.endswith("test-connection")
    binding = owner(item)
    if run.reference is not None:
        import re

        if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", run.reference):
            raise HTTPException(400, "Invalid credential reference")
        try:
            temporary.read(run.reference, binding)
        except ValueError:
            raise HTTPException(403, "Submit a replacement token") from None
    if item.platform_type == "azure" and not probe and not (
        item.config.get("all_subscriptions") or item.config["subscriptions"]
    ):
        raise HTTPException(400, "Select subscriptions first")
    if (
        run.resume
        and not db.query(Coverage)
        .filter_by(platform_id=item.id, scan=str(run.resume), state="Expired")
        .first()
    ):
        raise HTTPException(400, "Invalid checkpoint")
    from app.integrations.registry import PlatformRegistry

    name = PlatformRegistry().get_platform(item.platform_type).default_task.name
    task = (
        db.query(Task)
        .filter_by(platform_id=item.id, enabled=True, task_definition_name=name)
        .first()
    )
    if not task or (not run.reference and not task.credential_id):
        raise HTTPException(400, "Select an enabled task and credential")
    job = str(uuid4())
    execution = TaskExecutionService.create_execution(
        task.id, job, details={"trigger": "connection_test"} if probe else None
    )
    temporary.cache().setex("job:" + job, 14400, json.dumps([binding, run.reference]))
    try:
        celery.send_task(
            task.task_definition_name,
            args=[item.id],
            task_id=job,
            kwargs={
                "execution_id": execution.id,
                "owner": binding,
                "reference": run.reference,
                "probe": probe,
                "resume": str(run.resume) if run.resume else None,
            },
        )
    except Exception:  # noqa: BLE001 - shield broker configuration from clients
        TaskExecutionService.update_execution_status(
            celery_task_id=job, state="FAILURE", error="Worker queue unavailable"
        )
        temporary.cache().delete("job:" + job)
        raise HTTPException(503, "Worker queue unavailable") from None
    return {"job": job, "execution_id": execution.id}


@router.get("/jobs/{job}")
@router.delete("/jobs/{job}")
def status(request: Request, job: UUID, item=Depends(platform)):
    key = str(job)
    redis = temporary.cache()
    binding, _ref = json.loads(redis.get("job:" + key) or "[null,null]")
    if binding != owner(item):
        raise HTTPException(404)
    if request.method == "DELETE":
        temporary.cancel(key)
        celery.control.revoke(key, terminate=item.platform_type == "entraid")
        TaskExecutionService.update_execution_status(
            celery_task_id=key, state="CANCELLED"
        )
    result = celery.AsyncResult(key)
    return {
        "state": result.state,
        "progress": result.info if result.state == "PROGRESS" else None,
        "result": result.result if result.successful() else None,
    }


@router.get("/coverage")
def coverage(item=Depends(azure), db=Depends(get_db)):
    return db.query(Coverage).filter_by(platform_id=item.id).all()


@router.get("/overview")
def overview(item=Depends(azure), graph=Depends(get_neo4j), refresh: bool = False):
    return overviews.get(graph, "azure", item.id, refresh)


def inventory(label):
    def page(
        item=Depends(azure),
        graph=Depends(get_neo4j),
        page: int = Query(1, ge=1),
        page_size: int = Query(50, ge=1, le=100),
        grid: InventoryGridParams = Depends(),
        q: str = "",
        subscription: str = "",
        resource_group: str = "",
        type: str = "",
        location: str = "",
        tag: str = "",
        risk_level: str = "",
        coverage: str = "",
        capability: str = "",
        parent: str = "",
    ):
        filters = {
            k: v
            for k, v in locals().items()
            if k
            in (
                "subscription",
                "resource_group",
                "type",
                "location",
                "risk_level",
                "coverage",
                "parent",
            )
            and v
        }
        args = {
            "p": item.id,
            "filters": filters,
            "q": q.lower(),
            "tag": tag.lower(),
            "cap": capability,
            "skip": (page - 1) * page_size,
            "limit": page_size,
        }
        # Only include requested predicates. Decoding the tags of every
        # resource for an empty substring search dominates unfiltered reads.
        predicates = ["n.arm_id >= ''"]
        for field in filters:
            if field == "subscription" and label in (
                "AzureRoleDefinition",
                "AzureRoleAssignment",
                "AzureDenyAssignment",
            ):
                predicates.append(
                    "EXISTS { MATCH (s:AzureSubscription)-[:OBSERVED]->(n) WHERE s.subscription=$filters.subscription }"
                )
            else:
                predicates.append(f"n.{field}=$filters.{field}")
        if q:
            predicates.append(
                "(toLower(n.name) CONTAINS $q OR n.arm_id CONTAINS $q OR n.principal CONTAINS $q)"
            )
        if tag:
            predicates.append("toLower(n.tags) CONTAINS $tag")
        if capability:
            # On an object: granted there directly. On a role: what it allows.
            predicates.append(
                """($cap IN n.capabilities OR EXISTS {
                    MATCH (n)<-[:AT_SCOPE]-(:AzureRoleAssignment)-[:GRANTS_ROLE]->(r) WHERE $cap IN r.capabilities }
                  OR EXISTS { MATCH (n)-[:HAS_ACCESS_POLICY]->(x) WHERE $cap IN x.capabilities })"""
            )
        fields = {key: ("n." + key, "text") for key in (
            "arm_id", "name", "type", "location", "principal", "coverage", "risk_level", "subscription",
            "direct_risk_level", "inherited_risk_level", "exposure_risk_level", "risk_coverage"
        )}
        fields["unhiro_tags"] = ("n.unhiro_tags", "tags")
        order = grid.apply(fields, predicates, args, "ORDER BY n.arm_id")
        query = f"MATCH (n:{label} {{source_platform_id:$p}}) WHERE " + " AND ".join(
            predicates
        )
        total = graph.execute_query(query + " RETURN count(n) AS total", args)[0][
            "total"
        ]
        rows = graph.execute_query(
            query
            + f" WITH n {order} SKIP $skip LIMIT $limit "
            + (
                """OPTIONAL MATCH (b)-[:HAS_AZURE_ASSIGNMENT]->(n)
        OPTIONAL MATCH (n)-[:GRANTS_ROLE]->(r)
        RETURN n{.*,principal_name:b.display_name,role_name:r.name} AS item"""
                if label == "AzureRoleAssignment"
                else "RETURN n AS item"
            ),
            args,
        )
        return {
            "items": [r["item"] for r in rows],
            "total": total,
            "page": page,
            "page_size": page_size,
        }

    return page


for route, label in LABELS.items():
    router.add_api_route("/" + route, inventory(label), methods=["GET"], name=route)


@router.get("/resources/{uid}")
def detail(uid: str, item=Depends(azure), graph=Depends(get_neo4j)):
    rows = graph.execute_query(
        """MATCH (n:AzureObject {source_platform_id:$p,uid:$uid})
    OPTIONAL MATCH (n)-[r]-(m)
    RETURN n AS resource,collect(DISTINCT CASE WHEN m:RiskFinding THEN properties(m) END) AS findings,
    collect(DISTINCT {relationship:type(r),name:coalesce(m.name,m.display_name),uid:m.uid,id:coalesce(m.object_id,m.arm_id)}) AS relationships""",
        {"p": item.id, "uid": uid},
    )
    if not rows:
        raise HTTPException(404)
    return rows[0]


@router.get("/access/explain")
@router.get("/resources/{uid}/access")
@router.get("/principals/{principal}/access")
def explain(
    uid: str = "",
    principal: str = "",
    item=Depends(azure),
    graph=Depends(get_neo4j),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
):
    if not uid and not principal:
        raise HTTPException(400, "Select a principal or resource")
    return access(graph, item.id, item.config, uid, principal.lower(), page, page_size)
