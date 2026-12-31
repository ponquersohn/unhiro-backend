"""Inventory reach and the cross-platform Access report."""

import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from app.db.neo4j import get_neo4j
from app.integrations.azure.services.access_specs import ACCOUNTS, CLUSTERS, VAULTS
from app.integrations.entraid.services.entity_details import locate, project
from app.services.graph import reach
from app.services.graph.catalog import ACCESS_LABELS, Filters, catalog

router = APIRouter()


@router.get("/reach")
def inventory_reach(
    request: Request,
    kind: str,
    id: str,
    outgoing: bool,
    platform_id: int | None = None,
    provider: str = "",
    search: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    filters: Filters = Depends(),
    neo=Depends(get_neo4j),
):
    permissions = request.state.user["capabilities"]
    sources = {key for key in catalog().providers if f"{key}.inventory.view" in permissions}
    providers = {key: catalog().names[key] for key in sorted(sources)}
    if provider:
        sources.intersection_update({provider})
    if not sources:
        raise HTTPException(403, "Inventory access required for the selected source")
    # Do not expose platform choices or resolve anchors from unrelated inventories.
    if kind in catalog().providers and kind not in providers:
        raise HTTPException(403, "Inventory access required for the selected source")
    if kind in {"apps", "service-principals", "groups", "users"} and not {"azure", "entraid"}.intersection(
        providers
    ):
        raise HTTPException(403, "Directory or Azure inventory access required")
    if kind == "directory" and "active_directory.inventory.view" not in permissions:
        raise HTTPException(403, "Directory inventory access required")
    entity, choices = locate(neo, kind, id, platform_id)
    if not entity:
        options = [{k: c[k] for k in ("kind", "id", "platform_id", "name")} for c in choices]
        raise HTTPException(409, detail={"message": "Select a platform first", "choices": options})
    result = reach.query(neo, entity["element_id"], outgoing, filters, sources)
    return dict(providers=providers, **result.page(search, offset, limit))


RESOURCE_TYPES = {
    "key-vault-access": VAULTS.type,
    "storage-access": ACCOUNTS.type,
    "kubernetes-access": CLUSTERS.type,
    "secret": "secret",
    "kms-key": "kms-key",
}


def resources(neo, resource_type, provider, search, offset, limit):
    if resource_type and resource_type not in RESOURCE_TYPES:
        raise HTTPException(422, "Unknown access report resource type")
    types = [RESOURCE_TYPES[resource_type]] if resource_type else list(RESOURCE_TYPES.values())
    query = f"""
        CALL {{
            MATCH (n:AzureResource)
            WHERE $provider IN ['', 'azure'] AND toLower(n.type) IN $types
              AND coalesce(n.coverage,'') <> 'Unavailable' AND NOT coalesce(n.incomplete,false)
            RETURN n
            UNION ALL
            MATCH (n:AWSResource)
            WHERE $provider IN ['', 'aws'] AND n.object_type IN $types
            RETURN n
        }}
        WITH n WHERE $search='' OR toLower(coalesce(n.name,'')) CONTAINS $search
          OR toLower(coalesce(n.arm_id,n.arn,'')) CONTAINS $search
        RETURN {project("n")} AS node ORDER BY toLower(n.name), elementId(n) SKIP $offset
    """
    if limit is not None:
        query += " LIMIT $limit"
    return neo.iter_query(
        query,
        {"types": types, "provider": provider, "search": search.casefold(), "offset": offset, "limit": limit},
    )


@router.get("/reports/access/targets")
def report_targets(
    resource_type: str = "",
    provider: str = "",
    search: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(10, ge=1, le=50),
    filters: Filters = Depends(),
    neo=Depends(get_neo4j),
):
    targets = list(resources(neo, resource_type, provider, search, offset, limit + 1))
    items = []
    cache = {}
    for row in targets[:limit]:
        target = row["node"]
        page = reach.evaluate(neo, target, False, filters, result=reach.Results(filters, cache=cache)).page(
            limit=25
        )
        items.append(dict(target=reach.public_ref(target), **page))
    return {"items": items, "more": len(targets) > limit, "kinds": ACCESS_LABELS}


@router.get("/reports/access/download")
def download(
    resource_type: str = "",
    provider: str = "",
    search: str = "",
    what: str = Query("principals", pattern="^(principals|paths)$"),
    filters: Filters = Depends(),
    neo=Depends(get_neo4j),
):
    targets = resources(neo, resource_type, provider, search, 0, None)

    def lines():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "target",
                "target_id",
                "platform_id",
                "principal",
                "principal_id",
                "principal_platform_id",
                "family",
                "relationship",
                "certainty",
                "evidence",
                "coverage",
            ]
        )
        yield buffer.getvalue()
        cache = {}
        for row in targets:
            buffer.seek(0)
            buffer.truncate()
            target = reach.public_ref(row["node"])
            result = reach.evaluate(neo, row["node"], False, filters, result=reach.Results(filters, cache=cache))
            base = [target["name"], target["id"], target["platform_id"]]
            coverage = " ".join(sorted(result.warnings))
            if coverage and not result.items:
                writer.writerow([*base, *[""] * 7, coverage])
            for item in result.items.values():
                principal = item["entity"]
                proofs = item["evidence"]
                groups = [[proof] for proof in proofs] if what == "paths" else [proofs]
                for group in groups:
                    writer.writerow(
                        [
                            *base,
                            principal["name"],
                            principal["id"],
                            principal["platform_id"],
                            item["family"],
                            item["relationship_kind"],
                            ", ".join(sorted({p["certainty"] for p in group})),
                            json.dumps(group) if what == "paths" else "",
                            coverage,
                        ]
                    )
            yield buffer.getvalue()

    return StreamingResponse(
        lines(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="access-{what}.csv"'},
    )
