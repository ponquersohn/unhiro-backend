"""On-demand relationship projections shared by graph, inventory and reports."""

import json
from dataclasses import dataclass, field
from hashlib import sha256

from app.integrations.entraid.services.entity_details import project, reference, serial

from .catalog import ACCESS_LABELS, FAMILY, Filters, catalog

MAX_GRANTS = 5000


def public_ref(raw):
    ref = reference(raw)
    props = ref["properties"]
    ref["properties"] = {
        key: props[key]
        for key in (
            "object_id",
            "uid",
            "app_id",
            "application_object_id",
            "source_platform_id",
            "display_name",
            "name",
            "risk_level",
            "object_type",
            "user_principal_name",
        )
        if key in props
    }
    return ref


@dataclass
class Results:
    filters: Filters = field(default_factory=Filters)
    items: dict = field(default_factory=dict)
    warnings: set = field(default_factory=set)
    openings: list = field(default_factory=list)
    truncated: bool = False
    cache: dict = field(default_factory=dict)

    def limit(self):
        self.truncated = True
        self.warnings.add("The provider reached its scan limit. Results are partial.")

    def add(self, producer, capability, other, certainty, detail, scope, **evidence):
        kind = catalog().providers[producer].CAPABILITIES[capability]
        native = f"{producer}.{capability}"
        if not self.filters.accepts(kind, native, certainty):
            return
        if self.filters.scope.casefold() not in (scope or "").casefold():
            return
        ref = public_ref(other)
        key = (kind, ref["element_id"])
        item = self.items.setdefault(
            key,
            {
                "entity": ref,
                "family": FAMILY[kind],
                "relationship_kind": kind,
                "label": ACCESS_LABELS[kind][0],
                "evidence": [],
            },
        )
        proof = serial(dict(native_kind=native, certainty=certainty, detail=detail, scope=scope, **evidence))
        # Both endpoints derive the same proof identity, including through a Persona.
        identity = (
            native,
            proof.get("principal_platform_id"),
            proof.get("principal"),
            proof.get("target_platform_id"),
            scope,
            proof.get("target_scope"),
            proof.get("grant"),
            detail,
            proof.get("via") or [r["arn"] for r in proof.get("decision", {}).get("via", [])],
        )
        proof["id"] = sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
        if proof not in item["evidence"]:
            item["evidence"].append(proof)

    def page(self, search="", offset=0, limit=50):
        term = search.strip().casefold()
        items = [
            item
            for item in self.items.values()
            if term in item["entity"]["name"].casefold() or term in item["entity"]["id"].casefold()
        ]
        items.sort(
            key=lambda i: (i["entity"]["name"].casefold(), i["entity"]["element_id"], i["relationship_kind"])
        )
        return {
            "items": items[offset : offset + limit],
            "total": len(items),
            "offset": offset,
            "limit": limit,
            "truncated": self.truncated,
            "warnings": sorted(self.warnings),
            "openings": self.openings,
        }


def anchors(neo, eid, outgoing):
    return [
        r["node"]
        for r in neo.execute_query(
            f"""
        MATCH (a) WHERE elementId(a)=$eid
        OPTIONAL MATCH (a:Persona)-[:HAS_IDENTITY]->(account)
        OPTIONAL MATCH (a:EntraIDAppRegistration)<-[:REALIZES]-(sp:EntraIDServicePrincipal)
        WHERE $outgoing AND sp.source_platform_id = a.source_platform_id
        WITH coalesce(account,sp,a) AS n
        RETURN {project("n")} AS node ORDER BY elementId(n) LIMIT 51""",
            {"eid": eid, "outgoing": outgoing},
        )
    ]


def evaluate(neo, anchor, outgoing, filters=Filters(), sources=None, result=None):
    result = result or Results(filters)
    for producer, provider in catalog().providers.items():
        if sources is not None and producer not in sources:
            continue
        if not provider.supports(anchor, outgoing):
            continue
        if not any(
            filters.accepts(kind, f"{producer}.{cap}", filters.certainty)
            for cap, kind in provider.CAPABILITIES.items()
        ):
            continue
        provider.evaluate(neo, anchor, outgoing, result)
    return result


def query(neo, eid, outgoing, filters=Filters(), sources=None):
    result = Results(filters)
    nodes = anchors(neo, eid, outgoing)
    if len(nodes) > 50:
        result.limit()
    for anchor in nodes[:50]:
        evaluate(neo, anchor, outgoing, filters, sources, result)
    return result
