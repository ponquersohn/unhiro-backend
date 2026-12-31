"""Graph explorer queries: seed, expand, and page through a group.

All queries hide stale snapshot records (``visible``) and bookkeeping nodes, and
project nodes through the same ``reference()`` the entity pages use, so a node
in the graph and a row on an entity page are the same object.
"""

import re
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from app.integrations.entraid.services.entity_details import (
    LABEL_KINDS, SPECS, locate, project, visible,
)
from app.services.graph import relations, reach
from .catalog import ACCESS_LABELS, FAMILIES, REVERSE, Filters, catalog
from app.services.graph.elements import (
    Elements, edge, group, group_edge, group_id, node, summary_entry,
)

# A relation bucket larger than this is drawn as one group node.
GROUP_THRESHOLD = 7
# Above this degree a relation is not broken down row by row (kind comes from a
# sample, risk is not counted) and group pages skip sorting and exact totals.
LARGE_DEGREE = 1000
SAMPLE_SIZE = 200
# Most anchors an identity card expands at once.
MAX_CARD_MEMBERS = 50
RISK_LEVELS = ("critical", "high", "medium", "low")
_TYPE_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_TYPES_TTL = 300
_types_cache: Tuple[float, List[str]] = (0.0, [])

_SKIP = sorted(relations.HIDDEN | relations.COMPOSITION)
_OPTIONAL = {"CONTAINS", "GRANTS_TO", "OWNED_BY", "OBSERVED"}
_VARIANT = """ AND all(test IN $tests WHERE type(r) <> test.relation
                OR coalesce(r[test.prop] IN test.values, false) = test.matches)"""


def _skip(filters):
    if filters.family or filters.relationship_kind or filters.native_kind:
        return sorted(set(_SKIP) - _OPTIONAL)
    return _SKIP


_GROUP_KEY = "CASE WHEN type(r) IN $grouped THEN other.api_name END"
_RISK = "coalesce(r.effective_risk_level, other.risk_level)"
_RISK_RANK = (
    f"CASE {_RISK} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 1 ELSE 0 END"
)
_NAME = "toLower(coalesce(other.display_name, other.permission_name, other.role_name, other.name, other.id, ''))"


def _kind(labels: List[str]) -> str:
    return next((LABEL_KINDS[label] for label in labels if label in LABEL_KINDS), "objects")


def _neighbors(pairs: List[Tuple[str, bool]]) -> str:
    """Neighbors over the given (type, outgoing) pairs. Naming types and
    directions lets Neo4j skip the rest of a dense node's relationships."""
    def union(outgoing: bool) -> str:
        return "|".join(sorted({f"`{t}`" for t, d in pairs if d == outgoing and _TYPE_NAME.match(t)}))

    branches = []
    if union(True):
        branches.append(f"MATCH (n)-[r:{union(True)}]->(other) RETURN r, other")
    if union(False):
        branches.append(f"MATCH (n)<-[r:{union(False)}]-(other) RETURN r, other")
    if not branches:
        branches.append("MATCH (n)-[r:`_NONE_`]->(other) RETURN r, other")
    body = " UNION ALL ".join(branches)
    return f"""MATCH (n) WHERE elementId(n)=$eid
        CALL (n) {{ {body} }}
        WITH n, r, other
        WHERE other <> n AND NOT type(r) IN $skip
          AND NOT (other:RiskFinding OR other:EntraIDConsentSnapshot)
          AND {visible('other')}"""


def _base_params(eid: str, filters=Filters()) -> Dict[str, Any]:
    return {"eid": eid, "skip": _skip(filters), "grouped": sorted(relations.GROUP_PROPERTY)}


def _relationship_types(neo) -> List[str]:
    global _types_cache
    loaded, types = _types_cache
    if not types or time.monotonic() - loaded > _TYPES_TTL:
        rows = neo.execute_query("CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType AS t")
        # A connector can publish its first snapshot during the cache TTL.
        types = sorted(set(catalog().mappings) | {r["t"] for r in rows if _TYPE_NAME.match(r["t"])})
        _types_cache = (time.monotonic(), types)
    return types


def degrees(neo, eid: str, relation: Optional[str] = None, filters=Filters()) -> Dict[Tuple[str, bool], int]:
    """Edge counts per (type, outgoing) from the degree store — no row scans."""
    types = [relation] if relation else _relationship_types(neo)
    types = [t for t in types if _TYPE_NAME.match(t) and t not in _skip(filters)]
    if not types:
        return {}
    columns = ", ".join(
        f"`{t}|{d}`: COUNT {{ (n){'-' if d == 'out' else '<-'}[:`{t}`]{'->' if d == 'out' else '-'}() }}"
        for t in types for d in ("out", "in")
    )
    rows = neo.execute_query(f"MATCH (n) WHERE elementId(n)=$eid RETURN {{{columns}}} AS d", {"eid": eid})
    if not rows:
        return {}
    result = {}
    for key, count in rows[0]["d"].items():
        if count:
            t, d = key.rsplit("|", 1)
            result[(t, d == "out")] = count
    return result


def _sample_kinds(neo, eid: str, relation: str, outgoing: bool) -> List[str]:
    pattern = f"(n)-[:`{relation}`]->(other)" if outgoing else f"(n)<-[:`{relation}`]-(other)"
    rows = neo.execute_query(
        f"""MATCH (n) WHERE elementId(n)=$eid MATCH {pattern}
        WITH other LIMIT {SAMPLE_SIZE} RETURN DISTINCT labels(other) AS labels""",
        {"eid": eid},
    )
    return sorted({_kind(r["labels"]) for r in rows})


def _raw(ref: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a ``reference()`` back into the raw map ``node()`` projects."""
    return {"labels": ref.get("labels") or [], "properties": ref.get("properties") or {},
            "element_id": ref.get("element_id")}


# ─── Seed ─────────────────────────────────────────────────────────────────────

def _persona_for(neo, entity: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if entity["kind"] == "personas":
        return {"labels": entity["labels"], "properties": entity["properties"], "element_id": entity["element_id"]}
    if entity["kind"] not in ("apps", "users", "service-principals") and "ADOIdentity" not in entity["labels"]:
        return None
    rows = neo.execute_query(
        f"""MATCH (n) WHERE elementId(n)=$eid
        MATCH (p:Persona)-[:HAS_IDENTITY|HAS_REGISTRATION]->(n)
        RETURN {project('p')} AS node LIMIT 1""",
        {"eid": entity["element_id"]},
    )
    return rows[0]["node"] if rows else None


def card_members(neo, persona_eid: str) -> List[Dict[str, Any]]:
    rows = neo.execute_query(
        f"""MATCH (p) WHERE elementId(p)=$eid
        MATCH (p)-[:HAS_IDENTITY|HAS_REGISTRATION]->(m) WHERE {visible('m')}
        RETURN {project('m')} AS node LIMIT {MAX_CARD_MEMBERS}""",
        {"eid": persona_eid},
    )
    return [row["node"] for row in rows]


def seed(neo, kind: str, id: str, platform_id: Optional[int] = None) -> Dict[str, Any]:
    """The starting graph for an entity. Accounts and app registrations that
    belong to a Persona are lifted into its identity card."""
    entity, choices = locate(neo, kind, id, platform_id)
    if not entity:
        return {"choices": choices}
    out = Elements()
    persona = _persona_for(neo, entity)
    if persona:
        card = out.add_node(node(persona))
        members = card_members(neo, persona["element_id"])
        names = [m["properties"].get("display_name") for m in sorted(
            members, key=lambda m: "EntraIDAppRegistration" not in m["labels"]) if m["properties"].get("display_name")]
        if names:
            out.nodes[card]["data"]["label"] = names[0]
        for member in members:
            out.add_node(node(member, parent=card))
    else:
        out.add_node(node(_raw(entity)))
    return out.result(seed=entity["element_id"], card=persona["element_id"] if persona else None, families=list(FAMILIES))


# ─── Expand ───────────────────────────────────────────────────────────────────

Bucket = Tuple[str, bool, str, Optional[str]]  # relation, outgoing, kind, key


def _buckets(neo, eid: str, relation: Optional[str], outgoing: Optional[bool],
             exclude: List[str], filters: Filters, labels):
    """Relation buckets around one anchor. Small relations are counted row by
    row (exact kind, group key, risk); large ones use the degree and a sample."""
    pairs, tests, metadata = [], [], {}
    for (t, d), count in degrees(neo, eid, relation, filters).items():
        if outgoing is not None and (d if relation else d ^ (t in REVERSE)) != outgoing:
            continue
        meta, test = catalog().select(t, labels, filters)
        if meta is None:
            continue
        if test:
            tests.append(test)
        metadata[t] = meta
        pairs.append((t, d, 0 if test else count))
    buckets: Dict[Bucket, Dict[str, Any]] = {}
    for t, d, count in pairs:
        if count <= LARGE_DEGREE:
            continue
        kinds = _sample_kinds(neo, eid, t, d)
        kind = kinds[0] if len(kinds) == 1 else "objects"
        buckets[(t, d, kind, None)] = {"count": count, "labels": [], "risk": {}, "approximate": True}
    exact = [[t, d] for t, d, count in pairs if count <= LARGE_DEGREE]
    if not exact:
        return buckets, tests, metadata
    params = {**_base_params(eid, filters), "tests": tests, "pairs": exact, "exclude": exclude}
    rows = neo.execute_query(
        _neighbors([(t, d) for t, d in exact]) + _VARIANT + f"""
          AND [type(r), startNode(r)=n] IN $pairs
          AND NOT elementId(other) IN $exclude
        WITH type(r) AS relation, startNode(r)=n AS outgoing, labels(other) AS labels,
             {_GROUP_KEY} AS key, {_RISK} AS risk
        RETURN relation, outgoing, labels, key, count(*) AS count,
               sum(CASE risk WHEN 'critical' THEN 1 ELSE 0 END) AS critical,
               sum(CASE risk WHEN 'high' THEN 1 ELSE 0 END) AS high,
               sum(CASE risk WHEN 'medium' THEN 1 ELSE 0 END) AS medium,
               sum(CASE risk WHEN 'low' THEN 1 ELSE 0 END) AS low""",
        params,
    )
    for row in rows:
        key: Bucket = (row["relation"], row["outgoing"], _kind(row["labels"]), row["key"])
        bucket = buckets.setdefault(key, {"count": 0, "labels": [], "risk": defaultdict(int)})
        bucket["count"] += row["count"]
        bucket["labels"].append(row["labels"])
        for level in RISK_LEVELS:
            bucket["risk"][level] += row[level] or 0
    return buckets, tests, metadata


def _fetch_small(neo, eid: str, small: List[Dict[str, Any]], exclude: List[str], filters, tests) -> List[Dict[str, Any]]:
    if not small:
        return []
    return neo.execute_query(
        _neighbors([(b["relation"], b["outgoing"]) for b in small]) + _VARIANT + f"""
          AND NOT elementId(other) IN $exclude
        WITH n, r, other, {_GROUP_KEY} AS key
        WHERE any(b IN $buckets WHERE b.relation=type(r) AND b.outgoing=(startNode(r)=n)
                  AND b.labels=labels(other) AND coalesce(b.key,'')=coalesce(key,''))
        RETURN type(r) AS relation, startNode(r)=n AS outgoing, {project('other')} AS node,
               properties(r) AS props, elementId(r) AS rid
        LIMIT {GROUP_THRESHOLD * (len(small) + 1)}""",
        {**_base_params(eid, filters), "tests": tests, "buckets": small, "exclude": exclude},
    )


def _native_edge(source, target, relation, row, labels):
    if relation in REVERSE:
        source, target = target, source
    item = edge(source, target, relation, row["props"], labels=labels, identity=row["rid"])
    if relation in REVERSE:
        item["data"]["label"] = item["data"]["relationship_kind"].lower().replace("_", " ")
    return item


def _expand_anchor(neo, out: Elements, eid: str, relation: Optional[str], outgoing: Optional[bool],
                   exclude: List[str], summary: List[Dict[str, Any]], anchor, filters, warnings) -> None:
    labels = anchor["labels"]
    if relation not in ACCESS_LABELS and relation != relations.CONTROLS:
        buckets, tests, metadata = _buckets(neo, eid, relation, outgoing, exclude, filters, labels)
        small = []
        for (rel, out_, kind, key), bucket in sorted(buckets.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], kv[0][3] or "")):
            grouped = bucket["count"] > GROUP_THRESHOLD
            summary.append(summary_entry(rel, out_, kind, key, bucket["count"], grouped, eid))
            summary[-1].update(metadata[rel])
            if grouped:
                item = group(eid, rel, out_, kind, key, bucket["count"], dict(bucket["risk"]))
                item["data"]["group"].update(metadata[rel])
                if bucket.get("approximate"):
                    item["data"]["group"]["approximate"] = True
                out.add_node(item)
                out.add_edge(group_edge(eid, item))
            else:
                small += [{"relation": rel, "outgoing": out_, "labels": labels, "key": key} for labels in bucket["labels"]]
        for row in _fetch_small(neo, eid, small, exclude, filters, tests):
            view = relations.view(row["relation"], row["outgoing"])
            risk = (row["props"] or {}).get("effective_risk_level")
            other = out.add_node(node(row["node"], side=view.side, risk_level=risk))
            if other:
                source, target = (eid, other) if row["outgoing"] else (other, eid)
                out.add_edge(_native_edge(source, target, row["relation"], row, labels))
    if relation and relation not in ACCESS_LABELS and relation != relations.CONTROLS:
        return
    for direction in (True, False):
        if outgoing is not None and outgoing != direction:
            continue
        result = reach.evaluate(neo, anchor, direction, filters)
        warnings.update(result.warnings)
        buckets = defaultdict(list)
        for item in result.items.values():
            kind = item["relationship_kind"]
            if relation == relations.CONTROLS and item["family"] != "Control":
                continue
            if relation in ACCESS_LABELS and relation != kind:
                continue
            buckets[kind, item["entity"]["kind"]].append(item)
        for (rel, kind), items in buckets.items():
            grouped = len(items) > GROUP_THRESHOLD
            summary.append(summary_entry(rel, direction, kind, None, len(items), grouped, eid))
            if grouped:
                risk = defaultdict(int)
                for item in items:
                    if level := item["entity"]["risk_level"]:
                        risk[level] += 1
                bucket = group(eid, rel, direction, kind, None, len(items), dict(risk))
                bucket["data"]["group"]["native_kinds"] = sorted({
                    proof["native_kind"] for item in items for proof in item["evidence"]
                })
                out.add_node(bucket)
                out.add_edge(group_edge(eid, bucket))
            else:
                for item in items:
                    _add_access(out, eid, direction, item)


def _add_access(out, anchor, outgoing, item, parent=None):
    relation = item["relationship_kind"]
    other = out.add_node(node(_raw(item["entity"]), side=relations.side(relation, outgoing), parent=parent))
    source, target = (anchor, other) if outgoing else (other, anchor)
    connection = edge(source, target, relation, derived=True)
    connection["data"]["evidence"] = item["evidence"]
    out.add_edge(connection)


def expand(neo, eid: str, relation: Optional[str] = None, outgoing: Optional[bool] = None, filters=Filters()) -> Dict[str, Any]:
    """One hop around a node. Expanding an identity card expands the Persona and
    every member. Buckets larger than GROUP_THRESHOLD come back as group nodes."""
    rows = neo.execute_query(f"MATCH (n) WHERE elementId(n)=$eid RETURN {project('n')} AS node", {"eid": eid})
    if not rows:
        return {"nodes": [], "edges": [], "summary": [], "missing": True}
    nodes = [rows[0]["node"]]
    if "Persona" in nodes[0]["labels"]:
        nodes.extend(card_members(neo, eid))
    anchors = [n["element_id"] for n in nodes]
    out = Elements()
    summary = []
    warnings = set()
    for anchor in nodes:
        _expand_anchor(neo, out, anchor["element_id"], relation, outgoing, anchors, summary, anchor, filters, warnings)
    return out.result(summary=summary, warnings=sorted(warnings))


# ─── Group page ───────────────────────────────────────────────────────────────

def group_page(neo, anchor: str, relation: str, outgoing: bool, kind: str, key: Optional[str],
               offset: int = 0, limit: int = 25, search: str = "", filters=Filters()) -> Dict[str, Any]:
    """One page of a group's members. Members are returned as nodes whose parent
    is the group, each with the edge that connects it to the anchor."""
    gid = group_id(anchor, relation, outgoing, kind, key)
    out = Elements()
    search = search.strip().lower()
    if relation in ACCESS_LABELS or relation == relations.CONTROLS:
        result = reach.query(neo, anchor, outgoing, filters)
        result.items = {k: item for k, item in result.items.items()
                        if (item["family"] == "Control" if relation == relations.CONTROLS
                            else item["relationship_kind"] == relation and item["entity"]["kind"] == kind)}
        page = result.page(search, offset, limit)
        for item in page["items"]:
            _add_access(out, anchor, outgoing, item, parent=gid)
        return out.result(group=gid, total=page["total"], offset=offset, limit=limit, warnings=page["warnings"])

    if not _TYPE_NAME.match(relation) or relation in _skip(filters):
        return out.result(group=gid, total=0, offset=offset, limit=limit)
    anchor_rows = neo.execute_query("MATCH (n) WHERE elementId(n)=$eid RETURN labels(n) AS labels", {"eid": anchor})
    if not anchor_rows:
        return out.result(group=gid, total=0, offset=offset, limit=limit)
    anchor_labels = anchor_rows[0]["labels"]
    meta, test = catalog().select(relation, anchor_labels, filters)
    if meta is None:
        return out.result(group=gid, total=0, offset=offset, limit=limit)
    degree = degrees(neo, anchor, relation, filters).get((relation, outgoing), 0)
    large = degree > LARGE_DEGREE and not test
    labels = [label for label in SPECS.get(kind, ("", "", ""))[0].split("|") if label]
    params = {
        **_base_params(anchor, filters), "tests": [test] if test else [], "labels": labels,
        "key": key, "search": search, "offset": offset, "limit": limit,
    }
    pattern = f"(n)-[r:`{relation}`]->(other)" if outgoing else f"(n)<-[r:`{relation}`]-(other)"
    prefix = f"""MATCH (n) WHERE elementId(n)=$eid
        MATCH {pattern}
        WHERE other <> n AND NOT (other:RiskFinding OR other:EntraIDConsentSnapshot)
          AND {visible('other')}
          AND (size($labels)=0 OR any(l IN labels(other) WHERE l IN $labels))
          AND coalesce({_GROUP_KEY},'')=coalesce($key,'')
          AND ($search='' OR {_NAME} CONTAINS $search
               OR toLower(coalesce(other.user_principal_name,'')) CONTAINS $search)"""
    prefix += _VARIANT
    if large:
        # Too many members to sort or count: stream the first matches. Without a
        # search the degree is the total; with one the total is unknown.
        total = None if search else degree
        order = ""
    else:
        total = neo.execute_query(prefix + " RETURN count(r) AS total", params)[0]["total"]
        order = f"ORDER BY {_RISK_RANK} DESC, {_NAME}, elementId(other)"
    rows = neo.execute_query(
        prefix + f""" RETURN {project('other')} AS node, properties(r) AS props, elementId(r) AS rid
        {order} SKIP $offset LIMIT $limit""",
        params,
    )
    view = relations.view(relation, outgoing)
    for row in rows:
        risk = (row["props"] or {}).get("effective_risk_level")
        other = out.add_node(node(row["node"], side=view.side, parent=gid, risk_level=risk))
        if other:
            source, target = (anchor, other) if outgoing else (other, anchor)
            out.add_edge(_native_edge(source, target, relation, row, anchor_labels))
    return out.result(group=gid, total=total, offset=offset, limit=limit)
