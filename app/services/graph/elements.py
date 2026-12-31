"""Cytoscape-ready graph elements shared by every graph endpoint.

Nodes are identified by Neo4j ``elementId`` (unique for every label, including
Azure objects and snapshot records) and carry the entity-page reference
(``kind``/``id``/``platform_id``) used for navigation. Group nodes stand in for
large relation buckets and are expanded page by page.
"""

from typing import Any, Dict, Iterable, List, Optional

from app.integrations.entraid.services.entity_details import reference, serial
from app.services.graph import relations

RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Node properties surfaced to the inspector panel.
PANEL_PROPS = (
    "app_id", "application_object_id", "object_id", "sign_in_audience", "publisher_domain",
    "service_principal_type", "account_enabled", "user_principal_name", "mail", "user_type",
    "permission_type", "permission_name", "api_name", "expires_at", "role_name", "consent_type",
    "kind", "type", "location", "subscription_id", "risk_finding_count", "is_assignable_to_role",
    "object_type", "sam_account_name", "employee_id", "distinguished_name", "sid",
    "project", "coverage", "gate", "open_access", "scheme", "default_branch", "protected",
    "arn", "account_id", "region", "is_admin",
)

# Edge properties surfaced to the inspector panel.
EDGE_PROPS = (
    "effective_risk_level", "risk_reasons", "consent_granted", "consent_type",
    "confidence", "capabilities", "reason", "collected",
    "relation", "coverage", "all_pipelines", "branch", "scope", "role", "capability", "detail",
    "rights", "applies_to", "enforced", "services", "via", "condition_keys",
)


def max_risk(*levels: Optional[str]) -> Optional[str]:
    present = [level for level in levels if level in RISK_ORDER]
    return max(present, key=RISK_ORDER.get) if present else None


def node(raw: Dict[str, Any], side: Optional[str] = None, parent: Optional[str] = None,
         risk_level: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Project a ``{labels, properties, element_id}`` map into a graph node."""
    ref = reference(raw)
    if not ref or not ref.get("element_id"):
        return None
    props = ref.pop("properties") or {}
    level = max_risk(risk_level, props.get("risk_level"))
    data = {
        "id": ref["element_id"],
        "kind": ref["kind"],
        "label": ref["name"],
        "type_label": ref["type_label"],
        "ref": ref,
        "risk_level": level,
        "risk_score": props.get("risk_score"),
        "props": {k: props[k] for k in PANEL_PROPS if props.get(k) not in (None, "", [])},
    }
    if props.get("kind") and ref["kind"] == "personas":
        data["persona_kind"] = props["kind"]
    if ref["kind"] == "delegations" and data["label"] == ref["id"]:
        # Consent records have no name; the grant id means nothing on a canvas.
        data["label"] = "Consent · " + ("all users" if props.get("consent_type") == "AllPrincipals" else "one user")
    if side:
        data["side"] = side
    if parent:
        data["parent"] = parent
    return {"data": data}


def edge(source: str, target: str, relation: str, props: Optional[Dict[str, Any]] = None,
         derived: bool = False, label: Optional[str] = None, labels=(), identity=None) -> Dict[str, Any]:
    props = serial(props or {})
    return {
        "data": {
            **relations.catalog().describe(relation, labels, props),
            "id": f"{source}|{relation}|{target}" + (f"|{identity}" if identity else ""),
            "source": source,
            "target": target,
            "relation": relation,
            "label": label or relations.sentence(relation),
            "derived": derived,
            "dormant": relation == "REQUESTS_PERMISSION" and props.get("consent_granted") is False,
            "risk_level": props.get("effective_risk_level"),
            "props": {k: props[k] for k in EDGE_PROPS if props.get(k) not in (None, "", [])},
        }
    }


def group(anchor: str, relation: str, outgoing: bool, kind: str, key: Optional[str],
          count: int, risk_counts: Dict[str, int]) -> Dict[str, Any]:
    view = relations.view(relation, outgoing)
    title = view.label if not key else f"{key} · {view.label.lower()}"
    level = max_risk(*[k for k, v in risk_counts.items() if v])
    return {
        "data": {
            "id": group_id(anchor, relation, outgoing, kind, key),
            "kind": "group",
            "label": title,
            "type_label": "Group",
            "risk_level": level,
            "side": view.side,
            "group": {
                **relations.catalog().describe(relation),
                "anchor": anchor,
                "relation": relation,
                "outgoing": outgoing,
                "kind": kind,
                "key": key,
                "count": count,
                "loaded": 0,
                "risk_counts": {k: v for k, v in risk_counts.items() if v},
            },
        }
    }


def group_id(anchor: str, relation: str, outgoing: bool, kind: str, key: Optional[str]) -> str:
    return f"grp:{anchor}:{relation}:{'out' if outgoing else 'in'}:{kind}:{key or ''}"


def group_edge(anchor: str, group_node: Dict[str, Any]) -> Dict[str, Any]:
    info = group_node["data"]["group"]
    gid = group_node["data"]["id"]
    source, target = (anchor, gid) if info["outgoing"] else (gid, anchor)
    relation = info["relation"]
    if relation in relations.REVERSE:
        source, target = target, source
    item = edge(source, target, relation, derived=relation in relations.ACCESS_LABELS or relation == relations.CONTROLS)
    for key in ("family", "relationship_kind", "native_kind", "native_kinds"):
        if key in info:
            item["data"][key] = info[key]
    if relation in relations.REVERSE and "relationship_kind" in info:
        item["data"]["label"] = info["relationship_kind"].lower().replace("_", " ")
    return item


class Elements:
    """Accumulates unique nodes and edges."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[str, Dict[str, Any]] = {}

    def add_node(self, item: Optional[Dict[str, Any]]) -> Optional[str]:
        if not item:
            return None
        nid = item["data"]["id"]
        existing = self.nodes.get(nid)
        if existing:
            existing["data"]["risk_level"] = max_risk(existing["data"]["risk_level"], item["data"].get("risk_level"))
        else:
            self.nodes[nid] = item
        return nid

    def add_edge(self, item: Dict[str, Any]) -> None:
        self.edges.setdefault(item["data"]["id"], item)

    def result(self, **extra: Any) -> Dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges.values()), **extra}


def _raw(value: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "labels": value.get("_labels") or [],
        "element_id": value.get("_element_id"),
        "properties": {k: v for k, v in value.items() if not k.startswith("_")},
    }


def from_workbench_rows(rows: Iterable[Dict[str, Any]], max_nodes: int = 500) -> Dict[str, Any]:
    """Collect the nodes, relationships and paths in workbench results
    (``with_node_metadata`` output) into graph elements."""
    out = Elements()
    truncated = False

    def visit(value: Any) -> None:
        nonlocal truncated
        if isinstance(value, dict):
            if value.get("_relationship"):
                source, target = visit_node(value.get("source")), visit_node(value.get("target"))
                if source and target:
                    out.add_edge(edge(source, target, value.get("type") or "RELATED", value.get("properties"), labels=value["source"].get("_labels", [])))
            elif value.get("_path"):
                for item in value.get("nodes") or []:
                    visit_node(item)
                for item in value.get("relationships") or []:
                    visit(item)
            elif "_element_id" in value:
                visit_node(value)
            else:
                for item in value.values():
                    visit(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                visit(item)

    def visit_node(value: Any) -> Optional[str]:
        nonlocal truncated
        if not isinstance(value, dict) or not value.get("_element_id"):
            return None
        if value["_element_id"] not in out.nodes and len(out.nodes) >= max_nodes:
            truncated = True
            return None
        return out.add_node(node(_raw(value)))

    for row in rows:
        visit(row)
    return out.result(truncated=truncated)


def summary_entry(relation: str, outgoing: bool, kind: str, key: Optional[str], count: int,
                  grouped: bool, anchor: str) -> Dict[str, Any]:
    view = relations.view(relation, outgoing)
    return {
        **relations.catalog().describe(relation),
        "anchor": anchor,
        "relation": relation,
        "outgoing": outgoing,
        "side": view.side,
        "label": view.label,
        "kind": kind,
        "key": key,
        "count": count,
        "group_id": group_id(anchor, relation, outgoing, kind, key) if grouped else None,
    }


def risk_rank(level: Optional[str]) -> int:
    return RISK_ORDER.get(level or "", -1)


def sort_nodes(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(items, key=lambda n: (-risk_rank(n["data"].get("risk_level")), n["data"]["label"].lower()))
