"""Tags on inventory objects.

A tag is `key` or `key:value`. Tags set by hand are kept in Postgres (`entity_tags`);
tag rules are evaluated against the graph. Both end up on the node:

- `unhiro_tags`: every tag (what lists, filters and risk rules read)
- `unhiro_tags_manual`: the ones set by hand
- `unhiro_tags_by`: `rule_name=tag` for each tag a rule gave
- `unhiro_tags_stamp`: the run that wrote them, so tags that no longer apply are removed

(`tags` itself is taken: Azure resources keep their own tags there.)
"""

import itertools
import logging
import re
import uuid
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.db.neo4j import Neo4jConnection
from app.models.db.tag import EntityTag, TagRule

logger = logging.getLogger(__name__)

# kind → (label, id property, has a platform). Kinds and ids are the frontend's.
KINDS: Dict[str, Tuple[str, str, bool]] = {
    "users": ("EntraIDUser", "object_id", True),
    "groups": ("EntraIDGroup", "object_id", True),
    "service-principals": ("EntraIDServicePrincipal", "object_id", True),
    "apps": ("EntraIDAppRegistration", "app_id", True),
    "azure_devops": ("ADOObject", "uid", True),
    "azure": ("AzureObject", "uid", True),
    "directory": ("ADObject", "object_id", True),
    "aws": ("AWSObject", "object_id", True),
    "personas": ("Persona", "id", False),
}
KIND_NAMES = {
    "users": "Entra users",
    "groups": "Entra groups",
    "service-principals": "Service principals",
    "apps": "App registrations",
    "azure_devops": "Azure DevOps objects",
    "azure": "Azure resources",
    "directory": "Active Directory objects",
    "aws": "AWS objects",
    "personas": "Identities",
}
PROPS = ("unhiro_tags", "unhiro_tags_manual", "unhiro_tags_by", "unhiro_tags_stamp")

MAX_TAG = 100
MAX_TAGS_PER_ROW = 50
_INVALID = re.compile(r"[^a-z0-9._:/@-]+")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_BATCH = 1000

OPERATORS = {
    "equals": "is",
    "not_equals": "is not",
    "contains": "contains",
    "starts_with": "starts with",
    "ends_with": "ends with",
    "one_of": "is one of",
    "exists": "is set",
    "missing": "is not set",
    "greater_than": "is greater than",
    "less_than": "is less than",
    "older_than_days": "is more than N days ago",
    "newer_than_days": "is within the last N days",
    "is_true": "is true",
    "is_false": "is false",
}
_NO_VALUE = {"exists", "missing", "is_true", "is_false"}


class TagError(ValueError):
    """A tag, template or condition that cannot be used."""


def normalize(tag: Any) -> Optional[str]:
    """`Env: Prod` → `env:prod`. None when nothing usable is left."""
    if tag is None:
        return None
    text = _INVALID.sub("-", str(tag).strip().lower())
    key, sep, value = text.partition(":")
    key, value = key.strip("-"), value.strip("-")
    if not key or (sep and not value):
        return None
    text = f"{key}:{value}" if sep else key
    return text if len(text) <= MAX_TAG else None


def require_tag(tag: Any) -> str:
    value = normalize(tag)
    if not value:
        raise TagError(f"'{tag}' is not a usable tag: use key or key:value, at most {MAX_TAG} characters")
    return value


def template_fields(template: str) -> List[str]:
    """Names a template fills in. Raises TagError for a malformed template."""
    if not template or not template.strip():
        raise TagError("The tag is empty")
    fields = _PLACEHOLDER.findall(template)
    for name in fields:
        if not _IDENTIFIER.match(name):
            raise TagError(f"'{{{name}}}' is not an attribute name")
    if "{" in _PLACEHOLDER.sub("", template) or "}" in _PLACEHOLDER.sub("", template):
        raise TagError("Unbalanced { } in the tag")
    if not normalize(_PLACEHOLDER.sub("x", template)):
        raise TagError(f"'{template}' does not make a usable tag: use key or key:value")
    return list(dict.fromkeys(fields))


def _values(value: Any) -> List[str]:
    items = value if isinstance(value, (list, tuple, set)) else [value]
    return [str(v) for v in items if v is not None and str(v).strip() != ""]


def render(template: str, row: Dict[str, Any], fields: Optional[List[str]] = None) -> List[str]:
    """Tags for one row. A list value gives one tag per item; a missing value gives none."""
    fields = template_fields(template) if fields is None else fields
    if not fields:
        tag = normalize(template)
        return [tag] if tag else []
    choices = [_values(row.get(name)) for name in fields]
    tags = []
    for combination in itertools.islice(itertools.product(*choices), MAX_TAGS_PER_ROW):
        filled = dict(zip(fields, combination))
        tag = normalize(_PLACEHOLDER.sub(lambda m: filled[m.group(1)], template))
        if tag and tag not in tags:
            tags.append(tag)
    return tags


def _as_list(expression: str) -> str:
    return f"CASE WHEN {expression} IS :: LIST<ANY> THEN {expression} ELSE [{expression}] END"


def compile_match(kind: str, conditions: List[Dict[str, Any]], fields: Iterable[str]) -> Tuple[str, Dict[str, Any]]:
    """Builder conditions → read-only Cypher. Attribute names are checked; values are parameters."""
    if kind not in KINDS:
        raise TagError(f"Unknown kind '{kind}'")
    label, id_field, _ = KINDS[kind]
    where, params = [], {}
    for i, condition in enumerate(conditions or []):
        attribute = str(condition.get("attribute") or "")
        operator = condition.get("operator")
        value = condition.get("value")
        if not _IDENTIFIER.match(attribute):
            raise TagError(f"'{attribute}' is not an attribute name")
        if operator not in OPERATORS:
            raise TagError(f"Unknown operator '{operator}'")
        if operator not in _NO_VALUE and (value is None or value == "" or value == []):
            raise TagError(f"'{attribute} {OPERATORS[operator]}' needs a value")
        x, key = f"e.{attribute}", f"c{i}"
        text = f"toLower(toString(v))"
        if operator in ("equals", "not_equals", "contains", "starts_with", "ends_with"):
            op = {"equals": "=", "not_equals": "=", "contains": "CONTAINS", "starts_with": "STARTS WITH", "ends_with": "ENDS WITH"}[operator]
            params[key] = str(value).lower()
            test = f"any(v IN {_as_list(x)} WHERE {text} {op} ${key})"
            where.append(f"({x} IS NULL OR NOT {test})" if operator == "not_equals" else test)
        elif operator == "one_of":
            items = value if isinstance(value, list) else str(value).split(",")
            params[key] = [str(v).strip().lower() for v in items if str(v).strip()]
            where.append(f"any(v IN {_as_list(x)} WHERE {text} IN ${key})")
        elif operator == "exists":
            where.append(f"{x} IS NOT NULL AND NOT ({x} IS :: LIST<ANY> AND size({x}) = 0)")
        elif operator == "missing":
            where.append(f"({x} IS NULL OR ({x} IS :: LIST<ANY> AND size({x}) = 0))")
        elif operator in ("is_true", "is_false"):
            where.append(f"{x} = {'true' if operator == 'is_true' else 'false'}")
        elif operator in ("greater_than", "less_than"):
            op = ">" if operator == "greater_than" else "<"
            try:
                params[key] = float(value)
                where.append(f"{x} IS :: INTEGER | FLOAT AND {x} {op} ${key}")
            except (TypeError, ValueError):
                params[key] = str(value)
                where.append(f"toString({x}) {op} ${key}")
        else:  # older_than_days / newer_than_days
            try:
                params[key] = int(value)
            except (TypeError, ValueError):
                raise TagError(f"'{attribute} {OPERATORS[operator]}' needs a number of days")
            op = "<" if operator == "older_than_days" else ">="
            where.append(
                f"{x} IS NOT NULL AND datetime(toString({x})) {op} datetime() - duration({{days: ${key}}})"
            )
    columns = "".join(f", e.{name} AS {name}" for name in fields if _IDENTIFIER.match(name))
    query = (
        f"MATCH (e:{label})"
        + (" WHERE " + " AND ".join(f"({w})" for w in where) if where else "")
        + f" RETURN e.{id_field} AS entity_id, e.source_platform_id AS platform_id{columns}"
    )
    return query, params


def check_rule(rule: Any) -> List[str]:
    """Validate a rule (a TagRule or anything with the same fields). Returns the template fields."""
    if rule.entity_kind not in KINDS:
        raise TagError(f"Unknown kind '{rule.entity_kind}'")
    fields = template_fields(rule.tag_template)
    if rule.condition_type == "cypher":
        from app.services.risk_engine import validate_cypher

        if not (rule.condition_query or "").strip():
            raise TagError("The Cypher condition is empty")
        try:
            validate_cypher(rule.condition_query)
        except ValueError as exc:
            raise TagError(str(exc))
    elif rule.condition_type == "match":
        compile_match(rule.entity_kind, rule.conditions or [], fields)
    else:
        raise TagError(f"Unknown condition type '{rule.condition_type}'")
    return fields


def evaluate(neo4j: Neo4jConnection, rule: Any) -> List[Tuple[Optional[int], str, List[str]]]:
    """(platform id, entity id, tags) for everything the rule tags."""
    fields = check_rule(rule)
    if rule.condition_type == "cypher":
        query, params = rule.condition_query, {}
    else:
        query, params = compile_match(rule.entity_kind, rule.conditions or [], fields)
    rows = neo4j.read_query(query, params)
    if rows and "entity_id" not in rows[0]:
        raise TagError("The Cypher condition must return entity_id")
    has_platform = KINDS[rule.entity_kind][2]
    result = []
    for row in rows:
        entity_id = row.get("entity_id")
        if entity_id is None:
            continue
        tags = render(rule.tag_template, row, fields)
        if tags:
            platform = row.get("platform_id") if has_platform else None
            result.append((platform, str(entity_id), tags))
    return result


def preview(neo4j: Neo4jConnection, rule: Any) -> Dict[str, Any]:
    rows = evaluate(neo4j, rule)
    counts: Dict[str, int] = {}
    for _, _, tags in rows:
        for tag in tags:
            counts[tag] = counts.get(tag, 0) + 1
    top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:20]
    return {
        "entities": len(rows),
        "tags": [{"tag": t, "count": c} for t, c in top],
        "distinct_tags": len(counts),
        "sample": [{"platform_id": p, "entity_id": e, "tags": t} for p, e, t in rows[:10]],
    }


def _match(label: str, id_field: str, by_platform: bool) -> str:
    # With the platform, the lookup can use the (id, platform) keys.
    if by_platform:
        return f"MATCH (n:{label} {{{id_field}: r.id, source_platform_id: r.pid}})"
    return f"MATCH (n:{label} {{{id_field}: r.id}})"


def apply_all(
    db: Session, neo4j: Neo4jConnection, check: Optional[Callable[[], None]] = None,
    kinds: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Evaluate every enabled tag rule and write all tags. A rule that fails keeps the tags it had.

    With `kinds`, only those kinds are tagged and cleared (an Azure-only evaluation)."""
    stamp = uuid.uuid4().hex
    selected = [k for k in KINDS if kinds is None or k in set(kinds)]
    entries: Dict[str, Dict[Tuple[Optional[int], str], Dict[str, set]]] = {k: {} for k in selected}

    def entry(kind, platform, entity_id):
        return entries[kind].setdefault((platform, entity_id), {"by": set(), "manual": set()})

    stats: Dict[str, Any] = {"rules": {}, "errors": {}}
    rules = [
        r for r in db.query(TagRule).filter(TagRule.enabled.is_(True)).order_by(TagRule.name).all()
        if r.entity_kind in entries or r.entity_kind not in KINDS
    ]
    for rule in rules:
        if check:
            check()
        try:
            rows = evaluate(neo4j, rule)
        except Exception as exc:
            logger.warning(f"[tags] rule '{rule.name}' failed, keeping its earlier tags: {exc}")
            stats["errors"][rule.name] = str(exc)[:500]
            if rule.entity_kind in KINDS:
                label, id_field, _ = KINDS[rule.entity_kind]
                prefix = rule.name + "="
                for row in neo4j.execute_query(
                    f"MATCH (n:{label}) WHERE any(b IN coalesce(n.unhiro_tags_by, []) WHERE b STARTS WITH $p) "
                    f"RETURN n.{id_field} AS id, n.source_platform_id AS pid, "
                    "[b IN n.unhiro_tags_by WHERE b STARTS WITH $p] AS by",
                    {"p": prefix},
                ):
                    platform = row["pid"] if KINDS[rule.entity_kind][2] else None
                    entry(rule.entity_kind, platform, str(row["id"]))["by"].update(row["by"])
            continue
        for platform, entity_id, tags in rows:
            entry(rule.entity_kind, platform, entity_id)["by"].update(f"{rule.name}={t}" for t in tags)
        stats["rules"][rule.name] = len(rows)

    for tag in db.query(EntityTag).all():
        if tag.entity_kind in entries:
            platform = tag.platform_id if KINDS[tag.entity_kind][2] else None
            entry(tag.entity_kind, platform, tag.entity_id)["manual"].add(tag.tag)

    written = 0
    for kind, items in entries.items():
        label, id_field, _ = KINDS[kind]
        rows = []
        for (platform, entity_id), item in items.items():
            auto = {b.split("=", 1)[1] for b in item["by"]}
            rows.append({
                "id": entity_id,
                "pid": platform,
                "tags": sorted(auto | item["manual"]),
                "manual": sorted(item["manual"]),
                "by": sorted(item["by"]),
            })
        for by_platform in (True, False):
            part = [r for r in rows if (r["pid"] is not None) == by_platform]
            for start in range(0, len(part), _BATCH):
                if check:
                    check()
                result = neo4j.execute_query(
                    f"UNWIND $rows AS r {_match(label, id_field, by_platform)} "
                    "SET n.unhiro_tags = r.tags, n.unhiro_tags_manual = r.manual, "
                    "n.unhiro_tags_by = r.by, n.unhiro_tags_stamp = $stamp RETURN count(n) AS n",
                    {"rows": part[start:start + _BATCH], "stamp": stamp},
                )
                written += result[0]["n"] if result else 0
    removed = 0
    for label in sorted({KINDS[k][0] for k in selected}):
        result = neo4j.execute_query(
            f"MATCH (n:{label}) WHERE n.unhiro_tags_stamp IS NOT NULL AND n.unhiro_tags_stamp <> $stamp "
            "REMOVE " + ", ".join(f"n.{p}" for p in PROPS) + " RETURN count(n) AS n",
            {"stamp": stamp},
        )
        removed += result[0]["n"] if result else 0
    stats.update(tagged=written, cleared=removed)
    if not stats["errors"]:
        del stats["errors"]
    logger.info(f"[tags] {len(rules)} rules, {written} objects tagged, {removed} cleared")
    return stats


def require_kind(kind: str) -> Tuple[str, str, bool]:
    if kind not in KINDS:
        raise TagError(f"Unknown kind '{kind}'")
    return KINDS[kind]


def _node(neo4j: Neo4jConnection, kind: str, platform_id: Optional[int], entity_id: str):
    label, id_field, has_platform = require_kind(kind)
    rows = neo4j.execute_query(
        f"MATCH (n:{label} {{{id_field}: $id}}) WHERE $pid IS NULL OR n.source_platform_id = $pid "
        "RETURN n.unhiro_tags_by AS by, n.unhiro_tags_manual AS manual LIMIT 1",
        {"id": entity_id, "pid": platform_id if has_platform else None},
    )
    return rows[0] if rows else None


def entity_tags(db: Session, neo4j: Neo4jConnection, kind: str, platform_id: Optional[int], entity_id: str) -> Optional[List[Dict[str, Any]]]:
    """Tags of one object with where each came from; None if the object is not in the graph."""
    node = _node(neo4j, kind, platform_id, entity_id)
    if node is None:
        return None
    _, _, has_platform = KINDS[kind]
    manual = {
        t.tag
        for t in db.query(EntityTag).filter_by(
            entity_kind=kind, platform_id=(platform_id or 0) if has_platform else 0, entity_id=entity_id
        )
    }
    sources: Dict[str, List[Dict[str, Any]]] = {t: [{"type": "manual"}] for t in manual}
    names = {r.name: r.display_name for r in db.query(TagRule.name, TagRule.display_name)}
    for by in node.get("by") or []:
        rule, _, tag = by.partition("=")
        sources.setdefault(tag, []).append({"type": "rule", "rule": rule, "display_name": names.get(rule, rule)})
    return [{"tag": t, "sources": sources[t]} for t in sorted(sources)]


def change_manual(
    db: Session, neo4j: Neo4jConnection, kind: str, platform_id: Optional[int], entity_id: str,
    add: Iterable[str] = (), remove: Iterable[str] = (),
) -> Optional[List[Dict[str, Any]]]:
    """Add and remove tags set by hand on one object. None if the object is not in the graph."""
    label, id_field, has_platform = require_kind(kind)
    add = {require_tag(t) for t in add}
    remove = {normalize(t) or str(t) for t in remove} - add
    node = _node(neo4j, kind, platform_id, entity_id)
    if node is None:
        return None
    pid = (platform_id or 0) if has_platform else 0
    rows = db.query(EntityTag).filter_by(entity_kind=kind, platform_id=pid, entity_id=entity_id)
    existing = {t.tag: t for t in rows}
    for tag in add - existing.keys():
        db.add(EntityTag(entity_kind=kind, platform_id=pid, entity_id=entity_id, tag=tag))
    for tag in remove & existing.keys():
        db.delete(existing[tag])
    db.commit()
    manual = sorted((existing.keys() | add) - remove)
    auto = {b.split("=", 1)[1] for b in node.get("by") or [] if "=" in b}
    neo4j.execute_write(
        f"MATCH (n:{label} {{{id_field}: $id}}) WHERE $pid IS NULL OR n.source_platform_id = $pid "
        "SET n.unhiro_tags_manual = $manual, n.unhiro_tags = $tags, "
        "n.unhiro_tags_by = coalesce(n.unhiro_tags_by, []), "
        "n.unhiro_tags_stamp = coalesce(n.unhiro_tags_stamp, 'manual')",
        {"id": entity_id, "pid": platform_id if has_platform else None, "manual": manual, "tags": sorted(auto | set(manual))},
    )
    return entity_tags(db, neo4j, kind, platform_id, entity_id)


def tag_counts(neo4j: Neo4jConnection) -> List[Dict[str, Any]]:
    """Every tag in use, per kind, with how many objects carry it."""
    result = []
    for kind, (label, _, _) in KINDS.items():
        for row in neo4j.execute_query(
            # The stamp is indexed and set on every tagged node.
            f"MATCH (n:{label}) WHERE n.unhiro_tags_stamp IS NOT NULL UNWIND n.unhiro_tags AS tag "
            "RETURN tag, count(*) AS count"
        ):
            result.append({"tag": row["tag"], "kind": kind, "count": row["count"]})
    result.sort(key=lambda r: (r["tag"], r["kind"]))
    return result
