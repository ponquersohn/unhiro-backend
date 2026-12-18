"""What a risk rule found: its reach, its history, and every match with the reason."""

import json

from fastapi import HTTPException
from sqlalchemy import or_

from app.integrations.entraid.services.entity_details import LABEL_KINDS, SPECS, project, reference, serial
from app.models.db.platform import Platform
from app.models.db.risk_evaluation_run import RiskEvaluationRun
from app.models.db.rule_definition import RuleDefinition
from app.services.risk_engine import ENTITY_CONFIG

HISTORY_RUNS = 20
MATCH = "MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WHERE f.rule_id=$id"
NAME = (
    "coalesce(n.display_name,n.inventory_name,n.user_principal_name,n.name,n.app_id,n.object_id,n.id,n.uid)"
)
# What kind of object matched: the Azure resource type, person/workload, or the native label.
TYPE = (
    "CASE WHEN n:AzureObject THEN toLower(n.type) WHEN n:Persona THEN n.kind "
    "ELSE head([l IN labels(n) WHERE l IN $labels]) END"
)
GRID_FIELDS = {"name": (NAME, "text"), "risk_level": ("n.risk_level", "text")}


def locate_rule(db, id):
    row = db.query(RuleDefinition).filter(or_(RuleDefinition.id == id, RuleDefinition.name == id)).first()
    if not row:
        raise HTTPException(404, "Risk rule not found")
    return row


def _params(rule, **extra):
    return {"id": str(rule.id), "labels": list(LABEL_KINDS), **extra}


def _type_label(key):
    """None for Azure types, which the UI names itself."""
    if key in LABEL_KINDS:
        return SPECS[LABEL_KINDS[key]][2]
    return {"person": "Person", "workload": "Workload"}.get(key)


def _platform_names(db):
    return {p.id: p.display_name or p.name for p in db.query(Platform).all()}


def _population(neo, rule):
    """How many objects the rule could match, or None when no single kind describes it."""
    if rule.platform_type == "azure" and rule.entity_type in ("resource", "identity"):
        # Vault rules start from the vaults; other Azure rules mix many kinds.
        starts = rule.condition_query.lstrip().startswith(("MATCH (n:AzureKeyVault)", "MATCH (n:AzureObject:AzureKeyVault)"))
        if rule.entity_type != "resource" or not starts:
            return None
        label, name = "AzureKeyVault", "key vaults"
    else:
        config = ENTITY_CONFIG.get((rule.platform_type, rule.entity_type))
        if not config:
            return None
        label = config[0]
        name = {"Persona": "identities"}.get(label) or (
            SPECS[LABEL_KINDS[label]][2].lower() + "s" if label in LABEL_KINDS else "objects"
        )
    total = neo.execute_query(f"MATCH (n:{label}) RETURN count(n) AS total", {})[0]["total"]
    return {"total": total, "name": name}


def _history(db, rule):
    """Matches per full evaluation, oldest first. Azure-only runs are partial, so left out."""
    runs = (
        db.query(RiskEvaluationRun)
        .filter(RiskEvaluationRun.status == "success", RiskEvaluationRun.scope == "full")
        .order_by(RiskEvaluationRun.started_at.desc())
        .limit(HISTORY_RUNS)
        .all()
    )
    points = []
    for run in reversed(runs):
        result = ((run.statistics or {}).get("rules") or {}).get(str(rule.id))
        if result:
            points.append(
                {"run_id": str(run.id), "started_at": serial(run.started_at), "matches": result.get("findings", 0)}
            )
    return points, bool(runs) and str(rule.id) in ((runs[0].statistics or {}).get("rules") or {})


def rule_insights(neo, db, rule):
    groups = neo.execute_query(
        f"""{MATCH} RETURN n.source_platform_id AS platform_id,{TYPE} AS type,count(DISTINCT n) AS count,
        count(CASE WHEN f.risk_level<>$level OR f.score<>$score THEN 1 END) AS outdated""",
        _params(rule, level=rule.risk_level, score=rule.score),
    )
    affected = sum(g["count"] for g in groups)
    names = _platform_names(db)
    platforms, types = {}, {}
    for g in groups:
        platforms[g["platform_id"]] = platforms.get(g["platform_id"], 0) + g["count"]
        types[g["type"]] = types.get(g["type"], 0) + g["count"]
    required = rule.requires_rule_ids or []
    prerequisites = db.query(RuleDefinition).filter(RuleDefinition.id.in_(required)).all() if required else []
    # Some rules test a plain setting, so their matches have nothing to add.
    sample = neo.execute_query(f"{MATCH} WITH n,f LIMIT 5 RETURN {project('n')} AS node,f.evidence AS evidence", _params(rule))
    history, in_last_run = _history(db, rule)
    pending = None
    if not rule.enabled:
        pending = "disabled" if affected else None
    elif any(g["outdated"] for g in groups):
        pending = "severity"
    elif not in_last_run:
        pending = "not_evaluated"
    return {
        "updated_at": serial(rule.updated_at),
        "affected": affected,
        "population": _population(neo, rule),
        "platforms": sorted(
            (
                {"platform_id": id, "name": names.get(id) or f"Platform {id}", "count": count}
                for id, count in platforms.items()
                if id is not None
            ),
            key=lambda p: -p["count"],
        ),
        "types": sorted(
            ({"key": key or "", "label": _type_label(key), "count": count} for key, count in types.items()),
            key=lambda t: -t["count"],
        ),
        "prerequisites": [{"id": str(r.id), "name": r.display_name} for r in prerequisites],
        "has_reasons": any(summarize(_evidence(r["evidence"]), name=_entity(r["node"])["name"]) for r in sample),
        "history": history,
        "pending": pending,
    }


def _evidence(raw):
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _and_more(text, count):
    return f"{text} +{count - 1:,} more" if count > 1 else text


# Evidence that only repeats which object matched.
SELF = {"upn", "group"}


def summarize(evidence, rule_names=None, name=None):
    """One line on why the object called `name` matched; empty when the rule itself says it all."""
    if records := evidence.get("supporting_records"):
        return _and_more(summarize(records[0] or {}, rule_names, name), len(records))
    if permissions := evidence.get("permissions"):
        return _and_more(permissions[0].get("permission") or "", len(permissions))
    if resources := evidence.get("resources"):
        first = resources[0]
        parts = [first.get("holder"), first.get("role"), first.get("name")]
        text = " · ".join(p for p in parts if p and p != name)
        if text and first.get("through"):
            text += f" (through {first['through']})"
        return _and_more(text, len(resources) if len(resources) < 50 else evidence.get("count") or 50) if text else ""
    if sources := evidence.get("sources"):
        return _and_more(sources[0].get("name") or "", evidence.get("count") or len(sources))
    if evidence.get("rule"):
        return (rule_names or {}).get(evidence["rule"], evidence["rule"])
    parts = []
    for key, value in evidence.items():
        if value is None or isinstance(value, (dict, list)) or key.endswith("_id") or key in SELF:
            continue
        text = str(value)
        if key.endswith("_at"):
            text = text[:10]
        parts.append(f"{key.replace('_upn', '').replace('_', ' ').capitalize()}: {text}")
    return " · ".join(parts[:2])


def _rule_names(db):
    return dict(db.query(RuleDefinition.name, RuleDefinition.display_name).all())


def _entity(raw):
    ref = reference(raw)
    # Workload identities carry their readable name in inventory_name.
    if ref["name"] == ref["id"]:
        ref["name"] = ref["properties"].get("inventory_name") or ref["name"]
    return ref


def rule_matches(neo, db, rule, grid, skip=0, limit=50, search="", platform_id=None, type_key=""):
    clauses, params = [], _params(rule, skip=skip, limit=limit)
    if search.strip():
        clauses.append(
            f"any(v IN [{NAME},n.user_principal_name,n.app_id,n.object_id,n.arm_id] WHERE toLower(v) CONTAINS $search)"
        )
        params["search"] = search.strip().lower()
    if platform_id is not None:
        clauses.append("n.source_platform_id=$platform_id")
        params["platform_id"] = platform_id
    if type_key:
        clauses.append(f"{TYPE}=$type")
        params["type"] = type_key
    order = grid.apply(GRID_FIELDS, clauses, params, f"ORDER BY coalesce(n.risk_score,0) DESC,toLower({NAME}),f.id")
    where = "".join(f" AND {c}" for c in clauses)
    total = neo.execute_query(f"{MATCH}{where} RETURN count(*) AS total", params)[0]["total"]
    rows = neo.execute_query(
        f"""{MATCH}{where} WITH n,f {order} SKIP $skip LIMIT $limit
        RETURN {project("n")} AS node,f.id AS id,f.evidence AS evidence,f.evaluated_at AS evaluated_at,
        f.coverage AS coverage,{TYPE} AS type""",
        params,
    )
    names, platforms = _rule_names(db), _platform_names(db)
    items = []
    for row in rows:
        entity = _entity(row["node"])
        props = entity.pop("properties")
        entity["properties"] = {
            k: props[k] for k in ("app_id", "object_id", "application_object_id", "arm_id", "tenant") if props.get(k)
        }
        items.append(
            {
                "id": row["id"],
                "name": entity["name"],
                "entity": entity,
                "type": row["type"] or "",
                "type_label": _type_label(row["type"]),
                "platform": platforms.get(entity["platform_id"]),
                "risk_level": entity["risk_level"],
                "reason": summarize(_evidence(row["evidence"]), names, entity["name"]),
                "stale": row["coverage"] == "Stale",
                "evaluated_at": serial(row["evaluated_at"]),
            }
        )
    return items, total


def rule_match(neo, db, rule, finding_id):
    """The full evidence of one match, and what else is wrong with the same object."""
    rows = neo.execute_query(
        f"{MATCH} AND f.id=$finding RETURN {project('n')} AS node,f.evidence AS evidence,f.evaluated_at AS evaluated_at",
        _params(rule, finding=finding_id),
    )
    if not rows:
        raise HTTPException(404, "This match is no longer current")
    others = neo.execute_query(
        """MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WHERE elementId(n)=$node AND f.id<>$finding
        RETURN f.rule_id AS id,f.rule_display AS name,f.risk_level AS risk_level ORDER BY f.score DESC,name LIMIT 20""",
        {"node": rows[0]["node"]["element_id"], "finding": finding_id},
    )
    evidence = serial(_evidence(rows[0]["evidence"]))
    names = _rule_names(db)
    for record in [evidence, *(evidence.get("supporting_records") or [])]:
        if record and record.get("rule"):
            record["rule"] = names.get(record["rule"], record["rule"])
    return {
        "entity": _entity(rows[0]["node"]),
        "evidence": evidence,
        "evaluated_at": serial(rows[0]["evaluated_at"]),
        "other_findings": others,
    }


def describe_sample(neo, db, rule, rows):
    """Rows of a test run as named objects with the reason, like the matches of a real run."""
    config = ENTITY_CONFIG.get((rule.platform_type, rule.entity_type))
    entities = {}
    if config and rows:
        label, key = config
        found = neo.execute_query(
            f"MATCH (n:{label}) WHERE n.{key} IN $ids RETURN n.{key} AS id,{project('n')} AS node",
            {"ids": list({r["entity_id"] for r in rows if r.get("entity_id")})},
        )
        for row in found:
            entity = _entity(row["node"])
            entity.pop("properties")
            entities[(row["id"], entity["platform_id"])] = entities[(row["id"], None)] = entity
    names = _rule_names(db)
    items = []
    for row in rows:
        id = row.get("entity_id")
        entity = entities.get((id, row.get("source_platform_id"))) or entities.get((id, None))
        name = entity["name"] if entity else str(id)
        items.append({"name": name, "entity": entity, "reason": summarize(_evidence(row.get("evidence")), names, name)})
    return items
