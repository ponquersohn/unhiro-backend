"""Core risk evaluation engine.

Evaluates all enabled RuleDefinitions against the Neo4j graph,
writes RiskFinding nodes, and materialises risk_score / risk_level
on entity nodes.
"""

import json
import logging
import re
import uuid
from contextlib import nullcontext
import time
import resource
from sqlalchemy import text
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from app.db.neo4j import Neo4jConnection, assert_no_external_load
from app.models.db.risk_evaluation_run import RiskEvaluationRun
from app.models.db.rule_definition import RuleDefinition
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Maps (platform_type, entity_type) → (neo4j_label, id_property)
# Values come from this trusted dict, never from user input.
ENTITY_CONFIG: Dict[Tuple[Optional[str], str], Tuple[str, str]] = {
    ("azure_devops", "object"): ("ADOObject", "uid"),
    ("azure", "resource"): ("AzureObject", "uid"),
    ("azure", "identity"): ("Identity|EntraIDGroup", "object_id"),
    ("azure", "app_registration"): ("EntraIDAppRegistration", "application_object_id"),
    ("active_directory", "object"): ("ADObject", "object_id"),
    ("active_directory", "user"): ("ADUser", "object_id"),
    ("active_directory", "computer"): ("ADComputer", "object_id"),
    ("active_directory", "group"): ("ADGroup", "object_id"),
    ("active_directory", "domain"): ("ADDomain", "object_id"),
    ("active_directory", "certificate_template"): ("ADCertificateTemplate", "object_id"),
    ("aws", "object"): ("AWSObject", "object_id"),
    ("aws", "account"): ("AWSAccount", "object_id"),
    ("aws", "user"): ("AWSIAMUser", "object_id"),
    ("aws", "role"): ("AWSIAMRole", "object_id"),
    ("aws", "access_key"): ("AWSAccessKey", "object_id"),
    ("aws", "resource"): ("AWSResource", "object_id"),
    ("aws", "secret"): ("AWSSecret", "object_id"),
    (None, "persona"): ("Persona", "id"),
    (None, "principal"): ("Persona", "id"),  # legacy alias
    (None, "identity"): ("Persona", "id"),  # legacy alias
    ("entraid", "user"): ("EntraIDUser", "object_id"),
    ("entraid", "group"): ("EntraIDGroup", "object_id"),
    # The app definition is now a first-class node, keyed by application_object_id.
    ("entraid", "app_registration"): (
        "EntraIDAppRegistration",
        "application_object_id",
    ),
    ("entraid", "application"): (
        "EntraIDAppRegistration",
        "application_object_id",
    ),  # legacy alias
    ("entraid", "service_principal"): ("EntraIDServicePrincipal", "object_id"),
    ("entraid", "app_role"): ("EntraIDAppRole", "permission_id"),
    ("entraid", "oauth_scope"): ("EntraIDOAuthScope", "permission_id"),
    ("entraid", "permission"): ("EntraIDAppRole", "permission_id"),  # legacy alias
    ("entraid", "certificate"): ("EntraIDCertificate", "key_id"),
    ("entraid", "client_secret"): ("EntraIDClientSecret", "key_id"),
}

# Mixin label stamped on every scored node so a single cross-platform risk view
# (and one index set) spans all entity types regardless of native structure.
RISK_OBJECT_LABEL = "RiskObject"

_WRITE_PATTERN = re.compile(
    r"\b(create|merge|set|delete|remove|detach)\b", re.IGNORECASE
)
_UPSERT_BATCH_SIZE = 500
STAGES = ("direct", "relationship", "summary")


def stage(rule):
    return getattr(rule, "evaluation_stage", None) or (
        "summary" if rule.builtin and rule.platform_type is None else "direct"
    )


def validate_cypher(query: str) -> None:
    """Raise ValueError if query contains Cypher write keywords or LOAD CSV.

    An early, friendly error only. Rules run in a READ transaction
    (Neo4jConnection.read_query), which is what actually prevents writes.
    """
    assert_no_external_load(query)
    stripped = re.sub(r"'[^']*'|\"[^\"]*\"", "", query)
    match = _WRITE_PATTERN.search(stripped)
    if match:
        raise ValueError(f"Rule Cypher contains write keyword: '{match.group()}'")


def topological_sort(rules: List[RuleDefinition]) -> List[List[RuleDefinition]]:
    """
    Kahn's algorithm — returns rules grouped into dependency layers.
    Rules in the same layer have no mutual dependencies.
    Raises ValueError on cycle detection.
    """
    rule_map = {str(r.id): r for r in rules}
    in_degree: Dict[str, int] = {str(r.id): 0 for r in rules}
    dependents: Dict[str, List[str]] = defaultdict(list)

    for rule in rules:
        prereqs = set(rule.requires_rule_ids or [])
        for dep in prereqs:
            if dep in rule_map and STAGES.index(stage(rule_map[dep])) > STAGES.index(
                stage(rule)
            ):
                raise ValueError("A dependency cannot run in a later stage")
        for prereq_id in prereqs:
            if prereq_id in rule_map:
                dependents[prereq_id].append(str(rule.id))
                in_degree[str(rule.id)] += 1

    current_layer = [rid for rid, deg in in_degree.items() if deg == 0]
    layers: List[List[RuleDefinition]] = []

    while current_layer:
        layers.append([rule_map[rid] for rid in current_layer])
        next_layer: List[str] = []
        for rid in current_layer:
            for dep_id in dependents[rid]:
                in_degree[dep_id] -= 1
                if in_degree[dep_id] == 0:
                    next_layer.append(dep_id)
        current_layer = next_layer

    if sum(len(layer) for layer in layers) != len(rules):
        raise ValueError("Cycle detected in rule dependency graph")

    return [
        group
        for phase in STAGES
        for layer in layers
        if (group := [r for r in layer if stage(r) == phase])
    ]


def has_cycle(
    rule_id: str, requires_rule_ids: List[str], all_rules: List[RuleDefinition]
) -> bool:
    """Return True if adding requires_rule_ids to rule_id would create a cycle."""
    rule_map = {str(r.id): r for r in all_rules}
    visited: Set[str] = set()

    def dfs(current: str) -> bool:
        if current == rule_id:
            return True
        if current in visited:
            return False
        visited.add(current)
        rule = rule_map.get(current)
        if not rule:
            return False
        for prereq in rule.requires_rule_ids or []:
            if dfs(prereq):
                return True
        return False

    for prereq_id in requires_rule_ids:
        visited.clear()
        if dfs(prereq_id):
            return True
    return False


class EvaluationCancelled(Exception):
    pass


class RiskEngine:
    """Orchestrates a full risk evaluation run."""

    def __init__(self, db: Session, neo4j: Neo4jConnection):
        self.db = db
        self.neo4j = neo4j
        self.incremental = False
        self.active_run = None
        self.created = 0

    def _check_cancelled(self):
        if self.active_run is not None and isinstance(self.db, Session):
            status = (
                self.db.query(RiskEvaluationRun.status)
                .filter_by(id=self.active_run)
                .scalar()
            )
            if status == "cancelling":
                raise EvaluationCancelled()

    def execute(self, run: RiskEvaluationRun, publish=None) -> None:
        """`publish(since)` makes the finished result the published one."""
        try:
            self.active_run = run.id
            with (
                self.db.get_bind().connect()
                if isinstance(self.db, Session)
                else nullcontext() as lock
            ):
                if lock is not None:
                    lock.execute(text("SELECT pg_advisory_xact_lock(72609412)"))
                    self.db.expire_all()
                rules = (
                    self.db.query(RuleDefinition)
                    .filter(RuleDefinition.enabled.is_(True))
                    .all()
                )
                since = datetime.now(timezone.utc)
                self._run_stages(run, rules)
                if publish:
                    # Still under the lock: no other evaluation is changing the graph.
                    published = publish(since)
                    run.statistics = {**run.statistics, "published": published}
            run.status = "success"
            run.completed_at = datetime.now(timezone.utc)
            self.db.commit()

        except EvaluationCancelled:
            self.db.rollback()
            run.status = "cancelled"
            run.completed_at = datetime.now(timezone.utc)
            self.db.commit()
        except Exception as exc:
            logger.error(f"[run={run.id}] Risk evaluation failed: {exc}", exc_info=True)
            self.db.rollback()
            run.status = "failed"
            run.error_message = str(exc)
            run.completed_at = datetime.now(timezone.utc)
            self.db.commit()
            raise

    def _run_stages(self, run, rules):
        from app.integrations.azure import risk as azure_scope
        from app.integrations.entraid.services.permission_statement_resolver import (
            resolve,
        )
        from app.integrations.entraid.services.app_risk import aggregate_app_risk

        ordered = [r for layer in topological_sort(rules) for r in layer]
        # Arbitrary Cypher dependencies may cross integration boundaries.
        self.incremental = getattr(run, "scope", None) == "azure" and all(
            r.builtin and not r.requires_rule_ids for r in ordered
        )
        self.enabled_ids = [str(r.id) for r in ordered]
        self.stage_ids = {
            phase: [str(r.id) for r in ordered if stage(r) == phase] for phase in STAGES
        }
        self.removed = 0
        self.created = 0
        started = time.monotonic()
        stats = {"rules": {}, "incremental": self.incremental, "stage_ms": {}}
        previous = None
        checkpoint = started
        run.rules_evaluated = run.findings_created = 0
        run_id = str(run.id)

        def progress(phase):
            nonlocal checkpoint, previous
            self._check_cancelled()
            now = time.monotonic()
            if previous:
                stats["stage_ms"][previous] = round((now - checkpoint) * 1000)
            previous, checkpoint = phase, now
            run.statistics = {
                **stats,
                "stage": phase,
                "findings_removed": self.removed,
                "new_findings": self.created,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "worker_peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
            self.db.commit()

        progress("preparation")
        if self.incremental:
            azure_scope.mark_previous_targets(self.neo4j)
        else:
            from app.db.permission_catalog_migration import reconcile

            stats["permission_catalog"] = reconcile(self.db, self.neo4j)
            permissions = resolve(self.neo4j, self.db, check=self._check_cancelled)
            stats["permission_edges"] = dict(permissions["edges"])
        # Tags first, so risk rules can read them.
        progress("tagging")
        from app.services.tagging import apply_all as apply_tags

        stats["tags"] = apply_tags(
            self.db, self.neo4j, check=self._check_cancelled, kinds=("azure",) if self.incremental else None
        )
        required = {dep for r in ordered for dep in r.requires_rule_ids or []}
        matches = {}
        control_matches = {}
        for phase in STAGES:
            progress(phase)
            if phase == "summary" and self.incremental:
                azure_scope.mark_personas(self.neo4j)
            phase_rules = [
                r
                for r in ordered
                if stage(r) == phase
                and (
                    not self.incremental
                    or r.platform_type == "azure"
                    or phase == "summary"
                )
            ]
            for rule in phase_rules:
                self._check_cancelled()
                before = time.monotonic()
                prereqs = set().union(
                    *(matches.get(dep, set()) for dep in rule.requires_rule_ids or [])
                )
                results = self._evaluate_rule(rule, prereqs)
                if (
                    "control" in (getattr(rule, "tags_applied", None) or [])
                    and rule.builtin
                ):
                    key = (rule.platform_type, rule.entity_type)
                    rows = control_matches.setdefault(key, {})
                    rows[rule.tags_applied[-1]] = (rule, results)
                    # Hold the lower tier until all equivalent sources are known.
                    if "high" in rule.tags_applied:
                        if str(rule.id) in required:
                            matches[str(rule.id)] = {
                                row["entity_id"] for row in results
                            }
                        run.rules_evaluated += 1
                        stats["rules"][str(rule.id)] = {
                            "findings": 0,
                            "order": run.rules_evaluated,
                            "ms": round((time.monotonic() - before) * 1000),
                        }
                        continue
                count = self._upsert_findings(run_id, rule, results)
                if str(rule.id) in required:
                    matches[str(rule.id)] = {row["entity_id"] for row in results}
                run.rules_evaluated += 1
                run.findings_created += count
                stats["rules"][str(rule.id)] = {
                    "findings": count,
                    "order": run.rules_evaluated,
                    "ms": round((time.monotonic() - before) * 1000),
                }
            if phase == "relationship":
                for pair in control_matches.values():
                    if "high" not in pair:
                        continue
                    high, rows = pair["high"]
                    superseded = {
                        (r["source_platform_id"], r["entity_id"])
                        for r in pair.get("critical", (None, []))[1]
                    }
                    rows = [
                        r
                        for r in rows
                        if (r["source_platform_id"], r["entity_id"]) not in superseded
                    ]
                    count = self._upsert_findings(run_id, high, rows)
                    stats["rules"][str(high.id)]["findings"] = count
                    run.findings_created += count
                    if str(high.id) in required:
                        matches[str(high.id)] = {r["entity_id"] for r in rows}
            self.phase = phase
            if phase != "relationship" or phase_rules:
                self._clear_stale_findings(run_id)
            if phase == "direct":
                progress("direct_aggregation")
                self._dimensions()
                aggregate_app_risk(self.neo4j, azure_only=self.incremental)
        if not self.incremental:
            self._drop_orphaned_findings()
        progress("final_aggregation")
        run.entities_scored = self._aggregate_risk_scores(azure_only=self.incremental)
        if self.incremental:
            azure_scope.clear_targets(self.neo4j)
        stats["coverage"] = self.neo4j.execute_query("""
            MATCH (a:EntraIDAppRegistration)
            RETURN coalesce(a.ownership_coverage,'Unknown') AS ownership, count(*) AS applications
        """)
        progress("complete")

    def _evaluate_rule(
        self, rule: RuleDefinition, prereq_ids: Set[str]
    ) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = dict(rule.condition_params or {})
        if (
            getattr(rule, "requires_rule_ids", None)
            or prereq_ids
            or "$prerequisite_entity_ids" in rule.condition_query
        ):
            params["prerequisite_entity_ids"] = list(prereq_ids)
        try:
            query = rule.condition_query
            if getattr(self, "incremental", False) and stage(rule) == "summary":
                query = query.replace("(i:Persona)", "(i:Persona:AzureRiskTarget)")
            return self.neo4j.read_query(query, params)
        except Exception as exc:
            raise RuntimeError(f"Rule '{rule.name}' evaluation failed: {exc}") from exc

    def _upsert_findings(
        self, run_id: str, rule: RuleDefinition, results: List[Dict[str, Any]]
    ) -> int:
        if not results:
            return 0

        config = ENTITY_CONFIG.get((rule.platform_type, rule.entity_type))
        if not config:
            logger.warning(
                f"No entity config for ({rule.platform_type}, {rule.entity_type})"
            )
            return 0

        label, id_field = config

        # Multiple rows for one entity should not inflate score or run counters.
        unique = {}
        for row in results:
            key = row.get("source_platform_id"), row.get("entity_id")
            if key not in unique:
                unique[key] = row
            elif row.get("evidence") != unique[key].get("evidence"):
                evidence = unique[key].get("evidence") or {}
                records = evidence.get("supporting_records", [evidence])
                unique[key] = {
                    **row,
                    "evidence": {"supporting_records": [*records, row.get("evidence")]},
                }
        findings = [
            {
                "id": str(uuid.uuid4()),
                "entity_id": r["entity_id"],
                "source": r.get("source_platform_id"),
                "origins": r.get("origins"),
                "rule_id": str(rule.id),
                "rule_name": rule.name,
                "rule_display": rule.display_name,
                "risk_level": rule.risk_level,
                "risk_category": rule.risk_category,
                "stage": stage(rule),
                "incremental": self.incremental,
                "score": rule.score,
                # Neo4j can't store maps as properties — serialise the evidence
                # map to a JSON string; readers parse it back (see risk_service).
                "evidence": json.dumps(r.get("evidence") or {}, default=str),
                "run_id": run_id,
            }
            for r in unique.values()
            if r.get("entity_id")
        ]

        # Include the source in the lookup itself to use the composite index.
        match = f"MATCH (entity:{label} {{{id_field}: f.entity_id}}) WHERE f.source IS NULL OR entity.source_platform_id=f.source"
        if rule.platform_type and not rule.builtin:
            # Legacy custom queries may omit the source only for unambiguous IDs.
            match += " WITH f,collect(entity) AS candidates WHERE size(candidates)=1 UNWIND candidates AS entity"
        if rule.platform_type and all(row["source"] is not None for row in findings):
            if rule.entity_type == "identity":
                match = """CALL {
                    WITH f MATCH (entity:EntraIDUser {source_platform_id:f.source,object_id:f.entity_id}) RETURN entity
                    UNION ALL
                    WITH f MATCH (entity:EntraIDGroup {source_platform_id:f.source,object_id:f.entity_id}) RETURN entity
                    UNION ALL
                    WITH f MATCH (entity:EntraIDServicePrincipal {source_platform_id:f.source,object_id:f.entity_id}) RETURN entity
                }"""
            else:
                match = f"MATCH (entity:{label} {{source_platform_id:f.source,{id_field}:f.entity_id}})"
        # label and id_field are from ENTITY_CONFIG (trusted), not user input
        query = f"""
        UNWIND $findings AS f
        {match}
        OPTIONAL MATCH (entity)-[:HAS_FINDING]->(previous:RiskFinding {{rule_id: f.rule_id}})
        WITH entity,f,previous
        WHERE f.risk_category='inherited' OR previous.origins IS NULL OR NOT EXISTS {{
           MATCH (s:AzureSubscription) WHERE s.source_platform_id IN previous.origins AND s.coverage <> 'Complete'
        }}
        WITH entity,f,previous IS NULL AS created
        SET entity:{RISK_OBJECT_LABEL}
        FOREACH (_ IN CASE WHEN f.incremental THEN [1] ELSE [] END | SET entity:AzureRiskTarget)
        MERGE (entity)-[:HAS_FINDING]->(finding:RiskFinding {{rule_id: f.rule_id}})
        SET finding += {{
            evaluation_stage: f.stage,
            origins:      f.origins,
            coverage:     CASE WHEN f.origins IS NOT NULL THEN "Evaluated" END,
            id:           coalesce(finding.id, f.id),
            rule_name:    f.rule_name,
            rule_display: f.rule_display,
            risk_level:   f.risk_level,
            risk_category: f.risk_category,
            score:        f.score,
            evidence:     f.evidence,
            evaluated_at: datetime(),
            run_id:       f.run_id
        }}
        RETURN count(*) AS written,count(CASE WHEN created THEN 1 END) AS created
        """

        written = 0
        for i in range(0, len(findings), _UPSERT_BATCH_SIZE):
            self._check_cancelled()
            counts = self.neo4j.execute_query(
                query, {"findings": findings[i : i + _UPSERT_BATCH_SIZE]}
            )[0]
            self.created += counts["created"]
            written += counts["written"]
        return written

    def _clear_stale_findings(self, run_id: str) -> None:
        target = ":AzureRiskTarget" if self.incremental else ""
        rows = self.neo4j.execute_query(
            """
            MATCH (e%s)-[:HAS_FINDING]->(f:RiskFinding)
            WHERE coalesce(f.run_id,'') <> $run AND (NOT f.rule_id IN $enabled OR
              (f.rule_id IN $stage_ids AND
              (NOT $partial OR f.origins IS NOT NULL OR e:Persona)))
            WITH f, f.rule_id IN $enabled AND f.risk_category <> 'inherited' AND (
              (e:ADOObject AND e.coverage IN ['Stale','Partial']) OR
              (f.origins IS NOT NULL AND EXISTS {
                MATCH (s:AzureSubscription) WHERE s.source_platform_id IN f.origins AND s.coverage <> 'Complete'
              })
            ) AS stale
            FOREACH (i IN CASE WHEN stale THEN [1] ELSE [] END | SET f.coverage='Stale')
            FOREACH (i IN CASE WHEN stale THEN [] ELSE [1] END | DETACH DELETE f)
            RETURN count(CASE WHEN NOT stale THEN 1 END) AS removed
        """
            % target,
            {
                "run": run_id,
                "stage_ids": self.stage_ids[self.phase],
                "enabled": self.enabled_ids,
                "partial": self.incremental,
            },
        )
        self.removed += rows[0]["removed"] if rows else 0

    def _drop_orphaned_findings(self):
        """Findings whose entity a poll deleted; no rule can reach them any more."""
        batch = removed = 5000
        while removed == batch:
            rows = self.neo4j.execute_query(
                """MATCH (f:RiskFinding) WHERE NOT ()-[:HAS_FINDING]->(f)
                WITH f LIMIT $batch DETACH DELETE f RETURN count(*) AS removed""",
                {"batch": batch},
            )
            removed = rows[0].get("removed", 0) if rows else 0
            self.removed += removed

    def _dimensions(self):
        from app.integrations.entraid.services.app_risk import rank

        target = ":AzureRiskTarget" if self.incremental else ":RiskObject"
        fields = {
            "direct": "f.evaluation_stage='direct' AND coalesce(f.coverage,'') <> 'Stale'",
            "inherited": "f.risk_category='inherited'",
            "hygiene": "f.risk_category='hygiene'",
            "exposure": "f.risk_category='exposure'",
        }
        # Aggregate before SET so each entity is updated once.
        columns = ", ".join(
            f"max(CASE WHEN {condition} THEN {rank('f.risk_level')} ELSE 0 END) AS {name}"
            for name, condition in fields.items()
        )
        assignments = ", ".join(
            f"e.{name}_risk_level=levels[{name}]" for name in fields
        )
        self.neo4j.execute_write(f"""
            MATCH (e{target}) OPTIONAL MATCH (e)-[:HAS_FINDING]->(f:RiskFinding)
            WITH e,['none','low','medium','high','critical'] AS levels,{columns},
                 count(CASE WHEN f.coverage='Stale' THEN 1 END) AS stale
            SET {assignments}, e.risk_coverage=CASE WHEN stale>0 THEN 'Stale'
                ELSE coalesce(e.ownership_coverage,e.coverage,'Evaluated') END""")

    def _aggregate_risk_scores(self, *, azure_only=False) -> int:
        """Materialise risk_level / risk_score / risk_finding_count on all entity nodes."""
        target = ":AzureRiskTarget" if azure_only else ""
        self._dimensions()
        result = self.neo4j.execute_query(f"""
        MATCH (entity{target})-[:HAS_FINDING]->(f:RiskFinding)
        WITH entity,
             max(CASE f.risk_level
                 WHEN 'critical' THEN 4
                 WHEN 'high'     THEN 3
                 WHEN 'medium'   THEN 2
                 WHEN 'low' THEN 1 ELSE 0 END) AS max_ord,
             count(DISTINCT f) AS finding_count,
             max(coalesce(f.score, 0)) AS base_score
        WITH entity, finding_count, base_score,
             CASE max_ord
                 WHEN 4 THEN 'critical'
                 WHEN 3 THEN 'high'
                 WHEN 2 THEN 'medium'
                 WHEN 1 THEN 'low' ELSE 'none' END AS top_level
        WITH entity, finding_count, top_level, base_score,
             base_score + (finding_count - 1) * 3 AS raw_score
        SET entity:{RISK_OBJECT_LABEL},
            entity.risk_level             = top_level,
            entity.risk_score             = toFloat(CASE WHEN raw_score > 100 THEN 100 ELSE raw_score END),
            entity.risk_finding_count     = finding_count,
            entity.last_risk_evaluated_at = datetime()
        RETURN count(entity) AS updated
        """)
        updated = result[0]["updated"] if result else 0

        # Reset every RiskObject that no longer carries a finding — one sweep over
        # the consolidated mixin label instead of a per-entity-label loop.
        self.neo4j.execute_write(f"""
        MATCH (entity:{RISK_OBJECT_LABEL}{target})
        WHERE NOT (entity)-[:HAS_FINDING]->()
        SET entity.risk_level             = 'none',
            entity.risk_score             = 0.0,
            entity.risk_finding_count     = 0,
            entity.last_risk_evaluated_at = datetime()
        """)

        from app.integrations.entraid.services.app_risk import aggregate_app_risk

        aggregate_app_risk(self.neo4j, azure_only=azure_only)
        self.neo4j.execute_write(f"""
            MATCH (a:EntraIDAppRegistration{target})-[:HAS_FINDING]->(f:RiskFinding)
            WHERE f.evaluation_stage='relationship'
            WITH a,count(f) AS extra,max(f.score) AS score,
                 max(CASE f.risk_level WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS severity
            WITH a,extra,score,severity,['none','low','medium','high','critical'] AS levels
            SET a.risk_finding_count=a.risk_finding_count+extra,
                a.risk_level=CASE WHEN a.direct_risk_level IN levels[severity..] THEN a.direct_risk_level ELSE levels[severity] END,
                a.risk_score=CASE WHEN a.risk_score>score THEN a.risk_score ELSE score END""")
        self._persona_dimensions(target)
        return updated

    def _persona_dimensions(self, target):
        from app.integrations.entraid.services.app_risk import rank

        fields = ("direct", "inherited", "exposure", "hygiene")
        maxima = ", ".join(
            f"max({rank('arm.' + field + '_risk_level')}) AS {field}"
            for field in fields
        )
        assignments = ", ".join(
            f"p.{field}_risk_level=levels[{field}]" for field in fields
        )
        self.neo4j.execute_write(f"""
            MATCH (p:Persona:RiskObject{target})-[:HAS_IDENTITY|HAS_REGISTRATION]->(arm)
            WITH p, ['none','low','medium','high','critical'] AS levels, {maxima},
                collect(DISTINCT arm.risk_coverage) AS coverage
            SET {assignments},p.risk_coverage=CASE WHEN 'Stale' IN coverage THEN 'Stale'
                WHEN 'Partial' IN coverage THEN 'Partial' ELSE p.risk_coverage END""")

        # A workload can have grants without a local registration or a finding.
        # Include those grants and request-only registrations in its privilege floor.
        self.neo4j.execute_write(f"""
            MATCH (p:Persona{target} {{kind:'workload'}})
            OPTIONAL MATCH (p)-[:HAS_IDENTITY]->(:EntraIDServicePrincipal)-[g:GRANTED_APP_ROLE|GRANTED_SCOPE]->()
            WITH p, max(CASE WHEN g IS NULL THEN 0
                WHEN coalesce(g.effective_risk_level,'unknown')='unknown' THEN 1
                ELSE {rank('g.effective_risk_level')} END) AS granted,
                count(CASE WHEN g IS NOT NULL AND coalesce(g.effective_risk_level,'unknown')='unknown'
                    THEN 1 END) AS missing
            OPTIONAL MATCH (p)-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)
            WITH p, granted, missing, max({rank('a.direct_risk_level')}) AS registered
            WITH p, missing, CASE WHEN granted > registered THEN granted ELSE registered END AS floorRank,
                ['none','low','medium','high','critical'] AS levels
            WHERE floorRank > 0
            SET p:RiskObject,
                p.risk_level=CASE WHEN {rank('p.risk_level')} > floorRank THEN p.risk_level ELSE levels[floorRank] END,
                p.direct_risk_level=CASE WHEN {rank('p.direct_risk_level')} > floorRank THEN p.direct_risk_level ELSE levels[floorRank] END,
                p.risk_score=CASE WHEN p.risk_score > [0,15,40,65,100][floorRank] THEN p.risk_score
                    ELSE toFloat([0,15,40,65,100][floorRank]) END,
                p.risk_coverage=CASE WHEN p.risk_coverage='Stale' THEN 'Stale'
                    WHEN missing > 0 THEN 'Partial' ELSE p.risk_coverage END,
                p.last_risk_evaluated_at=datetime()""")
