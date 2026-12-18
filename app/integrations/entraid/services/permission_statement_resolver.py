"""Evaluate permission risk statements on every EntraID permission edge.

Edges evaluated (each gets effective_risk_level / risk_score / risk_statement_ids /
risk_reasons / risk_evaluated_at):
  requested    (:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p)
  application  (:EntraIDServicePrincipal)-[:GRANTED_APP_ROLE]->(:EntraIDAppRole)
  delegated    (:EntraIDDelegatedGrant)-[:GRANTS_SCOPE]->(:EntraIDOAuthScope)   (per consent, current snapshot)
Delegated results roll up (highest_level) onto (:EntraIDServicePrincipal)-[:GRANTED_SCOPE]->(p),
which is what app aggregation and rules read. Finally each permission node gets the
observed max (`p.risk_level`) across its edges.

Replaces the legacy `refresh_permission_risk` + `refresh_delegated_risk`.
"""

import logging
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app.integrations.entraid.services.permission_facts import MICROSOFT_TENANT_IDS
from app.services.permission_risk.engine import (
    DEFAULT_SCORES,
    LEVEL_ORDER,
    CompiledStatement,
    EdgeResult,
    StatementIndex,
    highest_level,
)

logger = logging.getLogger(__name__)

POLICY_VERSION = "statements-v1"
WRITE_BATCH = 1000
_FILTER = "($perms IS NULL OR p.permission_id IN $perms)"

# ── Fact queries (one per edge kind) ────────────────────────────────────────
_PERMISSION_COLS = """
    p.permission_id AS permission_id, p.permission_name AS permission_name, p.api_app_id AS api_app_id,
    p.api_name AS api_name, p.permission_type AS permission_type, p.admin_consent_required AS admin_consent_required"""
_SP_COLS = """
    s.object_id AS sp_id, s.service_principal_type AS sp_type, s.account_enabled AS sp_enabled,
    s.app_owner_organization_id AS sp_owner_org, s.app_role_assignment_required AS sp_assignment_required,
    s.source_tenant_id AS sp_tenant"""
_APP_COLS = """
    a.application_object_id AS app_object_id, a.sign_in_audience AS app_audience, a.publisher_domain AS app_publisher,
    a.home_tenant_id AS app_tenant"""

REQUESTED_QUERY = f"""
MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p)
WHERE ($platform IS NULL OR a.source_platform_id = $platform) AND {_FILTER} AND ($app IS NULL OR a.app_id = $app)
OPTIONAL MATCH (a)<-[:REALIZES]-(s:EntraIDServicePrincipal)
WITH a, r, p, head(collect(s)) AS s
RETURN elementId(r) AS rid, r.effective_risk_level AS before, a.source_platform_id AS platform_id,
    r.consent_granted AS consent_granted, {_PERMISSION_COLS}, {_SP_COLS}, {_APP_COLS}
"""

APPLICATION_QUERY = f"""
MATCH (s:EntraIDServicePrincipal)-[r:GRANTED_APP_ROLE]->(p:EntraIDAppRole)
WHERE ($platform IS NULL OR s.source_platform_id = $platform) AND {_FILTER} AND ($app IS NULL OR s.app_id = $app)
OPTIONAL MATCH (a:EntraIDAppRegistration)<-[:REALIZES]-(s)
WITH s, r, p, head(collect(a)) AS a
RETURN elementId(r) AS rid, r.effective_risk_level AS before, s.source_platform_id AS platform_id,
    {_PERMISSION_COLS}, {_SP_COLS}, {_APP_COLS}
"""

DELEGATED_QUERY = f"""
MATCH (s:EntraIDServicePrincipal)-[:HAS_DELEGATED_GRANT]->(g:EntraIDDelegatedGrant)-[r:GRANTS_SCOPE]->(p:EntraIDOAuthScope)
WHERE ($platform IS NULL OR s.source_platform_id = $platform) AND {_FILTER} AND ($app IS NULL OR s.app_id = $app)
MATCH (snapshot:EntraIDConsentSnapshot {{source_platform_id: g.source_platform_id}})
WHERE g.snapshot_id = snapshot.snapshot_id
OPTIONAL MATCH (g)-[:FOR_USER]->(u:EntraIDUser)
OPTIONAL MATCH (u)-[:HAS_DIRECTORY_ROLE]->(role:EntraIDDirectoryRoleAssignment)
WHERE role.snapshot_id = snapshot.roles_snapshot_id
WITH s, g, r, p, u, snapshot, collect(DISTINCT {{template_id: role.template_id, scope: role.scope,
    is_builtin: role.is_builtin, role_name: role.role_name}}) AS roles
OPTIONAL MATCH (owner:Persona {{kind: 'workload'}})-[:OWNED_BY]->(u)
WITH s, g, r, p, u, snapshot, roles, count(DISTINCT owner) AS owned_apps
OPTIONAL MATCH (a:EntraIDAppRegistration)<-[:REALIZES]-(s)
WITH s, g, r, p, u, snapshot, roles, owned_apps, head(collect(a)) AS a
RETURN elementId(r) AS rid, r.effective_risk_level AS before, s.source_platform_id AS platform_id,
    g.consent_type AS consent_type, u.object_id AS user_id,
    (u.display_name IS NOT NULL OR u.user_principal_name IS NOT NULL) AS user_exists, u.user_type AS user_type,
    [x IN roles WHERE x.template_id IS NOT NULL OR x.scope IS NOT NULL] AS roles,
    (snapshot.roles_complete AND snapshot.roles_snapshot_id IS NOT NULL) AS roles_complete, owned_apps,
    {_PERMISSION_COLS}, {_SP_COLS}, {_APP_COLS}
"""

QUERIES = {"requested": REQUESTED_QUERY, "application": APPLICATION_QUERY, "delegated": DELEGATED_QUERY}


# ── Fact building (pure; shared with tests and 'try it') ────────────────────
def user_role_facts(roles: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    # Drop only the all-null placeholders OPTIONAL MATCH + collect produce; a role
    # without a template id is still a (custom) role.
    roles = [r for r in roles or [] if r and any(v is not None for v in r.values())]
    return {
        "tenant_wide_role_template_ids": sorted({r["template_id"] for r in roles if r.get("template_id") and r.get("scope") == "/"}),
        "scoped_role_template_ids": sorted({r["template_id"] for r in roles if r.get("template_id") and r.get("scope") != "/"}),
        "role_names": sorted({r["role_name"] for r in roles if r.get("role_name")}),
        # Legacy semantics: a role without is_builtin=True is treated as custom.
        "has_custom_role": any(not r.get("is_builtin", False) for r in roles),
    }


def build_facts(kind: str, row: Dict[str, Any]) -> Dict[str, Any]:
    owner_org = row.get("sp_owner_org")
    tenant = row.get("sp_tenant") or row.get("app_tenant")
    audience = row.get("app_audience")
    facts: Dict[str, Any] = {
        "permission": {
            "id": row.get("permission_id"),
            "name": row.get("permission_name"),
            "api_app_id": row.get("api_app_id"),
            "api_name": row.get("api_name"),
            "type": row.get("permission_type"),
            "admin_consent_required": row.get("admin_consent_required"),
        },
        "grant": {"kind": kind},
        "principal": {
            "exists": row.get("sp_id") is not None,
            "type": row.get("sp_type"),
            "enabled": row.get("sp_enabled"),
            "owner_org_id": owner_org,
            "is_own_tenant": (owner_org == tenant) if owner_org and tenant else None,
            "is_first_party": (owner_org in MICROSOFT_TENANT_IDS) if owner_org else None,
            "assignment_required": row.get("sp_assignment_required"),
        },
        "app": {
            "exists": row.get("app_object_id") is not None,
            "sign_in_audience": audience,
            "is_multitenant": (audience != "AzureADMyOrg") if audience else None,
            "publisher_domain": row.get("app_publisher"),
        },
        "platform": {"id": row.get("platform_id"), "type": "entraid", "tenant_id": tenant},
    }
    if kind == "requested":
        facts["grant"]["consent_granted"] = row.get("consent_granted")
    if kind == "delegated":
        facts["grant"]["consent_type"] = row.get("consent_type")
        facts["user"] = {
            "exists": bool(row.get("user_exists")),
            "user_type": row.get("user_type"),
            "roles_complete": bool(row.get("roles_complete")),
            "owned_apps": row.get("owned_apps") or 0,
            **user_role_facts(row.get("roles")),
        }
    return facts


def edge_params(platform_id=None, permission_ids=None, app_id=None) -> Dict[str, Any]:
    return {"platform": platform_id, "perms": list(permission_ids) if permission_ids else None, "app": app_id}


def collect_edges(neo4j, kind: str, platform_id=None, permission_ids=None, app_id=None) -> List[Dict[str, Any]]:
    """Raw fact rows for one edge kind (used by resolve and by 'try it')."""
    return neo4j.execute_query(QUERIES[kind], edge_params(platform_id, permission_ids, app_id))


# ── Statements ──────────────────────────────────────────────────────────────
def load_statements(db) -> List[CompiledStatement]:
    from app.models.db.permission_risk_statement import PermissionRiskStatement

    rows = db.query(PermissionRiskStatement).filter(PermissionRiskStatement.enabled == True).all()  # noqa: E712
    return [CompiledStatement.from_row(r) for r in rows if (r.platform_type in (None, "entraid"))]


# ── Resolver ────────────────────────────────────────────────────────────────
def _edge_row(rid: str, result: EdgeResult) -> Dict[str, Any]:
    return {
        "rid": rid,
        "level": result.level,
        "score": result.score,
        "ids": result.statement_ids,
        "reasons": result.reasons,
    }


def _write_edges(neo4j, rows: Sequence[Dict[str, Any]], extra_set: str = "") -> None:
    for start in range(0, len(rows), WRITE_BATCH):
        neo4j.execute_write(
            f"""
            UNWIND $rows AS row
            MATCH ()-[r]->() WHERE elementId(r) = row.rid
            SET r.effective_risk_level = row.level, r.risk_score = row.score,
                r.risk_statement_ids = row.ids, r.risk_reasons = row.reasons,
                r.risk_reason = head(row.reasons), r.risk_evaluated_at = datetime(),
                r.risk_policy_version = $version {extra_set}
            """,
            {"rows": list(rows[start : start + WRITE_BATCH]), "version": POLICY_VERSION},
        )


def resolve(
    neo4j,
    db=None,
    statements: Optional[Sequence[CompiledStatement]] = None,
    platform_id: Optional[int] = None,
    permission_ids: Optional[Sequence[str]] = None,
    dry_run: bool = False,
    check=lambda: None,
) -> Dict[str, Any]:
    """Evaluate statements on all (or the filtered) permission edges.

    dry_run=True writes nothing and returns per-edge changes (for previews).
    """
    if statements is None:
        statements = load_statements(db)
    index = StatementIndex(statements)
    params = edge_params(platform_id, permission_ids)
    summary: Dict[str, Any] = {"edges": Counter(), "levels": Counter(), "changes": []}
    rollup: Dict[tuple, List[EdgeResult]] = defaultdict(list)
    read = getattr(neo4j, "iter_query", neo4j.execute_query)

    for kind, query in QUERIES.items():
        rows = read(query, params)
        out = []
        extra = ", r.role_names = row.role_names" if kind == "delegated" else ""
        for row in rows:
            facts = build_facts(kind, row)
            result = index.evaluate(facts)
            summary["edges"][kind] += 1
            summary["levels"][(kind, result.level)] += 1
            if dry_run and row.get("before") != result.level:
                summary["changes"].append({
                    "kind": kind, "before": row.get("before"), "after": result.level,
                    "permission_id": row.get("permission_id"), "permission_name": row.get("permission_name"),
                    "sp_id": row.get("sp_id"), "app_object_id": row.get("app_object_id"),
                    "platform_id": row.get("platform_id"), "reasons": result.reasons,
                })
            if kind == "delegated":
                key = (row.get("sp_id"), row.get("platform_id"), row.get("permission_id"))
                rollup[key].append(result)
                out.append({**_edge_row(row["rid"], result),
                             "role_names": facts["user"]["role_names"]})
            else:
                out.append(_edge_row(row["rid"], result))
            if len(out) >= WRITE_BATCH:
                check()
                if not dry_run:
                    _write_edges(neo4j, out, extra)
                out.clear()
        if not dry_run:
            _write_edges(neo4j, out, extra)
        logger.info("Permission statements: evaluated %d %s edges", summary["edges"][kind], kind)

    # Roll per-consent delegated results up onto SP -[GRANTED_SCOPE]-> scope.
    scope_rows = []
    for (sp_id, platform, permission_id), results in rollup.items():
        level = highest_level(r.level for r in results)
        winners = [r for r in results if r.level == level]
        scores = [r.score for r in winners if r.score is not None]
        reasons = list(dict.fromkeys(reason for r in winners for reason in r.reasons))[:5]
        ids = list(dict.fromkeys(i for r in results for i in r.statement_ids))
        scope_rows.append({"sp_id": sp_id, "platform": platform, "permission_id": permission_id, "level": level,
                           "score": max(scores) if scores else None, "ids": ids, "reasons": reasons,
                           "consents": len(results)})
    if dry_run:
        current = neo4j.execute_query(
            """UNWIND $rows AS row
            MATCH (s:EntraIDServicePrincipal {object_id: row.sp_id, source_platform_id: row.platform})
                  -[r:GRANTED_SCOPE]->(p:EntraIDOAuthScope {permission_id: row.permission_id})
            RETURN row.sp_id AS sp_id, row.permission_id AS permission_id, r.effective_risk_level AS before""",
            {"rows": scope_rows},
        ) if scope_rows else []
        before = {(c["sp_id"], c["permission_id"]): c["before"] for c in current}
        summary["scope_changes"] = [
            {"sp_id": r["sp_id"], "permission_id": r["permission_id"], "platform_id": r["platform"],
             "before": before.get((r["sp_id"], r["permission_id"])), "after": r["level"]}
            for r in scope_rows if before.get((r["sp_id"], r["permission_id"])) != r["level"]
        ]
    else:
        for start in range(0, len(scope_rows), WRITE_BATCH):
            neo4j.execute_write(
                """UNWIND $rows AS row
                MATCH (s:EntraIDServicePrincipal {object_id: row.sp_id, source_platform_id: row.platform})
                      -[r:GRANTED_SCOPE]->(p:EntraIDOAuthScope {permission_id: row.permission_id})
                SET r.effective_risk_level = row.level, r.risk_score = row.score,
                    r.risk_statement_ids = row.ids, r.risk_reasons = row.reasons,
                    r.risk_reason = head(row.reasons), r.delegation_context_known = true,
                    r.delegated_consent_count = row.consents, r.risk_evaluated_at = datetime(),
                    r.risk_policy_version = $version""",
                {"rows": scope_rows[start : start + WRITE_BATCH], "version": POLICY_VERSION},
            )
        update_permission_catalog(neo4j, permission_ids)

    summary["edges"] = dict(summary["edges"])
    summary["levels"] = {f"{k}:{lvl}": n for (k, lvl), n in summary["levels"].items()}
    summary["scope_rollups"] = len(scope_rows)
    return summary


def observed_level(levels: Iterable[Optional[str]]) -> Optional[str]:
    """Catalog value: highest *known* level observed; 'unknown' only if nothing is known."""
    levels = [lvl for lvl in levels if lvl]
    if not levels:
        return None
    known = [lvl for lvl in levels if lvl in LEVEL_ORDER]
    return max(known, key=LEVEL_ORDER.get) if known else "unknown"


def update_permission_catalog(neo4j, permission_ids: Optional[Sequence[str]] = None) -> int:
    """Set p.risk_level to the observed max over the permission's current edges."""
    rows = neo4j.execute_query(
        f"""
        MATCH (p) WHERE (p:EntraIDAppRole OR p:EntraIDOAuthScope) AND {_FILTER}
        OPTIONAL MATCH ()-[r:REQUESTS_PERMISSION|GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)
        RETURN p.permission_id AS permission_id, labels(p) AS labels,
               collect(r.effective_risk_level) AS levels,
               count(CASE WHEN r IS NOT NULL AND size(coalesce(r.risk_statement_ids, [])) = 0 THEN 1 END) AS unclassified
        """,
        {"perms": list(permission_ids) if permission_ids else None},
    )
    out = []
    for row in rows:
        level = observed_level(row["levels"])
        out.append({
            "permission_id": row["permission_id"],
            "labels": row["labels"],
            "level": level,
            "score": DEFAULT_SCORES.get(level) if level else None,
            "status": "unclassified" if row["unclassified"] else ("classified" if level else "unused"),
            "unclassified": row["unclassified"],
        })
    for label in ("EntraIDAppRole", "EntraIDOAuthScope"):
        group = [r for r in out if label in r["labels"]]
        for start in range(0, len(group), WRITE_BATCH):
            neo4j.execute_write(
                f"""UNWIND $rows AS row
            MATCH (p:{label} {{permission_id: row.permission_id}})
            SET p.risk_level = row.level, p.risk_score = row.score,
                p.risk_classification_status = row.status, p.unclassified_edge_count = row.unclassified,
                p.risk_policy_version = $version""",
                {"rows": group[start : start + WRITE_BATCH], "version": POLICY_VERSION},
            )
    return len(out)
