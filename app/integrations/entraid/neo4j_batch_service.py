"""
Azure Entra ID Neo4j batch operations service.

Handles bulk upserts for all EntraID node types and relationships.
Uses UNWIND + MERGE for efficient batching without node factory abstractions.
All MERGE keys match the composite constraints defined in app/db/neo4j.py.

Graph shape (see docs/identity-graph-model.md):
  (:Persona {kind})-[:HAS_IDENTITY]->(:EntraIDUser|:EntraIDServicePrincipal :Identity)
  (:Persona {kind:'workload'})-[:HAS_REGISTRATION]->(:EntraIDAppRegistration)
  (:EntraIDServicePrincipal)-[:REALIZES]->(:EntraIDAppRegistration)
  (:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(:EntraIDAppRole|:EntraIDOAuthScope)
  (:EntraIDServicePrincipal)-[:GRANTED_APP_ROLE]->(:EntraIDAppRole)
  (:EntraIDServicePrincipal)-[:GRANTED_SCOPE]->(:EntraIDOAuthScope)
  (:EntraIDAppRole|:EntraIDOAuthScope)-[:DEFINED_BY]->(:EntraIDServicePrincipal)
  (:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(:EntraIDCertificate|:EntraIDClientSecret :Credential)
  (:EntraIDTenant :Scope:CloudAccount)-[:CONTAINS]->(... per-platform nodes)
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from app.db.neo4j import Neo4jConnection
from app.integrations.entraid.services.entra_collector import USER_DIRECTORY_FIELDS
from app.integrations.entraid.models.graph.constants import (
    NODE_APP_REGISTRATION,
    NODE_APP_ROLE,
    NODE_CERTIFICATE,
    NODE_CLIENT_SECRET,
    NODE_GROUP,
    NODE_OAUTH_SCOPE,
    NODE_SERVICE_PRINCIPAL,
    NODE_TENANT,
    NODE_USER,
    REL_MEMBER_OF,
)

logger = logging.getLogger(__name__)


def _build_platform_props(ctx: Optional[Dict]) -> Dict[str, Any]:
    if not ctx:
        return {}
    return {
        "source_platform_id": ctx.get("platform_id"),
        "source_platform_name": ctx.get("platform_name"),
        "source_platform_type": ctx.get("platform_type", "azure"),
        "source_tenant_id": ctx.get("tenant_id"),
    }


def _strip_none(d: Dict) -> Dict:
    """Remove None values so SET n += d doesn't null-out existing properties."""
    return {k: v for k, v in d.items() if v is not None}


class Neo4jBatchService:
    """Efficient bulk Neo4j operations for EntraID data."""

    def __init__(self, neo4j_conn: Neo4jConnection):
        self.conn = neo4j_conn

    def _run_count(self, query: str, params: Dict[str, Any]) -> int:
        result = self.conn.execute_query(query, params)
        return result[0]["count"] if result else 0

    # ── Additional attributes (see services/attributes.py) ──────────────────

    EXTRA_LABELS = {
        "user": (NODE_USER, "object_id"),
        "group": (NODE_GROUP, "object_id"),
        "service_principal": (NODE_SERVICE_PRINCIPAL, "object_id"),
        "application": (NODE_APP_REGISTRATION, "application_object_id"),
    }

    def write_extra_attributes(self, kind: str, rows: List[Dict[str, Any]], platform_id: Any) -> int:
        """Replace each node's `extra_*` properties with `rows` ({id, keys, names, props, dates}).

        Rows only come from full listings: objects read elsewhere (owners, late
        members) carry no `extra` and keep what they had.
        """
        if not rows or platform_id is None:
            return 0
        label, key = self.EXTRA_LABELS[kind]
        query = f"""
        UNWIND $nodes AS row
        MATCH (n:{label} {{{key}: row.id, source_platform_id: $platform}})
        FOREACH (k IN [k IN coalesce(n.extra_keys, []) WHERE NOT k IN row.keys] | SET n[k] = null)
        SET n += row.props,
            n.extra_keys = CASE WHEN size(row.keys) = 0 THEN null ELSE row.keys END,
            n.extra_names = CASE WHEN size(row.keys) = 0 THEN null ELSE row.names END
        // Graph timestamps are stored as native DateTime, like every other temporal.
        FOREACH (k IN row.dates | SET n[k] = datetime(n[k]))
        RETURN count(n) AS count
        """
        return self._run_count_chunked(query, rows, chunk_size=5_000, extra_params={"platform": platform_id})

    def _extra_rows(self, records: List[Dict[str, Any]], id_field: str = "id") -> List[Dict[str, Any]]:
        return [{"id": r.get(id_field), **r["extra"]} for r in records if r.get("extra") is not None and r.get(id_field)]

    def clear_extra_attributes(self, kinds: List[str], platform_id: Any) -> int:
        """Remove every `extra_*` property of these kinds, for a platform that stopped collecting them."""
        total = 0
        for kind in kinds:
            label, _ = self.EXTRA_LABELS[kind]
            total += self._run_count(f"""
            MATCH (n:{label} {{source_platform_id: $platform}}) WHERE n.extra_keys IS NOT NULL
            FOREACH (k IN n.extra_keys | SET n[k] = null)
            SET n.extra_keys = null, n.extra_names = null
            RETURN count(n) AS count
            """, {"platform": platform_id})
        return total

    def _run_count_chunked(
        self, query: str, rows: List[Dict[str, Any]], chunk_size: int = 10_000,
        key: str = "nodes", extra_params: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Run an UNWIND query in bounded chunks (one transaction per chunk).

        A single UNWIND of 300k+ rows accumulates unbounded transaction state and
        risks OOM; chunking keeps each transaction small and gives frequent commit
        checkpoints. `extra_params` are merged into every chunk's params (e.g. a
        shared scan_marker / platform_id).
        """
        total = 0
        base = extra_params or {}
        for i in range(0, len(rows), chunk_size):
            params = {**base, key: rows[i:i + chunk_size]}
            total += self._run_count(query, params)
        return total

    # ── Scope boundary ───────────────────────────────────────────────────────

    async def create_tenant_node(self, platform_context: Optional[Dict] = None) -> int:
        """Upsert the :EntraIDTenant (:Scope:CloudAccount) boundary node."""
        ctx = platform_context or {}
        tenant_id = ctx.get("tenant_id")
        if not tenant_id:
            return 0
        props = _strip_none({"tenant_id": tenant_id, "display_name": ctx.get("platform_name"),
                             **_build_platform_props(ctx)})
        query = f"""
        MERGE (t:{NODE_TENANT} {{tenant_id: $props.tenant_id}})
        SET t += $props, t:Scope, t:CloudAccount,
            t.updated_at = datetime(), t.last_seen_at = datetime()
        WITH t, CASE WHEN t.created_at IS NULL THEN true ELSE false END AS is_new
        SET t.created_at = CASE WHEN is_new THEN datetime() ELSE t.created_at END
        RETURN count(t) AS count
        """
        return self._run_count(query, {"props": props})

    async def create_contains_relationships_batch(self, platform_context: Optional[Dict] = None) -> int:
        """Sweep CONTAINS edges from the tenant to every node it scopes.

        Cheap structural skeleton — matches by source_platform_id within this
        platform (the merge-key disambiguator), not by a correlation property.
        """
        ctx = platform_context or {}
        tenant_id = ctx.get("tenant_id")
        platform_id = ctx.get("platform_id")
        if not tenant_id:
            return 0

        # One MERGE over a whole label (400k+ users) blows the Neo4j transaction
        # memory limit, so stamp edges in bounded batches until none are left
        # without this run's stamp.
        stamp = datetime.now(timezone.utc)
        limit = 10_000
        total = 0
        for label in (NODE_SERVICE_PRINCIPAL, NODE_USER, NODE_GROUP,
                      NODE_APP_REGISTRATION, NODE_CERTIFICATE, NODE_CLIENT_SECRET):
            query = f"""
            MATCH (t:{NODE_TENANT} {{tenant_id: $tenant_id}})
            MATCH (n:{label} {{source_platform_id: $platform_id}})
            OPTIONAL MATCH (t)-[existing:CONTAINS]->(n)
            WITH t, n, existing
            WHERE existing IS NULL OR existing.last_seen_at IS NULL OR existing.last_seen_at < $stamp
            WITH t, n LIMIT $limit
            MERGE (t)-[r:CONTAINS]->(n)
            SET r.last_seen_at = $stamp
            RETURN count(r) AS count
            """
            params = {"tenant_id": tenant_id, "platform_id": platform_id, "stamp": stamp, "limit": limit}
            while True:
                written = self._run_count(query, params)
                total += written
                if written < limit:
                    break
        logger.info(f"Created/updated {total} CONTAINS relationships")
        return total

    # ── Nodes ──────────────────────────────────────────────────────────────

    async def create_service_principal_nodes_batch(
        self, service_principals: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        if not service_principals:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for sp in service_principals:
            nodes.append(_strip_none({
                "object_id": sp.get("id"),
                "app_id": sp.get("app_id"),
                "display_name": sp.get("display_name"),
                "service_principal_type": sp.get("service_principal_type"),
                "account_enabled": sp.get("account_enabled", True),
                "app_role_assignment_required": sp.get("app_role_assignment_required", False),
                "app_owner_organization_id": sp.get("app_owner_organization_id"),
                **int_props,
            }))

        query = f"""
        UNWIND $nodes AS props
        MERGE (s:{NODE_SERVICE_PRINCIPAL} {{object_id: props.object_id, source_platform_id: props.source_platform_id}})
        SET s += props, s:Identity,
            s.updated_at = datetime(),
            s.last_seen_at = datetime()
        WITH s, CASE WHEN s.created_at IS NULL THEN true ELSE false END AS is_new
        SET s.created_at = CASE WHEN is_new THEN datetime() ELSE s.created_at END
        RETURN count(s) AS count
        """
        count = self._run_count(query, {"nodes": nodes})
        self.write_extra_attributes("service_principal", self._extra_rows(service_principals), int_props.get("source_platform_id"))
        logger.info(f"Created/updated {count} service principal nodes")
        return count

    async def create_app_registration_nodes_batch(
        self, app_registrations: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        """Upsert EntraIDAppRegistration nodes (the app definitions)."""
        if not app_registrations:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for a in app_registrations:
            if not a.get("application_object_id"):
                continue
            nodes.append(_strip_none({
                "application_object_id": a.get("application_object_id"),
                "app_id": a.get("app_id"),
                "display_name": a.get("display_name"),
                "publisher_domain": a.get("publisher_domain"),
                "sign_in_audience": a.get("sign_in_audience"),
                "description": a.get("description"),
                "redirect_uris": a.get("redirect_uris"),
                "created_datetime": a.get("created_datetime"),
                "home_tenant_id": a.get("home_tenant_id"),
                **int_props,
            }))
        if not nodes:
            return 0

        query = f"""
        UNWIND $nodes AS props
        MERGE (a:{NODE_APP_REGISTRATION} {{application_object_id: props.application_object_id, source_platform_id: props.source_platform_id}})
        SET a += props,
            a.updated_at = datetime(),
            a.last_seen_at = datetime()
        // Coerce to native zoned DateTime (MS Graph timestamps are UTC); idempotent.
        SET a.created_datetime = datetime(a.created_datetime)
        WITH a, CASE WHEN a.created_at IS NULL THEN true ELSE false END AS is_new
        SET a.created_at = CASE WHEN is_new THEN datetime() ELSE a.created_at END
        RETURN count(a) AS count
        """
        count = self._run_count(query, {"nodes": nodes})
        self.write_extra_attributes("application", self._extra_rows(app_registrations, "application_object_id"),
                                    int_props.get("source_platform_id"))
        logger.info(f"Created/updated {count} app registration nodes")
        return count

    async def create_user_nodes_batch(
        self, users: List[Dict[str, Any]], platform_context: Optional[Dict] = None,
        scan_marker: Optional[str] = None,
    ) -> int:
        """Upsert EntraIDUser nodes. When `scan_marker` is set, stamp it so a
        post-run stale-sweep can delete users not seen in this scan."""
        if not users:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for u in users:
            props = {
                "object_id": u.get("id"),
                "user_principal_name": u.get("user_principal_name"),
                "display_name": u.get("display_name"),
                "mail": u.get("mail", ""),
                "user_type": u.get("user_type", "Member"),
                **int_props,
            }
            if scan_marker:
                props["scan_marker"] = scan_marker
            props = _strip_none(props)
            # Present but empty means the directory cleared it: a null removes the
            # property. Owner records lack these keys and leave them alone.
            props.update({name: u[name] for name in USER_DIRECTORY_FIELDS if name in u})
            nodes.append({"props": props})

        query = f"""
        UNWIND $nodes AS row
        WITH row, row.props AS props
        MERGE (u:{NODE_USER} {{object_id: props.object_id, source_platform_id: props.source_platform_id}})
        SET u += props, u:Identity,
            u.updated_at = datetime(),
            u.last_seen_at = datetime()
        WITH row, u, CASE WHEN u.created_at IS NULL THEN true ELSE false END AS is_new
        SET u.created_at = CASE WHEN is_new THEN datetime() ELSE u.created_at END
        RETURN count(u) AS count
        """
        count = self._run_count_chunked(query, nodes, chunk_size=10_000)
        self.write_extra_attributes("user", self._extra_rows(users), int_props.get("source_platform_id"))
        logger.info(f"Created/updated {count} user nodes")
        return count

    async def create_group_nodes_batch(
        self, groups: List[Dict[str, Any]], platform_context: Optional[Dict] = None,
        scan_marker: Optional[str] = None,
    ) -> int:
        """Upsert EntraIDGroup nodes. When `scan_marker` is set, stamp it so a
        post-run stale-sweep can delete groups not seen in this scan."""
        if not groups:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for g in groups:
            props = {
                "object_id": g.get("id"),
                "display_name": g.get("display_name"),
                "mail": g.get("mail", ""),
                "mail_enabled": g.get("mail_enabled", False),
                "security_enabled": g.get("security_enabled", False),
                **int_props,
            }
            if scan_marker:
                props["scan_marker"] = scan_marker
            nodes.append(_strip_none(props))

        query = f"""
        UNWIND $nodes AS props
        MERGE (g:{NODE_GROUP} {{object_id: props.object_id, source_platform_id: props.source_platform_id}})
        SET g += props,
            g.updated_at = datetime(),
            g.last_seen_at = datetime()
        WITH g, CASE WHEN g.created_at IS NULL THEN true ELSE false END AS is_new
        SET g.created_at = CASE WHEN is_new THEN datetime() ELSE g.created_at END
        RETURN count(g) AS count
        """
        count = self._run_count_chunked(query, nodes, chunk_size=10_000)
        self.write_extra_attributes("group", self._extra_rows(groups), int_props.get("source_platform_id"))
        logger.info(f"Created/updated {count} group nodes")
        return count

    async def create_permission_nodes_batch(self, permissions: List[Dict[str, Any]]) -> int:
        """Permissions are globally unique (permission_id), not tenant-specific.

        Risk is not set here: the permission statement resolver writes the
        effective level on each grant edge and the observed max on the node.

        Split by kind into two catalog labels: ``EntraIDAppRole`` (application)
        and ``EntraIDOAuthScope`` (delegated).
        """
        if not permissions:
            return 0

        roles, scopes = [], []
        for p in permissions:
            node = _strip_none({
                "permission_id": p.get("permission_id", ""),
                "api_name": p.get("api_name"),
                "api_app_id": p.get("api_app_id", ""),
                "permission_name": p.get("permission_name"),
                "permission_type": p.get("permission_type"),
                "description": p.get("description", ""),
                "admin_consent_required": p.get("admin_consent_required", True),
            })
            if (p.get("permission_type") or "").lower() in ("application", "role"):
                roles.append(node)
            else:
                scopes.append(node)

        total = 0
        for label, nodes in ((NODE_APP_ROLE, roles), (NODE_OAUTH_SCOPE, scopes)):
            if not nodes:
                continue
            query = f"""
            UNWIND $nodes AS props
            MERGE (p:{label} {{permission_id: props.permission_id}})
            SET p += props,
                p.updated_at = datetime(),
                p.last_seen_at = datetime()
            WITH p, CASE WHEN p.created_at IS NULL THEN true ELSE false END AS is_new
            SET p.created_at = CASE WHEN is_new THEN datetime() ELSE p.created_at END
            RETURN count(p) AS count
            """
            total += self._run_count(query, {"nodes": nodes})
        logger.info(f"Created/updated {total} permission catalog nodes")
        return total

    async def create_certificate_nodes_batch(
        self, certificates: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        if not certificates:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for c in certificates:
            key_id = c.get("keyId") or c.get("key_id", "")
            end_dt = c.get("endDateTime") or c.get("end_datetime")
            nodes.append(_strip_none({
                "key_id": str(key_id) if key_id else None,
                "thumbprint": c.get("customKeyIdentifier") or c.get("thumbprint", ""),
                "display_name": c.get("displayName") or c.get("display_name", ""),
                "start_datetime": c.get("startDateTime") or c.get("start_datetime"),
                "end_datetime": end_dt,
                "expires_at": end_dt,
                **int_props,
            }))

        query = f"""
        UNWIND $nodes AS props
        MERGE (c:{NODE_CERTIFICATE} {{key_id: props.key_id, source_platform_id: props.source_platform_id}})
        SET c += props, c:Credential,
            c.updated_at = datetime(),
            c.last_seen_at = datetime()
        // Coerce ISO-string temporals to native Neo4j DateTime (idempotent on re-runs).
        SET c.start_datetime = datetime(c.start_datetime),
            c.end_datetime   = datetime(c.end_datetime),
            c.expires_at     = datetime(c.expires_at)
        WITH c, CASE WHEN c.created_at IS NULL THEN true ELSE false END AS is_new
        SET c.created_at = CASE WHEN is_new THEN datetime() ELSE c.created_at END
        RETURN count(c) AS count
        """
        count = self._run_count(query, {"nodes": nodes})
        logger.info(f"Created/updated {count} certificate nodes")
        return count

    async def create_secret_nodes_batch(
        self, secrets: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        if not secrets:
            return 0

        int_props = _build_platform_props(platform_context)
        nodes = []
        for s in secrets:
            key_id = s.get("keyId") or s.get("key_id", "")
            end_dt = s.get("endDateTime") or s.get("end_datetime")
            nodes.append(_strip_none({
                "key_id": str(key_id) if key_id else None,
                "display_name": s.get("displayName") or s.get("display_name", ""),
                "start_datetime": s.get("startDateTime") or s.get("start_datetime"),
                "end_datetime": end_dt,
                "expires_at": end_dt,
                "hint": s.get("hint", ""),
                **int_props,
            }))

        query = f"""
        UNWIND $nodes AS props
        MERGE (s:{NODE_CLIENT_SECRET} {{key_id: props.key_id, source_platform_id: props.source_platform_id}})
        SET s += props, s:Credential,
            s.updated_at = datetime(),
            s.last_seen_at = datetime()
        // Coerce ISO-string temporals to native Neo4j DateTime (idempotent on re-runs).
        SET s.start_datetime = datetime(s.start_datetime),
            s.end_datetime   = datetime(s.end_datetime),
            s.expires_at     = datetime(s.expires_at)
        WITH s, CASE WHEN s.created_at IS NULL THEN true ELSE false END AS is_new
        SET s.created_at = CASE WHEN is_new THEN datetime() ELSE s.created_at END
        RETURN count(s) AS count
        """
        count = self._run_count(query, {"nodes": nodes})
        logger.info(f"Created/updated {count} client secret nodes")
        return count

    async def create_workload_persona_nodes_batch(self, app_ids: List[str]) -> int:
        """Upsert thin workload Persona anchors keyed by app_id (clientId).

        The anchor carries only id/kind; the AppRegistration definition and
        service principals hang off it via HAS_REGISTRATION / HAS_IDENTITY.
        """
        ids = [a for a in set(app_ids) if a]
        if not ids:
            return 0

        query = """
        UNWIND $ids AS app_id
        MERGE (p:Persona {id: app_id})
        ON CREATE SET p.kind = 'workload', p.created_at = datetime()
        ON MATCH  SET p.kind = coalesce(p.kind, 'workload')
        SET p.updated_at = datetime(),
            p.last_seen_at = datetime()
        RETURN count(p) AS count
        """
        count = self._run_count(query, {"ids": ids})
        logger.info(f"Created/updated {count} workload Persona nodes")
        return count

    # ── Spine + definition edges ───────────────────────────────────────────

    async def create_workload_identity_relationships_batch(
        self, pairs: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        """HAS_IDENTITY: workload Persona -> EntraIDServicePrincipal. Pair: {object_id, app_id}."""
        if not pairs:
            return 0
        platform_id = (platform_context or {}).get("platform_id")
        enriched = [
            {**p, "source_platform_id": platform_id}
            for p in pairs if p.get("app_id") and p.get("object_id")
        ]
        if not enriched:
            return 0
        query = f"""
        UNWIND $pairs AS pair
        MATCH (i:Persona {{id: pair.app_id}})
        MATCH (sp:{NODE_SERVICE_PRINCIPAL} {{object_id: pair.object_id, source_platform_id: pair.source_platform_id}})
        MERGE (i)-[r:HAS_IDENTITY]->(sp)
        SET r.updated_at = datetime()
        RETURN count(r) AS count
        """
        count = self._run_count(query, {"pairs": enriched})
        logger.info(f"Created/updated {count} workload HAS_IDENTITY relationships")
        return count

    async def create_has_registration_relationships_batch(
        self, app_ids: List[str], platform_context: Optional[Dict] = None
    ) -> int:
        """HAS_REGISTRATION: workload Persona -> EntraIDAppRegistration (same platform)."""
        platform_id = (platform_context or {}).get("platform_id")
        edges = [{"app_id": a, "source_platform_id": platform_id} for a in set(app_ids) if a]
        if not edges:
            return 0
        query = f"""
        UNWIND $edges AS edge
        MATCH (p:Persona {{id: edge.app_id, kind: 'workload'}})
        MATCH (a:{NODE_APP_REGISTRATION} {{app_id: edge.app_id, source_platform_id: edge.source_platform_id}})
        MERGE (p)-[r:HAS_REGISTRATION]->(a)
        SET r.updated_at = datetime()
        RETURN count(r) AS count
        """
        count = self._run_count(query, {"edges": edges})
        logger.info(f"Created/updated {count} HAS_REGISTRATION relationships")
        return count

    async def create_realizes_relationships_batch(
        self, app_ids: List[str], platform_context: Optional[Dict] = None
    ) -> int:
        """REALIZES: ServicePrincipal -> EntraIDAppRegistration (same-tenant instance)."""
        platform_id = (platform_context or {}).get("platform_id")
        edges = [{"app_id": a, "source_platform_id": platform_id} for a in set(app_ids) if a]
        if not edges:
            return 0
        query = f"""
        UNWIND $edges AS edge
        MATCH (sp:{NODE_SERVICE_PRINCIPAL} {{app_id: edge.app_id, source_platform_id: edge.source_platform_id}})
        MATCH (a:{NODE_APP_REGISTRATION} {{app_id: edge.app_id, source_platform_id: edge.source_platform_id}})
        MERGE (sp)-[r:REALIZES]->(a)
        SET r.updated_at = datetime()
        RETURN count(r) AS count
        """
        count = self._run_count(query, {"edges": edges})
        logger.info(f"Created/updated {count} REALIZES relationships")
        return count

    # ── Permission edges (requested vs granted) ─────────────────────────────

    async def create_requests_permission_relationships_batch(
        self, edges: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        """REQUESTS_PERMISSION: AppRegistration -> AppRole|OAuthScope (declared).

        Edge dict: {app_id, permission_id, perm_type ∈ {application, delegated},
        consent_granted}. The catalog label is chosen from perm_type.
        """
        if not edges:
            return 0
        platform_id = (platform_context or {}).get("platform_id")

        groups = {NODE_APP_ROLE: [], NODE_OAUTH_SCOPE: []}
        for e in edges:
            label = NODE_APP_ROLE if e.get("perm_type") == "application" else NODE_OAUTH_SCOPE
            groups[label].append({**e, "source_platform_id": platform_id})

        total = 0
        for label, group in groups.items():
            if not group:
                continue
            query = f"""
            UNWIND $edges AS edge
            MATCH (a:{NODE_APP_REGISTRATION} {{app_id: edge.app_id, source_platform_id: edge.source_platform_id}})
            MATCH (p:{label} {{permission_id: edge.permission_id}})
            MERGE (a)-[r:REQUESTS_PERMISSION]->(p)
            SET r.type = edge.perm_type,
                r.consent_granted = edge.consent_granted,
                r.source_platform_id = edge.source_platform_id,
                r.updated_at = datetime(),
                r.last_seen_at = datetime()
            WITH r, CASE WHEN r.created_at IS NULL THEN true ELSE false END AS is_new
            SET r.created_at = CASE WHEN is_new THEN datetime() ELSE r.created_at END
            RETURN count(r) AS count
            """
            total += self._run_count(query, {"edges": group})
        logger.info(f"Created/updated {total} REQUESTS_PERMISSION relationships")
        return total

    async def create_granted_permission_relationships_batch(
        self, edges: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        """GRANTED_APP_ROLE / GRANTED_SCOPE: ServicePrincipal -> catalog node (realized).

        Edge dict: {sp_object_id, permission_id, perm_type ∈ {application, delegated}}.
        """
        if not edges:
            return 0
        platform_id = (platform_context or {}).get("platform_id")

        groups = {
            (NODE_APP_ROLE, "GRANTED_APP_ROLE"): [],
            (NODE_OAUTH_SCOPE, "GRANTED_SCOPE"): [],
        }
        for e in edges:
            key = (NODE_APP_ROLE, "GRANTED_APP_ROLE") if e.get("perm_type") == "application" \
                else (NODE_OAUTH_SCOPE, "GRANTED_SCOPE")
            groups[key].append({**e, "source_platform_id": platform_id})

        total = 0
        for (label, rel), group in groups.items():
            if not group:
                continue
            query = f"""
            UNWIND $edges AS edge
            MATCH (sp:{NODE_SERVICE_PRINCIPAL} {{object_id: edge.sp_object_id, source_platform_id: edge.source_platform_id}})
            MATCH (p:{label} {{permission_id: edge.permission_id}})
            MERGE (sp)-[r:{rel}]->(p)
            SET r.source_platform_id = edge.source_platform_id,
                r.updated_at = datetime(),
                r.last_seen_at = datetime()
            WITH r, CASE WHEN r.created_at IS NULL THEN true ELSE false END AS is_new
            SET r.created_at = CASE WHEN is_new THEN datetime() ELSE r.created_at END
            RETURN count(r) AS count
            """
            total += self._run_count(query, {"edges": group})
        logger.info(f"Created/updated {total} granted-permission relationships")
        return total

    async def create_defined_by_relationships_batch(
        self, edges: List[Dict[str, Any]], platform_context: Optional[Dict] = None
    ) -> int:
        """DEFINED_BY: AppRole|OAuthScope -> the resource ServicePrincipal that defines it.

        Edge dict: {permission_id, resource_app_id, perm_type}.
        """
        if not edges:
            return 0
        platform_id = (platform_context or {}).get("platform_id")

        groups = {NODE_APP_ROLE: [], NODE_OAUTH_SCOPE: []}
        for e in edges:
            label = NODE_APP_ROLE if e.get("perm_type") == "application" else NODE_OAUTH_SCOPE
            groups[label].append({**e, "source_platform_id": platform_id})

        total = 0
        for label, group in groups.items():
            if not group:
                continue
            query = f"""
            UNWIND $edges AS edge
            MATCH (p:{label} {{permission_id: edge.permission_id}})
            MATCH (sp:{NODE_SERVICE_PRINCIPAL} {{app_id: edge.resource_app_id, source_platform_id: edge.source_platform_id}})
            MERGE (p)-[r:DEFINED_BY]->(sp)
            SET r.source_platform_id = edge.source_platform_id,
                r.last_seen_at = datetime()
            RETURN count(r) AS count
            """
            total += self._run_count(query, {"edges": group})
        logger.info(f"Created/updated {total} DEFINED_BY relationships")
        return total

    # ── Credential + ownership edges ────────────────────────────────────────

    async def create_credential_relationships_batch(
        self, cert_edges: List[Dict[str, Any]], secret_edges: List[Dict[str, Any]],
        platform_context: Optional[Dict] = None,
    ) -> int:
        """HAS_CREDENTIAL: AppRegistration -> Certificate|ClientSecret.

        Edge dicts: {app_id, key_id}. Anchored on the AppRegistration (the
        credential anchor, doc §7.3), matched by (app_id, source_platform_id).
        """
        platform_id = (platform_context or {}).get("platform_id")
        total = 0
        for label, edges in ((NODE_CERTIFICATE, cert_edges), (NODE_CLIENT_SECRET, secret_edges)):
            if not edges:
                continue
            enriched = [{**e, "source_platform_id": platform_id} for e in edges]
            query = f"""
            UNWIND $edges AS edge
            MATCH (a:{NODE_APP_REGISTRATION} {{app_id: edge.app_id, source_platform_id: edge.source_platform_id}})
            MATCH (c:{label} {{key_id: edge.key_id, source_platform_id: edge.source_platform_id}})
            MERGE (a)-[r:HAS_CREDENTIAL]->(c)
            SET r.source_platform_id = edge.source_platform_id,
                r.updated_at = datetime(),
                r.last_seen_at = datetime()
            WITH r, CASE WHEN r.created_at IS NULL THEN true ELSE false END AS is_new
            SET r.created_at = CASE WHEN is_new THEN datetime() ELSE r.created_at END
            RETURN count(r) AS count
            """
            total += self._run_count(query, {"edges": enriched})
        logger.info(f"Created/updated {total} HAS_CREDENTIAL relationships")
        return total

    async def reconcile_application_owners(self, snapshots, platform_context):
        """Replace only fully resolved snapshots, including successful empty pages."""
        query = """
        UNWIND $rows AS row
        MATCH (p:Persona {id:row.app_id,kind:'workload'})-[:HAS_REGISTRATION]->
              (a:EntraIDAppRegistration {source_platform_id:$platform,application_object_id:row.object_id})
        CALL {
            WITH row
            UNWIND row.ids AS id
            OPTIONAL MATCH (u:EntraIDUser {source_platform_id:$platform,object_id:id})
            OPTIONAL MATCH (g:EntraIDGroup {source_platform_id:$platform,object_id:id})
            OPTIONAL MATCH (s:EntraIDServicePrincipal {source_platform_id:$platform,object_id:id})
            RETURN collect(coalesce(u,g,s)) AS owners
        }
        WITH p,a,row,owners,row.ids IS NOT NULL AND size(row.ids)=size(owners) AS complete
        OPTIONAL MATCH (p)-[old:OWNED_BY]->(previous)
        WHERE previous.source_platform_id=$platform
        WITH p,a,row,owners,complete,collect(old) AS prior
        SET a.ownership_coverage=CASE WHEN complete THEN 'Complete'
            WHEN a.owners_collected_at IS NULL THEN 'Unknown' ELSE 'Stale' END
        FOREACH (edge IN prior | SET edge.confidence=a.ownership_coverage)
        FOREACH (edge IN CASE WHEN complete THEN prior ELSE [] END | DELETE edge)
        FOREACH (_ IN CASE WHEN complete THEN [1] ELSE [] END |
            SET a.owners_collected_at=datetime(),a.owner_count=size(owners))
        FOREACH (o IN CASE WHEN complete THEN owners ELSE [] END |
            CREATE (p)-[:OWNED_BY {source_platform_id:$platform,application_object_id:row.object_id,
                collected_at:datetime(),last_seen_at:datetime(),created_at:datetime(),updated_at:datetime(),
                confidence:CASE WHEN o:EntraIDGroup THEN 'Unknown' ELSE 'Confirmed' END,
                capabilities:CASE WHEN o:EntraIDGroup THEN [] ELSE ['CAN_MANAGE_CREDENTIALS','CAN_MODIFY','CAN_MANAGE_OWNERSHIP'] END}]->(o))
        RETURN sum(CASE WHEN complete THEN size(owners) ELSE 0 END) AS count
        """
        return sum(self._run_count(query, {"rows": snapshots[i:i+500],
                       "platform": platform_context["platform_id"]})
                   for i in range(0,len(snapshots),500))

    # ── Directory membership + stale-sweep ───────────────────────────────────

    async def create_group_membership_relationships_batch(
        self, edges: List[Dict[str, Any]], platform_context: Optional[Dict] = None,
        scan_marker: Optional[str] = None,
    ) -> int:
        """MEMBER_OF: (EntraIDUser|EntraIDGroup) -> EntraIDGroup.

        Edge dict: {member_id, group_id, member_type ∈ {user, group}}. We partition
        by member_type and MERGE each against its correct label, so each edge is
        tried once (not against both labels). Edges with an unknown type fall back
        to both labels. MATCH-only — a member node missing from this scan is skipped
        (counted), which is correct on a full sweep since all nodes are written
        before edges.
        """
        if not edges:
            return 0
        platform_id = (platform_context or {}).get("platform_id")

        # Partition: user-members, group-members, unknown (try both labels).
        by_label: Dict[str, List[Dict[str, Any]]] = {NODE_USER: [], NODE_GROUP: [], NODE_SERVICE_PRINCIPAL: []}
        unknown: List[Dict[str, Any]] = []
        for e in edges:
            row = {**e, "source_platform_id": platform_id}
            mt = e.get("member_type")
            if mt == "user":
                by_label[NODE_USER].append(row)
            elif mt == "service_principal":
                by_label[NODE_SERVICE_PRINCIPAL].append(row)
            elif mt == "group":
                by_label[NODE_GROUP].append(row)
            else:
                unknown.append(row)
        if unknown:
            by_label[NODE_USER].extend(unknown)
            by_label[NODE_GROUP].extend(unknown)

        def _query(member_label: str) -> str:
            return f"""
            UNWIND $edges AS edge
            MATCH (m:{member_label} {{object_id: edge.member_id, source_platform_id: edge.source_platform_id}})
            MATCH (g:{NODE_GROUP} {{object_id: edge.group_id, source_platform_id: edge.source_platform_id}})
            MERGE (m)-[r:{REL_MEMBER_OF}]->(g)
            SET r.source_platform_id = edge.source_platform_id,
                {"r.scan_marker = $scan_marker," if scan_marker else ""}
                r.updated_at = datetime(),
                r.last_seen_at = datetime()
            WITH r, CASE WHEN r.created_at IS NULL THEN true ELSE false END AS is_new
            SET r.created_at = CASE WHEN is_new THEN datetime() ELSE r.created_at END
            RETURN count(r) AS count
            """

        total = 0
        extra = {"scan_marker": scan_marker} if scan_marker else None
        for member_label, rows in by_label.items():
            if rows:
                total += self._run_count_chunked(
                    _query(member_label), rows, chunk_size=5_000, key="edges", extra_params=extra
                )
        logger.info(
            f"Created/updated {total} MEMBER_OF relationships from {len(edges)} edges "
            f"({len(by_label[NODE_USER])} user-tried, {len(by_label[NODE_GROUP])} group-tried)"
        )
        return total

    async def sweep_stale_directory_nodes(
        self, scan_marker: str, platform_context: Optional[Dict] = None,
    ) -> Dict[str, int]:
        """Delete EntraIDUser/EntraIDGroup nodes (and their edges, via DETACH)
        whose `scan_marker` != the current scan — i.e. objects that vanished from
        the directory. Call ONLY after a fully successful pull so an interrupted
        run never deletes live data.
        """
        platform_id = (platform_context or {}).get("platform_id")
        if platform_id is None or not scan_marker:
            return {}

        deleted = {}
        stale = "n.scan_marker IS NULL OR n.scan_marker <> $scan_marker"
        params = {"platform_id": platform_id, "scan_marker": scan_marker}
        with self.conn.get_session() as session:
            for label in (NODE_USER, NODE_GROUP):
                # Edges first, in bounded auto-commit batches: a stale group can hold
                # hundreds of thousands of MEMBER_OF edges, and DETACH DELETE of a
                # 10k-node batch at once exceeded Neo4j's transaction memory limit.
                session.run(f"""
                    MATCH (n:{label} {{source_platform_id: $platform_id}}) WHERE {stale}
                    MATCH (n)-[r]-()
                    CALL {{ WITH r DELETE r }} IN TRANSACTIONS OF 10000 ROWS""", params).consume()
                summary = session.run(f"""
                    MATCH (n:{label} {{source_platform_id: $platform_id}}) WHERE {stale}
                    CALL {{ WITH n DETACH DELETE n }} IN TRANSACTIONS OF 10000 ROWS""", params).consume()
                deleted[label] = summary.counters.nodes_deleted
        logger.info(f"Stale-swept directory nodes: {deleted}")
        return deleted

    def graph_time(self):
        """Neo4j's clock, the one that stamps `last_seen_at`."""
        return self.conn.execute_query("RETURN datetime() AS now")[0]["now"]

    def sweep_stale_applications(self, started, platform_context: Dict) -> Dict[str, int]:
        """Delete service principals and app registrations not seen since `started`
        (a `graph_time()` taken before this poll wrote any), together with their
        findings, credentials and emptied workload Personas. Call ONLY after both
        collections were downloaded completely.
        """
        params = {"platform_id": platform_context["platform_id"], "started": started}
        deleted: Dict[str, int] = {}
        with self.conn.get_session() as session:
            def batched(match, var, write):
                return session.run(
                    f"{match} CALL {{ WITH {var} {write} }} IN TRANSACTIONS OF 1000 ROWS", params
                ).consume().counters.nodes_deleted

            personas: Set[str] = set()
            for label in (NODE_SERVICE_PRINCIPAL, NODE_APP_REGISTRATION):
                stale = (f"MATCH (n:{label} {{source_platform_id: $platform_id}}) "
                         "WHERE n.last_seen_at IS NULL OR n.last_seen_at < $started ")
                personas.update(session.run(
                    stale + """MATCH (p:Persona {kind: 'workload'})-[:HAS_IDENTITY|HAS_REGISTRATION]->(n)
                    RETURN DISTINCT elementId(p) AS id""", params).value())
                findings = batched(stale + "MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WITH DISTINCT f", "f", "DETACH DELETE f")
                credentials = batched(
                    stale + """MATCH (n)-[:HAS_CREDENTIAL]->(c)
                    WITH DISTINCT c WHERE NOT EXISTS {
                        MATCH (o)-[:HAS_CREDENTIAL]->(c) WHERE o.last_seen_at >= $started }""", "c", "DETACH DELETE c")
                batched(stale + "MATCH (n)-[r]-()", "r", "DELETE r")
                deleted[label] = batched(stale, "n", "DETACH DELETE n")
                deleted["findings"] = deleted.get("findings", 0) + findings
                deleted["credentials"] = deleted.get("credentials", 0) + credentials
            params["personas"] = list(personas)
            emptied = ("UNWIND $personas AS id MATCH (p:Persona) WHERE elementId(p) = id "
                       "AND NOT (p)-[:HAS_IDENTITY|HAS_REGISTRATION]->() ")
            deleted["findings"] += batched(emptied + "MATCH (p)-[:HAS_FINDING]->(f:RiskFinding)", "f", "DETACH DELETE f")
            deleted["Persona"] = batched(emptied, "p", "DETACH DELETE p")
        logger.info(f"Stale-swept applications: {deleted}")
        return deleted

    def sweep_stale_links(self, started, platform_context: Dict) -> Dict[str, int]:
        """Remove granted and requested permissions and credentials of applications
        that still exist but no longer have them, then credentials left without an
        application, and stale "defined by" links.
        Call ONLY after a poll wrote every application completely: anything it did
        not touch since `started` is gone from Entra."""
        params = {"platform_id": platform_context["platform_id"], "started": started}
        removed: Dict[str, int] = {}
        with self.conn.get_session() as session:
            for owner, rel in ((NODE_SERVICE_PRINCIPAL, "GRANTED_APP_ROLE"),
                               (NODE_APP_REGISTRATION, "REQUESTS_PERMISSION"),
                               (NODE_APP_REGISTRATION, "HAS_CREDENTIAL")):
                removed[rel] = session.run(
                    f"""MATCH (:{owner} {{source_platform_id: $platform_id}})-[r:{rel}]->()
                    WHERE r.last_seen_at IS NULL OR r.last_seen_at < $started
                    CALL {{ WITH r DELETE r }} IN TRANSACTIONS OF 5000 ROWS""", params
                ).consume().counters.relationships_deleted
            orphan = """MATCH (c:Credential {source_platform_id: $platform_id})
                WHERE (c:EntraIDCertificate OR c:EntraIDClientSecret) AND NOT ()-[:HAS_CREDENTIAL]->(c) """
            removed["findings"] = session.run(
                orphan + """MATCH (c)-[:HAS_FINDING]->(f:RiskFinding) WITH DISTINCT f
                CALL { WITH f DETACH DELETE f } IN TRANSACTIONS OF 1000 ROWS""", params
            ).consume().counters.nodes_deleted
            removed["credentials"] = session.run(
                orphan + "CALL { WITH c DETACH DELETE c } IN TRANSACTIONS OF 1000 ROWS", params
            ).consume().counters.nodes_deleted
            # Which API defines a permission: stale when this poll no longer saw it.
            removed["DEFINED_BY"] = session.run(
                f"""MATCH (:{NODE_APP_ROLE}|{NODE_OAUTH_SCOPE})-[r:DEFINED_BY {{source_platform_id: $platform_id}}]->()
                WHERE r.last_seen_at IS NULL OR r.last_seen_at < $started
                CALL {{ WITH r DELETE r }} IN TRANSACTIONS OF 5000 ROWS""", params
            ).consume().counters.relationships_deleted
        logger.info(f"Removed links no longer in Entra: {removed}")
        return removed

    def sweep_unused_permissions(self, started, only: Optional[List[str]] = None) -> Dict[str, int]:
        """Delete permissions no app of any tenant requests or holds any more. The
        catalog is shared, so a permission any poll wrote in the hour before `started`
        stays: that poll may be about to connect it. `only` limits the sweep to some
        permission IDs (tests)."""
        unused = f"""MATCH (p:{NODE_APP_ROLE}|{NODE_OAUTH_SCOPE})
            WHERE ($only IS NULL OR p.permission_id IN $only)
            AND (p.last_seen_at IS NULL OR p.last_seen_at < $started - duration('PT1H'))
            AND NOT ()-[:REQUESTS_PERMISSION|GRANTED_APP_ROLE|GRANTED_SCOPE|GRANTS_SCOPE]->(p) """
        params = {"started": started, "only": only}
        with self.conn.get_session() as session:
            findings = session.run(
                unused + """MATCH (p)-[:HAS_FINDING]->(f:RiskFinding) WITH DISTINCT f
                CALL { WITH f DETACH DELETE f } IN TRANSACTIONS OF 1000 ROWS""", params
            ).consume().counters.nodes_deleted
            permissions = session.run(
                unused + "CALL { WITH p DETACH DELETE p } IN TRANSACTIONS OF 1000 ROWS", params
            ).consume().counters.nodes_deleted
        logger.info(f"Removed {permissions} permissions no app uses")
        return {"permissions": permissions, "findings": findings}

    def diff_group_memberships(self, live: Dict[str, List[Dict[str, Any]]], platform_context: Dict):
        """Compare completely read groups with the graph → ``(added, removed)`` edges.

        Users and groups only: service principals are compared from their own side
        (`diff_principal_memberships`), because a group's member list leaves them out."""
        wanted = {(gid, e["member_id"]): e for gid, edges in live.items() for e in edges
                  if e["member_type"] != "service_principal"}
        removed = []
        for row in self.conn.iter_query(
            f"""UNWIND $ids AS id
            MATCH (g:{NODE_GROUP} {{object_id: id, source_platform_id: $platform}})<-[:{REL_MEMBER_OF}]-(m)
            WHERE NOT m:{NODE_SERVICE_PRINCIPAL}
            RETURN id, m.object_id AS member,
                CASE WHEN m:{NODE_GROUP} THEN 'group' ELSE 'user' END AS type""",
            {"ids": list(live), "platform": platform_context["platform_id"]},
        ):
            if wanted.pop((row["id"], row["member"]), None) is None:
                removed.append({"group_id": row["id"], "member_id": row["member"], "member_type": row["type"]})
        return list(wanted.values()), removed

    def diff_principal_memberships(self, live: Dict[str, List[Dict[str, Any]]], platform_context: Dict):
        """Compare the groups of completely read service principals with the graph →
        ``(added, removed)`` edges."""
        wanted = {(sp, e["group_id"]): e for sp, edges in live.items() for e in edges}
        removed = []
        for row in self.conn.iter_query(
            f"""UNWIND $ids AS id
            MATCH (:{NODE_SERVICE_PRINCIPAL} {{object_id: id, source_platform_id: $platform}})
                  -[:{REL_MEMBER_OF}]->(g:{NODE_GROUP})
            RETURN id, g.object_id AS grp""",
            {"ids": list(live), "platform": platform_context["platform_id"]},
        ):
            if wanted.pop((row["id"], row["grp"]), None) is None:
                removed.append({"group_id": row["grp"], "member_id": row["id"], "member_type": "service_principal"})
        return list(wanted.values()), removed

    def missing_members(self, edges: List[Dict[str, Any]], platform_context: Dict) -> List[str]:
        """Member IDs among `edges` that have no node yet."""
        labels = {"user": NODE_USER, "group": NODE_GROUP, "service_principal": NODE_SERVICE_PRINCIPAL}
        missing: List[str] = []
        for member_type, label in labels.items():
            ids = list({e["member_id"] for e in edges if e["member_type"] == member_type})
            for i in range(0, len(ids), 10_000):
                missing += [r["id"] for r in self.conn.execute_query(
                    f"""UNWIND $ids AS id WITH id WHERE NOT EXISTS {{
                        MATCH (:{label} {{object_id: id, source_platform_id: $platform}}) }} RETURN id""",
                    {"ids": ids[i:i + 10_000], "platform": platform_context["platform_id"]})]
        return missing

    def flag_unread_groups(self, group_ids: List[str], platform_context: Dict) -> int:
        """Mark groups whose member list could not be read this poll (`members_current =
        false`); their MEMBER_OF edges are the last ones read. Clears earlier marks."""
        platform = platform_context["platform_id"]
        self.conn.execute_write(
            f"""MATCH (g:{NODE_GROUP} {{source_platform_id: $platform}}) WHERE g.members_current IS NOT NULL
                REMOVE g.members_current""", {"platform": platform})
        if not group_ids:
            return 0
        rows = self.conn.execute_query(
            f"""UNWIND $ids AS id MATCH (g:{NODE_GROUP} {{object_id: id, source_platform_id: $platform}})
                SET g.members_current = false RETURN count(g) AS n""", {"ids": group_ids, "platform": platform})
        return rows[0]["n"] if rows else 0

    def delete_group_memberships(self, edges: List[Dict[str, Any]], platform_context: Dict) -> int:
        """Remove MEMBER_OF edges that no longer exist in Entra."""
        labels = {"user": NODE_USER, "group": NODE_GROUP, "service_principal": NODE_SERVICE_PRINCIPAL}
        total = 0
        for member_type, label in labels.items():
            rows = [e for e in edges if e.get("member_type") == member_type]
            if rows:
                total += self._run_count_chunked(
                    f"""UNWIND $edges AS edge
                    MATCH (m:{label} {{object_id: edge.member_id, source_platform_id: $platform}})
                          -[r:{REL_MEMBER_OF}]->(g:{NODE_GROUP} {{object_id: edge.group_id, source_platform_id: $platform}})
                    DELETE r
                    RETURN count(r) AS count""",
                    rows, chunk_size=5_000, key="edges",
                    extra_params={"platform": platform_context["platform_id"]},
                )
        return total
