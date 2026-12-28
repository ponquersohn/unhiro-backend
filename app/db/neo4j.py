import re
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

from app.core.config import settings
from neo4j import READ_ACCESS, Driver, GraphDatabase, Session
from neo4j.exceptions import TransientError

# LOAD CSV fetches URLs and is allowed in read transactions, so it is refused
# before user Cypher runs. Comments may sit between the two keywords.
_LOAD_CSV = re.compile(r"\bLOAD(?:\s|/\*.*?\*/|//[^\n]*(?:\n|$))*CSV\b", re.IGNORECASE | re.DOTALL)


def assert_no_external_load(query: str) -> None:
    """Raise ValueError if user Cypher would load external data."""
    if _LOAD_CSV.search(query):
        raise ValueError("LOAD CSV is not allowed in user queries")


def with_node_metadata(value):
    """Workbench-only references; normal resource APIs retain their old shape."""
    from neo4j.graph import Node, Relationship, Path
    if isinstance(value, Node):
        return {**{k:with_node_metadata(v) for k,v in dict(value).items()},
                '_labels':list(value.labels),'_element_id':value.element_id}
    if isinstance(value, Relationship):
        return {'_relationship':True,'type':value.type,'properties':{k:with_node_metadata(v) for k,v in dict(value).items()},
                'source':with_node_metadata(value.start_node),'target':with_node_metadata(value.end_node)}
    if isinstance(value, Path):
        return {'_path':True,'nodes':[with_node_metadata(n) for n in value.nodes],
                'relationships':[with_node_metadata(r) for r in value.relationships]}
    if isinstance(value, dict):return {k:with_node_metadata(v) for k,v in value.items()}
    if isinstance(value, (list,tuple)):return [with_node_metadata(v) for v in value]
    return value


class Neo4jConnection:
    """Neo4j database connection manager."""

    def __init__(self):
        self._driver: Optional[Driver] = None

    def connect(self) -> None:
        """Establish connection to Neo4j database."""
        if not self._driver:
            self._driver = GraphDatabase.driver(
                settings.NEO4J_URI, auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            )

    def close(self) -> None:
        """Close Neo4j connection."""
        if self._driver:
            self._driver.close()
            self._driver = None

    @contextmanager
    def get_session(self, read_only: bool = False):
        """
        Context manager for Neo4j sessions.

        Args:
            read_only: Open the session in READ access mode; the server then
                rejects writes and WRITE-mode procedures.

        Yields:
            Session: Neo4j database session
        """
        if not self._driver:
            self.connect()

        options = {"default_access_mode": READ_ACCESS} if read_only else {}
        session = self._driver.session(database=settings.NEO4J_DATABASE, **options)
        try:
            yield session
        finally:
            session.close()

    def iter_query(self, query, parameters=None):
        """Stream large reads. Never replay a partially consumed cursor."""
        with self.get_session() as session:
            for record in session.run(query, parameters or {}):
                yield record.data()

    def execute_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None, max_retries: int = 5, include_node_metadata: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Execute a Cypher query and return results.

        Args:
            query: Cypher query string
            parameters: Query parameters
            max_retries: Retry attempts on TransientError (deadlock)

        Returns:
            List of result records as dictionaries
        """
        for attempt in range(max_retries):
            try:
                with self.get_session() as session:
                    result = session.run(query, parameters or {})
                    return [{k:with_node_metadata(v) for k,v in record.items()} if include_node_metadata else record.data() for record in result]
            except TransientError:
                if attempt < max_retries - 1:
                    time.sleep(0.1 * (2 ** attempt))
                    continue
                raise

    def read_query(
        self,
        query: str,
        parameters: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
        include_node_metadata: bool = False,
        fetch: Optional[int] = None,
        max_retries: int = 5,
    ) -> List[Dict[str, Any]]:
        """Run user-supplied Cypher read-only.

        The query runs in an explicit READ transaction that is always rolled
        back, so Neo4j itself refuses writes, WRITE-mode procedures (such as
        apoc.cypher.doIt) and CALL { } IN TRANSACTIONS. LOAD CSV is refused
        here because read mode allows it.

        Args:
            query: Cypher query string
            parameters: Query parameters
            timeout: Transaction timeout in seconds (None = server default)
            include_node_metadata: Return labels and element ids (Workbench shape)
            fetch: Return at most this many rows
            max_retries: Retry attempts on TransientError
        """
        assert_no_external_load(query)
        for attempt in range(max_retries):
            try:
                with self.get_session(read_only=True) as session:
                    tx = session.begin_transaction(timeout=timeout)
                    try:
                        result = tx.run(query, parameters or {})
                        records = result.fetch(fetch) if fetch is not None else list(result)
                        return [
                            {k: with_node_metadata(v) for k, v in record.items()}
                            if include_node_metadata
                            else record.data()
                            for record in records
                        ]
                    finally:
                        tx.rollback()
            except TransientError:
                if attempt < max_retries - 1:
                    time.sleep(0.1 * (2 ** attempt))
                    continue
                raise

    def execute_write(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Execute a write query.

        Args:
            query: Cypher query string
            parameters: Query parameters
        """
        with self.get_session() as session:
            session.run(query, parameters or {}).consume()

    def verify_connectivity(self) -> bool:
        """
        Verify connection to Neo4j.

        Returns:
            True if connected, False otherwise
        """
        try:
            if not self._driver:
                self.connect()
            self._driver.verify_connectivity()
            return True
        except Exception:
            return False

    def init_constraints(self) -> None:
        """
        Initialize Neo4j constraints and indexes.

        IMPORTANT: Multi-tenant support requires composite unique constraints that include source_platform_id.
        EXCEPTION: Permission nodes are GLOBAL (not tenant-specific) and use permission_id as unique key.

        If upgrading from previous version, you must drop old constraints and wipe the database.
        """
        # Drop constraints/indexes from the pre-federation model (Principal anchor,
        # unified permission catalog, per-label risk indexes). Harmless if absent.
        old_constraints_to_drop = [
            "DROP CONSTRAINT principal_id IF EXISTS",
            "DROP CONSTRAINT entraid_permission_id IF EXISTS",
            "DROP CONSTRAINT identity_id IF EXISTS",
            "DROP CONSTRAINT entraid_application_id IF EXISTS",
            "DROP INDEX principal_kind IF EXISTS",
            "DROP INDEX principal_has_registration IF EXISTS",
            "DROP INDEX principal_display_name IF EXISTS",
            "DROP INDEX principal_risk_score IF EXISTS",
            "DROP INDEX principal_risk_level IF EXISTS",
            "DROP INDEX entraid_user_risk_score IF EXISTS",
            "DROP INDEX entraid_user_risk_level IF EXISTS",
            "DROP INDEX entraid_sp_risk_score IF EXISTS",
            "DROP INDEX entraid_sp_risk_level IF EXISTS",
            "DROP INDEX entraid_permission_api_name IF EXISTS",
            "DROP INDEX entraid_permission_name IF EXISTS",
            "DROP INDEX entraid_permission_risk_score IF EXISTS",
            "DROP INDEX entraid_permission_risk_level IF EXISTS",
            "DROP INDEX entraid_cert_end_date IF EXISTS",
            "DROP INDEX entraid_secret_end_date IF EXISTS",
        ]

        # Legacy deployments reused this name for a single-property key.
        # Avoid dropping the live tenant index on every worker restart.
        legacy = self.execute_query("""
            SHOW CONSTRAINTS YIELD name,properties
            WHERE name='entraid_app_reg_id' AND properties <> ['application_object_id','source_platform_id']
            RETURN name""")
        if legacy:
            old_constraints_to_drop.append("DROP CONSTRAINT entraid_app_reg_id IF EXISTS")

        for drop_cmd in old_constraints_to_drop:
            try:
                self.execute_write(drop_cmd)
            except Exception:
                # Constraint/index might not exist, that's fine
                pass

        constraints = [
            "CREATE CONSTRAINT azure_arm IF NOT EXISTS FOR (n:AzureObject) REQUIRE (n.source_platform_id,n.arm_id) IS UNIQUE",
            *[
                f"CREATE INDEX azure_{key} IF NOT EXISTS FOR (n:AzureObject) ON (n.source_platform_id,n.{key})"
                for key in (
                    "uid",
                    "subscription",
                    "type",
                    "principal",
                    "scope",
                    "role",
                    "risk_level",
                    "resources_scan",
                    "capabilities",
                )
            ],
            *[
                f"CREATE INDEX {label}_inventory IF NOT EXISTS FOR (n:{label}) ON (n.source_platform_id,n.arm_id)"
                for label in ("AzureResource","AzureRoleAssignment","AzureRoleDefinition","AzureResourceGroup")
            ],
            *[
                f"CREATE INDEX {label}_inventory IF NOT EXISTS FOR (n:{label}) ON (n.display_name,n.object_id)"
                for label in ("EntraIDUser", "EntraIDGroup")
            ],
            # ── Generic spine ────────────────────────────────────────────────
            # Persona anchor (person keyed by email/UPN, workload keyed by app_id)
            "CREATE CONSTRAINT persona_id IF NOT EXISTS FOR (p:Persona) REQUIRE p.id IS UNIQUE",
            "CREATE INDEX persona_inventory IF NOT EXISTS FOR (p:Persona) ON (p.inventory_order,p.inventory_name,p.id)",
            "CREATE INDEX persona_kind IF NOT EXISTS FOR (p:Persona) ON (p.kind)",
            # ── Scope boundary ───────────────────────────────────────────────
            "CREATE CONSTRAINT entraid_tenant_id IF NOT EXISTS FOR (t:EntraIDTenant) REQUIRE t.tenant_id IS UNIQUE",
            # ── EntraID native (multi-tenant composite keys with source_platform_id) ──
            "CREATE CONSTRAINT entraid_sp_id IF NOT EXISTS FOR (s:EntraIDServicePrincipal) REQUIRE (s.object_id, s.source_platform_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_user_id IF NOT EXISTS FOR (u:EntraIDUser) REQUIRE (u.object_id, u.source_platform_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_group_id IF NOT EXISTS FOR (g:EntraIDGroup) REQUIRE (g.object_id, g.source_platform_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_app_reg_id IF NOT EXISTS FOR (a:EntraIDAppRegistration) REQUIRE (a.application_object_id, a.source_platform_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_cert_id IF NOT EXISTS FOR (c:EntraIDCertificate) REQUIRE (c.key_id, c.source_platform_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_secret_id IF NOT EXISTS FOR (s:EntraIDClientSecret) REQUIRE (s.key_id, s.source_platform_id) IS UNIQUE",
            # Permission catalog nodes — globally unique permission_id, split by kind
            "CREATE CONSTRAINT entraid_app_role_id IF NOT EXISTS FOR (p:EntraIDAppRole) REQUIRE p.permission_id IS UNIQUE",
            "CREATE CONSTRAINT entraid_oauth_scope_id IF NOT EXISTS FOR (p:EntraIDOAuthScope) REQUIRE p.permission_id IS UNIQUE",
            "DROP CONSTRAINT entraid_delegated_grant_id IF EXISTS",
            "CREATE CONSTRAINT entraid_delegated_grant_snapshot_id IF NOT EXISTS FOR (g:EntraIDDelegatedGrant) REQUIRE (g.grant_id,g.source_platform_id,g.snapshot_id) IS UNIQUE",
            "CREATE CONSTRAINT entraid_consent_snapshot IF NOT EXISTS FOR (s:EntraIDConsentSnapshot) REQUIRE s.source_platform_id IS UNIQUE",
            "CREATE INDEX entraid_role_assignment_user IF NOT EXISTS FOR (r:EntraIDDirectoryRoleAssignment) ON (r.user_id,r.source_platform_id)",
            # ── AWS ──────────────────────────────────────────────────────────
            "CREATE CONSTRAINT aws_arn IF NOT EXISTS FOR (n:AWSObject) REQUIRE (n.source_platform_id, n.arn) IS UNIQUE",
            "CREATE INDEX aws_object_id IF NOT EXISTS FOR (n:AWSObject) ON (n.object_id)",
            "CREATE INDEX aws_unit IF NOT EXISTS FOR (n:AWSObject) ON (n.source_platform_id, n.unit)",
            "CREATE INDEX aws_account_unit IF NOT EXISTS FOR (n:AWSObject) ON (n.source_platform_id, n.account_id, n.unit)",
            "CREATE INDEX aws_account IF NOT EXISTS FOR (n:AWSAccount) ON (n.source_platform_id, n.account_id)",
            *[
                f"CREATE INDEX {label}_{name} IF NOT EXISTS FOR (n:{label}) ON ({fields})"
                for label in ("AWSIAMUser", "AWSIAMRole", "AWSPolicy", "AWSAccessKey", "AWSResource")
                for name, fields in (("inventory", "n.source_platform_id,n.name,n.arn"),
                                     ("account", "n.source_platform_id,n.account_id"))
            ],
            # The risk engine finds an object by its own label, platform and id for every finding it writes.
            *[
                f"CREATE INDEX {label}_id IF NOT EXISTS FOR (n:{label}) ON (n.source_platform_id, n.object_id)"
                for label in ("AWSObject", "AWSAccount", "AWSIAMUser", "AWSIAMRole", "AWSAccessKey", "AWSResource", "AWSSecret")
            ],
            # ── Active Directory ─────────────────────────────────────────────
            "CREATE CONSTRAINT ad_object_id IF NOT EXISTS FOR (n:ADObject) REQUIRE (n.object_id, n.source_platform_id) IS UNIQUE",
            "CREATE INDEX ad_object_sid IF NOT EXISTS FOR (n:ADObject) ON (n.sid)",
            "CREATE INDEX ad_user_employee_id IF NOT EXISTS FOR (n:ADUser) ON (n.employee_id)",
            "CREATE INDEX ad_object_platform IF NOT EXISTS FOR (n:ADObject) ON (n.source_platform_id)",
            *[
                f"CREATE INDEX {label}_inventory IF NOT EXISTS FOR (n:{label}) ON (n.display_name,n.object_id)"
                for label in ("ADUser", "ADComputer", "ADGroup")
            ],
            *[
                f"CREATE INDEX {label}_platform_inventory IF NOT EXISTS FOR (n:{label}) ON (n.source_platform_id,n.display_name,n.object_id)"
                for label in ("ADUser", "ADComputer", "ADGroup")
            ],
            # Risk findings look objects up by these labels
            *[
                f"CREATE INDEX {label}_id IF NOT EXISTS FOR (n:{label}) ON (n.object_id,n.source_platform_id)"
                for label in ("ADUser", "ADComputer", "ADGroup")
            ],
            # Tag runs clear what they did not write (app/services/tagging.py)
            *[
                f"CREATE INDEX {label}_unhiro_tags IF NOT EXISTS FOR (n:{label}) ON (n.unhiro_tags_stamp)"
                for label in (
                    "EntraIDUser", "EntraIDGroup", "EntraIDServicePrincipal", "EntraIDAppRegistration",
                    "AzureObject", "ADObject", "AWSObject", "Persona",
                )
            ],
            # Finds the Entra account synced from an on-premises one
            "CREATE INDEX entraid_user_on_premises_sid IF NOT EXISTS FOR (u:EntraIDUser) ON (u.on_premises_security_identifier)",
            # ── Lookup indexes ───────────────────────────────────────────────
            "CREATE INDEX entraid_sp_platform IF NOT EXISTS FOR (s:EntraIDServicePrincipal) ON (s.source_platform_id)",
            "CREATE INDEX entraid_sp_app_id IF NOT EXISTS FOR (s:EntraIDServicePrincipal) ON (s.app_id)",
            # Risk findings match ENTITY_CONFIG IDs without a tenant predicate;
            # composite uniqueness indexes do not cover these lookups alone.
            "CREATE INDEX entraid_app_reg_object_id IF NOT EXISTS FOR (a:EntraIDAppRegistration) ON (a.application_object_id)",
            "CREATE INDEX entraid_user_object_id IF NOT EXISTS FOR (u:EntraIDUser) ON (u.object_id)",
            "CREATE INDEX entraid_user_home_object_id IF NOT EXISTS FOR (u:EntraIDUser) ON (u.home_object_id)",
            "CREATE INDEX entraid_group_object_id IF NOT EXISTS FOR (g:EntraIDGroup) ON (g.object_id)",
            "CREATE INDEX entraid_sp_object_id IF NOT EXISTS FOR (s:EntraIDServicePrincipal) ON (s.object_id)",
            "CREATE INDEX entraid_app_reg_app_id IF NOT EXISTS FOR (a:EntraIDAppRegistration) ON (a.app_id)",
            "CREATE INDEX entraid_app_role_api_name IF NOT EXISTS FOR (p:EntraIDAppRole) ON (p.api_name)",
            "CREATE INDEX entraid_app_role_name IF NOT EXISTS FOR (p:EntraIDAppRole) ON (p.permission_name)",
            "CREATE INDEX entraid_oauth_scope_api_name IF NOT EXISTS FOR (p:EntraIDOAuthScope) ON (p.api_name)",
            "CREATE INDEX entraid_oauth_scope_name IF NOT EXISTS FOR (p:EntraIDOAuthScope) ON (p.permission_name)",
            # ── Cross-cutting mixins ─────────────────────────────────────────
            # :Credential — uniform expiry sweep across every platform
            "CREATE INDEX credential_expires_at IF NOT EXISTS FOR (c:Credential) ON (c.expires_at)",
            # :RiskObject — consolidated risk index set (replaces per-label indexes)
            "CREATE INDEX risk_object_risk_score IF NOT EXISTS FOR (r:RiskObject) ON (r.risk_score)",
            "CREATE INDEX risk_object_risk_level IF NOT EXISTS FOR (r:RiskObject) ON (r.risk_level)",
            # ── RiskFinding nodes ────────────────────────────────────────────
            "CREATE CONSTRAINT risk_finding_id IF NOT EXISTS FOR (f:RiskFinding) REQUIRE f.id IS UNIQUE",
            "CREATE INDEX risk_finding_rule_name IF NOT EXISTS FOR (f:RiskFinding) ON (f.rule_name)",
            "CREATE INDEX risk_finding_risk_level IF NOT EXISTS FOR (f:RiskFinding) ON (f.risk_level)",
            "CREATE INDEX risk_finding_run_id IF NOT EXISTS FOR (f:RiskFinding) ON (f.run_id)",
            "CREATE INDEX risk_finding_evaluated_at IF NOT EXISTS FOR (f:RiskFinding) ON (f.evaluated_at)",
        ]

        for constraint in constraints:
            try:
                self.execute_write(constraint)
            except Exception as e:
                # Constraint might already exist
                print(f"Note: {e}")


# Global Neo4j connection instance
neo4j_conn = Neo4jConnection()


def get_neo4j() -> Neo4jConnection:
    """
    Get Neo4j connection instance.

    Returns:
        Neo4jConnection: Neo4j connection instance
    """
    return neo4j_conn
