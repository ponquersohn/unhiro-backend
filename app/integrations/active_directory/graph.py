"""Neo4j writes for Active Directory.

Every object is an `:ADObject` plus its own label, keyed by objectGUID within the
platform. Rights are stored where the directory defines them:

  (principal)-[:HAS_AD_RIGHT {rights}]->(object)
  (principal)-[:HAS_INHERITABLE_AD_RIGHT {rights, applies_to, one_level}]->(container)

An inheritable right reaches what the container CONTAINS, of class `applies_to`,
down to the first object whose `acl_protected` is true.
"""

from typing import Any, Dict, Iterable, List

LABELS = {
    "domain": "ADDomain:Scope:CloudAccount",
    "ou": "ADOrganizationalUnit:Scope",
    "container": "ADContainer:Scope",
    "builtin": "ADContainer:Scope",
    "gpo": "ADGroupPolicy",
    "external": "ADExternalPrincipal",
    "service_account": "ADServiceAccount:Identity",
    "computer": "ADComputer:Identity",
    "group": "ADGroup",
    "user": "ADUser:Identity",
    "certificate_template": "ADCertificateTemplate",
    "certificate_authority": "ADCertificateAuthority",
    "certificate_store": "ADCertificateStore",
}
RELATIONS = (
    "CONTAINS", "MEMBER_OF", "HAS_AD_RIGHT", "HAS_INHERITABLE_AD_RIGHT", "APPLIES_POLICY_TO", "TRUSTS",
    "ALLOWED_TO_DELEGATE", "ALLOWED_TO_ACT", "CAN_READ_PASSWORD", "HAS_SID_HISTORY",
    "PUBLISHED_BY",
)
# Properties that tell two relationships between the same objects apart.
KEYS = {"HAS_INHERITABLE_AD_RIGHT": ("applies_to", "one_level")}
CHUNK = 2000

# A SID may be known to several domains. Builtin and well-known SIDs mean something
# else in each domain; others prefer the domain that owns the account.
RESOLVE = """CALL (row) {{
    MATCH (c:ADObject {{sid: row.{end}}})
    WHERE c.source_platform_id = $platform OR (row.{end} STARTS WITH 'S-1-5-21-' AND NOT c:ADExternalPrincipal)
    RETURN c AS {var} ORDER BY c:ADExternalPrincipal, c.source_platform_id <> $platform LIMIT 1
}}"""
EXACT = "MATCH ({var}:ADObject {{object_id: row.{end}, source_platform_id: $platform}})"


def chunks(rows: List[Any], size: int = CHUNK) -> Iterable[List[Any]]:
    for at in range(0, len(rows), size):
        yield rows[at:at + size]


class Graph:
    def __init__(self, conn, platform, domain: str, scan: str):
        self.conn, self.scan, self.platform = conn, scan, platform.id
        self.source = {
            "source_platform_id": platform.id, "source_platform_name": platform.display_name,
            "source_platform_type": platform.platform_type, "source_tenant_id": domain, "scan_marker": scan,
        }

    def _params(self, rows=None):
        return {"rows": rows, "platform": self.platform, "scan": self.scan, "source": self.source}

    def nodes(self, kind: str, rows: List[Dict[str, Any]]) -> None:
        for part in chunks(rows):
            self.conn.execute_query(f"""
                UNWIND $rows AS row
                MERGE (n:ADObject {{object_id: row.object_id, source_platform_id: $platform}})
                ON CREATE SET n.created_at = datetime()
                SET n += row, n += $source, n:{LABELS[kind]}, n.updated_at = datetime(), n.last_seen_at = datetime()
            """, self._params(part))

    def external(self, names: Dict[str, str]) -> int:
        """Principals that are referred to but belong to a domain we have not read."""
        created = 0
        for part in chunks([{"sid": sid, "name": name} for sid, name in names.items()]):
            created += self.conn.execute_query(f"""
                UNWIND $rows AS row
                OPTIONAL {RESOLVE.format(end="sid", var="known")}
                WITH row, known WHERE known IS NULL OR known.object_id = row.sid
                MERGE (n:ADObject {{object_id: row.sid, source_platform_id: $platform}})
                ON CREATE SET n.created_at = datetime()
                SET n += $source, n:ADExternalPrincipal, n.sid = row.sid, n.object_type = 'external',
                    n.name = row.name, n.display_name = row.name, n.updated_at = datetime(), n.last_seen_at = datetime()
                RETURN count(n) AS count
            """, self._params(part))[0]["count"]
        return created

    def edges(self, relation: str, rows: List[Dict[str, Any]], from_sid: bool = False, to_sid: bool = False) -> int:
        """Rows are {start, end, props}; an end is an objectGUID or a SID."""
        if relation not in RELATIONS:
            raise ValueError(relation)
        start = (RESOLVE if from_sid else EXACT).format(end="start", var="a")
        end = (RESOLVE if to_sid else EXACT).format(end="end", var="b")
        key = ", ".join(f"{k}: row.props.{k}" for k in KEYS.get(relation, ()))
        written = 0
        for part in chunks(rows):
            written += self.conn.execute_query(f"""
                UNWIND $rows AS row
                {end}
                {start}
                MERGE (a)-[r:{relation} {{source_platform_id: $platform{', ' + key if key else ''}}}]->(b)
                SET r += row.props, r.scan_marker = $scan, r.last_seen_at = datetime()
                RETURN count(r) AS count
            """, self._params(part))[0]["count"]
        return written

    def sweep(self, dropped: Iterable[str] = ()) -> Dict[str, int]:
        """Delete what this scan did not see. Call only after everything was read."""
        stale = "MATCH (n:ADObject {source_platform_id: $platform}) WHERE n.scan_marker <> $scan "
        params = self._params()
        counts = {}
        with self.conn.get_session() as session:
            def batched(match, var, write, size=1000):
                return session.run(
                    f"{match} CALL {{ WITH {var} {write} }} IN TRANSACTIONS OF {size} ROWS", params
                ).consume().counters

            batched(stale + "MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WITH DISTINCT f", "f", "DETACH DELETE f")
            batched(stale + "MATCH (n)-[r]-()", "r", "DELETE r", 10_000)
            counts["objects"] = batched(stale, "n", "DETACH DELETE n").nodes_deleted
            counts["relationships"] = batched(
                f"MATCH (n:ADObject {{source_platform_id: $platform}})-[r:{'|'.join(RELATIONS)}]-() "
                "WHERE r.source_platform_id = $platform AND r.scan_marker <> $scan WITH DISTINCT r",
                "r", "DELETE r", 10_000).relationships_deleted
            if dropped:
                params["dropped"] = {key: None for key in dropped}
                batched("MATCH (n:ADObject {source_platform_id: $platform})", "n", "SET n += $dropped", 10_000)
        return counts

    def domain(self) -> Dict[str, Any]:
        rows = self.conn.execute_query(
            "MATCH (d:ADDomain {source_platform_id: $platform}) RETURN d.sid AS sid, d.extra_keys AS extra_keys LIMIT 1",
            self._params())
        return rows[0] if rows else {}
