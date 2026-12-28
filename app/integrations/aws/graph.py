"""Neo4j writes for AWS.

Every object is an `:AWSObject` plus its own label, keyed by ARN within the platform.
A principal or key that is only mentioned gets a node labelled `AWSExternalPrincipal`;
reading its account later turns that same node into the real one, so accounts can be read
in any order. Objects without an ARN of their own hang off their owner's: `<owner>#<name>`.
"""

import threading
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Dict, Iterable, List, Optional

from .resources import TYPES
from .services.iam import Batch

LABELS = {
    "organization": "AWSOrganization:Scope",
    "ou": "AWSOrganizationalUnit:Scope",
    "account": "AWSAccount:Scope:CloudAccount",
    "user": "AWSIAMUser:Identity",
    "role": "AWSIAMRole:Identity",
    "group": "AWSIAMGroup",
    "policy": "AWSPolicy",
    "aws_policy": "AWSPolicy",
    "access_key": "AWSAccessKey:Credential",
    "identity_provider": "AWSIdentityProvider",
    **{key: f"AWSResource:{t.label}" for key, t in TYPES.items()},
}
RELATIONS = {
    "CONTAINS", "MEMBER_OF", "HAS_CREDENTIAL", "HAS_POLICY", "HAS_PERMISSIONS_BOUNDARY", "TRUSTS_PRINCIPAL",
    "ALLOWS_PRINCIPAL", *(r for t in TYPES.values() for r in t.relations),
}
# Facts about objects another dataset owns: they never create a node.
FACTS = {"user_facts", "account_facts"}
# Reached through their owner, not directly from the account.
OWNED = {"access_key"}
CHUNK = 1000


def object_id(platform: int, arn: str) -> str:
    return sha256(f"{platform}:{arn}".encode()).hexdigest()[:32]


def stored(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value


def chunks(rows: List[Any], size: int = CHUNK) -> Iterable[List[Any]]:
    for at in range(0, len(rows), size):
        yield rows[at:at + size]


def describe_principal(arn: str) -> Dict[str, Any]:
    """What can be told about a principal from its name alone."""
    parts = arn.split(":", 5)
    if arn == "*":
        return {"principal_kind": "anyone", "name": "Anyone"}
    if len(parts) < 6:
        kind = "service" if arn.endswith((".amazonaws.com", ".amazonaws.com.cn", ".amazon.com", ".aws.internal")) else (
            "deleted" if arn.startswith(("AIDA", "AROA")) else "web identity")
        return {"principal_kind": kind, "name": arn}
    service, account, rest = parts[2], parts[4], parts[5]
    if rest == "root":
        return {"principal_kind": "account", "name": f"Account {account}", "external_account_id": account}
    kind = {"role": "role", "user": "user", "assumed-role": "role session", "saml-provider": "identity provider",
            "oidc-provider": "identity provider"}.get(rest.split("/", 1)[0], service)
    return {"principal_kind": kind, "name": rest.split("/", 1)[-1], "external_account_id": account}


class Graph:
    """Writes of one scan. One at a time: accounts share policies and principals, and
    parallel writers would spend their time on each other's locks."""

    def __init__(self, conn, platform, scan: str):
        self.conn, self.platform, self.scan = conn, platform.id, scan
        self.source = {
            "source_platform_id": platform.id, "source_platform_name": platform.display_name,
            "source_platform_type": "aws",
        }
        self._lock = threading.Lock()
        self._shared = set()

    def _run(self, query: str, **params) -> List[Dict[str, Any]]:
        with self._lock:
            return self.conn.execute_query(
                query, {"platform": self.platform, "scan": self.scan, "source": self.source, **params})

    def write(self, batch: Batch, unit: str, account_id: Optional[str], region: Optional[str] = None) -> None:
        for kind, rows in batch.nodes.items():
            if kind in FACTS:
                self._facts(rows)
            else:
                self._nodes(kind, rows, unit, account_id, region)
        for relation, rows in batch.edges.items():
            self._edges(relation, rows, unit)

    def _nodes(self, kind, rows, unit, account_id, region) -> None:
        shared = kind == "aws_policy"
        if shared:  # the same in every account: once per scan is enough
            rows = [r for r in rows if (r["arn"], r.get("version")) not in self._shared]
            self._shared.update((r["arn"], r.get("version")) for r in rows)
        place = {"unit": "shared", "account_id": None} if shared else {"unit": unit, "account_id": account_id}
        contained = account_id and not shared and kind not in OWNED and kind != "account"
        for part in chunks(rows):
            self._run(f"""
                UNWIND $rows AS row
                MERGE (n:AWSObject {{source_platform_id: $platform, arn: row.arn}})
                ON CREATE SET n.created_in_unhiro = datetime()
                REMOVE n:AWSExternalPrincipal
                SET n += row, n += $source, n += $place, n:{LABELS[kind]}, n.scan = $scan, n.principal_kind = null,
                    n.external_account_id = null, n.last_seen_at = datetime()
                {'''WITH n, row WHERE NOT row.arn CONTAINS '#'
                MATCH (a:AWSAccount {source_platform_id: $platform, account_id: $place.account_id})
                MERGE (a)-[:CONTAINS]->(n)''' if contained else ''}
            """, rows=[{**{k: stored(v) for k, v in row.items()}, "object_id": object_id(self.platform, row["arn"]),
                        "object_type": "policy" if shared else kind} for row in part],
                place={**place, "region": region})

    def _facts(self, rows) -> None:
        for part in chunks(rows):
            self._run("""UNWIND $rows AS row
                MATCH (n:AWSObject {source_platform_id: $platform, arn: row.arn}) SET n += row""",
                      rows=[{k: stored(v) for k, v in row.items()} for row in part])

    def _edges(self, relation, rows, unit) -> None:
        if relation not in RELATIONS:
            raise ValueError(relation)
        ends = sorted({row["end"] for row in rows})
        for part in chunks(ends):
            self._run("""
                UNWIND $rows AS row
                MERGE (b:AWSObject {source_platform_id: $platform, arn: row.arn})
                ON CREATE SET b:AWSExternalPrincipal, b += row, b += $source, b.unit = 'mentioned'
            """, rows=[{"arn": arn, "object_id": object_id(self.platform, arn), "object_type": "external",
                        **(about := describe_principal(arn)), "display_name": about["name"]} for arn in part])
        for part in chunks(rows):
            self._run(f"""
                UNWIND $rows AS row
                MATCH (a:AWSObject {{source_platform_id: $platform, arn: row.start}})
                MATCH (b:AWSObject {{source_platform_id: $platform, arn: row.end}})
                MERGE (a)-[r:{relation}]->(b)
                SET r = row.props, r.source_platform_id = $platform, r.unit = $unit, r.scan = $scan
            """, rows=part, unit=unit)

    def sweep(self, unit: str, account_id: Optional[str], region: Optional[str] = None) -> int:
        """Delete what a completely read unit no longer contains."""
        place = """MATCH (n:AWSObject {source_platform_id: $platform, unit: $unit})
            WHERE coalesce(n.account_id, '') = $account AND coalesce(n.region, '') = $region """
        if account_id:  # by index, not by reading the unit of every account
            place = """MATCH (n:AWSObject {source_platform_id: $platform, account_id: $account, unit: $unit})
            WHERE coalesce(n.region, '') = $region """
        params = {"unit": unit, "account": account_id or "", "region": region or ""}
        self._run(place + "AND n.scan = $scan MATCH (n)-[r]->() WHERE r.unit = $unit AND r.scan <> $scan DELETE r", **params)
        removed = self._run(place + """AND n.scan <> $scan
            OPTIONAL MATCH (n)-[:HAS_FINDING]->(f:RiskFinding)
            WITH n, collect(f) AS findings FOREACH (f IN findings | DETACH DELETE f)
            DETACH DELETE n RETURN count(*) AS count""", **params)
        return removed[0]["count"]

    def finish(self, present: Iterable[str], known: bool) -> Dict[str, int]:
        """After every account. `known`: the list of accounts was complete."""
        left = self._run("""MATCH (a:AWSAccount {source_platform_id: $platform})
            SET a.present = a.account_id IN $present WITH a WHERE NOT a.present RETURN count(a) AS count
        """, present=list(present))[0]["count"] if known else 0
        orphans = self._run("""MATCH (n:AWSObject {source_platform_id: $platform})
            WHERE n.unit IN ['mentioned', 'shared'] AND NOT (n)<-[:HAS_POLICY|HAS_PERMISSIONS_BOUNDARY]-()
            AND (n.unit = 'shared' OR NOT (n)--()) DETACH DELETE n RETURN count(*) AS count""")[0]["count"]
        return {"accounts no longer present": left, "unused references removed": orphans}

    def accounts(self, rows: List[Dict[str, Any]]) -> None:
        batch = Batch()
        for row in rows:
            batch.nodes.setdefault("account", []).append({**row, "display_name": row["name"]})
        for part in batch.nodes.get("account", ()):
            self._nodes("account", [part], "account", part["account_id"], None)
