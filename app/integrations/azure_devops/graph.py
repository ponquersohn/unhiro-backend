"""Atomic publication and repeatable cross-platform resolution."""

from collections import defaultdict
from uuid import NAMESPACE_URL, uuid5

from .collector import LABELS

NATIVE = {
    "CONTAINS": "CONTAINS",
    "ADO_MEMBER_OF": "MEMBER_OF",
    "ADO_POLICY": "HAS_POLICY",
    "ADO_BUILDS": "TARGETS",
    "ADO_QUEUED_ON": "RUNS_AS",
    "ADO_AUTHORIZED": "AUTHORIZED_BY",
}
LINKS = {
    "ADO_ACCOUNT": "HAS_ACCOUNT",
    "ADO_RUNS_AS": "RUNS_AS",
}


def publish(neo, platform, cfg, snapshots, organization_id=None):
    """Replace only authoritative sets. Retain missing objects as stale on incomplete reads."""
    neo.execute_write(
        "CREATE CONSTRAINT ado_uid IF NOT EXISTS FOR (n:ADOObject) REQUIRE n.uid IS UNIQUE"
    )
    with neo.get_session() as session:
        session.execute_write(_publish, platform, cfg, snapshots, organization_id)


def _publish(tx, p, cfg, snapshots, organization_id):
    def run(query, **params):
        tx.run(query, p=p, **params).consume()

    if not snapshots:
        raise ValueError("Refusing to replace inventory without a project snapshot")
    org = f"ado:{p}"
    if organization_id:
        previous = tx.run(
            "MATCH (o:ADOOrganization {uid:$org}) RETURN o.native_id AS id", org=org
        ).single()
        if previous and previous["id"] and previous["id"] != organization_id:
            raise ValueError("Organization ID changed. Create a new platform.")
    run(
        """MERGE (o:ADOObject:ADOOrganization:Scope:CloudAccount {uid:$org})
           SET o.native_id=coalesce($oid,o.native_id),o.source_platform_id=$p,o.display_name=$name,o.object_type='organization',
               o.linked_platform_id=$linked,o.tenant_id=$tenant,o.coverage='Complete',o.collected_at=datetime()""",
        org=org,
        oid=organization_id,
        name=cfg["organization"],
        linked=cfg["linked_platform_id"],
        tenant=cfg["tenant_id"],
    )
    projects = []
    for snap in snapshots:
        pid = next(
            n["native_id"] for n in snap.nodes.values() if n["object_type"] == "project"
        )
        projects.append(pid)

        def uid(key, pid=pid):
            return str(uuid5(NAMESPACE_URL, f"{org}/{pid}/{key}"))

        run(
            """MATCH (n:ADOObject {source_platform_id:$p,project_id:$pid})
               SET n.coverage='Stale'""",
            pid=pid,
        )
        # Save last observed evidence from incomplete sets outside the active
        # relationship types. It must not grant reach or match current rules.
        incomplete = set(snap.warnings)
        retain = []
        if incomplete & {"directory", "group", "identity", "memberships"}:
            retain.append("ADO_MEMBER_OF")
        if incomplete & {"repository", "policy"}:
            retain.append("ADO_POLICY")
        if incomplete & {
            "pipeline",
            "authorizations",
            "connection",
            "pool",
            "environment",
            "variables",
        }:
            retain.append("ADO_AUTHORIZED")
        run(
            """MATCH (a:ADOObject {source_platform_id:$p,project_id:$pid})-[r:ADO_PREVIOUS]->()
               WHERE NOT r.relation IN $retain DELETE r""",
            pid=pid,
            retain=retain,
        )
        if retain:
            run(
                """MATCH (a:ADOObject {source_platform_id:$p,project_id:$pid})-[r]->(b)
                   WHERE type(r) IN $retain
                   MERGE (a)-[history:ADO_PREVIOUS {relation:type(r)}]->(b)
                   SET history.coverage='Stale',history.collected_at=a.collected_at""",
                pid=pid,
                retain=retain,
            )
        run(
            """MATCH (n:ADOObject {source_platform_id:$p,project_id:$pid})-[r]->()
               WHERE type(r) IN $replace DELETE r""",
            pid=pid,
            replace=[*NATIVE, *LINKS, "ADO_AZURE_ACCESS"],
        )
        run(
            """MATCH (:Persona)-[r:HAS_IDENTITY {matched_by:'ado_origin_id'}]->(:ADOIdentity {source_platform_id:$p,project_id:$pid})
               DELETE r""",
            pid=pid,
        )
        grouped = defaultdict(list)
        for key, node in snap.nodes.items():
            kind = node["object_type"]
            props = dict(
                {
                    "partial": None,
                    "protected": None,
                    "checks": None,
                    "open_access": None,
                    "authorized_count": None,
                    "access_partial": None,
                }
                | node,
                uid=uid(key),
                project_id=pid,
                project=snap.project,
                source_platform_id=p,
                linked_platform_id=cfg["linked_platform_id"],
                linked_tenant=cfg["tenant_id"],
                coverage="Partial"
                if kind in snap.warnings or node.get("partial")
                else "Complete",
            )
            if kind == "identity":
                props["object_id"] = props["uid"]
            if kind == "project":
                props.update(
                    coverage="Partial" if snap.warnings else "Complete",
                    warnings=[f"{k} · {v}" for k, v in sorted(snap.warnings.items())],
                )
            grouped[kind].append(props)
        for kind, rows in grouped.items():
            mixin = {"identity": ":Identity", "project": ":Scope"}.get(kind, "")
            run(
                f"""UNWIND $rows AS row MERGE (n:ADOObject {{uid:row.uid}})
                SET n:{LABELS[kind]}{mixin},n += row,n.collected_at=datetime()
                """,
                rows=rows,
            )
        run(
            """MATCH (o:ADOOrganization {uid:$org}), (n:ADOProject {uid:$uid})
               MERGE (o)-[:CONTAINS]->(n)""",
            org=org,
            uid=uid("project:" + pid),
        )
        edges = defaultdict(list)
        for a, relation, b, props in snap.edges:
            if a in snap.nodes and b in snap.nodes:
                edges[relation].append({"a": uid(a), "b": uid(b), "props": props})
        for relation, rows in edges.items():
            if relation not in NATIVE:
                raise ValueError("Invalid relation")
            run(
                f"""UNWIND $rows AS row MATCH (a:ADOObject {{uid:row.a}}),(b:ADOObject {{uid:row.b}})
                    MERGE (a)-[r:{relation}]->(b) SET r=row.props""",
                rows=rows,
            )
        if retain:
            run(
                """MATCH (a:ADOObject {source_platform_id:$p,project_id:$pid})-[r:ADO_PREVIOUS]->(b)
                   WHERE EXISTS { MATCH (a)-[current]->(b) WHERE type(current)=r.relation }
                     OR (r.relation='ADO_AUTHORIZED' AND b.coverage <> 'Stale' AND b.open_access IS NOT NULL
                         AND NOT $missing_pipelines)
                   DELETE r""",
                pid=pid,
                missing_pipelines="pipeline" in incomplete,
            )
        keep = list(snap.warnings)
        if set(keep) & {"directory", "group", "identity", "memberships"}:
            keep.extend(["identity", "group"])
        run(
            """MATCH (n:ADOObject {source_platform_id:$p,project_id:$pid})
               WHERE n.coverage='Stale' AND NOT n.object_type IN $keep
               OPTIONAL MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) DETACH DELETE n,f""",
            pid=pid,
            keep=keep,
        )
    run(
        """MATCH (n:ADOObject {source_platform_id:$p})
           WHERE n.project_id IS NOT NULL AND NOT n.project_id IN $ids
           OPTIONAL MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) DETACH DELETE n,f""",
        ids=projects,
    )


def link(neo):
    with neo.get_session() as session:
        return session.execute_write(_link)


class TransactionReader:
    def __init__(self, tx):
        self.tx = tx

    def execute_query(self, query, parameters):
        return self.tx.run(query, parameters).data()


def _link(tx):
    from app.integrations.entraid.services.entity_details import project
    from app.services.graph.reach import evaluate

    tx.run(
        """MATCH (:ADOObject)-[r:ADO_ACCOUNT|ADO_RUNS_AS|ADO_AZURE_ACCESS]->() DELETE r"""
    ).consume()
    tx.run("""MATCH (:Persona)-[r:HAS_IDENTITY {matched_by:'ado_origin_id'}]->(:ADOIdentity)
              DELETE r""").consume()
    counts = {}
    for label, kind in [
        ("EntraIDUser", "user"),
        ("EntraIDGroup", "group"),
        ("EntraIDServicePrincipal", "servicePrincipal"),
    ]:
        counts[kind] = tx.run(
            f"""
            MATCH (n:ADOObject {{subject_kind:$kind,origin:'aad'}})
            WHERE n.coverage <> 'Stale' AND n.domain=n.linked_tenant AND n.origin_id IS NOT NULL
            MATCH (a:{label} {{source_platform_id:n.linked_platform_id,object_id:n.origin_id}})
            WITH n,collect(a) AS matches WHERE size(matches)=1
            WITH n,head(matches) AS a MERGE (n)-[:ADO_ACCOUNT]->(a)
            RETURN count(*) AS total""",
            kind=kind,
        ).single()["total"]
    tx.run("""MATCH (n:ADOIdentity)-[:ADO_ACCOUNT]->(a)<-[:HAS_IDENTITY]-(person:Persona)
              WHERE NOT (:Persona)-[:HAS_IDENTITY]->(n)
              WITH n,collect(DISTINCT person) AS people WHERE size(people)=1
              WITH n,head(people) AS person
              MERGE (person)-[:HAS_IDENTITY {matched_by:'ado_origin_id'}]->(n)""").consume()
    rows = tx.run(f"""
        MATCH (c:ADOConnection) WHERE c.coverage <> 'Stale' AND toLower(c.type)='azurerm'
          AND c.tenant_id=c.linked_tenant AND c.client_id IS NOT NULL
        MATCH (sp:EntraIDServicePrincipal {{source_platform_id:c.linked_platform_id, app_id:c.client_id}})
        WITH c,collect(sp) AS matches WHERE size(matches)=1
        WITH c,head(matches) AS sp MERGE (c)-[:ADO_RUNS_AS]->(sp)
        RETURN {project("sp")} AS principal,collect(c.uid) AS connections""").data()
    counts["connections"] = sum(len(row["connections"]) for row in rows)
    counts["partial"] = 0
    for row in rows:
        result = evaluate(
            TransactionReader(tx), row["principal"], True, sources={"azure"}
        )
        counts["partial"] += int(result.truncated)
        grants = []
        for item in result.items.values():
            for proof in item["evidence"]:
                grants.append(
                    {
                        "target": item["entity"]["element_id"],
                        "props": {
                            "capability": proof["native_kind"],
                            "kind": item["relationship_kind"],
                            "confidence": proof["certainty"],
                            "grant": proof.get("grant"),
                            "scope": proof["scope"],
                            "role": proof.get("role"),
                            "via": proof.get("via"),
                            "detail": proof["detail"],
                        },
                    }
                )
        tx.run(
            """UNWIND $connections AS uid MATCH (c:ADOObject {uid:uid})
            SET c.access_partial=$partial
            WITH c UNWIND $grants AS g MATCH (target:AzureObject) WHERE elementId(target)=g.target
            CREATE (c)-[r:ADO_AZURE_ACCESS]->(target) SET r=g.props""",
            connections=row["connections"],
            grants=grants,
            partial=result.truncated,
        ).consume()
    return counts
