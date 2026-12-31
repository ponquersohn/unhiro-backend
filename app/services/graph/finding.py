"""Small, evidence-specific paths for a selected risk finding."""

import json

from fastapi import HTTPException

from app.integrations.entraid.services.entity_details import locate, project
from app.services.graph.elements import Elements, edge, node


def finding_graph(neo, kind, id, finding_id, platform_id=None):
    entity, choices = locate(neo, kind, id, platform_id)
    if not entity:
        raise HTTPException(409, detail={"message": "Select a platform first", "choices": choices})
    eid = entity["element_id"]
    rows = neo.execute_query(
        """MATCH (n)-[:HAS_FINDING]->(f:RiskFinding)
        WHERE elementId(n)=$eid AND f.id=$finding_id
        RETURN f.rule_name AS rule_name, f.evidence AS evidence""",
        {"eid": eid, "finding_id": finding_id},
    )
    if not rows:
        raise HTTPException(404, "Finding is no longer attached to this object")
    try:
        evidence = json.loads(rows[0]["evidence"] or "{}")
    except (TypeError, ValueError):
        evidence = {}
    if not isinstance(evidence, dict):
        evidence = {}

    rule = rows[0]["rule_name"] or ""
    out = Elements()
    out.add_node(node({"labels": entity["labels"], "properties": entity["properties"], "element_id": eid}))

    def add(rows):
        for row in rows:
            out.add_node(node(row["start"]))
            out.add_node(node(row["target"]))
            out.add_edge(edge(row["source"], row["destination"], row["relation"], row["properties"]))

    def path_rows(query, params):
        return neo.execute_query(
            query + f""" UNWIND relationships(path) AS r
            RETURN DISTINCT {project('startNode(r)')} AS start, {project('endNode(r)')} AS target,
                   elementId(startNode(r)) AS source, elementId(endNode(r)) AS destination,
                   type(r) AS relation, properties(r) AS properties LIMIT 80""",
            {"eid": eid, **params},
        )

    # Azure findings record the exact resource and assignment. Match that
    # assignment first instead of searching every possible path in the tenant.
    resources = evidence.get("resources") if isinstance(evidence.get("resources"), list) else []
    for resource in resources[:12]:
        if not isinstance(resource, dict) or not resource.get("assignment") or not resource.get("arm_id"):
            continue
        params = {"assignment": resource["assignment"], "arm": resource["arm_id"]}
        if resource.get("role") == "Legacy access policy":
            add(path_rows(
                """MATCH (policy:AzureAccessPolicy {arm_id:$assignment})
                MATCH path=(target:AzureKeyVault {arm_id:$arm})-[:HAS_ACCESS_POLICY]->(policy)
                  -[:GRANTS_TO]->(holder)<-[:MEMBER_OF*0..3]-(n)
                WHERE elementId(n)=$eid AND target.source_platform_id=policy.source_platform_id""",
                params,
            ))
        else:
            add(path_rows(
                """MATCH (assignment:AzureRoleAssignment {arm_id:$assignment})
                MATCH path=(n)-[:MEMBER_OF*0..3]->(holder)-[:HAS_AZURE_ASSIGNMENT]->(assignment)
                  -[:AT_SCOPE]->(scope)-[:CONTAINS*0..6]->(target:AzureObject {arm_id:$arm})
                WHERE elementId(n)=$eid AND target.source_platform_id=assignment.source_platform_id""",
                params,
            ))

    if kind == "azure_devops":
        for record in (evidence.get("supporting_records") or [evidence])[:12]:
            if not isinstance(record, dict) or not record.get("connection_id"):
                continue
            add(path_rows(
                """MATCH path=(n)-[:ADO_AUTHORIZED]->(c:ADOConnection {uid:$connection})
                   -[g:ADO_AZURE_ACCESS]->(a:AzureObject {uid:$target})
                   WHERE elementId(n)=$eid AND g.capability=$capability""",
                {"connection": record["connection_id"], "target": record.get("target"),
                 "capability": record.get("capability")},
            ))
            add(path_rows(
                """MATCH path=(n)-[:ADO_AUTHORIZED]->(c:ADOConnection {uid:$connection})
                   -[:ADO_RUNS_AS]->(sp) WHERE elementId(n)=$eid""",
                {"connection": record["connection_id"]},
            ))

    direct_rules = {
        "user_guest_owns_app": ("OWNED_BY", "other:Persona AND other.kind='workload'"),
        "group_owns_app": ("OWNED_BY", "other:Persona AND other.kind='workload'"),
        "group_security_with_guest_members": ("MEMBER_OF", "other:EntraIDUser AND other.user_type='Guest'"),
        "user_guest_in_security_group": ("MEMBER_OF", "other:EntraIDGroup AND other.security_enabled=true AND other.display_name IN $names"),
        "app_multiple_active_secrets": ("HAS_CREDENTIAL", "other:EntraIDClientSecret AND (other.expires_at IS NULL OR other.expires_at > datetime())"),
        "app_cert_and_secret_both_active": ("HAS_CREDENTIAL", "(other:EntraIDClientSecret OR other:EntraIDCertificate) AND (other.expires_at IS NULL OR other.expires_at > datetime())"),
    }
    if rule in direct_rules:
        relation, predicate = direct_rules[rule]
        add(neo.execute_query(
            f"""MATCH (n)-[r:`{relation}`]-(other) WHERE elementId(n)=$eid AND {predicate}
            RETURN {project('n')} AS start, {project('other')} AS target,
                   elementId(startNode(r)) AS source, elementId(endNode(r)) AS destination,
                   type(r) AS relation, properties(r) AS properties LIMIT 50""",
            {"eid": eid, "names": evidence.get("security_groups") or []},
        ))
    # Give the focused canvas a stable left-to-right path from the entity.
    adjacent = {key: set() for key in out.nodes}
    for item in out.edges.values():
        source, target = item["data"]["source"], item["data"]["target"]
        adjacent[source].add(target)
        adjacent[target].add(source)
    queue = [eid]
    distance = {eid: 0}
    for current in queue:
        for other in sorted(adjacent[current]):
            if other not in distance:
                distance[other] = distance[current] + 1
                out.nodes[other]["data"]["anchor"] = current
                queue.append(other)
    for key, item in out.nodes.items():
        item["data"]["col"] = distance.get(key, 0)
    return out.result(has_path=bool(out.edges), truncated=len(out.edges) >= 80)
