"""Use the same materialized proofs in risk Cypher and interactive reach."""

from app.integrations.entraid.services.entity_details import project
from app.services.graph.catalog import ACCESS_LABELS
from app.services.graph.reach import MAX_GRANTS

CAPABILITIES = {
    "pipeline_authorization": "CAN_USE",
    "connection_identity": "CAN_ACT_AS",
    **{"azure_" + kind.lower(): kind for kind in ACCESS_LABELS},
}


def supports(anchor, outgoing):
    labels = set(anchor["labels"])
    return bool(
        labels
        & (
            {"ADOPipeline", "ADOConnection"}
            if outgoing
            else {"ADOObject", "EntraIDServicePrincipal", "AzureObject"}
        )
    )


def evaluate(neo, anchor, outgoing, result):
    binding = "src" if outgoing else "dst"
    rows = neo.execute_query(
        f"""
        MATCH ({binding}) WHERE elementId({binding})=$eid
        CALL {{
            WITH {binding}
            MATCH (src:ADOPipeline)-[:ADO_AUTHORIZED]->(dst)
            RETURN src AS a,dst AS b,dst AS resource,null AS grant,'pipeline_authorization' AS cap
            UNION ALL
            WITH {binding}
            MATCH (src:ADOConnection)-[:ADO_RUNS_AS]->(dst)
            RETURN src AS a,dst AS b,src AS resource,null AS grant,'connection_identity' AS cap
            UNION ALL
            WITH {binding}
            MATCH (src)-[:ADO_AUTHORIZED*0..1]->(c:ADOConnection)-[g:ADO_AZURE_ACCESS]->(dst)
            RETURN src AS a,dst AS b,c AS resource,g AS grant,'azure_'+toLower(g.kind) AS cap
        }}
        RETURN {project("a")} AS principal,{project("b")} AS target,cap,properties(grant) AS proof,
            resource.uid AS resource,resource.display_name AS name,resource.gate AS gate,
            resource.ready AS ready,resource.access_partial AS partial LIMIT $limit""",
        {"eid": anchor["element_id"], "limit": MAX_GRANTS + 1},
    )
    if len(rows) > MAX_GRANTS:
        result.limit()
    for row in rows[:MAX_GRANTS]:
        if row["partial"]:
            result.limit()
        proof = row["proof"] or {}
        gate = row["gate"] or "Unknown"
        certainty = proof.get("confidence", "Confirmed")
        src = row["principal"]
        if gate == "Unknown" or row["ready"] is False:
            certainty = "Unknown"
        elif certainty == "Confirmed" and (
            gate != "None" or "ADOPipeline" in src["labels"] and proof
        ):
            certainty = "Potential"
        result.add(
            "azure_devops",
            row["cap"],
            row["target"] if outgoing else src,
            certainty,
            f"{row['name']} · {proof.get('detail', 'Authorization')} · Gate {gate}",
            proof.get("scope") or row["resource"],
            grant=proof.get("grant"),
            gate=gate,
            via=[row["resource"], *(proof.get("via") or [])],
            role=proof.get("role"),
            principal=src["properties"]["uid"],
            principal_platform_id=src["properties"]["source_platform_id"],
            target_platform_id=row["target"]["properties"]["source_platform_id"],
            target_scope=row["target"]["element_id"],
        )
