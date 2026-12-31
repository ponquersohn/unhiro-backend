"""Findings distinguish authorization from execution and missing checks from no checks."""

RULES = []


def rule(name, title, level, description, fix, match, evidence, privilege=False):
    RULES.append(
        {
            "name": "ado_" + name,
            "display_name": title,
            "description": description,
            "remediation": fix,
            "platform_type": "azure_devops",
            "entity_type": "object",
            "condition_query": match
            + "\nRETURN n.uid AS entity_id, n.source_platform_id AS source_platform_id, "
            + evidence
            + " AS evidence",
            "condition_params": {},
            "risk_level": level,
            "score": {"critical": 95, "high": 75, "medium": 50, "low": 20}[level],
            "tags_applied": ["ci_cd"] + (["privilege"] if privilege else []),
            "requires_rule_ids": [],
            "enabled": True,
        }
    )


rule(
    "unprotected_branch",
    "Default branch without a blocking policy",
    "medium",
    "No enabled blocking policy in the collected scope covers the default branch.",
    "Require reviews and validation on the default branch.",
    "MATCH (n:ADORepository) WHERE n.coverage='Complete' AND n.protected=false AND NOT n.disabled",
    "{branch:n.default_branch, project:n.project, confidence:'Confirmed'}",
)
rule(
    "collection_scope",
    "Pipeline with collection-wide job scope",
    "medium",
    "The job token scope extends beyond its project. Organization settings can further restrict it.",
    "Limit job authorization to the current project.",
    "MATCH (n:ADOPipeline) WHERE n.coverage <> 'Stale' AND n.job_scope='projectCollection'",
    "{scope:n.job_scope, project:n.project, confidence:'Potential'}",
)
rule(
    "connection_secret",
    "Service connection using a client secret",
    "medium",
    "A reusable credential can outlive the pipeline that needs it.",
    "Use workload identity federation and retire the secret.",
    """MATCH (n:ADOConnection) WHERE n.coverage <> 'Stale' AND toLower(n.type)='azurerm'
        AND toLower(n.scheme)='serviceprincipal' AND n.authentication_type='spnKey'""",
    "{scheme:n.scheme, project:n.project, confidence:'Confirmed'}",
)
for kind, label, title, condition in [
    ("connection", "ADOConnection", "Service connection", "true"),
    ("variables", "ADOVariableGroup", "Secret variable group", "n.secret_count>0"),
    ("pool", "ADOAgentPool", "Self-hosted agent pool", "n.hosted=false"),
    ("environment", "ADOEnvironment", "Deployment environment", "true"),
]:
    rule(
        "open_" + kind,
        title + " open to all pipelines",
        "high" if kind != "pool" else "medium",
        "Any project pipeline is authorized. Checks may still restrict actual use.",
        "Authorize only reviewed pipelines and require independent approvals.",
        f"MATCH (n:{label}) WHERE n.coverage <> 'Stale' AND n.open_access AND {condition}",
        """{project:n.project, gate:n.gate, all_pipelines:true, confidence:CASE n.gate
          WHEN 'None' THEN 'Confirmed' WHEN 'Unknown' THEN 'Unknown' ELSE 'Potential' END}""",
        True,
    )

for direct in (True, False):
    predicate = "c.gate='None' AND g.confidence='Confirmed' AND c.ready=true AND n.queue_status='enabled'"
    rule(
        "azure_privilege" if direct else "azure_review",
        "Pipeline authorized for privileged Azure access without connection checks"
        if direct
        else "Privileged Azure pipeline path with checks or incomplete evidence",
        "critical" if direct else "medium",
        "The connection workload has Azure control permissions. Authorization does not prove a pipeline used them.",
        "Scope the Azure role narrowly, restrict authorized pipelines and review resource checks.",
        """MATCH (n:ADOPipeline)-[:ADO_AUTHORIZED]->(c:ADOConnection)-[g:ADO_AZURE_ACCESS]->(a:AzureObject)
         WHERE g.kind IN ['CAN_MANAGE_ACCESS','CAN_MANAGE_CREDENTIALS','CAN_ADMINISTER','CAN_ACT_AS']
           AND coalesce(c.ready,true) AND coalesce(n.queue_status,'enabled')='enabled'
           AND """
        + (
            "coalesce(" + predicate + ",false)"
            if direct
            else "NOT coalesce(" + predicate + ",false)"
        ),
        """{connection:c.display_name, connection_id:c.uid, target:a.uid, role:g.role, scope:g.scope,
             capability:g.capability, grant:g.grant, gate:c.gate, azure_confidence:g.confidence,
             confidence:CASE WHEN c.gate='Unknown' OR g.confidence='Unknown' OR c.ready IS NULL
             THEN 'Unknown' ELSE 'Potential' END}""",
        True,
    )
