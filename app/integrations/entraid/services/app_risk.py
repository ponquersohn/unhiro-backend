"""Materialize app privilege independently of ownership/credential hygiene.

Privilege = highest per-grant `effective_risk_level` (written by the permission
statement resolver) or privilege-tagged finding; requests alone floor at low.
"""


def rank(expression):
    return (
        f"CASE {expression} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"
    )


def aggregate_app_risk(neo4j, *, azure_only=False):
    target=":AzureRiskTarget" if azure_only else ""
    result = neo4j.execute_query(f"""
    MATCH (a:EntraIDAppRegistration{target})
    CALL {{
        WITH a
        OPTIONAL MATCH (a)-[:REQUESTS_PERMISSION]->(p)
        RETURN collect(DISTINCT p) AS requested
    }}
    CALL {{
        WITH a
        OPTIONAL MATCH (a)<-[:REALIZES]-(:EntraIDServicePrincipal)-[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)
        RETURN collect(DISTINCT {{permission_id:p.permission_id, risk_level:CASE WHEN p IS NULL THEN null ELSE coalesce(grant.effective_risk_level,'unknown') END}}) AS grant_rows
    }}
    WITH a,requested,[row IN grant_rows WHERE row.permission_id IS NOT NULL] AS granted
    UNWIND CASE WHEN size(granted) = 0 THEN [null] ELSE granted END AS p
    WITH a, size(requested) > 0 AS has_requests, collect(DISTINCT p) AS permissions
    UNWIND CASE WHEN size(permissions) = 0 THEN [null] ELSE permissions END AS p
    WITH a, has_requests, max({rank('p.risk_level')}) AS permission_rank,
         count(CASE WHEN p IS NOT NULL AND (p.risk_level IS NULL OR p.risk_level = 'unknown') THEN 1 END) AS unknown_count
    OPTIONAL MATCH (a)-[:HAS_FINDING]->(f:RiskFinding)
    WHERE coalesce(f.evaluation_stage, 'direct') = 'direct' AND coalesce(f.coverage,'') <> 'Stale'
    WITH a, has_requests, permission_rank, unknown_count,
         max(CASE WHEN f.risk_category = 'privilege' THEN {rank('f.risk_level')} ELSE 0 END) AS finding_rank,
         max(CASE WHEN f.risk_category = 'privilege' THEN f.score ELSE 0 END) AS privilege_score,
         count(CASE WHEN f.risk_category = 'privilege' THEN 1 END) AS privilege_count,
         max(CASE WHEN coalesce(f.risk_category, 'hygiene') = 'hygiene' THEN {rank('f.risk_level')} ELSE 0 END) AS hygiene_rank,
         max(CASE WHEN coalesce(f.risk_category, 'hygiene') = 'hygiene' THEN coalesce(f.score,0) ELSE 0 END) AS hygiene_score,
         count(CASE WHEN f IS NOT NULL AND coalesce(f.risk_category, 'hygiene') = 'hygiene' THEN 1 END) AS hygiene_count
    WITH *, CASE WHEN finding_rank > permission_rank THEN finding_rank
                 WHEN permission_rank > 0 THEN permission_rank
                 WHEN has_requests OR unknown_count > 0 THEN 1 ELSE 0 END AS privilege_rank
    WITH *, CASE privilege_rank WHEN 4 THEN 100.0 WHEN 3 THEN 65.0 WHEN 2 THEN 40.0 WHEN 1 THEN 15.0 ELSE 0.0 END AS permission_score
    SET a:RiskObject,
        a.direct_risk_level = CASE
            WHEN privilege_rank = 4 THEN 'critical'
            WHEN privilege_rank = 3 THEN 'high'
            WHEN privilege_rank = 2 THEN 'medium'
            WHEN privilege_rank = 1 THEN 'low'
            ELSE 'none' END,
        a.risk_score = CASE
            WHEN privilege_score > permission_score THEN toFloat(privilege_score)
            ELSE permission_score END,
        a.risk_finding_count = privilege_count,
        a.unclassified_permission_count = unknown_count,
        a.hygiene_risk_level = CASE hygiene_rank WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'none' END,
        a.hygiene_risk_score = toFloat(hygiene_score),
        a.hygiene_finding_count = hygiene_count,
        a.last_risk_evaluated_at = datetime()
    WITH a
    SET a.risk_level=a.direct_risk_level
    RETURN count(a) AS updated
    """)
    return result[0]["updated"] if result else 0
