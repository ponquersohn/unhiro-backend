"""Read native delegated consent and its authorization context for app drawers."""


def app_delegations(neo4j, app_id, platform_id=None):
    rows = neo4j.execute_query(
        """
        MATCH (a:EntraIDAppRegistration {app_id:$app_id})<-[:REALIZES]-(:EntraIDServicePrincipal)
              -[:HAS_DELEGATED_GRANT]->(g:EntraIDDelegatedGrant)-[access:GRANTS_SCOPE]->(p:EntraIDOAuthScope)
        MATCH (snapshot:EntraIDConsentSnapshot {source_platform_id:g.source_platform_id})
        WHERE g.snapshot_id=snapshot.snapshot_id AND ($platform IS NULL OR a.source_platform_id=$platform)
        OPTIONAL MATCH (g)-[:FOR_USER]->(u:EntraIDUser)
        RETURN DISTINCT g.grant_id AS grant_id,g.consent_type AS consent_type,
            g.principal_id AS user_id,u.display_name AS user_display_name,u.user_principal_name AS user_principal_name,
            g.resource_id AS resource_id,p.api_name AS api_name,p.permission_id AS permission_id,
            p.permission_name AS permission_name,p.risk_level AS capability_risk_level,
            coalesce(access.effective_risk_level,'unknown') AS effective_risk_level,
            access.risk_reason AS risk_reason,coalesce(access.role_names,[]) AS role_names,
            toString(g.collected_at) AS collected_at,snapshot.roles_complete AS roles_complete
        ORDER BY consent_type,user_display_name,permission_name
        LIMIT 200
    """,
        {"app_id": app_id,"platform":platform_id},
    )

    count = neo4j.execute_query(
        """
        MATCH (a:EntraIDAppRegistration {app_id:$app_id})<-[:REALIZES]-(:EntraIDServicePrincipal)
              -[:HAS_DELEGATED_GRANT]->(g:EntraIDDelegatedGrant)-[:GRANTS_SCOPE]->(p:EntraIDOAuthScope)
        MATCH (snapshot:EntraIDConsentSnapshot {source_platform_id:g.source_platform_id})
        WHERE g.snapshot_id=snapshot.snapshot_id AND ($platform IS NULL OR a.source_platform_id=$platform)
        WITH DISTINCT g,p RETURN count(*) AS total
    """,
        {"app_id": app_id,"platform":platform_id},
    )
    return rows, count[0]["total"] if count else 0
