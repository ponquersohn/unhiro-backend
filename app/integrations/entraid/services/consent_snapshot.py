"""Stage bounded writes, then atomically publish an entire consent snapshot."""

import logging

logger = logging.getLogger(__name__)
BATCH_SIZE = 1000


def chunks(rows):
    for start in range(0, len(rows), BATCH_SIZE):
        yield rows[start : start + BATCH_SIZE]


def cleanup(neo4j, platform, snapshot, label):
    if not snapshot:
        return
    if label not in ("EntraIDDelegatedGrant", "EntraIDDirectoryRoleAssignment"):
        raise ValueError("Unsupported snapshot label")
    while True:
        result = neo4j.execute_query(
            f"""MATCH (g:{label} {{source_platform_id:$platform,snapshot_id:$snapshot}})
            WITH g LIMIT 1000 DETACH DELETE g RETURN count(*) AS removed""",
            {"platform": platform, "snapshot": snapshot},
        )
        if not result or result[0]["removed"] < 1000:
            break


def stage_roles(neo4j, roles, platform, snapshot):
    for batch in chunks(roles):
        neo4j.execute_write(
            """UNWIND $rows AS row
            MERGE (u:EntraIDUser {object_id:row.user_id,source_platform_id:$platform}) SET u:Identity
            CREATE (r:EntraIDDirectoryRoleAssignment)
            SET r=row,r.source_platform_id=$platform,r.snapshot_id=$snapshot,r.collected_at=datetime()
            MERGE (u)-[:HAS_DIRECTORY_ROLE]->(r)""",
            {"rows": batch, "platform": platform, "snapshot": snapshot},
        )


def publish_consent(neo4j, platform, tenant, snapshot, grants, scopes, users, roles, roles_complete):
    prior = neo4j.execute_query(
        """MATCH (s:EntraIDConsentSnapshot {source_platform_id:$platform})
        RETURN s.snapshot_id AS grants,s.roles_snapshot_id AS roles""",
        {"platform": platform},
    )
    base = prior[0] if prior else {"grants": None, "roles": None}
    common = {"platform": platform, "snapshot": snapshot}
    try:
        for batch in chunks(users):
            neo4j.execute_write(
                """UNWIND $rows AS row
                MERGE (u:EntraIDUser {object_id:row.id,source_platform_id:$platform})
                SET u:Identity,u.display_name=coalesce(row.display_name,u.display_name),
                    u.user_principal_name=coalesce(row.upn,u.user_principal_name)""",
                {"rows": batch, "platform": platform},
            )
        for batch in chunks(grants):
            neo4j.execute_write(
                """UNWIND $rows AS row
                MATCH (s:EntraIDServicePrincipal {object_id:row.client_id,source_platform_id:$platform})
                MATCH (resource:EntraIDServicePrincipal {object_id:row.resource_id,source_platform_id:$platform})
                MERGE (g:EntraIDDelegatedGrant {grant_id:row.id,source_platform_id:$platform,snapshot_id:$snapshot})
                SET g.consent_type=row.consent_type,g.principal_id=row.principal_id,
                    g.client_id=row.client_id,g.resource_id=row.resource_id,g.scopes=row.scopes,
                    g.collected_at=datetime(),g.tenant_id=$tenant
                MERGE (s)-[:HAS_DELEGATED_GRANT]->(g)
                MERGE (g)-[:TO_RESOURCE]->(resource)
                FOREACH (ignored IN CASE WHEN row.principal_id IS NULL THEN [] ELSE [1] END |
                    MERGE (u:EntraIDUser {object_id:row.principal_id,source_platform_id:$platform})
                    SET u:Identity MERGE (g)-[:FOR_USER]->(u))""",
                {**common, "rows": batch, "tenant": tenant},
            )
        for batch in chunks(scopes):
            neo4j.execute_write(
                """UNWIND $rows AS row
                MATCH (g:EntraIDDelegatedGrant {grant_id:row.grant_id,source_platform_id:$platform,snapshot_id:$snapshot})
                MATCH (p:EntraIDOAuthScope {permission_id:row.permission_id})
                MERGE (g)-[r:GRANTS_SCOPE]->(p)
                WITH g,r,p
                // Risk stays what the last evaluation said until the next one.
                OPTIONAL MATCH (:EntraIDDelegatedGrant {grant_id:g.grant_id,source_platform_id:$platform,snapshot_id:$base})
                    -[previous:GRANTS_SCOPE]->(p)
                SET r += coalesce(properties(previous),{})""",
                {**common, "rows": batch, "base": base["grants"]},
            )
        if roles_complete:
            stage_roles(neo4j, roles, platform, snapshot)
        with neo4j.get_session() as session:

            def publish(tx):
                result = tx.run(
                    """MERGE (s:EntraIDConsentSnapshot {source_platform_id:$platform})
                    WITH s WHERE coalesce(s.snapshot_id,'')=coalesce($base,'')
                    SET s.snapshot_id=$snapshot,s.collected_at=datetime(),s.grant_count=$count,
                        s.roles_complete=$complete
                    FOREACH (ignored IN CASE WHEN $complete THEN [1] ELSE [] END |
                        SET s.roles_snapshot_id=$snapshot,s.roles_collected_at=datetime())
                    RETURN s.snapshot_id AS published""",
                    **common,
                    base=base["grants"],
                    count=len(grants),
                    complete=roles_complete,
                ).single()
                if not result:
                    raise RuntimeError("Consent snapshot changed during import; staged data was not published")
                tx.run(
                    """MATCH (s:EntraIDServicePrincipal {source_platform_id:$platform})-[:HAS_DELEGATED_GRANT]->(g:EntraIDDelegatedGrant {snapshot_id:$snapshot})-[:GRANTS_SCOPE]->(p)
                    WITH DISTINCT s,p
                    MERGE (s)-[r:GRANTED_SCOPE]->(p)
                    SET r.source_platform_id=$platform,r.last_seen_at=datetime(),r.consent_snapshot_id=$snapshot""",
                    **common,
                ).consume()
                tx.run(
                    """MATCH (s:EntraIDServicePrincipal {source_platform_id:$platform})-[r:GRANTED_SCOPE]->()
                    WHERE r.consent_snapshot_id IS NULL OR r.consent_snapshot_id <> $snapshot DELETE r""",
                    **common,
                ).consume()
                tx.run(
                    """MATCH (a:EntraIDAppRegistration {source_platform_id:$platform})-[r:REQUESTS_PERMISSION]->(p:EntraIDOAuthScope)
                    SET r.consent_granted=EXISTS { MATCH (a)<-[:REALIZES]-(:EntraIDServicePrincipal)-[:GRANTED_SCOPE]->(p) }""",
                    platform=platform,
                ).consume()

            session.execute_write(publish)
    except Exception:
        cleanup(neo4j, platform, snapshot, "EntraIDDelegatedGrant")
        cleanup(neo4j, platform, snapshot, "EntraIDDirectoryRoleAssignment")
        raise
    try:
        cleanup(neo4j, platform, base["grants"], "EntraIDDelegatedGrant")
        if roles_complete:
            cleanup(neo4j, platform, base["roles"], "EntraIDDirectoryRoleAssignment")
    except Exception:
        logger.warning("Consent snapshot published; previous snapshot cleanup will need retry", exc_info=True)
