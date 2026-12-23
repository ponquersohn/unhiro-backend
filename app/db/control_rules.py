"""Built-in Cypher policies. Authorization facts are produced by collectors."""

CAPABILITIES = {
    "CAN_READ",
    "CAN_MODIFY",
    "CAN_DELETE",
    "CAN_MANAGE_ACCESS",
    "CAN_MANAGE_CREDENTIALS",
    "CAN_MANAGE_MEMBERSHIP",
    "CAN_MANAGE_OWNERSHIP",
    "CAN_ADMINISTER",
}

OWNERSHIP = """
MATCH (a:EntraIDAppRegistration)<-[:HAS_REGISTRATION]-(p:Persona)-[r:OWNED_BY]->(i:%s)
WHERE a.source_platform_id=i.source_platform_id AND r.source_platform_id=i.source_platform_id
AND a.application_object_id=r.application_object_id AND a.ownership_coverage='Complete'
AND r.collected_at=a.owners_collected_at AND a.application_object_id<>i.object_id
AND (i.app_id IS NULL OR i.app_id<>a.app_id)
WITH i,a,r.confidence AS confidence,r.capabilities AS capabilities,
a.direct_risk_level AS level,
{kind:'apps',id:a.app_id,name:a.display_name,platform_id:a.source_platform_id,
 tenant:a.source_tenant_id,scope:a.application_object_id,relationship:'Application ownership',
 authorization:r.application_object_id,collected_at:r.collected_at,coverage:a.ownership_coverage} AS source
"""

# Who controls a risky Azure object. Starts from the few roles that give the wanted
# capability and the scopes above risky objects; expanding every holder of every grant
# does not finish on a large tenant. Administering needs both managing access and
# modifying, which may come from different grants.
def _potential(grant):
    return f"(coalesce({grant}.eligible,false) OR coalesce({grant}.conditional,false))"


AZURE = f"""
UNWIND $capabilities AS want
WITH want,{{CAN_READ:'can_read_resources',CAN_MODIFY:'can_manage_resources',CAN_DELETE:'can_delete_resources',
 CAN_MANAGE_ACCESS:'can_assign_roles',CAN_ADMINISTER:'can_assign_roles'}}[want] AS need
WHERE need IS NOT NULL
MATCH (a:AzureObject:RiskObject)
WHERE a.coverage='Complete' AND NOT a.incomplete AND a.authorization_complete AND a.collected_at IS NOT NULL
AND a.direct_risk_level IN CASE $minimum_severity WHEN 'critical' THEN ['critical'] WHEN 'high' THEN ['high','critical']
 WHEN 'medium' THEN ['medium','high','critical'] ELSE ['low','medium','high','critical'] END
MATCH (a)<-[:CONTAINS*0..10]-(s)
WITH want,need,a,collect(s) AS up
UNWIND up AS s
WITH want,need,s,collect({{a:a,up:up}}) AS targets
MATCH (s)<-[:AT_SCOPE]-(x:AzureRoleAssignment)-[:GRANTS_ROLE]->(r)
WHERE need IN r.capabilities AND NOT ($require_confirmation AND {_potential("x")})
MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(x)
WHERE EXISTS {{ MATCH (dc:DirectoryCoverage {{source_platform_id:g.source_platform_id}})
 WHERE dc.memberships='Complete' OR (dc.unread_only AND NOT EXISTS {{
  MATCH (:EntraIDGroup {{source_platform_id:g.source_platform_id,members_current:false}})-[:MEMBER_OF*0..6]->(g) }}) }}
UNWIND targets AS target
WITH want,need,target.a AS a,target.up AS up,x,r,g
WHERE NOT EXISTS {{ MATCH (a)<-[:CONTAINS*0..10]-(ds)<-[:DENIES_AT]-(d:AzureDenyAssignment)
 WHERE (ds=a OR NOT d.own_scope_only) AND need IN d.capabilities
 AND (d.everyone OR g.object_id IN d.principals) AND NOT g.object_id IN d.excluded }}
WITH g,want,collect({{a:a,up:up,x:x,role:r.name,both:'can_manage_resources' IN r.capabilities}}) AS grants
CALL {{ WITH g MATCH (i)-[:MEMBER_OF*0..6]->(g) RETURN DISTINCT i }}
CALL {{ WITH i,grants MATCH (i)-[:MEMBER_OF*0..6]->(h) WITH grants,collect(DISTINCT h) AS own
 UNWIND grants AS grant WITH own,grant WHERE NOT grant.both
 UNWIND grant.up AS ms WITH DISTINCT own,ms
 MATCH (ms)<-[:AT_SCOPE]-(y:AzureRoleAssignment)-[:GRANTS_ROLE]->(q)
 WHERE 'can_manage_resources' IN q.capabilities AND NOT ($require_confirmation AND {_potential("y")})
 MATCH (h)-[:HAS_AZURE_ASSIGNMENT]->(y) WHERE h IN own
 RETURN collect(DISTINCT ms) AS manages }}
UNWIND grants AS grant
WITH i,want,manages,grant.a AS a,grant.up AS up,grant.x AS x,grant.role AS role,grant.both AS both
WHERE want<>'CAN_ADMINISTER' OR both OR any(ms IN manages WHERE ms IN up)
WITH i,collect(DISTINCT a.source_platform_id) AS origins,count(DISTINCT a) AS total,
 collect(DISTINCT {{a:a,x:x,role:role,want:want}})[..50] AS shown
RETURN i.object_id AS entity_id,i.source_platform_id AS source_platform_id,origins,
{{count:total,sources:[v IN shown | {{kind:'azure',id:v.a.uid,name:v.a.name,platform_id:v.a.source_platform_id,
 tenant:v.a.tenant,scope:v.a.arm_id,relationship:'Azure authorization',authorization:v.role+' · '+v.x.arm_id,
 collected_at:v.a.collected_at,coverage:v.a.coverage,risk_level:v.a.direct_risk_level,risk_category:'privilege',
 confidence:CASE WHEN {_potential("v.x")} THEN 'Potential' ELSE 'Confirmed' END,capabilities:[v.want]}}]}} AS evidence
"""

FILTER = """
WHERE (confidence='Confirmed' OR (NOT $require_confirmation AND confidence='Potential'))
AND any(c IN capabilities WHERE c IN $capabilities)
AND CASE $minimum_severity WHEN 'critical' THEN level='critical'
 WHEN 'high' THEN level IN ['high','critical']
 WHEN 'medium' THEN level IN ['medium','high','critical']
 ELSE level IN ['low','medium','high','critical'] END
RETURN i.object_id AS entity_id,i.source_platform_id AS source_platform_id,
{sources:collect(DISTINCT source{.*,risk_level:level,risk_category:'privilege',
 confidence:confidence,capabilities:capabilities})} AS evidence
"""


DESCRIPTIONS = {
    "user": "The user owns an app registration rated {level} risk. An owner can add a credential to the app and sign in "
    "as it, so the user effectively holds the app's access.",
    "service_principal": "The service principal owns an app registration rated {level} risk. It can add a credential to "
    "that app and sign in as it, so it effectively holds the app's access.",
    "identity": "The identity has administrative control of an Azure resource rated {level} risk, directly or through a "
    "group. Whoever takes over the identity also takes over the resource.",
}
OWNER_REMEDIATION = (
    "Remove owners who do not manage the app, and reduce the risk of the app itself."
)
AZURE_REMEDIATION = (
    "Remove or narrow the role assignment, and fix the findings on the resource itself."
)


def control_rules():
    for entity, label in (
        ("user", "EntraIDUser"),
        ("service_principal", "EntraIDServicePrincipal"),
        ("identity", None),
    ):
        azure = label is None
        query = AZURE if azure else OWNERSHIP % label
        for level, score in (("critical", 100), ("high", 65)):
            yield dict(
                name=f"{entity}_controls_{level}_{'resource' if azure else 'application'}",
                display_name=f"{entity.replace('_', ' ').capitalize()} controls a {level.title()} "
                + ("Azure resource" if azure else "application"),
                description=DESCRIPTIONS[entity].format(level=level),
                remediation=AZURE_REMEDIATION if azure else OWNER_REMEDIATION,
                platform_type="azure" if azure else "entraid",
                entity_type=entity,
                evaluation_stage="relationship",
                risk_category="inherited",
                condition_query=query if azure else query + FILTER,
                condition_params=dict(
                    minimum_severity=level,
                    require_confirmation=True,
                    capabilities=[
                        "CAN_ADMINISTER" if azure else "CAN_MANAGE_CREDENTIALS"
                    ],
                ),
                risk_level=level,
                score=score,
                tags_applied=["control", level],
                enabled=False,
                requires_rule_ids=[],
            )
