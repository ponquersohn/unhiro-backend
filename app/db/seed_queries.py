# flake8: noqa
"""

Seed example queries into the database.
"""


import logging

from app.models.db.savedquery import SavedQuery
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

UNREQUESTED_GRANTS = "Grants Missing from App Registration"

EXAMPLE_QUERIES = [
    # Apps category
    {
        "name": "All Apps",
        "description": "List all application registrations with basic info",
        "query": "MATCH (a:EntraIDAppRegistration)\nRETURN a.display_name, a.app_id, a.risk_level, a.risk_score\nORDER BY a.display_name\nLIMIT 25",
        "category": "Apps",
    },
    {
        "name": "High-Risk Apps",
        "description": "Find applications with critical or high risk levels",
        "query": "MATCH (a:EntraIDAppRegistration)\nWHERE a.risk_level IN ['critical', 'high']\nRETURN a.display_name, a.app_id, a.risk_level, a.risk_score\nORDER BY a.risk_score DESC\nLIMIT 25",
        "category": "Apps",
    },
    {
        "name": "Apps Without Owners",
        "description": "Find orphaned applications with no assigned owners",
        "query": "MATCH (p:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\nWHERE NOT (p)-[:OWNED_BY]->()\nRETURN a.display_name, a.app_id, a.created_datetime, a.risk_level\nORDER BY a.created_datetime DESC",
        "category": "Apps",
    },
    {
        "name": "Recently Created Apps",
        "description": "Show applications created in the last 90 days",
        "query": "MATCH (a:EntraIDAppRegistration)\nWHERE a.created_datetime IS NOT NULL\n  AND a.created_datetime > datetime() - duration({days: 90})\nRETURN a.display_name, a.app_id, a.created_datetime, a.risk_level\nORDER BY a.created_datetime DESC",
        "category": "Apps",
    },
    {
        "name": "Apps with Expired Credentials",
        "description": "Find applications with expired certificates or client secrets",
        "query": "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\nWHERE c.expires_at IS NOT NULL AND c.expires_at < datetime()\nWITH a, count(c) AS expired_credentials\nWHERE expired_credentials > 0\nRETURN a.display_name, a.app_id, expired_credentials\nORDER BY expired_credentials DESC\nLIMIT 25",
        "category": "Apps",
    },
    # Permissions category
    {
        "name": "Most Common Permissions",
        "description": "Find the most frequently requested permissions across all apps",
        "query": "MATCH (a:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p:EntraIDAppRole|EntraIDOAuthScope)\nRETURN p.permission_name, p.api_name, p.permission_type, count(a) as app_count\nORDER BY app_count DESC\nLIMIT 25",
        "category": "Permissions",
    },
    {
        "name": "Apps with Specific Permission",
        "description": "Find all apps requesting a specific permission (e.g., User.ReadWrite.All)",
        "query": "MATCH (a:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p:EntraIDAppRole|EntraIDOAuthScope)\nWHERE p.permission_name = 'User.ReadWrite.All'\nRETURN a.display_name, a.app_id, a.risk_level, p.permission_type\nORDER BY a.risk_score DESC",
        "category": "Permissions",
    },
    {
        "name": "Critical Permissions",
        "description": "Find all apps requesting critical-level permissions",
        "query": "MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p:EntraIDAppRole|EntraIDOAuthScope)\nWHERE r.effective_risk_level = 'critical'\nRETURN a.display_name, p.permission_name, p.api_name, a.risk_score\nORDER BY a.risk_score DESC",
        "category": "Permissions",
    },
    {
        "name": "Granted vs Requested Permissions",
        "description": "Service principals and the high-risk permissions actually granted to them",
        "query": "MATCH (sp:EntraIDServicePrincipal)-[g:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p:EntraIDAppRole|EntraIDOAuthScope)\nWHERE g.effective_risk_level IN ['critical', 'high']\nRETURN sp.display_name, p.permission_name, p.permission_type, g.effective_risk_level, g.risk_reasons\nORDER BY g.effective_risk_level DESC\nLIMIT 50",
        "category": "Permissions",
    },
    {
        "name": UNREQUESTED_GRANTS,
        "description": (
            "Find collected application and delegated permissions granted to a service principal "
            "but absent from its linked app registration's current requested permissions."
        ),
        "query": """
MATCH path = (registration:EntraIDAppRegistration)<-[:REALIZES]-(principal:EntraIDServicePrincipal)
    -[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(permission:EntraIDAppRole|EntraIDOAuthScope)
WHERE NOT EXISTS { MATCH (registration)-[:REQUESTS_PERMISSION]->(permission) }
  AND (
    type(grant) = 'GRANTED_APP_ROLE'
    OR EXISTS {
      MATCH (snapshot:EntraIDConsentSnapshot {source_platform_id: principal.source_platform_id})
      WHERE snapshot.snapshot_id = grant.consent_snapshot_id
    }
  )
RETURN principal.display_name AS service_principal,
       registration.display_name AS app_registration,
       principal.source_platform_id AS source_platform_id,
       permission.api_name AS api, permission.permission_name AS permission,
       CASE type(grant) WHEN 'GRANTED_SCOPE' THEN 'Delegated' ELSE 'Application' END AS grant_type,
       coalesce(grant.effective_risk_level, 'unclassified') AS grant_risk,
       path AS relationship_path
ORDER BY CASE grant_risk WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                         WHEN 'low' THEN 3 ELSE 4 END,
         service_principal, source_platform_id, api, permission, elementId(grant)
LIMIT 250
""".strip(),
        "category": "Permissions",
    },
    # Relationships category
    {
        "name": "App Owners",
        "description": "Show applications and their owners",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\nMATCH (pe)-[:OWNED_BY]->(owner)\nRETURN a.display_name, a.app_id, head([l IN labels(owner) WHERE l <> 'Identity' AND l <> 'RiskObject']) as owner_type,\n       COALESCE(owner.display_name, owner.user_principal_name) as owner_name\nORDER BY a.display_name\nLIMIT 25",
        "category": "Relationships",
    },
    {
        "name": "Apps and Service Principals",
        "description": "Show workloads with their associated service principal identities",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:HAS_IDENTITY]->(sp:EntraIDServicePrincipal)\nOPTIONAL MATCH (pe)-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\nRETURN coalesce(a.display_name, sp.display_name) AS display_name, pe.id AS app_id, sp.object_id, sp.account_enabled\nORDER BY display_name\nLIMIT 25",
        "category": "Relationships",
    },
    {
        "name": "Permission Graph",
        "description": "Find apps requesting the same high-risk permissions",
        "query": "MATCH (a1:EntraIDAppRegistration)-[r1:REQUESTS_PERMISSION]->(p:EntraIDAppRole|EntraIDOAuthScope)<-[r2:REQUESTS_PERMISSION]-(a2:EntraIDAppRegistration)\nWHERE r1.effective_risk_level IN ['critical', 'high'] AND elementId(a1) < elementId(a2)\nRETURN a1.display_name as app1, a2.display_name as app2, \n       p.permission_name, r1.effective_risk_level AS risk_level\nLIMIT 50",
        "category": "Relationships",
    },
    # Risk Analysis category
    {
        "name": "Risk Distribution",
        "description": "Count apps by risk level",
        "query": "MATCH (a:EntraIDAppRegistration)\nRETURN a.risk_level, count(a) as app_count\nORDER BY app_count DESC",
        "category": "Risk",
    },
    {
        "name": "Cross-Platform Risk Objects",
        "description": "Every node scored by the risk engine, by type and level",
        "query": "MATCH (r:RiskObject)\nWHERE r.risk_level IN ['critical', 'high']\nRETURN head([l IN labels(r) WHERE l <> 'RiskObject' AND l <> 'Identity' AND l <> 'Credential']) AS type,\n       r.risk_level, count(r) AS cnt\nORDER BY cnt DESC",
        "category": "Risk",
    },
    {
        "name": "Apps with Multiple Critical Permissions",
        "description": "Find apps requesting more than one critical permission",
        "query": "MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p:EntraIDAppRole|EntraIDOAuthScope)\nWHERE r.effective_risk_level = 'critical'\nWITH a, count(p) as critical_count, collect(p.permission_name) as permissions\nWHERE critical_count > 1\nRETURN a.display_name, a.app_id, critical_count, permissions\nORDER BY critical_count DESC",
        "category": "Risk",
    },
    # Advanced category
    {
        "name": "Permission Co-occurrence",
        "description": "Find permissions that commonly appear together",
        "query": "MATCH (a:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p1:EntraIDAppRole|EntraIDOAuthScope)\nMATCH (a)-[:REQUESTS_PERMISSION]->(p2:EntraIDAppRole|EntraIDOAuthScope)\nWHERE p1.permission_name < p2.permission_name\nWITH p1.permission_name as perm1, p2.permission_name as perm2, count(a) as co_occurrence\nWHERE co_occurrence > 5\nRETURN perm1, perm2, co_occurrence\nORDER BY co_occurrence DESC\nLIMIT 25",
        "category": "Advanced",
    },
    # Credentials category
    {
        "name": "Recently Started Credentials",
        "description": "List credentials that started in the last 7 days (uses start_datetime, not creation date)",
        "query": "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\nWHERE c.start_datetime IS NOT NULL\n  AND duration.inDays(c.start_datetime, datetime()).days <= 7\nRETURN CASE WHEN c:EntraIDCertificate THEN 'Certificate' ELSE 'ClientSecret' END as type,\n       a.display_name as display_name, a.app_id as app_id,\n       c.display_name as credential_name, c.thumbprint as thumbprint,\n       c.start_datetime as start_datetime, c.end_datetime as end_datetime,\n       duration.inDays(c.start_datetime, datetime()).days as days_ago\nORDER BY days_ago ASC, display_name ASC",
        "category": "Credentials",
    },
    {
        "name": "Expiring Credentials (30 days)",
        "description": "Find credentials expiring in the next 30 days (uniform :Credential sweep)",
        "query": "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\nWHERE c.expires_at IS NOT NULL\n  AND c.expires_at > datetime() AND c.expires_at <= datetime() + duration({days: 30})\nRETURN CASE WHEN c:EntraIDCertificate THEN 'Certificate' ELSE 'ClientSecret' END as type,\n       a.display_name as display_name, a.app_id as app_id,\n       c.display_name as credential_name, c.expires_at as end_datetime,\n       duration.inDays(datetime(), c.expires_at).days as days_until_expiry\nORDER BY end_datetime ASC",
        "category": "Credentials",
    },
    {
        "name": "Expired Credentials Details",
        "description": "List all expired credentials with details",
        "query": "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\nWHERE c.expires_at IS NOT NULL AND c.expires_at < datetime()\nRETURN CASE WHEN c:EntraIDCertificate THEN 'Certificate' ELSE 'ClientSecret' END as type,\n       a.display_name as display_name, a.app_id as app_id,\n       c.display_name as credential_name, coalesce(c.thumbprint, c.hint) as thumbprint,\n       c.expires_at as end_datetime,\n       duration.inDays(c.expires_at, datetime()).days as days_expired\nORDER BY end_datetime DESC",
        "category": "Credentials",
    },
    {
        "name": "Apps Without Credentials",
        "description": "Find applications with no certificates or client secrets",
        "query": "MATCH (a:EntraIDAppRegistration)\nWHERE NOT (a)-[:HAS_CREDENTIAL]->()\nRETURN a.display_name, a.app_id, a.risk_level, a.created_datetime\nORDER BY a.created_datetime DESC\nLIMIT 25",
        "category": "Credentials",
    },
    {
        "name": "Credential Counts by App",
        "description": "Show how many credentials each app has",
        "query": "MATCH (a:EntraIDAppRegistration)\nOPTIONAL MATCH (a)-[:HAS_CREDENTIAL]->(cert:EntraIDCertificate)\nOPTIONAL MATCH (a)-[:HAS_CREDENTIAL]->(secret:EntraIDClientSecret)\nWITH a, \n     count(DISTINCT cert) as certificate_count,\n     count(DISTINCT secret) as secret_count\nWHERE certificate_count > 0 OR secret_count > 0\nRETURN a.display_name, a.app_id, certificate_count, secret_count,\n       (certificate_count + secret_count) as total_credentials\nORDER BY total_credentials DESC\nLIMIT 25",
        "category": "Credentials",
    },
    # Owners category
    {
        "name": "Owners by App Count",
        "description": "Find owners who manage the most applications",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:OWNED_BY]->(owner)\nWITH owner, count(DISTINCT pe) as app_count, \n     head([l IN labels(owner) WHERE l <> 'Identity' AND l <> 'RiskObject']) as owner_type,\n     COALESCE(owner.display_name, owner.user_principal_name) as owner_name\nRETURN owner_type, owner_name, app_count\nORDER BY app_count DESC\nLIMIT 25",
        "category": "Owners",
    },
    {
        "name": "Shared App Ownership",
        "description": "Find applications with multiple owners",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\nMATCH (pe)-[:OWNED_BY]->(owner)\nWITH a, count(owner) as owner_count, \n     collect(COALESCE(owner.display_name, owner.user_principal_name)) as owner_names\nWHERE owner_count > 1\nRETURN a.display_name, a.app_id, owner_count, owner_names\nORDER BY owner_count DESC\nLIMIT 25",
        "category": "Owners",
    },
    {
        "name": "Apps by Owner Type",
        "description": "Count workloads owned by Users vs Groups",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:OWNED_BY]->(owner)\nWITH head([l IN labels(owner) WHERE l <> 'Identity' AND l <> 'RiskObject']) as owner_type, count(DISTINCT pe) as app_count\nRETURN owner_type, app_count\nORDER BY app_count DESC",
        "category": "Owners",
    },
    {
        "name": "High-Risk Apps by Owner",
        "description": "Show which owners manage high-risk applications",
        "query": "MATCH (pe:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\nMATCH (pe)-[:OWNED_BY]->(owner)\nWHERE a.risk_level IN ['critical', 'high']\nWITH owner,\n     head([l IN labels(owner) WHERE l <> 'Identity' AND l <> 'RiskObject']) as owner_type,\n     COALESCE(owner.display_name, owner.user_principal_name) as owner_name,\n     collect({name: a.display_name, risk: a.risk_level, score: a.risk_score}) as apps\nRETURN owner_type, owner_name, size(apps) as high_risk_app_count, apps\nORDER BY high_risk_app_count DESC\nLIMIT 25",
        "category": "Owners",
    },
    # Users category
    {
        "name": "All Users",
        "description": "List all directory users with their type (Member/Guest)",
        "query": "MATCH (u:EntraIDUser)\nRETURN u.display_name, u.user_principal_name, u.user_type, u.risk_level\nORDER BY u.display_name\nLIMIT 25",
        "category": "Users",
    },
    {
        "name": "Guest Users",
        "description": "List all external guest users in the directory",
        "query": "MATCH (u:EntraIDUser)\nWHERE u.user_type = 'Guest'\nRETURN u.display_name, u.user_principal_name, u.mail, u.risk_level\nORDER BY u.display_name\nLIMIT 50",
        "category": "Users",
    },
    {
        "name": "High-Risk Users",
        "description": "Find users with critical or high risk levels",
        "query": "MATCH (u:EntraIDUser)\nWHERE u.risk_level IN ['critical', 'high']\nRETURN u.display_name, u.user_principal_name, u.user_type, u.risk_level, u.risk_score\nORDER BY u.risk_score DESC\nLIMIT 25",
        "category": "Users",
    },
    {
        "name": "Guests in Security Groups",
        "description": "Guest users who are members of security-enabled groups",
        "query": "MATCH (u:EntraIDUser)-[:MEMBER_OF]->(g:EntraIDGroup)\nWHERE u.user_type = 'Guest' AND g.security_enabled = true\nRETURN u.user_principal_name, u.display_name, collect(DISTINCT g.display_name) AS security_groups\nORDER BY size(security_groups) DESC\nLIMIT 25",
        "category": "Users",
    },
    {
        "name": "Users Owning Apps",
        "description": "Users who are owners of one or more app registrations",
        "query": "MATCH (p:Persona {kind: 'workload'})-[:OWNED_BY]->(u:EntraIDUser)\nWITH u, count(DISTINCT p) AS owned_apps\nRETURN u.display_name, u.user_principal_name, u.user_type, owned_apps\nORDER BY owned_apps DESC\nLIMIT 25",
        "category": "Users",
    },
    {
        "name": "Users with Most Group Memberships",
        "description": "Users belonging to the most groups (broad access surface)",
        "query": "MATCH (u:EntraIDUser)-[:MEMBER_OF]->(g:EntraIDGroup)\nWITH u, count(DISTINCT g) AS group_count\nRETURN u.display_name, u.user_principal_name, u.user_type, group_count\nORDER BY group_count DESC\nLIMIT 25",
        "category": "Users",
    },
    # Groups category
    {
        "name": "All Groups",
        "description": "List all groups with security/mail flags",
        "query": "MATCH (g:EntraIDGroup)\nRETURN g.display_name, g.mail, g.security_enabled, g.mail_enabled, g.risk_level\nORDER BY g.display_name\nLIMIT 25",
        "category": "Groups",
    },
    {
        "name": "Security Groups",
        "description": "List security-enabled groups (these can grant access to resources)",
        "query": "MATCH (g:EntraIDGroup)\nWHERE g.security_enabled = true\nRETURN g.display_name, g.mail, g.risk_level\nORDER BY g.display_name\nLIMIT 50",
        "category": "Groups",
    },
    {
        "name": "Largest Groups",
        "description": "Groups with the most direct members",
        "query": "MATCH (g:EntraIDGroup)<-[:MEMBER_OF]-(m)\nWITH g, count(m) AS member_count\nRETURN g.display_name, g.security_enabled, member_count\nORDER BY member_count DESC\nLIMIT 25",
        "category": "Groups",
    },
    {
        "name": "Security Groups with Guest Members",
        "description": "Security-enabled groups containing external guest users",
        "query": "MATCH (g:EntraIDGroup)<-[:MEMBER_OF]-(u:EntraIDUser)\nWHERE g.security_enabled = true AND u.user_type = 'Guest'\nWITH g, count(DISTINCT u) AS guest_count, collect(DISTINCT u.user_principal_name) AS guests\nRETURN g.display_name, guest_count, guests\nORDER BY guest_count DESC\nLIMIT 25",
        "category": "Groups",
    },
    {
        "name": "Empty Groups",
        "description": "Groups with no members (candidates for cleanup)",
        "query": "MATCH (g:EntraIDGroup)\nWHERE NOT (g)<-[:MEMBER_OF]-()\nRETURN g.display_name, g.mail, g.security_enabled, g.mail_enabled\nORDER BY g.display_name\nLIMIT 25",
        "category": "Groups",
    },
    {
        "name": "Nested Groups",
        "description": "Groups that are members of other groups (membership chains)",
        "query": "MATCH (child:EntraIDGroup)-[:MEMBER_OF]->(parent:EntraIDGroup)\nRETURN child.display_name AS child_group, parent.display_name AS parent_group\nORDER BY parent_group\nLIMIT 50",
        "category": "Groups",
    },
    {
        "name": "Groups Owning Apps",
        "description": "Groups that own app registrations (diffuse accountability)",
        "query": "MATCH (p:Persona {kind: 'workload'})-[:OWNED_BY]->(g:EntraIDGroup)\nWITH g, count(DISTINCT p) AS owned_apps, collect(p.id) AS app_ids\nRETURN g.display_name, owned_apps, app_ids\nORDER BY owned_apps DESC\nLIMIT 25",
        "category": "Groups",
    },
    {
        "name": "SPs That Can List and Get Key Vault Secrets",
        "description": "Service principals holding both secret list and get on the same key vault, via RBAC (incl. inherited) or legacy access policies, directly or through groups",
        "query": "// Service principals that can both LIST and GET secrets on the same key vault,\n// directly or through groups. Covers RBAC (incl. inherited from RG/sub/MG)\n// and legacy access policies. potential = only via PIM-eligible/conditional grants.\nCALL {\n  MATCH (r:AzureRoleDefinition)\n  WHERE 'can_read_secrets' IN r.capabilities OR 'can_list_secrets' IN r.capabilities\n  MATCH (r)<-[:GRANTS_ROLE]-(a:AzureRoleAssignment)-[:AT_SCOPE]->(s)\n  MATCH (s)-[:CONTAINS*0..10]->(v:AzureKeyVault) WHERE v.legacy = false\n  MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(a)\n  RETURN g, v, r.name AS via, r.capabilities AS caps,\n         coalesce(a.eligible,false) OR coalesce(a.conditional,false) AS potential\n  UNION\n  MATCH (v:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(a:AzureAccessPolicy)-[:GRANTS_TO]->(g)\n  WHERE v.legacy AND ('can_read_secrets' IN a.capabilities OR 'can_list_secrets' IN a.capabilities)\n  RETURN g, v, 'Legacy access policy' AS via, a.capabilities AS caps,\n         coalesce(a.conditional,false) AS potential\n}\nWITH g, v, collect(DISTINCT via) AS via,\n     'can_read_secrets' IN reduce(c=[], x IN collect(CASE WHEN NOT potential THEN caps END) | c+x) AS get_c,\n     'can_list_secrets' IN reduce(c=[], x IN collect(CASE WHEN NOT potential THEN caps END) | c+x) AS list_c,\n     'can_read_secrets' IN reduce(c=[], x IN collect(caps) | c+x) AS get_any,\n     'can_list_secrets' IN reduce(c=[], x IN collect(caps) | c+x) AS list_any\nMATCH (sp:EntraIDServicePrincipal)-[:MEMBER_OF*0..6]->(g)\nWITH sp, v, reduce(c=[], x IN collect(via) | c+x) AS via,\n     any(x IN collect(get_c) WHERE x) AND any(x IN collect(list_c) WHERE x) AS confirmed,\n     any(x IN collect(get_any) WHERE x) AND any(x IN collect(list_any) WHERE x) AS possible\nWHERE possible\nRETURN sp.display_name AS service_principal, sp.app_id AS app_id, v.name AS vault,\n       apoc.coll.toSet(via) AS via, NOT confirmed AS potential_only\nORDER BY service_principal, vault",
        "category": "Azure",
    },
    {
        "name": "Shortest Paths to Domain Admins",
        "description": "How an Active Directory account can reach Domain Admins through memberships, permissions and delegation. Replace the account name.",
        "query": "MATCH (u:ADUser {sam_account_name: 'ACCOUNT'})\nMATCH (g:ADGroup {source_platform_id: u.source_platform_id}) WHERE g.sid ENDS WITH '-512'\nMATCH path = allShortestPaths((u)-[:MEMBER_OF|HAS_AD_RIGHT|HAS_INHERITABLE_AD_RIGHT|CONTAINS|ALLOWED_TO_DELEGATE|ALLOWED_TO_ACT|CAN_READ_PASSWORD|HAS_SID_HISTORY*1..10]->(g))\nRETURN path LIMIT 25",
        "category": "Active Directory",
    },
    {
        "name": "All Accounts of One Employee",
        "description": "Active Directory accounts that share an employee ID. Replace the ID.",
        "query": "MATCH (u:ADUser {employee_id: 'EMPLOYEE ID'})\nOPTIONAL MATCH (p:Persona)-[:HAS_IDENTITY]->(u)\nRETURN u.sam_account_name AS account, u.mail AS mail, u.account_enabled AS enabled, u.source_platform_name AS domain, p.id AS identity\nORDER BY account",
        "category": "Active Directory",
    },
    {
        "name": "Domain Administrators",
        "description": "Everyone in Domain, Enterprise or Schema Admins or Administrators, directly or through groups",
        "query": "MATCH (g:ADGroup) WHERE g.sid =~ 'S-1-5-21-.*-(512|518|519)|S-1-5-32-544'\nCALL { WITH g MATCH (m)-[:MEMBER_OF*1..8]->(g) WHERE NOT m:ADGroup RETURN DISTINCT m }\nRETURN m.display_name AS name, m.sam_account_name AS account, m.object_type AS type, m.account_enabled AS enabled,\n       m.last_logon AS last_logon, collect(DISTINCT g.display_name) AS groups\nORDER BY name",
        "category": "Active Directory",
    },
]


def seed_example_queries(db: Session) -> None:
    """
    Seed example queries into the database if they don't exist.
    If the count doesn't match, it will add missing queries.

    Args:
        db: Database session
    """
    # Check if we already have example queries
    existing_count = db.query(SavedQuery).filter(SavedQuery.is_example == True).count()
    expected_count = len(EXAMPLE_QUERIES)

    if existing_count == expected_count:
        logger.info(f"Example queries already seeded ({existing_count} found)")
        return

    if existing_count > 0:
        logger.info(f"Found {existing_count} example queries, expected {expected_count}. Adding missing queries...")
    else:
        logger.info("Seeding example queries...")

    # Get existing query names to avoid duplicates
    existing_names = set(row[0] for row in db.query(SavedQuery.name).filter(SavedQuery.is_example == True).all())

    added_count = 0
    for query_data in EXAMPLE_QUERIES:
        if query_data["name"] not in existing_names:
            query = SavedQuery(
                name=query_data["name"],
                description=query_data["description"],
                query=query_data["query"],
                category=query_data["category"],
                is_example=True,
            )
            db.add(query)
            added_count += 1

    db.commit()

    if added_count > 0:
        logger.info(f"Added {added_count} new example queries (total: {existing_count + added_count})")
    else:
        logger.info("No new queries to add")
