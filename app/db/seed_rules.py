"""Seed built-in risk rules into the database on startup."""

import logging

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Cypher targets the federated model (docs/identity-graph-model.md):
#   app_registration rules anchor on (:EntraIDAppRegistration), returning
#   a.application_object_id; ownership is reached via the workload Persona
#   (:Persona{kind:'workload'})-[:HAS_REGISTRATION]->(a). Credentials hang off
#   the AppRegistration via HAS_CREDENTIAL (with a uniform expires_at).
#   Permissions are requested on the AppRegistration (REQUESTS_PERMISSION) and
#   granted on the service principal (GRANTED_APP_ROLE / GRANTED_SCOPE).
BUILTIN_RULES = [
    # ── EntraID App Registration ───────────────────────────────────────────
    {
        "name": "app_no_owners",
        "display_name": "App Registration with No Owners",
        "description": "An app registration with no assigned owners has no accountability.",
        "remediation": "Assign at least one owner to the app registration.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (p:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\n"
            "WHERE (a.ownership_coverage='Complete' AND a.owner_count=0) OR (a.ownership_coverage IS NULL AND NOT (p)-[:OWNED_BY]->())\n"
            "RETURN a.application_object_id AS entity_id, {} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["no_owner"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_owned_by_guest",
        "display_name": "App Registration Owned by Guest User",
        "description": "An app registration owned by an external guest user is a risk.",
        "remediation": "Transfer ownership to an internal user.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (p:Persona {kind: 'workload'})-[:HAS_REGISTRATION]->(a:EntraIDAppRegistration)\n"
            "MATCH (p)-[:OWNED_BY]->(u:EntraIDUser) WHERE u.source_platform_id=a.source_platform_id AND\n"
            "u.user_type = 'Guest'\n"
            "RETURN a.application_object_id AS entity_id, {owner_upn: u.user_principal_name} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["guest_owner"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_credential_expired",
        "display_name": "App Registration with Expired Credential",
        "description": "An app registration has at least one expired client secret or certificate. It can no longer sign in.",
        "remediation": "Remove expired credentials.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\n"
            "WHERE c.expires_at IS NOT NULL AND c.expires_at < datetime()\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {credential_id: c.key_id, expired_at: c.expires_at} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "low",
        "score": 15,
        "tags_applied": ["expired_credential"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_credential_expiring_7d",
        "display_name": "App Registration Credential Expiring Within 7 Days",
        "description": "A credential will expire within 7 days.",
        "remediation": "Rotate the credential before it expires.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\n"
            "WHERE c.expires_at IS NOT NULL\n"
            "  AND c.expires_at > datetime()\n"
            "  AND c.expires_at <= datetime() + duration({days: $days})\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {credential_id: c.key_id, expires_at: c.expires_at} AS evidence"
        ),
        "condition_params": {"days": 7},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["expiring_credential"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_credential_expiring_30d",
        "display_name": "App Registration Credential Expiring Within 30 Days",
        "description": "A credential will expire within 30 days.",
        "remediation": "Plan credential rotation.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(c:Credential)\n"
            "WHERE c.expires_at IS NOT NULL\n"
            "  AND c.expires_at > datetime() + duration({days: 7})\n"
            "  AND c.expires_at <= datetime() + duration({days: $days})\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {credential_id: c.key_id, expires_at: c.expires_at} AS evidence"
        ),
        "condition_params": {"days": 30},
        "risk_level": "low",
        "score": 15,
        "tags_applied": ["expiring_credential"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_long_lived_secret_2y",
        "display_name": "App Registration with Secret Older Than 2 Years",
        "description": "Long-lived secrets increase exposure window if compromised.",
        "remediation": "Rotate the secret and set a short expiry (≤1 year).",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(s:EntraIDClientSecret)\n"
            "WHERE s.start_datetime IS NOT NULL\n"
            "  AND (s.expires_at IS NULL OR s.expires_at > datetime())\n"
            "  AND s.start_datetime < datetime() - duration({days: 730})\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {secret_id: s.key_id, created_at: s.start_datetime} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["long_lived_credential"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_long_lived_secret_1y",
        "display_name": "App Registration with Secret Older Than 1 Year",
        "description": "Secrets older than 1 year should be rotated.",
        "remediation": "Rotate the secret.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(s:EntraIDClientSecret)\n"
            "WHERE s.start_datetime IS NOT NULL\n"
            "  AND (s.expires_at IS NULL OR s.expires_at > datetime())\n"
            "  AND s.start_datetime < datetime() - duration({days: 365})\n"
            "  AND s.start_datetime >= datetime() - duration({days: 730})\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {secret_id: s.key_id, created_at: s.start_datetime} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["long_lived_credential"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_multiple_active_secrets",
        "display_name": "App Registration with Multiple Active Secrets",
        "description": "Multiple active secrets increase the attack surface.",
        "remediation": "Consolidate to one active secret.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(s:EntraIDClientSecret)\n"
            "WHERE s.expires_at IS NULL OR s.expires_at > datetime()\n"
            "WITH a, count(s) AS active_count\n"
            "WHERE active_count > 1\n"
            "RETURN a.application_object_id AS entity_id, {active_secret_count: active_count} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["multiple_active_secrets"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_cert_and_secret_both_active",
        "display_name": "App Registration with Both Certificate and Secret Active",
        "description": "Having both a certificate and client secret active simultaneously widens the attack surface.",
        "remediation": "Standardise on one credential type.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:HAS_CREDENTIAL]->(s:EntraIDClientSecret)\n"
            "WHERE s.expires_at IS NULL OR s.expires_at > datetime()\n"
            "MATCH (a)-[:HAS_CREDENTIAL]->(c:EntraIDCertificate)\n"
            "WHERE c.expires_at IS NULL OR c.expires_at > datetime()\n"
            "RETURN a.application_object_id AS entity_id, {} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": [],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_critical_permission",
        "display_name": "App Registration Requesting Critical Permission",
        "description": "The app requests a permission classified as critical risk (e.g. RoleManagement.ReadWrite.Directory).",
        "remediation": "Review whether this permission is necessary and apply least-privilege.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[req:REQUESTS_PERMISSION]->(p)\n"
            "WHERE req.effective_risk_level = 'critical'\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {access: 'requested', permissions: collect(DISTINCT {permission: p.permission_name, api: p.api_name,\n"
            "         permission_type: p.permission_type, reasons: req.risk_reasons})} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "critical",
        "score": 100,
        "tags_applied": ["critical_permission"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_high_risk_permission",
        "display_name": "App Registration Requesting High-Risk Permission",
        "description": "The app requests at least one permission classified as high risk.",
        "remediation": "Review whether high-risk permissions are necessary.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[req:REQUESTS_PERMISSION]->(p)\n"
            "WHERE req.effective_risk_level = 'high'\n"
            "RETURN a.application_object_id AS entity_id,\n"
            "       {access: 'requested', permissions: collect(DISTINCT {permission: p.permission_name, api: p.api_name,\n"
            "         permission_type: p.permission_type, reasons: req.risk_reasons})} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["high_risk_permission"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_multitenant",
        "display_name": "Multi-Tenant Application",
        "description": "The app accepts sign-ins from any Azure AD tenant, widening its exposure.",
        "remediation": "Restrict sign-in audience to your organisation unless multi-tenancy is required.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)\n"
            "WHERE a.sign_in_audience IS NOT NULL AND a.sign_in_audience <> 'AzureADMyOrg'\n"
            "RETURN a.application_object_id AS entity_id, {sign_in_audience: a.sign_in_audience} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["multitenant"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "app_many_permissions",
        "display_name": "App Registration with Excessive Permissions",
        "description": "An app with more than 10 Graph API permissions has an over-broad scope.",
        "remediation": "Review and remove unnecessary permissions.",
        "platform_type": "entraid",
        "entity_type": "app_registration",
        "condition_query": (
            "MATCH (a:EntraIDAppRegistration)-[:REQUESTS_PERMISSION]->(p)\n"
            "WITH a, count(p) AS perm_count\n"
            "WHERE perm_count > $threshold\n"
            "RETURN a.application_object_id AS entity_id, {permission_count: perm_count} AS evidence"
        ),
        "condition_params": {"threshold": 10},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["excessive_permissions"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    # ── EntraID Service Principal (realized / granted permissions) ──────────
    {
        "name": "sp_critical_permission",
        "display_name": "Service Principal with Critical Permission",
        "description": "The service principal has been granted a critical-risk permission (e.g. RoleManagement.ReadWrite.Directory).",
        "remediation": "Remove the critical permission or restrict access.",
        "platform_type": "entraid",
        "entity_type": "service_principal",
        "condition_query": (
            "MATCH (s:EntraIDServicePrincipal)-[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)\n"
            "WHERE grant.effective_risk_level = 'critical'\n"
            "RETURN s.object_id AS entity_id,\n"
            "       {access: 'granted', permissions: collect(DISTINCT {permission: p.permission_name, api: p.api_name,\n"
            "         permission_type: p.permission_type, reasons: grant.risk_reasons})} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "critical",
        "score": 100,
        "tags_applied": ["critical_permission"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "sp_high_risk_permission",
        "display_name": "Service Principal with High-Risk Permission",
        "description": "The service principal has been granted a high-risk permission (e.g. Directory.ReadWrite.All).",
        "remediation": "Remove the high-risk permission or restrict access.",
        "platform_type": "entraid",
        "entity_type": "service_principal",
        "condition_query": (
            "MATCH (s:EntraIDServicePrincipal)-[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)\n"
            "WHERE grant.effective_risk_level = 'high'\n"
            "RETURN s.object_id AS entity_id,\n"
            "       {access: 'granted', permissions: collect(DISTINCT {permission: p.permission_name, api: p.api_name,\n"
            "         permission_type: p.permission_type, reasons: grant.risk_reasons})} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["high_risk_permission"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    # ── Generic / cross-platform (Persona anchors) ─────────────────────────
    {
        "name": "principal_has_critical_persona_finding",
        "display_name": "Persona with Critical Risk on Any Platform",
        "description": "This persona has at least one critical finding on one of its platform identities.",
        "remediation": "Investigate and remediate the critical finding on the platform identity.",
        "platform_type": None,
        "entity_type": "persona",
        "condition_query": (
            "MATCH (i:Persona)-[:HAS_IDENTITY|HAS_REGISTRATION]->(arm)-[:HAS_FINDING]->(f:RiskFinding {risk_level: 'critical'})\n"
            "RETURN DISTINCT i.id AS entity_id,\n"
            "       {arm_type: head([l IN labels(arm) WHERE l STARTS WITH 'EntraID' OR (l STARTS WITH 'AD' AND l <> 'ADObject')]), rule: f.rule_name} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "critical",
        "score": 100,
        "tags_applied": [],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "principal_has_high_persona_finding",
        "display_name": "Persona with High Risk on Any Platform",
        "description": "This persona has at least one high-severity finding on one of its platform identities.",
        "remediation": "Investigate the high-severity finding on the platform identity.",
        "platform_type": None,
        "entity_type": "persona",
        "condition_query": (
            "MATCH (i:Persona)-[:HAS_IDENTITY|HAS_REGISTRATION]->(arm)-[:HAS_FINDING]->(f:RiskFinding {risk_level: 'high'})\n"
            "RETURN DISTINCT i.id AS entity_id,\n"
            "       {arm_type: head([l IN labels(arm) WHERE l STARTS WITH 'EntraID' OR (l STARTS WITH 'AD' AND l <> 'ADObject')]), rule: f.rule_name} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": [],
        "requires_rule_ids": [],
        "enabled": True,
    },
    # ── EntraID User / Group (directory data: user_type, MEMBER_OF, OWNED_BY) ─
    # These rules use ONLY the directory facts we actually collect today:
    # user_type (Member/Guest), group security_enabled/mail_enabled, MEMBER_OF
    # edges, and workload OWNED_BY edges. Role assignments, MFA state and sign-in
    # activity are NOT collected yet, so privilege/MFA-based user rules stay
    # disabled below until that data lands.
    {
        "name": "user_guest_owns_app",
        "display_name": "Guest User Owns an App Registration",
        "description": "An external guest user is an owner of one or more app registrations, giving an outside identity control over a workload.",
        "remediation": "Transfer app ownership to an internal user and review the guest's access.",
        "platform_type": "entraid",
        "entity_type": "user",
        "condition_query": (
            "MATCH (p:Persona {kind: 'workload'})-[:OWNED_BY]->(u:EntraIDUser)\n"
            "WHERE u.user_type = 'Guest'\n"
            "WITH u, count(DISTINCT p) AS owned_apps\n"
            "RETURN u.object_id AS entity_id,\n"
            "       {upn: u.user_principal_name, owned_app_count: owned_apps} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "high",
        "score": 65,
        "tags_applied": ["guest_owner"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "user_guest_in_security_group",
        "display_name": "Guest User in a Security Group",
        "description": "An external guest user is a member of a security-enabled group, which can grant access to resources and roles.",
        "remediation": "Confirm the guest requires this access; remove from the security group if not.",
        "platform_type": "entraid",
        "entity_type": "user",
        "condition_query": (
            "MATCH (u:EntraIDUser)-[:MEMBER_OF]->(g:EntraIDGroup)\n"
            "WHERE u.user_type = 'Guest' AND g.security_enabled = true\n"
            "WITH u, collect(DISTINCT g.display_name) AS groups\n"
            "RETURN u.object_id AS entity_id,\n"
            "       {upn: u.user_principal_name, security_groups: groups} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["guest_in_security_group"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "group_security_with_guest_members",
        "display_name": "Security Group with Guest Members",
        "description": "A security-enabled group contains external guest users, extending access-granting membership beyond the organisation.",
        "remediation": "Review guest membership of this security group and remove unnecessary external members.",
        "platform_type": "entraid",
        "entity_type": "group",
        "condition_query": (
            "MATCH (g:EntraIDGroup)<-[:MEMBER_OF]-(u:EntraIDUser)\n"
            "WHERE g.security_enabled = true AND u.user_type = 'Guest'\n"
            "WITH g, count(DISTINCT u) AS guest_count\n"
            "RETURN g.object_id AS entity_id,\n"
            "       {group: g.display_name, guest_member_count: guest_count} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "medium",
        "score": 40,
        "tags_applied": ["guest_in_security_group"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    {
        "name": "group_owns_app",
        "display_name": "Group Owns an App Registration",
        "description": "An app registration is owned by a group rather than named individuals, diffusing accountability for the workload.",
        "remediation": "Assign at least one named individual owner so accountability is clear.",
        "platform_type": "entraid",
        "entity_type": "group",
        "condition_query": (
            "MATCH (p:Persona {kind: 'workload'})-[:OWNED_BY]->(g:EntraIDGroup)\n"
            "WITH g, count(DISTINCT p) AS owned_apps\n"
            "RETURN g.object_id AS entity_id,\n"
            "       {group: g.display_name, owned_app_count: owned_apps} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "low",
        "score": 15,
        "tags_applied": ["group_owner"],
        "requires_rule_ids": [],
        "enabled": True,
    },
    # ── Future rules (disabled until data is available) ────────────────────
    {
        "name": "user_permanent_global_admin",
        "display_name": "User with Permanent Global Administrator Role",
        "description": "A user with a permanently assigned Global Administrator role is Critical risk.",
        "remediation": "Convert to Privileged Identity Management (PIM) eligible assignment.",
        "platform_type": "entraid",
        "entity_type": "user",
        "condition_query": (
            "MATCH (u:EntraIDUser)-[:HAS_ROLE]->(r:EntraIDRole)\n"
            "WHERE r.role_name = 'Global Administrator' AND r.assignment_type = 'permanent'\n"
            "RETURN u.object_id AS entity_id, {role: r.role_name} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "critical",
        "score": 100,
        "tags_applied": ["has_privileged_role"],
        "requires_rule_ids": [],
        "enabled": False,
    },
    {
        "name": "user_mfa_disabled_privileged",
        "display_name": "Privileged User with MFA Disabled",
        "description": "A user with a privileged role and MFA disabled is Critical risk.",
        "remediation": "Enable MFA for all privileged users immediately.",
        "platform_type": "entraid",
        "entity_type": "user",
        "condition_query": (
            "MATCH (u:EntraIDUser)\n"
            "WHERE u.object_id IN $prerequisite_entity_ids\n"
            "  AND u.mfa_enabled = false\n"
            "RETURN u.object_id AS entity_id, {} AS evidence"
        ),
        "condition_params": {},
        "risk_level": "critical",
        "score": 100,
        "tags_applied": [],
        "requires_rule_ids": [],
        "enabled": False,
    },
]


# App privilege is scored independently from governance and credential hygiene.
for _rule in BUILTIN_RULES:
    if _rule["name"] in {"app_critical_permission", "app_high_risk_permission"}:
        _rule["tags_applied"] = [*_rule["tags_applied"], "requested_permission"]
        _rule["risk_level"] = "low"
        _rule["score"] = 15
        _rule["description"] += " Requested but ungranted permissions are informational Low risk."
        _rule["condition_query"] = _rule["condition_query"].replace(
            "RETURN a.application_object_id",
            "AND NOT EXISTS { MATCH (a)<-[:REALIZES]-(:EntraIDServicePrincipal)"
            "-[:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p) }\nRETURN a.application_object_id",
        )

# Grants can exist even when an app no longer declares the permission. Preserve
# requested versus granted evidence rather than treating requests as consent.
for _level, _score in (("critical", 100), ("high", 65)):
    BUILTIN_RULES.append(
        {
            "name": f"app_granted_{_level}_permission",
            "display_name": f"App Registration with Granted {_level.title()} Permission",
            "description": "A linked service principal has an observed privileged permission grant.",
            "remediation": "Review the grant and remove unnecessary access from the enterprise application.",
            "platform_type": "entraid",
            "entity_type": "app_registration",
            "condition_query": (
                "MATCH (a:EntraIDAppRegistration)<-[:REALIZES]-(s:EntraIDServicePrincipal)"
                "-[grant:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)\n"
                "WHERE grant.effective_risk_level = $level\n"
                "RETURN a.application_object_id AS entity_id, {access: 'granted', permissions: collect(DISTINCT {"
                "permission: p.permission_name, permission_type: p.permission_type, api: p.api_name, "
                "service_principal_id: s.object_id, reasons: grant.risk_reasons})} AS evidence"
            ),
            "condition_params": {"level": _level},
            "risk_level": _level,
            "score": _score,
            "tags_applied": ["privilege", "granted_permission"],
            "requires_rule_ids": [],
            "enabled": True,
        }
    )


# Permission-bearing rules read the per-grant `effective_risk_level` written by the
# permission statement resolver (never the permission node, whose risk_level is only
# the observed max across all grants).


from app.integrations.azure.rules import RULES as AZURE_RULES

BUILTIN_RULES.extend(AZURE_RULES)

from app.integrations.azure_devops.rules import RULES as DEVOPS_RULES

BUILTIN_RULES.extend(DEVOPS_RULES)


from app.db.control_rules import control_rules

for _rule in BUILTIN_RULES:
    tags = _rule["tags_applied"]
    _rule["risk_category"] = (
        "security" if "requested_permission" in tags else
        "privilege" if "privilege" in tags else
        "hygiene" if _rule["entity_type"] == "app_registration" else "security"
    )
    _rule["evaluation_stage"] = (
        "summary" if _rule["entity_type"] == "persona" else
        "relationship" if "HAS_FINDING" in _rule["condition_query"] else "direct"
    )
    if _rule["platform_type"] == "entraid":
        for alias in ("a","s","u","g"):
            field = "application_object_id" if alias == "a" else "object_id"
            key = f"RETURN {alias}.{field} AS entity_id,"
            _rule["condition_query"] = _rule["condition_query"].replace(
                key, key + f" {alias}.source_platform_id AS source_platform_id,"
            )

BUILTIN_RULES.extend(control_rules())

from app.integrations.active_directory.rules import RULES as ACTIVE_DIRECTORY_RULES

BUILTIN_RULES.extend(ACTIVE_DIRECTORY_RULES)

from app.integrations.aws.rules import RULES as AWS_RULES

BUILTIN_RULES.extend(AWS_RULES)


SEEDS = {rule["name"]: rule for rule in BUILTIN_RULES}

# Settings the startup refresh never touches. Other fields follow the seed until the user
# rewrites them, which is recorded per rule in `customized_fields`.
TUNABLE = ("requires_rule_ids", "risk_level", "score", "condition_params", "enabled")


def differs_from_seed(rule) -> bool:
    """Whether a built-in rule was changed, apart from being switched on or off."""
    seed = SEEDS.get(rule.name) if rule.builtin else None
    return bool(seed) and any(getattr(rule, f) != value for f, value in seed.items() if f != "enabled")
