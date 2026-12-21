"""Active Directory risk rules: attack paths to the domain and weak account settings.

Ordinary editable Cypher over the facts in ``graph.py``. "Tier 0" is everything that
controls the domain: its administrative groups, domain controllers, the domain object
and AdminSDHolder, whose permissions are copied to every protected account.
"""

RULES = []

# Domain/Schema/Enterprise Admins, domain controllers, key admins; builtin Administrators
# and the operator groups that can log on to or take over a domain controller.
ADMIN_SIDS = r"S-1-5-21-.*-(498|512|516|518|519|521|526|527)|S-1-5-32-(544|548|549|550|551)|S-1-5-9"
# Everyone, Anonymous, Authenticated Users, builtin Users and Guests, Domain Users, Guests and Computers.
BROAD_SIDS = r"S-1-1-0|S-1-5-7|S-1-5-11|S-1-5-32-(545|546)|S-1-5-21-.*-(513|514|515)"
DEPTH = 8  # deepest group nesting followed

CONTROL = [
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights", "ForceChangePassword",
    "AddMember", "AddSelf", "AddKeyCredentialLink", "AddAllowedToAct", "WriteAccountRestrictions", "WriteSPN",
    "WriteGPLink",
]
WHO = "{name:p.display_name,type:p.object_type,sid:p.sid}"


def in_tier0(var):
    return f"EXISTS {{ MATCH ({var})-[:MEMBER_OF*0..{DEPTH}]->(admins:ADObject) WHERE admins.sid =~ $admins }}"


# A principal of this domain that was not found is a deleted account; its rights are leftovers.
EXISTING = ("NOT (p:ADExternalPrincipal AND EXISTS { MATCH (d:ADDomain) WHERE p.sid STARTS WITH d.sid + '-' })")
# Accounts of a domain without a trust cannot sign in here.
REACHABLE = ("(NOT p.sid STARTS WITH 'S-1-5-21-' OR "
             "EXISTS { MATCH (:ADDomain)-[:TRUSTS*0..1]-(o:ADObject) WHERE p.sid STARTS WITH o.sid + '-' })")


# Every Tier 0 account → m, with the groups that make it one → groups.
ADMINS = f"""MATCH (g:ADGroup) WHERE g.sid =~ $admins
CALL {{ WITH g MATCH (m)-[:MEMBER_OF*1..{DEPTH}]->(g) RETURN DISTINCT m }}
WITH m, collect(DISTINCT g.display_name) AS groups """

# Tier 0 objects → t
TARGETS = """CALL {
 MATCH (t:ADGroup) WHERE t.sid =~ $admins RETURN t
 UNION MATCH (t:ADComputer) WHERE t.is_domain_controller RETURN t
 UNION MATCH (t:ADDomain) RETURN t
 UNION MATCH (t:ADContainer) WHERE t.name = 'AdminSDHolder' RETURN t
}
"""

# Rights on t, its own and those it inherits → p, rights
EFFECTIVE = """CALL {
 WITH t MATCH (p:ADObject)-[r:HAS_AD_RIGHT]->(t) RETURN p, r.rights AS rights
 UNION ALL
 WITH t MATCH path = (c:ADObject)-[:CONTAINS*1..15]->(t)
 WHERE all(x IN nodes(path)[1..] WHERE NOT coalesce(x.acl_protected, false))
 MATCH (p:ADObject)-[r:HAS_INHERITABLE_AD_RIGHT]->(c)
 WHERE r.applies_to IN ['all', t.object_type] AND (NOT r.one_level OR length(path) = 1)
 RETURN p, r.rights AS rights
}
"""


def rule(name, title, level, entity, query, description, remediation, category="security", **params):
    if "$admins" in query:
        params["admins"] = ADMIN_SIDS
    if "$broad" in query:
        params["broad"] = BROAD_SIDS
    if "$control" in query:
        params["control"] = CONTROL
    RULES.append({
        "name": "ad_" + name, "display_name": title, "description": description, "remediation": remediation,
        "platform_type": "active_directory", "entity_type": entity, "condition_query": query,
        "condition_params": params, "risk_level": level,
        "score": {"critical": 100, "high": 75, "medium": 50, "low": 15}[level],
        "tags_applied": ["active_directory"], "requires_rule_ids": [], "enabled": True,
        "risk_category": category, "evaluation_stage": "direct",
    })


def found(var, evidence):
    return f"RETURN {var}.object_id AS entity_id, {var}.source_platform_id AS source_platform_id, {evidence} AS evidence"


# ── Control of Tier 0 ────────────────────────────────────────────────────────
rule(
    "dcsync", "Can copy every password in the domain (DCSync)", "critical", "object",
    f"""MATCH (p:ADObject)-[r:HAS_AD_RIGHT]->(d:ADDomain)
WHERE any(x IN r.rights WHERE x IN ['GenericAll','AllExtendedRights'])
   OR ('GetChanges' IN r.rights AND 'GetChangesAll' IN r.rights)
WITH p, d, r WHERE {EXISTING} AND NOT {in_tier0('p')}
""" + found("p", "{domain:d.display_name, rights:r.rights}"),
    "This principal is not a domain administrator but can replicate password hashes from a domain controller, "
    "including those of administrators and krbtgt.",
    "Remove the replication rights from the domain object. Directory synchronisation accounts that need them must be "
    "protected like a domain controller.", "privilege",
)
rule(
    "tier0_control", "Controls a Tier 0 object", "critical", "object",
    TARGETS + EFFECTIVE + f"""WITH p, t, [x IN rights WHERE x IN $control] AS rights WHERE size(rights) > 0
WITH p, collect(DISTINCT {{target:t.display_name, type:t.object_type, rights:rights}}) AS targets
WHERE NOT p.sid =~ $broad AND {EXISTING} AND NOT {in_tier0('p')}
""" + found("p", "{count:size(targets), targets:targets[..20]}"),
    "This principal is not an administrator but can change an administrative group, a domain controller, the domain "
    "object or AdminSDHolder, and so can make itself one.",
    "Remove the permission, or manage the principal as a Tier 0 administrator.", "privilege",
)
rule(
    "broad_control", "Everyone can take over this object", "critical", "object",
    f"""MATCH (p:ADObject) WHERE p.sid =~ $broad AND {REACHABLE}
MATCH (p)-[r:HAS_AD_RIGHT|HAS_INHERITABLE_AD_RIGHT]->(t)
WITH t, p, r, [x IN r.rights WHERE x IN $control + ['ReadLAPSPassword']] AS rights WHERE size(rights) > 0
WITH t, collect({{principal:{WHO}, rights:rights, below:r.applies_to}}) AS grants
""" + found("t", "{count:size(grants), grants:grants[..20]}"),
    "A group that contains practically every account or computer can change this object, or everything below it.",
    "Remove the permission from the broad group and grant it to a dedicated one.", "exposure",
)
rule(
    "delegation_to_tier0", "Can impersonate users to a domain controller", "critical", "object",
    f"""MATCH (p:ADObject)-[r:ALLOWED_TO_DELEGATE|ALLOWED_TO_ACT]->(t:ADComputer)
WHERE t.is_domain_controller AND NOT {in_tier0('p')}
WITH p, collect(DISTINCT {{target:t.display_name, how:type(r), services:r.services}}) AS targets
""" + found("p", "{count:size(targets), targets:targets[..20]}"),
    "Kerberos delegation lets this account sign in to a domain controller as another user, including an administrator.",
    "Remove the delegation. Mark administrators as sensitive or add them to Protected Users.", "privilege",
)
rule(
    "sid_history_admin", "Carries an administrative group in its SID history", "critical", "object",
    "MATCH (p:ADObject)-[:HAS_SID_HISTORY]->(g:ADObject) WHERE g.sid =~ $admins\n"
    "WITH p, collect(g.display_name) AS groups\n" + found("p", "{groups:groups}"),
    "The account has the rights of an administrative group without being listed as a member.",
    "Clear sIDHistory on the account and find out how the value was added.", "privilege",
)
rule(
    "foreign_admin", "Administrator from another domain", "high", "object",
    f"""MATCH (g:ADGroup) WHERE g.sid =~ $admins
CALL {{ WITH g MATCH (m)-[:MEMBER_OF*1..{DEPTH}]->(g) RETURN DISTINCT m }}
WITH m, g WHERE m.object_type IN ['user','external','computer'] AND m.sid STARTS WITH 'S-1-5-21-'
  AND NOT m.sid =~ $admins AND coalesce(m.account_enabled, true)
  AND (m:ADExternalPrincipal OR m.source_platform_id <> g.source_platform_id)
WITH m, collect(DISTINCT g.display_name) AS groups
""" + found("m", "{groups:groups}"),
    "An account of another domain is an administrator here, so whoever controls that domain also controls this one.",
    "Use an administrative account of this domain instead.", "privilege",
)

# ── Passwords that can be cracked or guessed ─────────────────────────────────
rule(
    "kerberoastable_admin", "Administrator with a crackable service password", "critical", "user",
    ADMINS + "WHERE m:ADUser AND m.account_enabled AND m.has_spn AND m.sam_account_name <> 'krbtgt'\n"
    + found("m", "{groups:groups, services:m.service_principal_names[..10], password_last_set:m.password_last_set}"),
    "Any domain user can request a service ticket for this administrator and try to crack its password offline.",
    "Remove the service principal name, or move the service to a managed service account without administrative rights.",
    "exposure",
)
rule(
    "kerberoastable", "Service account with a crackable password", "medium", "user",
    "MATCH (m:ADUser) WHERE m.account_enabled AND m.has_spn AND m.sam_account_name <> 'krbtgt'\n"
    + found("m", "{services:m.service_principal_names[..10], password_last_set:m.password_last_set}"),
    "Any domain user can request a service ticket for this account and try to crack its password offline.",
    "Use a managed service account, or a random password of at least 25 characters and AES encryption.", "exposure",
)
rule(
    "asrep_roastable", "Signs in without Kerberos pre-authentication", "high", "user",
    "MATCH (m:ADUser) WHERE m.account_enabled AND m.preauth_not_required\n"
    + found("m", "{password_last_set:m.password_last_set}"),
    "Anyone who can reach a domain controller can obtain material to crack this password offline, without an account.",
    "Turn off 'Do not require Kerberos preauthentication' and change the password.", "exposure",
)
rule(
    "password_not_required", "Account may have an empty password", "medium", "user",
    "MATCH (m:ADUser) WHERE m.account_enabled AND m.password_not_required\n"
    + found("m", "{password_last_set:m.password_last_set}"),
    "The account is exempt from the password policy, so its password may be empty.",
    "Set a password and clear the PASSWD_NOTREQD flag.", "exposure",
)
rule(
    "krbtgt_password", "krbtgt password is old", "high", "user",
    "MATCH (m:ADUser {sam_account_name:'krbtgt'}) WHERE m.password_last_set < datetime() - duration({days:$days})\n"
    + found("m", "{password_last_set:m.password_last_set}"),
    "Whoever obtained this key can keep issuing valid tickets for any user until it is changed.",
    "Change the krbtgt password twice, waiting at least 10 hours between the changes.", "hygiene", days=180,
)
rule(
    "admin_password_never_expires", "Administrator whose password never expires", "medium", "user",
    ADMINS + "WHERE m:ADUser AND m.account_enabled AND m.password_never_expires\n"
    + found("m", "{groups:groups, password_last_set:m.password_last_set}"),
    "A stolen password of this administrator stays valid indefinitely.",
    "Require regular changes, or use a managed service account.", "hygiene",
)
rule(
    "stale_admin", "Unused administrator", "high", "user",
    ADMINS + "WHERE m:ADUser AND m.account_enabled\n"
    "  AND coalesce(m.last_logon, m.created_datetime) < datetime() - duration({days:$days})\n"
    + found("m", "{groups:groups, last_logon:m.last_logon}"),
    "An enabled administrator that nobody has used for months. Misuse would go unnoticed.",
    "Remove it from administrative groups and disable it.", "hygiene", days=90,
)

# ── Computers ────────────────────────────────────────────────────────────────
rule(
    "unconstrained_delegation", "Collects the credentials of everyone who connects", "high", "object",
    "MATCH (m:ADComputer|ADUser|ADServiceAccount) WHERE m.unconstrained_delegation AND m.account_enabled\n"
    "  AND NOT coalesce(m.is_domain_controller, false)\n"
    + found("m", "{type:m.object_type, operating_system:m.operating_system, last_logon:m.last_logon}"),
    "With unconstrained delegation, tickets of users and computers that connect are stored here. Whoever controls this "
    "account can reuse them, and can make a domain controller connect.",
    "Use constrained or resource-based delegation.", "exposure",
)
rule(
    "unsupported_os", "Unsupported operating system", "medium", "computer",
    "MATCH (m:ADComputer) WHERE m.account_enabled AND m.operating_system =~ $systems\n"
    "  AND m.last_logon > datetime() - duration({days:90})\n"
    + found("m", "{operating_system:m.operating_system, last_logon:m.last_logon}"),
    "An active computer runs a Windows version that no longer gets regular security updates.",
    "Upgrade or isolate it.", "hygiene",
    systems=r"(?i).*(windows (2000|xp|vista|7|8)\b|server.{0,3} (2000|2003|2008|2012)).*",
)

# ── Domain ───────────────────────────────────────────────────────────────────
rule(
    "machine_account_quota", "Every user can add computers to the domain", "medium", "domain",
    "MATCH (d:ADDomain) WHERE d.machine_account_quota > 0\n" + found("d", "{quota:d.machine_account_quota}"),
    "Any user can create computer accounts, a common step in delegation and certificate attacks.",
    "Set ms-DS-MachineAccountQuota to 0 and delegate joining computers to a dedicated group.", "exposure",
)
rule(
    "trust_without_sid_filtering", "Trusts another forest without SID filtering", "high", "domain",
    "MATCH (d:ADDomain)-[r:TRUSTS]->(o:ADObject)\n"
    "WHERE o <> d AND NOT r.within_forest AND NOT r.sid_filtering AND NOT r.forest_transitive\n"
    "WITH d, collect(o.display_name) AS trusted\n" + found("d", "{trusted:trusted}"),
    "An administrator of the trusted domain can claim membership of groups in this one.",
    "Enable SID filtering (quarantine) on the trust.", "exposure",
)

# ── Certificate services ─────────────────────────────────────────────────────
ENROLL = f"""MATCH (t:ADCertificateTemplate)-[:PUBLISHED_BY]->(ca:ADCertificateAuthority)
WHERE NOT t.requires_manager_approval AND coalesce(t.authorized_signatures_required, 0) = 0
MATCH (p:ADObject)-[r:HAS_AD_RIGHT]->(t)
WHERE p.sid =~ $broad AND any(x IN r.rights WHERE x IN ['Enroll','AllExtendedRights','GenericAll'])
WITH t, collect(DISTINCT ca.display_name) AS authorities, collect(DISTINCT p.display_name) AS enrollees,
     coalesce(t.extended_key_usages, []) AS usages
"""
EVIDENCE = "{authorities:authorities, enrollees:enrollees, usages:usages}"
CERTIFICATE_FIX = "Require manager approval or limit enrollment to a small group, and check the certificates already issued."
rule(
    "certificate_any_subject", "Anyone can get a certificate for any user (ESC1)", "critical", "certificate_template",
    ENROLL + "WHERE (t.enrollee_supplies_subject OR t.enrollee_supplies_alternative_name)\n"
    "  AND (size(usages) = 0 OR any(x IN usages WHERE x IN $sign_in))\n" + found("t", EVIDENCE),
    "Ordinary users can request a certificate in the name of an administrator and sign in with it.",
    "Turn off 'Supply in the request'. " + CERTIFICATE_FIX, "exposure",
    sign_in=["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"],
)
rule(
    "certificate_any_purpose", "Anyone can get a certificate for any purpose (ESC2)", "high", "certificate_template",
    ENROLL + "WHERE size(usages) = 0 OR '2.5.29.37.0' IN usages\n" + found("t", EVIDENCE),
    "Certificates of this template are not limited to a use, so they can also sign in or request certificates for others.",
    "Limit the extended key usages. " + CERTIFICATE_FIX, "exposure",
)
rule(
    "certificate_agent", "Anyone can request certificates for others (ESC3)", "high", "certificate_template",
    ENROLL + "WHERE '1.3.6.1.4.1.311.20.2.1' IN usages\n" + found("t", EVIDENCE),
    "Ordinary users can become an enrollment agent and request certificates on behalf of other users.",
    CERTIFICATE_FIX, "exposure",
)
