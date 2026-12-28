"""AWS risk rules: ordinary editable Cypher over the facts that `access.summarize` stores."""

RULES = []
OWN_ROLE = "coalesce(n.role_kind, '') <> 'service_linked'"  # AWS defines service-linked roles; nobody can change them


def rule(name, title, level, entity, query, evidence, description, remediation, category="security", **params):
    RULES.append({
        "name": "aws_" + name, "display_name": title, "description": description, "remediation": remediation,
        "platform_type": "aws", "entity_type": entity,
        "condition_query": f"{query}\nRETURN n.object_id AS entity_id, n.source_platform_id AS source_platform_id, "
                           f"{{account:n.account_id, {evidence}}} AS evidence",
        "condition_params": params, "risk_level": level,
        "score": {"critical": 100, "high": 75, "medium": 50, "low": 15}[level],
        "tags_applied": ["aws"], "requires_rule_ids": [], "enabled": True,
        "risk_category": category, "evaluation_stage": "direct",
    })


# ── The root user ────────────────────────────────────────────────────────────
rule(
    "root_access_key", "The root user has an access key", "critical", "account",
    "MATCH (n:AWSAccount) WHERE n.root_active_keys > 0", "keys:n.root_active_keys",
    "Whoever holds this key can do anything in the account. In a member account only organization policies limit it.",
    "Delete the access keys of the root user and use roles instead.",
)
rule(
    "root_without_mfa", "The root user signs in without MFA", "high", "account",
    "MATCH (n:AWSAccount) WHERE n.root_mfa_enabled = false", "last_used:n.root_last_used",
    "The root user has no second factor. Where root credentials were removed centrally there is nothing to protect.",
    "Turn on MFA for the root user, or remove its credentials with centralized root access.",
)

# ── Administrators and ways to become one ────────────────────────────────────
rule(
    "admin_access_key", "Administrator with a permanent access key", "high", "user",
    "MATCH (n:AWSIAMUser)-[:HAS_CREDENTIAL]->(k:AWSAccessKey) WHERE n.is_admin AND k.active\n"
    "WITH n, collect({key:k.name, created:k.created_at, last_used:k.last_used}) AS keys", "keys:keys",
    "An access key does not expire and needs no second factor. This one gives full control of the account.",
    "Replace the key with a role, or take the administrator rights away from the user.", "privilege",
)
rule(
    "can_become_admin", "Can make itself administrator", "high", "object",
    f"MATCH (n:AWSObject) WHERE n.can_escalate AND {OWN_ROLE}", "ways:n.escalation",
    "This identity is not an administrator, but the listed actions let it change its own permissions or act as an "
    "administrator.",
    "Limit these actions to specific resources, or set a permissions boundary.", "privilege",
)

# ── Sign-in and keys ─────────────────────────────────────────────────────────
rule(
    "console_without_mfa", "Console sign-in without MFA", "high", "user",
    "MATCH (n:AWSIAMUser) WHERE n.password_enabled AND NOT n.mfa_enabled",
    "last_sign_in:n.password_last_used, administrator:n.is_admin",
    "A password alone is enough to sign in as this user.", "Turn on MFA, or remove the password if nobody signs in with it.",
)
rule(
    "unused_access_key", "Unused access key", "medium", "access_key",
    "MATCH (n:AWSAccessKey) WHERE n.active AND coalesce(n.last_used, n.created_at) < toString(datetime() - duration({days: $days}))",
    "user:n.user_name, created:n.created_at, last_used:n.last_used",
    "The key is active but was not used for a long time.", "Deactivate the key, and delete it when nothing breaks.",
    "hygiene", days=90,
)
rule(
    "old_access_key", "Access key was never replaced", "low", "access_key",
    "MATCH (n:AWSAccessKey) WHERE n.active AND n.created_at < toString(datetime() - duration({days: $days}))",
    "user:n.user_name, created:n.created_at, last_used:n.last_used",
    "The older a key is, the more places may hold a copy of it.", "Replace the key, or better, use a role.",
    "hygiene", days=365,
)

# ── Trust ────────────────────────────────────────────────────────────────────
rule(
    "role_trusts_anyone", "Anyone can use this role", "critical", "role",
    "MATCH (n:AWSIAMRole) WHERE n.trusts_anyone", "administrator:n.is_admin",
    "The trust policy lets in every AWS account, with no condition that limits who.",
    "Name the accounts or roles that need it in the trust policy.", "exposure",
)
rule(
    "role_trusts_outside_without_external_id", "Another organization can use this role without an external ID", "medium", "role",
    "MATCH (n:AWSIAMRole) WHERE size(coalesce(n.outside_accounts_without_external_id, [])) > 0",
    "accounts:n.outside_accounts_without_external_id, administrator:n.is_admin",
    "The trust policy names an account that is not known to belong to the same organization. If it belongs to a "
    "service provider, another customer of theirs could have the provider use this role.",
    "Ask the provider for an external ID and require it with sts:ExternalId. Remove trusts nobody needs.", "exposure",
)
rule(
    "oidc_without_subject", "External sign-in not limited to one workload", "high", "role",
    "MATCH (n:AWSIAMRole) WHERE n.oidc_without_subject", "administrator:n.is_admin",
    "The role accepts any token of the identity provider. With a public provider, such as GitHub, that includes "
    "other people's repositories.",
    "Add a condition on the subject (sub) of the token to the trust policy.", "exposure",
)

# ── Resources ────────────────────────────────────────────────────────────────
rule(
    "resource_open_to_anyone", "Open to every AWS account", "critical", "resource",
    "MATCH (n:AWSResource) WHERE n.open_to_anyone", "type:n.object_type, region:n.region",
    "The resource's own policy lets in every AWS account, with no condition that limits who.",
    "Name the accounts or roles that need it in the resource policy.", "exposure",
)
rule(
    "resource_open_outside", "Open to an account outside the organization", "medium", "resource",
    "MATCH (n:AWSResource) WHERE size(coalesce(n.outside_accounts, [])) > 0",
    "type:n.object_type, region:n.region, accounts:n.outside_accounts",
    "The resource's own policy names an account that is not known to belong to the same organization.",
    "Check that the account is still a partner, and remove it if not.", "exposure",
)
rule(
    "reads_every_secret", "Can read every secret in the account", "medium", "object",
    f"MATCH (n:AWSObject) WHERE n.read_secret_all AND n.read_secret_count >= $minimum AND NOT n.is_admin AND {OWN_ROLE}",
    "secrets:n.read_secret_count",
    "This identity is not an administrator but can read all secrets, including those added later.",
    "List the secrets it needs in its policy, or select them by tag.", "privilege", minimum=3,
)
rule(
    "secret_not_rotated", "Secret is not rotated", "low", "secret",
    "MATCH (n:AWSSecret) WHERE NOT coalesce(n.rotation_enabled, false) AND n.owning_service IS NULL\n"
    "AND coalesce(n.last_changed, n.created_at) < toString(datetime() - duration({days: $days}))",
    "last_changed:n.last_changed, region:n.region",
    "Automatic rotation is off and the value was not changed for a long time.",
    "Turn on rotation, or change the value on a schedule.", "hygiene", days=365,
)
