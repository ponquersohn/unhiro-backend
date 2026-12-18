"""What each Azure rule means and what to do about it: name -> (description, remediation)."""

_LEAST = "Remove the assignment, or replace it with a narrower role at the smallest scope that still works."
_GUEST = "Confirm the guest still needs this access. If not, remove the assignment or the group membership that provides it."
_READERS = (
    "Remove access that is not needed, and rotate secrets that may have been exposed."
)

TEXTS = {
    "guest_subscription_owner": (
        "A guest account is Owner of a subscription, directly or through a group. Someone outside the organisation can "
        "change every resource in it and give access to others.",
        _GUEST,
    ),
    "workload_read_secrets": (
        "A service principal or managed identity can retrieve secret values from a Key Vault. "
        "Compromise of this identity could expose credentials used by other systems.",
        "Limit secret reads to the secrets the workload needs. Review group memberships and inherited roles.",
    ),
    "workload_modify_secrets": (
        "A service principal or managed identity can create secrets or set new versions of existing secrets. "
        "Changing a value can disrupt workloads that use it.",
        "Restrict secret writes to approved provisioning or rotation identities. Review recent secret versions.",
    ),
    "workload_modify_vault_access": (
        "A service principal or managed identity can assign roles on an RBAC vault or change a legacy vault's "
        "access policies. It could grant itself or another identity access to secret values.",
        "Restrict role assignments and policy changes to designated administrators. Review inherited access.",
    ),
    "workload_list_secrets": (
        "A service principal or managed identity can list secret names and metadata in an Azure Key Vault. "
        "These details can reveal which credentials exist. Reading secret values requires separate access.",
        "Check whether the workload needs to enumerate secrets. If it only uses known secret names, "
        "remove List from the access policy or narrow the role assignment. Check inherited group access.",
    ),
    "guest_secret_read": (
        "A guest account can read the secrets in one or more key vaults, through an Azure role or a vault access policy, "
        "directly or through a group.",
        _GUEST + " Rotate the secrets the guest could read.",
    ),
    "service_principal_subscription_owner": (
        "A service principal is Owner of a subscription, directly or through a group. Anyone who obtains one of its "
        "credentials controls the whole subscription.",
        _LEAST
        + " Automation rarely needs Owner; Contributor on a resource group is often enough.",
    ),
    "subscription_role_assignment": (
        "An identity can assign roles on a subscription, directly or through a group. It can give itself or anyone else "
        "any access there, so it is effectively an owner.",
        _LEAST
        + " For people who need this occasionally, use an eligible assignment in Privileged Identity Management.",
    ),
    "potential_subscription_role_assignment": (
        "An identity can activate a role in Privileged Identity Management (PIM) that lets it assign roles on a "
        "subscription. The access is not active all the time, but the identity can turn it on.",
        "Check that the eligible assignment is still needed, and that activation requires approval and MFA.",
    ),
    "legacy_policy_write": (
        "An identity can edit the access policies of a key vault that still uses them. It can add itself to a policy and "
        "read every secret, even without secret access today.",
        "Move the vault to Azure role-based access control, or remove the role that allows vault changes.",
    ),
    "group_subscription_owner": (
        "A group is Owner of a subscription. Everyone in the group has full control of it, and so does anyone who can add "
        "members.",
        "Review the members and owners of the group. Assign a narrower role, or make the assignment eligible in "
        "Privileged Identity Management.",
    ),
    "managed_identity_subscription_write": (
        "A managed identity used by an Azure resource can change resources across a whole subscription. Anyone who can run "
        "code on that resource can use this access.",
        "Limit the managed identity to the resource groups or resources that the workload manages.",
    ),
    "guest_potential_secret_read": (
        "A guest account may be able to read key vault secrets: the access must be activated first, has a condition, or "
        "could not be fully confirmed from the collected data.",
        _GUEST,
    ),
    "deep_privileged_identity": (
        "An identity can change Azure resources only because of a long chain of nested groups. Access like this is easily "
        "missed in reviews.",
        "Assign the role to a group that the identity belongs to directly, or remove the nesting.",
    ),
    "risky_credentials_secret_read": (
        "An app registration with a high-risk credential finding, such as a very old secret, can read key vault "
        "secrets. If that credential leaks, the vault secrets leak too.",
        "Rotate the credential of the app first. Then check that the app needs to read these vaults.",
    ),
    "external_owner_privileged_application": (
        "An app registration is owned by a guest, and its service principal can assign Azure roles. The guest can add a "
        "credential to the app, sign in as it and give out access.",
        "Remove the guest as an owner of the app registration, then review the Azure roles of the app.",
    ),
    "external_ownership": (
        "A guest can both change this resource and assign roles on it, which amounts to full control by someone outside "
        "the organisation.",
        _GUEST,
    ),
    "risky_service_principal_admin": (
        "A service principal that already holds high-risk or critical permissions in Entra ID can also assign roles here. "
        "One compromised app would affect both the directory and Azure.",
        "Split the duties between separate apps, or remove the Azure role or the Entra permission that is not needed.",
    ),
    "guest_role_assignment": (
        "A guest can assign roles on this resource, and so can give themselves or others any access to it.",
        _GUEST,
    ),
    "external_write": (
        "A guest can change this resource, directly or through a group.",
        _GUEST,
    ),
    "large_group_write": (
        "A large group can change this resource. Each member is a way in, and few of them are likely to need the access. "
        "The rule parameters set what counts as large.",
        "Assign the role to a smaller group that holds only the people who manage this resource.",
    ),
    "unresolved_privilege": (
        "Someone has privileged access here, but the holder was not found in the collected directory data. It may be a "
        "deleted account, or an identity from a tenant that is not collected.",
        "Look up the holder in the Azure portal. Remove the assignment if the identity no longer exists.",
    ),
    "deep_resource_privilege": (
        "Someone can change this resource only because of a long chain of nested groups. Access like this is easily missed "
        "in reviews.",
        "Assign the role to a group with direct members, or remove the nesting.",
    ),
    "external_secret_read": (
        "A guest can read the secrets in this key vault, through an Azure role or a vault access policy.",
        _GUEST + " Rotate the secrets the guest could read.",
    ),
    "risky_application_secret_read": (
        "An app with a high-risk credential finding, such as a very old secret, can read the secrets in this key vault. "
        "If that credential leaks, these secrets leak too.",
        "Rotate the credential of the app first. Then check that the app needs to read this vault.",
    ),
    "external_vault_policy_write": (
        "A guest can edit the access policies of this key vault. They can add themselves to a policy and read every "
        "secret.",
        "Remove the guest's role, or move the vault to Azure role-based access control.",
    ),
    "broad_secret_read": (
        "A large group can read the secrets in this key vault. The rule parameters set what counts as large.",
        "Give access to a smaller group that holds only the people or apps that use these secrets. "
        + _READERS,
    ),
    "public_vault": (
        "The key vault accepts connections from any network. Signing in is still required, but a stolen credential can be "
        "used from anywhere.",
        "Turn off public network access and use a private endpoint, or allow only selected networks in the vault firewall.",
    ),
    "purge_protection_disabled": (
        "Purge protection is off, so a deleted vault or secret can be permanently erased before its retention period "
        "ends. An attacker or a mistake can destroy keys for good.",
        "Turn on purge protection. This cannot be undone, so check it against your deletion process first.",
    ),
    "legacy_vault": (
        "The key vault uses access policies instead of Azure role-based access control. Policies cover the whole vault, "
        "and anyone who can edit the vault can give themselves access.",
        "Recreate the existing access as Azure roles, then switch the permission model of the vault.",
    ),
}
