"""Delegated-consent role mapping (Unhiro default policy data).

`PERMISSION_ROLES` maps a delegated permission to the directory roles that make
a consenting user's access tenant-wide. Turned into built-in permission risk
statements by `app/db/seed_permission_statements.py`.
"""


POLICY_VERSION = "delegation-v1"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
APP_ADMINS = {GLOBAL_ADMIN, "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "158c047a-c907-4556-b7ef-446551a6b5f7"}
ROLE_ADMINS = {GLOBAL_ADMIN, "e8611ab8-c189-46e8-94e1-60213ab1f814"}
USER_ADMINS = {GLOBAL_ADMIN, "fe930be7-5e62-47db-91af-98c3a49a38b1", "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"}
PERMISSION_ROLES = {
    "Application.ReadWrite.All": APP_ADMINS,
    "AppRoleAssignment.ReadWrite.All": APP_ADMINS | ROLE_ADMINS,
    "DelegatedPermissionGrant.ReadWrite.All": APP_ADMINS | ROLE_ADMINS,
    "RoleManagement.ReadWrite.Directory": ROLE_ADMINS,
    "User.ReadWrite.All": USER_ADMINS,
    "UserAuthenticationMethod.ReadWrite.All": USER_ADMINS,
    "Directory.ReadWrite.All": APP_ADMINS | ROLE_ADMINS | USER_ADMINS,
}
RELEVANT_ROLE_TEMPLATES = set().union(*PERMISSION_ROLES.values())


# Combination semantics now live in the generic engine; re-exported for callers.
from app.services.permission_risk.engine import highest_level  # noqa: E402,F401
