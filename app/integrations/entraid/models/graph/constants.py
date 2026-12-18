# ── Node Labels ──────────────────────────────────────────────────────────────
NODE_SERVICE_PRINCIPAL = "EntraIDServicePrincipal"   # :Identity — per-tenant account
NODE_USER = "EntraIDUser"                            # :Identity — human account
NODE_GROUP = "EntraIDGroup"                           # container, not an Identity
NODE_APP_REGISTRATION = "EntraIDAppRegistration"     # the app definition (home-tenant)
NODE_APP_ROLE = "EntraIDAppRole"                      # application-permission catalog node
NODE_OAUTH_SCOPE = "EntraIDOAuthScope"                # delegated-scope catalog node
NODE_CERTIFICATE = "EntraIDCertificate"              # :Credential
NODE_CLIENT_SECRET = "EntraIDClientSecret"           # :Credential
NODE_TENANT = "EntraIDTenant"                         # :Scope:CloudAccount boundary

# ── Relationship Types ───────────────────────────────────────────────────────
# Definition / instance arms of a workload Persona
REL_HAS_REGISTRATION = "HAS_REGISTRATION"   # Persona -> EntraIDAppRegistration
REL_REALIZES = "REALIZES"                   # ServicePrincipal -> EntraIDAppRegistration

# Permissions: requested (declared on AppReg) vs granted (realized on SP)
REL_REQUESTS_PERMISSION = "REQUESTS_PERMISSION"  # AppRegistration -> AppRole|OAuthScope
REL_GRANTED_APP_ROLE = "GRANTED_APP_ROLE"        # ServicePrincipal -> AppRole
REL_GRANTED_SCOPE = "GRANTED_SCOPE"              # ServicePrincipal -> OAuthScope
REL_DEFINED_BY = "DEFINED_BY"                    # AppRole|OAuthScope -> resource SP

# Credentials and ownership
REL_HAS_CREDENTIAL = "HAS_CREDENTIAL"   # AppRegistration|SP -> Certificate|ClientSecret
REL_OWNED_BY = "OWNED_BY"               # Persona -> owner (User|Group|SP)

# Directory membership (native EntraID mechanics — Group is a container, not :Identity)
REL_MEMBER_OF = "MEMBER_OF"             # EntraIDUser|EntraIDGroup -> EntraIDGroup

# Consent and current authorization context stay native to EntraID.
NODE_DELEGATED_GRANT = "EntraIDDelegatedGrant"
NODE_DIRECTORY_ROLE_ASSIGNMENT = "EntraIDDirectoryRoleAssignment"
REL_HAS_DELEGATED_GRANT = "HAS_DELEGATED_GRANT"
REL_FOR_USER = "FOR_USER"
REL_GRANTS_SCOPE = "GRANTS_SCOPE"
REL_HAS_DIRECTORY_ROLE = "HAS_DIRECTORY_ROLE"
