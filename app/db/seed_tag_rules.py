"""Built-in tag rules, reconciled on startup by `refresh_seeds.refresh_builtin_tag_rules`.

Upserted by name: fields the user changed (`customized_fields`) and `enabled` are kept.
New built-in rules start switched off.
"""

from app.integrations.entraid.services.permission_facts import MICROSOFT_TENANT_IDS

_AUDIENCE = """CASE {value}
      WHEN 'AzureADMyOrg' THEN 'single-tenant'
      WHEN 'AzureADMultipleOrgs' THEN 'multi-tenant'
      WHEN 'AzureADandPersonalMicrosoftAccount' THEN 'multi-tenant-personal'
      WHEN 'PersonalMicrosoftAccount' THEN 'personal'
      ELSE {value} END"""

BUILTIN_TAG_RULES = [
    {
        "name": "app_audience",
        "display_name": "App registration audience",
        "description": "Who can sign in to the app, from its signInAudience: single-tenant (this "
        "organisation only), multi-tenant (any organisation), multi-tenant-personal (any organisation "
        "and personal Microsoft accounts) or personal.",
        "entity_kind": "apps",
        "condition_type": "cypher",
        "conditions": [],
        "condition_query": "MATCH (e:EntraIDAppRegistration) WHERE e.sign_in_audience IS NOT NULL\n"
        "RETURN e.app_id AS entity_id, e.source_platform_id AS platform_id,\n"
        "  " + _AUDIENCE.format(value="e.sign_in_audience") + " AS audience",
        "tag_template": "audience:{audience}",
    },
    {
        "name": "service_principal_audience",
        "display_name": "Service principal audience",
        "description": "The audience of the app behind the service principal: from the app "
        "registration when it is in a collected tenant, otherwise from the service principal's own "
        "signInAudience (collected with additional attributes).",
        "entity_kind": "service-principals",
        "condition_type": "cypher",
        "conditions": [],
        "condition_query": "MATCH (e:EntraIDServicePrincipal)\n"
        "OPTIONAL MATCH (e)-[:REALIZES]->(a:EntraIDAppRegistration)\n"
        "WITH e, coalesce(a.sign_in_audience, e.sign_in_audience, e.extra_sign_in_audience) AS value\n"
        "WHERE value IS NOT NULL\n"
        "RETURN e.object_id AS entity_id, e.source_platform_id AS platform_id,\n"
        "  " + _AUDIENCE.format(value="value") + " AS audience",
        "tag_template": "audience:{audience}",
    },
    {
        "name": "service_principal_owner",
        "display_name": "Service principal owner",
        "description": "Which organisation owns the app: internal (this tenant), microsoft, or "
        "external (another organisation). Managed identities are tagged identity:managed instead.",
        "entity_kind": "service-principals",
        "condition_type": "cypher",
        "conditions": [],
        "condition_query": "MATCH (e:EntraIDServicePrincipal)\n"
        "WITH e, CASE\n"
        "  WHEN e.service_principal_type = 'ManagedIdentity' THEN 'identity:managed'\n"
        "  WHEN e.app_owner_organization_id IS NULL THEN null\n"
        "  WHEN e.app_owner_organization_id = e.source_tenant_id THEN 'owner:internal'\n"
        f"  WHEN e.app_owner_organization_id IN {sorted(MICROSOFT_TENANT_IDS)!r} THEN 'owner:microsoft'\n"
        "  ELSE 'owner:external' END AS tag\n"
        "WHERE tag IS NOT NULL\n"
        "RETURN e.object_id AS entity_id, e.source_platform_id AS platform_id, tag",
        "tag_template": "{tag}",
    },
]
