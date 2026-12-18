"""Synchronize a complete delegated-consent snapshot without a full tenant poll."""

import logging
import uuid
from types import SimpleNamespace
from app.integrations.entraid.neo4j_batch_service import Neo4jBatchService
from app.integrations.entraid.services.delegation_collector import collect_role_context, resolve_objects
from app.services.known_permissions import by_name

logger = logging.getLogger(__name__)


def scope_permission(resource, name, definition):
    """Use the same GUID for requests and grants even for legacy Power BI scopes."""
    permission_id = str(definition.id) if definition and definition.id else None
    known = by_name(resource.app_id, "Delegated", name)
    if known and (not permission_id or permission_id.lower() == known.permission_id):
        props = vars(known).copy()
        if definition and not known.description:
            props["description"] = definition.admin_consent_description or ""
        return props
    return {
        "permission_id": permission_id or f"{resource.app_id or resource.id}:{name}",
        "permission_name": name,
        "permission_type": "Delegated",
        "api_app_id": resource.app_id,
        "api_name": resource.display_name,
        "description": definition.admin_consent_description if definition else "",
        "admin_consent_required": definition.type == "Admin" if definition else True,
    }


async def sync_delegations(collector, neo4j, platform_context, grants=None):
    platform_id = platform_context["platform_id"]
    grants = await collector.collect_delegated_grants() if grants is None else grants
    roles_complete = True
    try:
        roles = await collect_role_context(collector, relevant_user_ids={g["principal_id"] for g in grants if g["consent_type"] == "Principal"})
    except Exception as exc:
        logger.warning("Delegation role context unavailable: %s", exc)
        roles, roles_complete = [], False
    logger.info("Collected role context: %d user assignments, complete=%s", len(roles), roles_complete)
    resource_ids = {g["resource_id"] for g in grants}
    resources = await resolve_objects(collector, resource_ids, "servicePrincipals")
    logger.info("Resolved %d resource APIs", len(resources))
    client_ids = {g["client_id"] for g in grants}
    known_clients = neo4j.execute_query(
        "MATCH (s:EntraIDServicePrincipal) WHERE s.source_platform_id=$platform AND s.object_id IN $ids RETURN s.object_id AS id",
        {"platform": platform_id, "ids": list(client_ids)},
    )
    missing_clients = client_ids - {r["id"] for r in known_clients}
    clients = await resolve_objects(collector, missing_clients, "servicePrincipals")
    logger.info("Resolved %d missing client service principals", len(clients))
    user_ids = {g["principal_id"] for g in grants if g["consent_type"] == "Principal"}
    users = neo4j.execute_query(
        "MATCH (u:EntraIDUser) WHERE u.source_platform_id=$platform AND u.object_id IN $ids RETURN u.object_id AS id, u.display_name AS display_name, u.user_principal_name AS upn",
        {"platform": platform_id, "ids": list(user_ids)},
    )
    user_lookup = {u["id"]: u for u in users if u["display_name"] or u["upn"]}
    logger.info("Resolving %d users with missing metadata in batches", len(user_ids - set(user_lookup)))
    missing_users = await resolve_objects(collector, user_ids - set(user_lookup), "users")
    for user_id, user in missing_users.items():
        if user is not None:
            user_lookup[user_id] = {"id": user_id, "display_name": user.display_name, "upn": user.user_principal_name}
    batch = Neo4jBatchService(neo4j)
    for object_id, obj in list(resources.items()):
        if obj is None:
            resources[object_id] = SimpleNamespace(
                id=object_id,
                app_id=None,
                display_name="Unresolved API",
                service_principal_type=None,
                account_enabled=None,
                app_role_assignment_required=None,
                oauth2_permission_scopes=[],
            )
    for object_id, obj in list(clients.items()):
        if obj is None:
            clients[object_id] = SimpleNamespace(
                id=object_id,
                app_id=None,
                display_name="Unresolved client",
                service_principal_type=None,
                account_enabled=None,
                app_role_assignment_required=None,
            )
    objects = {**resources, **clients}
    await batch.create_service_principal_nodes_batch(
        [
            {
                "id": o.id,
                "app_id": o.app_id,
                "display_name": o.display_name,
                "service_principal_type": o.service_principal_type,
                "account_enabled": o.account_enabled,
                "app_role_assignment_required": o.app_role_assignment_required,
            }
            for o in objects.values()
            if o
        ],
        platform_context,
    )
    identity_pairs = [{"object_id": obj.id, "app_id": obj.app_id} for obj in objects.values() if obj and obj.app_id]
    await batch.create_workload_persona_nodes_batch([row["app_id"] for row in identity_pairs])
    await batch.create_workload_identity_relationships_batch(identity_pairs, platform_context)
    await batch.create_realizes_relationships_batch([row["app_id"] for row in identity_pairs], platform_context)
    permissions = {}
    scopes = []
    for grant in grants:
        resource = resources.get(grant["resource_id"])
        if resource is None:
            raise RuntimeError("Delegation resource metadata is missing; prior snapshot retained")
        definitions = {scope.value: scope for scope in resource.oauth2_permission_scopes or []}
        for name in grant["scopes"]:
            permission = scope_permission(resource, name, definitions.get(name))
            permission_id = permission["permission_id"]
            permissions[permission_id] = permission
            scopes.append({"grant_id": grant["id"], "permission_id": permission_id})
    await batch.create_permission_nodes_batch(list(permissions.values()))
    snapshot_id = str(uuid.uuid4())
    from app.integrations.entraid.services.consent_snapshot import publish_consent

    publish_consent(
        neo4j,
        platform_id,
        platform_context.get("tenant_id"),
        snapshot_id,
        grants,
        scopes,
        list(user_lookup.values()),
        roles,
        roles_complete,
    )
    return {
        "grants": len(grants),
        "individual_grants": sum(g["consent_type"] == "Principal" for g in grants),
        "tenant_wide_grants": sum(g["consent_type"] == "AllPrincipals" for g in grants),
        "role_assignments": len(roles),
        "roles_complete": roles_complete,
        "role_scope": "delegated_consent_users",
        "role_users_requested": len(user_ids),
    }


async def refresh_user_role_context(collector, neo4j, platform_id):
    """Refresh user authorization context independently of a consent import."""
    users = neo4j.execute_query("""MATCH (g:EntraIDDelegatedGrant {source_platform_id:$platform})
        MATCH (s:EntraIDConsentSnapshot {source_platform_id:$platform})
        WHERE g.snapshot_id=s.snapshot_id AND g.principal_id IS NOT NULL
        RETURN DISTINCT g.principal_id AS id""",{'platform':platform_id})
    roles = await collect_role_context(collector, relevant_user_ids={row['id'] for row in users})
    from app.integrations.entraid.services.consent_snapshot import stage_roles, cleanup

    role_snapshot = str(uuid.uuid4())
    prior = neo4j.execute_query(
        "MATCH (s:EntraIDConsentSnapshot {source_platform_id:$platform}) RETURN s.roles_snapshot_id AS roles",
        {"platform": platform_id},
    )
    previous = prior[0]["roles"] if prior else None
    try:
        stage_roles(neo4j, roles, platform_id, role_snapshot)
        neo4j.execute_write(
            """MERGE (s:EntraIDConsentSnapshot {source_platform_id:$platform})
            SET s.roles_snapshot_id=$snapshot,s.roles_complete=true,s.roles_collected_at=datetime()""",
            {"platform": platform_id, "snapshot": role_snapshot},
        )
    except Exception:
        cleanup(neo4j, platform_id, role_snapshot, "EntraIDDirectoryRoleAssignment")
        raise
    cleanup(neo4j, platform_id, previous, "EntraIDDirectoryRoleAssignment")
    return len(roles)
