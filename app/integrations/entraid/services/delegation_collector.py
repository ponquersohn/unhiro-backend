"""Read complete grants and current, scoped directory-role assignments."""

import asyncio
from types import SimpleNamespace


async def pages(collector, path, response_type=None, transform=None):
    url = path if path.startswith("https://") else collector.graph.base_url + path
    rows = []
    visited = set()
    while url:
        if url in visited:
            raise RuntimeError("Graph pagination repeated a continuation URL")
        visited.add(url)
        page = await collector._fetch_delta_page(url, response_type)
        if page is None or page.value is None:
            raise RuntimeError("Microsoft Graph returned an incomplete collection")
        for obj in page.value:
            value = transform(obj) if transform else obj
            if value is not None:
                rows.append(value)
        url = page.odata_next_link
    return rows


async def collect_role_context(collector, relevant_user_ids=None):
    assignments = await pages(
        collector,
        "/roleManagement/directory/roleAssignments?$select=id,principalId,roleDefinitionId,directoryScopeId",
        transform=lambda a: SimpleNamespace(
            id=a.id,
            principal_id=a.principal_id,
            role_definition_id=getattr(a, "role_definition_id", None),
            directory_scope_id=a.directory_scope_id,
            app_scope_id=getattr(a, "app_scope_id", None),
            role_definition=a.role_definition,
            principal=a.principal,
        ),
    )
    if any(a.role_definition is None for a in assignments):
        definitions = await pages(
            collector,
            "/roleManagement/directory/roleDefinitions?$select=id,templateId,displayName,isBuiltIn",
        )
        by_id = {definition.id: definition for definition in definitions}
        for assignment in assignments:
            if assignment.role_definition is None:
                assignment.role_definition = by_id.get(assignment.role_definition_id) or SimpleNamespace(
                    id=assignment.role_definition_id or "unknown",
                    template_id=None,
                    display_name="Unresolved directory role",
                    is_built_in=False,
                )
    from app.integrations.entraid.services.delegated_risk import RELEVANT_ROLE_TEMPLATES

    # Read-only/unrelated built-in roles do not establish control-plane access.
    # Keep every custom role so unsupported authorization stays Unknown.
    assignments = [
        a
        for a in assignments
        if a.role_definition is None
        or not a.role_definition.is_built_in
        or (a.role_definition.template_id or a.role_definition.id) in RELEVANT_ROLE_TEMPLATES
    ]
    principal_ids = sorted({a.principal_id for a in assignments if a.principal is None and a.principal_id})
    principals = {}
    for start in range(0, len(principal_ids), 1000):
        for principal in await collector.fetch_directory_objects_by_ids(
            principal_ids[start : start + 1000], types=["user", "group"]
        ):
            principals[principal.id] = principal
    for assignment in assignments:
        if assignment.principal is None:
            assignment.principal = principals.get(assignment.principal_id)
    groups = {}
    semaphore = asyncio.Semaphore(4)

    async def group_members(group_id):
        async with semaphore:
            return group_id, await pages(
                collector,
                f"/groups/{group_id}/transitiveMembers/microsoft.graph.user?$select=id&$top=999&$count=true",
                transform=lambda u: (
                    SimpleNamespace(id=u.id) if relevant_user_ids is None or u.id in relevant_user_ids else None
                ),
            )

    group_ids = {
        a.principal_id for a in assignments if getattr(a.principal, "odata_type", None) == "#microsoft.graph.group"
    }
    for group_id, members in await asyncio.gather(*(group_members(g) for g in group_ids)):
        groups[group_id] = [u.id for u in members]
    rows = []
    for assignment in assignments:
        definition = assignment.role_definition
        if assignment.principal is None:
            # getByIds is intentionally restricted to current users/groups;
            # service principals and deleted objects do not have user roles.
            continue
        if not definition or not assignment.principal_id:
            raise RuntimeError("Directory role definition/principal information is incomplete")
        kind = getattr(assignment.principal, "odata_type", None)
        if kind == "#microsoft.graph.group":
            principals = groups[assignment.principal_id]
        elif kind == "#microsoft.graph.user":
            principals = [assignment.principal_id]
        elif kind == "#microsoft.graph.servicePrincipal":
            continue
        else:
            raise RuntimeError("Unrecognized directory role principal type")
        for user_id in principals:
            if relevant_user_ids is not None and user_id not in relevant_user_ids:
                continue
            rows.append(
                {
                    "assignment_id": assignment.id
                    or f"{assignment.principal_id}:{definition.id}:{assignment.directory_scope_id}",
                    "user_id": user_id,
                    "template_id": definition.template_id or definition.id,
                    "role_name": definition.display_name,
                    "is_builtin": bool(definition.is_built_in),
                    "scope": assignment.directory_scope_id or assignment.app_scope_id or "unknown",
                    "via_group_id": assignment.principal_id if kind == "#microsoft.graph.group" else None,
                }
            )
    return rows


async def resolve_objects(collector, ids, kind):
    if kind == "users":
        result = {id: None for id in ids}
        ordered = sorted(set(ids))
        for start in range(0, len(ordered), 1000):
            for obj in await collector.fetch_directory_objects_by_ids(ordered[start : start + 1000], types=["user"]):
                if obj.id in result and getattr(obj, "odata_type", None) == "#microsoft.graph.user":
                    result[obj.id] = obj
        return result
    semaphore = asyncio.Semaphore(6)

    async def one(object_id):
        async with semaphore:
            try:
                obj = await collector._fetch_delta_page(
                    collector.graph.base_url + f"/{kind}/{object_id}"
                )
            except Exception as exc:
                if getattr(exc, "response_status_code", None) == 404 or getattr(exc, "status_code", None) == 404:
                    return object_id, None
                raise
            if obj is None:
                raise RuntimeError(f"Missing {kind} object in grant snapshot")
            return object_id, obj

    return dict(await asyncio.gather(*(one(i) for i in sorted(set(ids)))))
