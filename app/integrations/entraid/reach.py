"""Ownership is scoped to the registration identified by the source."""

from app.services.graph.reach import MAX_GRANTS

from .services.entity_details import project

CAPABILITIES = {"application_owner": "CAN_MANAGE_CREDENTIALS"}


def supports(anchor, outgoing):
    labels = {"EntraIDUser", "EntraIDGroup", "EntraIDServicePrincipal"} if outgoing else {"EntraIDAppRegistration"}
    return bool(labels.intersection(anchor["labels"]))


def evaluate(neo, anchor, outgoing, result):
    app, owner = ("other", "n") if outgoing else ("n", "other")
    rows = neo.execute_query(
        f"""
        MATCH (n) WHERE elementId(n)=$eid
        MATCH ({app}:EntraIDAppRegistration)<-[:HAS_REGISTRATION]-(:Persona)-[r:OWNED_BY]->({owner})
        WHERE {app}.source_platform_id={owner}.source_platform_id
          AND (r.application_object_id IS NULL OR r.application_object_id={app}.application_object_id)
        RETURN {project("other")} AS node, r.confidence AS confidence,
               {app}.application_object_id AS scope, {owner}.object_id AS principal
        LIMIT $limit""",
        {"eid": anchor["element_id"], "limit": MAX_GRANTS + 1},
    )
    if len(rows) > MAX_GRANTS:
        result.limit()
    for row in rows[:MAX_GRANTS]:
        status = row["confidence"]
        result.add(
            "entraid",
            "application_owner",
            row["node"],
            status if status in ("Confirmed", "Potential") else "Unknown",
            "Application ownership",
            row["scope"],
            principal=row["principal"],
            principal_platform_id=anchor["properties"]["source_platform_id"],
            target_platform_id=anchor["properties"]["source_platform_id"],
        )
