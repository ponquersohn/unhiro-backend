"""Read-only, tenant-aware entity pages and stable cross-entity references."""

import json
from fastapi import HTTPException

from app.integrations.aws.resources import TYPES as AWS_RESOURCES

SPECS = {
    "azure": ("AzureObject", "uid", "Azure resource"),
    "apps": ("EntraIDAppRegistration", "app_id", "App registration"),
    "service-principals": ("EntraIDServicePrincipal", "object_id", "Service principal"),
    "users": ("EntraIDUser", "object_id", "User"),
    "groups": ("EntraIDGroup", "object_id", "Group"),
    "permissions": ("EntraIDAppRole|EntraIDOAuthScope", "permission_id", "Permission"),
    "credentials": ("EntraIDClientSecret|EntraIDCertificate", "key_id", "Credential"),
    "delegations": ("EntraIDDelegatedGrant", "grant_id", "Delegated consent"),
    "roles": ("EntraIDDirectoryRoleAssignment", "assignment_id", "Directory role assignment"),
    "tenants": ("EntraIDTenant", "tenant_id", "Tenant"),
    "personas": ("Persona", "id", "Identity"),
    "directory": ("ADObject", "object_id", "Active Directory object"),
    "aws": ("AWSObject", "object_id", "AWS object"),
    "objects": ("", "", "Object"),
}
AWS_TYPES = {
    "organization": "AWS organization", "ou": "AWS organizational unit", "account": "AWS account", "user": "IAM user",
    "role": "IAM role", "group": "IAM group", "policy": "AWS policy", "access_key": "AWS access key",
    "identity_provider": "AWS identity provider", "external": "AWS external principal",
    **{key: f"AWS {t.singular[0].lower()}{t.singular[1:]}" if not t.singular.isupper() else t.singular
       for key, t in AWS_RESOURCES.items()},
}
DIRECTORY_TYPES = {
    "user": "AD user", "computer": "AD computer", "group": "AD group", "service_account": "AD managed service account",
    "domain": "AD domain", "ou": "AD organizational unit", "container": "AD container", "builtin": "AD container",
    "gpo": "AD group policy", "external": "AD external principal", "certificate_template": "Certificate template",
    "certificate_authority": "Certificate authority", "certificate_store": "Certificate store",
}
LABEL_KINDS = {label: kind for kind, (labels, _, _) in SPECS.items() for label in labels.split("|") if label}
RELATION_LABELS = {
    "REALIZES": ("App registration", "Service principals"),
    "HAS_REGISTRATION": ("App registrations", "Workload identity"),
    "HAS_IDENTITY": ("Accounts", "Identity"),
    "OWNED_BY": ("Owners", "Owned identities"),
    "HAS_CREDENTIAL": ("Credentials", "Used by"),
    "REQUESTS_PERMISSION": ("Requested permissions", "Requested by"),
    "GRANTED_APP_ROLE": ("Application permissions", "Granted to"),
    "GRANTED_SCOPE": ("Delegated permissions", "Granted to"),
    "HAS_DELEGATED_GRANT": ("Delegated consent", "Client application"),
    "FOR_USER": ("Authorized user", "Individual consents"),
    "GRANTS_SCOPE": ("Consented scopes", "Consent grants"),
    "TO_RESOURCE": ("Resource API", "API consents"),
    "HAS_DIRECTORY_ROLE": ("Directory roles", "Assigned user"),
    "DEFINED_BY": ("Resource API", "Exposed permissions"),
    "MEMBER_OF": ("Member of", "Members"),
    "CONTAINS": ("Contains", "Contained in"),
    "HAS_AD_RIGHT": ("Rights on objects", "Principals with rights"),
    "HAS_INHERITABLE_AD_RIGHT": ("Rights on everything below", "Principals with rights on what is below"),
    "APPLIES_POLICY_TO": ("Applies to", "Group policies"),
    "TRUSTS": ("Trusts", "Trusted by"),
    "ALLOWED_TO_DELEGATE": ("Can impersonate users to", "Accounts allowed to delegate here"),
    "ALLOWED_TO_ACT": ("Can impersonate users on", "Accounts allowed to act here"),
    "CAN_READ_PASSWORD": ("Can read password of", "Can read this password"),
    "HAS_SID_HISTORY": ("Former identities", "Carried as a former identity by"),
    "PUBLISHED_BY": ("Issued by", "Published templates"),
    "HAS_POLICY": ("Policies", "Attached to"),
    "HAS_PERMISSIONS_BOUNDARY": ("Permissions boundary", "Limits"),
    "TRUSTS_PRINCIPAL": ("Can be used by", "Named by roles"),
    "ALLOWS_PRINCIPAL": ("Named in its own policy", "Named by resources"),
    "ENCRYPTED_BY": ("Encryption key", "Encrypts"),
}


def visible(var):
    return f"""(NOT ({var}:EntraIDDelegatedGrant OR {var}:EntraIDDirectoryRoleAssignment) OR EXISTS {{
        MATCH (snapshot:EntraIDConsentSnapshot {{source_platform_id:{var}.source_platform_id}})
        WHERE ({var}:EntraIDDelegatedGrant AND snapshot.snapshot_id={var}.snapshot_id)
           OR ({var}:EntraIDDirectoryRoleAssignment AND snapshot.roles_snapshot_id={var}.snapshot_id)
    }})"""


def project(var):
    return f"{{labels:labels({var}),properties:properties({var}),element_id:elementId({var})}}"


def serial(value):
    if hasattr(value, "iso_format"):
        return value.iso_format()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): serial(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [serial(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def reference(raw):
    if not raw or not raw.get("properties"):
        return None
    props = serial(raw["properties"])
    labels = raw.get("labels") or []
    kind = next((LABEL_KINDS[label] for label in labels if label in LABEL_KINDS), "objects")
    key = SPECS[kind][1]
    id = str(props.get(key) or raw.get("element_id") or "")
    if kind == "roles":
        id += "~" + str(props.get("user_id") or "")
    name = (
        props.get("display_name")
        or props.get("permission_name")
        or props.get("role_name")
        or props.get("user_principal_name")
        or props.get("name")
        or id
    )
    return {
        "kind": kind,
        "id": id,
        "name": str(name),
        "type_label": {"directory": DIRECTORY_TYPES, "aws": AWS_TYPES}.get(kind, {}).get(props.get("object_type"), SPECS[kind][2]),
        "platform_id": props.get("source_platform_id"),
        "risk_level": props.get("risk_level"),
        "subtitle": props.get("user_principal_name") or props.get("app_id") or props.get("permission_type") or props.get("arn") or id,
        "properties": props,
        "element_id": raw.get("element_id"),
        "labels": labels,
    }


def locate(neo, kind, id, platform_id=None):
    if kind not in SPECS:
        raise HTTPException(404, "Unsupported entity type")
    label, key, _ = SPECS[kind]
    params = {"id": id, "platform": platform_id}
    predicate = f"n.{key}=$id" if key else "elementId(n)=$id"
    if kind == "apps":
        predicate = "(n.app_id=$id OR n.application_object_id=$id)"
    if kind == "permissions":
        predicate = "(n.permission_id=$id OR n.permission_name=$id)"
    if kind == "roles" and "~" in id:
        params["id"], params["user"] = id.split("~", 1)
        predicate = "n.assignment_id=$id AND n.user_id=$user"
    query = f"""MATCH (n{':'+label if label else ''})
        WHERE ({predicate}) AND ($platform IS NULL OR n.source_platform_id=$platform)
          AND {visible('n')}
        RETURN {project('n')} AS node LIMIT 20"""
    refs = [reference(r["node"]) for r in neo.execute_query(query, params)]
    if not refs:
        raise HTTPException(404, "This object was not found in the current inventory snapshot.")
    if len(refs) > 1:
        return None, refs
    return refs[0], []


def assessed_page(neo, entity, offset, limit, search, relation):
    outgoing = relation == "CONTROLS"
    app, identity = ("other","n") if outgoing else ("n","other")
    # Azure access follows the assignments themselves: from an identity (and its groups)
    # to the scopes it was granted, or from an object up to everyone granted access.
    # The DISTINCT steps make Neo4j start at the identity. Without them it may scan every
    # assignment and policy first, which takes minutes.
    azure = """MATCH (n)-[:MEMBER_OF*0..6]->(g) WITH DISTINCT g MATCH (g)-[:HAS_AZURE_ASSIGNMENT]->(x)
            WITH DISTINCT x MATCH (x)-[:GRANTS_ROLE]->(role), (x)-[:AT_SCOPE]->(other)
            WHERE size(role.capabilities)>0""" if outgoing else """MATCH (n:AzureObject)<-[:CONTAINS*0..10]-()<-[:AT_SCOPE]-(x:AzureRoleAssignment)-[:GRANTS_ROLE]->(role)
            WHERE size(role.capabilities)>0 MATCH (other)-[:HAS_AZURE_ASSIGNMENT]->(x)"""
    policy = """MATCH (n)-[:MEMBER_OF*0..6]->(g) WITH DISTINCT g MATCH (g)<-[:GRANTS_TO]-(x:AzureAccessPolicy)
            WITH DISTINCT x MATCH (x)<-[:HAS_ACCESS_POLICY]-(other)
            WHERE other.legacy""" if outgoing else """MATCH (n:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(x)-[:GRANTS_TO]->(other)
            WHERE n.legacy"""
    target = "other" if outgoing else "n"
    status = f"""CASE WHEN {target}.coverage<>'Complete' OR {target}.incomplete THEN 'Stale'
                   WHEN coalesce(x.eligible,false) OR coalesce(x.conditional,false) THEN 'Potential' ELSE 'Confirmed' END"""
    azure = f"""{azure}
            UNWIND role.capabilities AS cap
            RETURN other,{status} AS confidence,collect(DISTINCT cap) AS capabilities,
                   {target}.collected_at AS collected,'Azure authorization' AS reason
            UNION ALL
            WITH n
            {policy}
            UNWIND x.capabilities AS cap
            RETURN other,{status} AS confidence,collect(DISTINCT cap) AS capabilities,
                   {target}.collected_at AS collected,'Vault access policy' AS reason"""
    prefix = f"""
        MATCH (n) WHERE elementId(n)=$eid
        CALL {{
            WITH n
            MATCH ({app}:EntraIDAppRegistration)<-[:HAS_REGISTRATION]-(:Persona)-[r:OWNED_BY]->({identity})
            WHERE {app}.source_platform_id={identity}.source_platform_id
            AND (r.application_object_id IS NULL OR r.application_object_id={app}.application_object_id)
            RETURN other,coalesce(r.confidence,'Unknown') AS confidence,
                   r.capabilities AS capabilities,r.collected_at AS collected,'Application ownership' AS reason
            UNION ALL
            WITH n
            {azure}
        }}
        WITH * WHERE $search='' OR toLower(coalesce(other.display_name,other.name,'')) CONTAINS $search
    """
    params = dict(eid=entity["element_id"],search=search.strip().lower(),offset=offset,limit=limit)
    total = neo.execute_query(prefix+" RETURN count(*) AS total",params)[0]["total"]
    rows = neo.execute_query(prefix+f"""
        RETURN {project('other')} AS node,confidence,capabilities,collected,reason
        ORDER BY confidence,elementId(other) SKIP $offset LIMIT $limit""",params)
    items = []
    for row in rows:
        other = reference(row.pop("node"))
        items.append(dict(entity=other,relation=relation,outgoing=outgoing,
                          label=row["reason"]+" · "+row["confidence"],properties=serial(row)))
    return dict(items=items,total=total,offset=offset,limit=limit)


def relationship_page(neo, entity, offset=0, limit=50, search="", relation=""):
    if relation in ("CONTROLS","CONTROLLED_BY"):
        return assessed_page(neo,entity,offset,limit,search,relation)
    prefix = f"""MATCH (n) WHERE elementId(n)=$eid
        MATCH (n)-[r]-(other)
        WHERE NOT (other:RiskFinding OR other:EntraIDConsentSnapshot)
          AND {visible('other')}
          AND ($relation='' OR type(r)=$relation)
          AND ($search='' OR any(value IN [other.display_name,other.permission_name,other.role_name,other.user_principal_name,
              other.app_id,other.object_id,other.id,other.key_id,other.grant_id,other.assignment_id]
              WHERE toLower(coalesce(toString(value),'')) CONTAINS $search))
    """
    params = {
        "eid": entity["element_id"],
        "search": search.strip().lower(),
        "relation": relation,
        "offset": offset,
        "limit": limit,
    }
    total = neo.execute_query(prefix + " RETURN count(r) AS total", params)[0]["total"]
    rows = neo.execute_query(
        prefix + f""" RETURN type(r) AS relation,startNode(r)=n AS outgoing,
        {project('other')} AS node,properties(r) AS properties
        ORDER BY type(r),coalesce(other.display_name,other.permission_name,other.role_name,other.id,''),elementId(other)
        SKIP $offset LIMIT $limit""",
        params,
    )
    items = []
    for row in rows:
        ref = reference(row["node"])
        if ref:
            label = RELATION_LABELS.get(row["relation"], (row["relation"].replace("_", " ").title(),) * 2)[
                0 if row["outgoing"] else 1
            ]
            items.append(
                {
                    "entity": ref,
                    "relation": row["relation"],
                    "label": label,
                    "outgoing": row["outgoing"],
                    "properties": serial(row["properties"]),
                }
            )
    return {"items": items, "total": total, "offset": offset, "limit": limit}


def access_data(neo, entity):
    kind = entity["kind"]
    root = "MATCH (n) WHERE elementId(n)=$eid "
    params = {"eid": entity["element_id"]}
    requested_pattern = {
        "apps": "MATCH (n)-[:REQUESTS_PERMISSION]->(p)",
        "personas": "MATCH (n)-[:HAS_REGISTRATION]->()-[:REQUESTS_PERMISSION]->(p)",
    }.get(kind)
    granted_pattern = {
        "apps": "MATCH (n)<-[:REALIZES]-(principal)-[access:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)",
        "service-principals": "MATCH (principal)-[access:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p) WHERE principal=n",
        "personas": "MATCH (n)-[:HAS_IDENTITY]->(principal)-[access:GRANTED_APP_ROLE|GRANTED_SCOPE]->(p)",
    }.get(kind)
    result = {
        "requested": [],
        "requested_total": 0,
        "granted": [],
        "granted_total": 0,
        "delegations": [],
        "delegations_total": 0,
    }
    if requested_pattern:
        result["requested_total"] = neo.execute_query(
            root + requested_pattern + " RETURN count(DISTINCT p) AS total", params
        )[0]["total"]
        result["requested"] = [
            reference(r["node"])
            for r in neo.execute_query(
                root
                + requested_pattern
                + f' RETURN DISTINCT {project("p")} AS node ORDER BY node.properties.permission_name LIMIT 200',
                params,
            )
        ]
    if granted_pattern:
        prefix = root + granted_pattern
        result["granted_total"] = neo.execute_query(prefix + " RETURN count(access) AS total", params)[0]["total"]
        rows = neo.execute_query(
            prefix
            + f""" OPTIONAL MATCH (resource:EntraIDServicePrincipal {{app_id:p.api_app_id,source_platform_id:principal.source_platform_id}}) RETURN {project('p')} AS permission,{project('principal')} AS principal,{project('resource')} AS resource,
            CASE WHEN type(access)='GRANTED_SCOPE' THEN 'Delegated' ELSE 'Application' END AS grant_type,
            coalesce(access.effective_risk_level,'unknown') AS risk_level,
            access.risk_reason AS reason
            ORDER BY grant_type,p.permission_name LIMIT 200""",
            params,
        )
        result["granted"] = [
            {
                "permission": reference(row["permission"]),
                "principal": reference(row["principal"]),
                "grant_type": row["grant_type"],
                "risk_level": row["risk_level"],
                "reason": row["reason"],
                "resource": reference(row["resource"]),
            }
            for row in rows
        ]
    pattern = {
        "apps": "MATCH (n)<-[:REALIZES]-(client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p)",
        "service-principals": "MATCH (client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p) WHERE client=n",
        "users": "MATCH (g)-[:FOR_USER]->(n) MATCH (client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p)",
        "permissions": "MATCH (client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p) WHERE p=n",
        "delegations": "MATCH (client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p) WHERE g=n",
        "personas": "MATCH (n)-[:HAS_IDENTITY]->(client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p)",
    }.get(kind)
    if kind == "personas" and entity["properties"].get("kind") == "person":
        pattern = "MATCH (n)-[:HAS_IDENTITY]->(account) MATCH (g)-[:FOR_USER]->(account) MATCH (client)-[:HAS_DELEGATED_GRANT]->(g)-[access:GRANTS_SCOPE]->(p)"
    if pattern:
        prefix = root + pattern + """ MATCH (snapshot:EntraIDConsentSnapshot {source_platform_id:g.source_platform_id})
            WHERE g.snapshot_id=snapshot.snapshot_id """
        result["delegations_total"] = neo.execute_query(prefix + " RETURN count(access) AS total", params)[0]["total"]
        rows = neo.execute_query(
            prefix + f""" OPTIONAL MATCH (g)-[:FOR_USER]->(u)
            OPTIONAL MATCH (g)-[:TO_RESOURCE]->(resource)
            OPTIONAL MATCH (u)-[:HAS_DIRECTORY_ROLE]->(role)
            WHERE {visible('role')}
            RETURN {project('g')} AS grant,{project('p')} AS permission,{project('u')} AS user,
                {project('client')} AS client,{project('resource')} AS resource,
                access.effective_risk_level AS risk_level,access.risk_reason AS reason,
                snapshot.roles_complete AS roles_complete,
                collect(DISTINCT {project('role')}) AS roles
            ORDER BY grant.properties.consent_type,permission.properties.permission_name LIMIT 200""",
            params,
        )
        result["delegations"] = [
            {
                "grant": reference(row["grant"]),
                "permission": reference(row["permission"]),
                "user": reference(row["user"]),
                "client": reference(row["client"]),
                "resource": reference(row["resource"]),
                "roles": [ref for r in row["roles"] if (ref := reference(r))],
                "risk_level": row["risk_level"] or "unknown",
                "reason": row["reason"],
                "roles_complete": row["roles_complete"],
            }
            for row in rows
        ]
    return result


def entity_details(neo, kind, id, platform_id=None):
    entity, choices = locate(neo, kind, id, platform_id)
    if choices:
        return {"entity": None, "choices": choices}
    params = {"eid": entity["element_id"]}
    if kind == "personas":
        names = neo.execute_query(
            root_query("n")
            + "MATCH (n)-[:HAS_IDENTITY|HAS_REGISTRATION]->(linked) WHERE linked.display_name IS NOT NULL RETURN linked.display_name AS name ORDER BY CASE WHEN linked:EntraIDAppRegistration THEN 0 ELSE 1 END LIMIT 1",
            params,
        )
        if names:
            entity["name"] = names[0]["name"]
    elif kind == "delegations":
        names = neo.execute_query(
            root_query("n") + "MATCH (client)-[:HAS_DELEGATED_GRANT]->(n) RETURN client.display_name AS name LIMIT 1",
            params,
        )
        if names and names[0]["name"]:
            entity["name"] = names[0]["name"] + " · consent"
    summary = neo.execute_query(
        f"""MATCH (n) WHERE elementId(n)=$eid MATCH (n)-[r]-(other)
        WHERE NOT (other:RiskFinding OR other:EntraIDConsentSnapshot) AND {visible('other')}
        RETURN type(r) AS relation,startNode(r)=n AS outgoing,count(r) AS count ORDER BY count DESC""",
        params,
    )
    findings = neo.execute_query(
        """MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) WHERE elementId(n)=$eid
        RETURN properties(f) AS finding ORDER BY f.score DESC,f.rule_name""",
        params,
    )
    parsed = []
    for row in findings:
        finding = serial(row["finding"])
        try:
            finding["evidence"] = json.loads(finding.get("evidence") or "{}")
        except (TypeError, ValueError):
            finding["evidence"] = {"detail": str(finding.get("evidence"))}
        parsed.append(finding)
    relationships = relationship_page(neo, entity, limit=12)
    access = access_data(neo, entity)
    # Ownership belongs to the workload persona, not the app definition itself.
    owners = []
    if kind == "apps":
        owners = [
            reference(row["node"])
            for row in neo.execute_query(
                root_query("n") + f"""MATCH (persona:Persona)-[:HAS_REGISTRATION]->(n)
            MATCH (persona)-[:OWNED_BY]->(owner) WHERE owner.source_platform_id=n.source_platform_id RETURN DISTINCT {project('owner')} AS node LIMIT 200""",
                params,
            )
        ]
    identities = []
    if kind == "personas":
        identities = [entity]
    elif kind in ("apps", "users", "service-principals", "directory"):
        identities = [
            reference(row["node"])
            for row in neo.execute_query(
                root_query("n")
                + f"MATCH (identity:Persona)-[:HAS_IDENTITY|HAS_REGISTRATION]->(n) RETURN DISTINCT {project('identity')} AS node LIMIT 20",
                params,
            )
        ]
    for identity in identities:
        if identity and identity["name"] == identity["id"]:
            identity["name"] = entity["name"] + (
                " · workload" if identity["properties"].get("kind") == "workload" else " · identity"
            )
    resources = []
    if kind == "permissions" and entity["properties"].get("api_app_id"):
        resources = [
            reference(row["node"])
            for row in neo.execute_query(
                f"MATCH (sp:EntraIDServicePrincipal {{app_id:$app_id}}) RETURN {project('sp')} AS node LIMIT 20",
                {"app_id": entity["properties"]["api_app_id"]},
            )
        ]
    if kind == "delegations":
        from app.services.permission_risk.engine import highest_level

        levels = [row["risk_level"] for row in access["delegations"]]
        if access["delegations_total"] > len(levels):
            levels.append("unknown")
        level = highest_level(levels)
        entity["properties"]["risk_level"] = level
        entity["properties"]["risk_score"] = {"none": 0, "low": 15, "medium": 40, "high": 65, "critical": 100}.get(
            level
        )
    return {
        "entity": entity,
        "choices": [],
        "findings": parsed,
        "relationship_summary": summary,
        "relationships": relationships,
        "access": access,
        "owners": owners,
        "identities": identities,
        "resources": resources,
    }


def root_query(var):
    return f"MATCH ({var}) WHERE elementId({var})=$eid "
