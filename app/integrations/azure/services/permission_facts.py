"""Resolve one person or resource on demand, with every grant that explains it.

Nothing is stored: risk rules and lists follow the graph (see ``role_grants``)."""

import json
from collections import defaultdict

from ..neo4j_batch_service import parent
from .access_resolver import paths, resolve


def directory(graph, cfg, roots, *, upward=False):
    """Expand only the identities relevant to the requested grants.

    In a tenant with millions of membership edges, scanning every edge here
    would exhaust the worker before the first result was returned.
    """
    nodes = {}
    groups = defaultdict(set)
    linked = cfg["linked_platform_id"]
    frontier = set(roots)
    labels = ("EntraIDUser", "EntraIDGroup", "EntraIDServicePrincipal")
    projection = """RETURN n.object_id AS id,n.display_name AS name,n.app_id AS app,
      coalesce(n.user_type='Guest',false) AS guest, n:EntraIDGroup AS is_group"""
    ids = sorted(frontier)
    for label in labels:
        for i in range(0, len(ids), 1000):
            for row in graph.execute_query(
                f"""UNWIND $ids AS id
                MATCH (n:{label} {{source_platform_id:$linked,object_id:id}}) """
                + projection,
                {"linked": linked, "ids": ids[i : i + 1000]},
            ):
                nodes[row["id"]] = row
    if not cfg["groups"]:
        return nodes, groups
    if not upward:
        frontier = {pid for pid, n in nodes.items() if n["is_group"]}
    seen = set()
    while frontier:
        seen.update(frontier)
        ids = sorted(frontier)
        frontier = set()
        for label in labels if upward else ("EntraIDGroup",):
            direction = "-[edge:MEMBER_OF]->" if upward else "<-[edge:MEMBER_OF]-"
            for i in range(0, len(ids), 250):
                query = (
                    f"""UNWIND $ids AS id
                MATCH (root:{label} {{source_platform_id:$linked,object_id:id}}){direction}(n {{source_platform_id:$linked}})
                WHERE n.object_id IS NOT NULL AND NOT EXISTS {{
                    MATCH (d:DirectoryCoverage {{source_platform_id:$linked}})
                    WHERE d.scan_marker IS NOT NULL AND coalesce(edge.scan_marker,'')<>d.scan_marker
                }} """
                    + projection
                    + ",id AS root"
                )
                for row in graph.execute_query(
                    query, {"linked": linked, "ids": ids[i : i + 250]}
                ):
                    pid = row["id"]
                    nodes[pid] = row
                    child, parent_id = (
                        (row["root"], pid) if upward else (pid, row["root"])
                    )
                    groups[child].add(parent_id)
                    if row["is_group"] and pid not in seen:
                        frontier.add(pid)
    return nodes, groups


class Evidence:
    def __init__(self, graph, p, sub):
        self.roles = {}
        self.permission_cache = {}
        self.assignments = defaultdict(list)
        self.denies = defaultdict(list)
        self.parents = {}
        args = {"p": p, "sub": sub}
        for row in graph.execute_query(
            """MATCH (s:AzureSubscription {source_platform_id:$p,subscription:$sub})
            RETURN s.arm_id AS arm,s.parent AS parent""",
            args,
        ):
            self.parents[row["arm"]] = row["parent"]
        # Role definitions are stored once per tenant (keyed by GUID). Read just
        # the definitions referenced by assignments observed here.
        for record in graph.execute_query(
            """MATCH (s:AzureSubscription {source_platform_id:$p,subscription:$sub})-[:OBSERVED]->(a)
            WHERE a:AzureRoleAssignment OR a:AzureDenyAssignment
            RETURN a:AzureRoleAssignment AS assignment,a.detail AS detail""",
            args,
        ):
            data = json.loads(record["detail"])
            by_scope = self.assignments if record["assignment"] else self.denies
            by_scope[data["scope"].lower()].append(data)
        keys = {
            a["roleDefinitionId"].lower()
            for grants in self.assignments.values()
            for a in grants
        }
        for row in graph.execute_query(
            """UNWIND $keys AS role
            WITH role,'/providers/microsoft.authorization/roledefinitions/'+last(split(role,'/')) AS shared
            OPTIONAL MATCH (r:AzureObject:AzureRoleDefinition {source_platform_id:$p,arm_id:shared})
            RETURN role, r.detail AS detail""",
            dict(args, keys=list(keys)),
        ):
            if row["detail"]:
                self.roles[row["role"]] = json.loads(row["detail"])
        for row in graph.execute_query(
            "MATCH (m:AzureManagementGroup {source_platform_id:$p}) RETURN m.arm_id AS arm,m.parent AS parent",
            {"p": p},
        ):
            self.parents[row["arm"]] = row["parent"]

    def scopes(self, n):
        arm = n["arm_id"]
        scopes = []
        while arm and arm not in scopes:
            scopes.insert(0, arm)
            arm = self.parents.get(arm, parent(arm))
        scopes.insert(0, "/")
        return scopes

    def roots(self, n):
        ids = {
            a["principalId"].lower()
            for s in self.scopes(n)
            for a in self.assignments.get(s, ())
        }
        ids.update(
            a["objectId"].lower()
            for a in json.loads(n.get("vault", "{}")).get("accessPolicies", []) or []
        )
        return ids

    def context(self, n):
        """Scopes, grants by principal, denies and vault that apply to a target."""
        scopes = self.scopes(n)
        by_principal = defaultdict(list)
        for s in scopes:
            for a in self.assignments.get(s, ()):
                by_principal[a["principalId"].lower()].append(a)
        denies = [d for s in scopes for d in self.denies.get(s, ())]
        vault = (
            json.loads(n.get("vault", "{}"))
            if n.get("type", "").lower() == "microsoft.keyvault/vaults"
            or n.get("vault")
            else None
        )
        policies = set()
        if vault and vault.get("enableRbacAuthorization") is False:
            policies = {
                policy["objectId"].lower()
                for policy in vault.get("accessPolicies", []) or []
            }
        return scopes, by_principal, denies, vault, policies

    def resolve(self, pid, nodes, groups, n, scopes, applicable, denies, vault):
        complete = (
            n.get("authorization_complete", False)
            and pid in nodes
            and all(a["roleDefinitionId"].lower() in self.roles for a in applicable)
        )
        return resolve(
            pid,
            groups,
            scopes,
            n.get("type", ""),
            applicable,
            self.roles,
            denies,
            vault,
            complete,
            self.permission_cache,
        )

    def evaluate(self, n, nodes, groups, principal=""):
        scopes, by_principal, denies, vault, policies = self.context(n)
        if principal:
            candidates = {principal}
        else:
            candidates = set(by_principal) | policies
            children = defaultdict(set)
            for member, parents in groups.items():
                for group in parents:
                    children[group].add(member)
            for group in candidates.copy():
                if children.get(group):
                    candidates.update(paths(group, children))
        for pid in sorted(candidates):
            membership = paths(pid, groups)
            applicable = [
                a for member in membership for a in by_principal.get(member, ())
            ]
            facts = self.resolve(
                pid, nodes, groups, n, scopes, applicable, denies, vault
            )
            for fact in facts:
                for grant in fact["grants"]:
                    grant["membership_names"] = [
                        nodes.get(member, {}).get("name") or member
                        for member in grant["path"]
                    ]
            if facts or applicable:
                yield {
                    "principal": pid,
                    "name": nodes.get(pid, {}).get("name"),
                    "resource": n["name"],
                    "uid": n["uid"],
                    "arm_id": n["arm_id"],
                    "subscription": n["subscription"],
                    "collected_at": n.get("collected_at"),
                    "coverage": n.get("coverage"),
                    "facts": facts,
                    "status": "Unknown" if not facts else None,
                    "assignments": [
                        dict(
                            a,
                            role=self.roles.get(a["roleDefinitionId"].lower(), {}).get(
                                "roleName"
                            ),
                            path=membership[a["principalId"].lower()],
                            inherited=a["scope"].lower() != n["arm_id"],
                        )
                        for a in applicable
                    ],
                }


TARGETS = """MATCH (n:AzureObject {source_platform_id:$p})
WHERE (n:AzureResource OR n:AzureResourceGroup OR n:AzureSubscription) AND n.subscription IN $subs """


def targets(graph, query, args):
    cursor = ""
    while True:
        batch = graph.execute_query(
            query + " AND n.arm_id > $after RETURN n ORDER BY n.arm_id LIMIT 250",
            dict(args, after=cursor),
        )
        yield from batch
        if len(batch) < 250:
            break
        cursor = batch[-1]["n"]["arm_id"]


def access(graph, p, cfg, uid, principal, page, size):
    args = {
        "p": p,
        "subs": cfg["subscriptions"],
        "uid": uid,
        "linked": cfg["linked_platform_id"],
    }
    if principal:
        matches = graph.execute_query(
            """MATCH (s:EntraIDServicePrincipal {source_platform_id:$linked,app_id:$principal})
            RETURN s.object_id AS id LIMIT 1""",
            dict(args, principal=principal),
        )
        if matches:
            principal = matches[0]["id"]
        nodes, groups = directory(graph, cfg, [principal], upward=True)
        args["ids"] = list(paths(principal, groups))
    elif not uid:
        return {"items": [], "more": False}
    if uid:
        rows = graph.execute_query(
            """MATCH (n:AzureObject {source_platform_id:$p,uid:$uid})
            WHERE (n:AzureResource OR n:AzureResourceGroup OR n:AzureSubscription) AND n.subscription IN $subs RETURN n""",
            args,
        )
        if not rows:
            return {"items": [], "more": False}
        n = rows[0]["n"]
        ev = Evidence(graph, p, n["subscription"])
        if not principal:
            nodes, groups = directory(graph, cfg, ev.roots(n))
        entries = ev.evaluate(n, nodes, groups, principal)
    else:

        def applicable():
            scopes = defaultdict(set)
            for row in graph.execute_query(
                """UNWIND $ids AS id
                MATCH (a:AzureObject {source_platform_id:$p,principal:id})<-[:OBSERVED]-(s:AzureSubscription)
                RETURN DISTINCT s.subscription AS sub,a.scope AS scope
                UNION
                UNWIND $ids AS id MATCH (a:AzureObject:AzureAccessPolicy {source_platform_id:$p,principal:id})
                RETURN DISTINCT a.subscription AS sub,a.parent AS scope""",
                args,
            ):
                scopes[row["sub"]].add(row["scope"])
            for sub in sorted(scopes.keys() & set(args["subs"])):
                ev = Evidence(graph, p, sub)
                applicable_scopes = scopes[sub]
                all_sub = bool(
                    set(ev.scopes({"arm_id": "/subscriptions/" + sub}))
                    & applicable_scopes
                )
                query = TARGETS + " AND n.subscription=$sub"
                if not all_sub:
                    query += " AND any(scope IN $scopes WHERE n.arm_id=scope OR n.arm_id STARTS WITH scope+'/')"
                for record in targets(
                    graph, query, dict(args, sub=sub, scopes=list(applicable_scopes))
                ):
                    yield from ev.evaluate(record["n"], nodes, groups, principal)

        entries = applicable()
    from itertools import islice

    results = list(islice(entries, (page - 1) * size, page * size + 1))
    return {"items": results[:size], "more": len(results) > size}
