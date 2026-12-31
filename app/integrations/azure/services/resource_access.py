"""Who can do what on one kind of Azure resource, and through which paths.

One engine for key vaults, Kubernetes clusters and storage accounts; what differs is in
`access_specs`. A path is one way a principal (application, managed identity or person)
gets access: an Azure role assignment at some scope, or something set on the resource
itself (a vault access policy, a cluster's admin groups), held directly or through a
group. A grant counts only where the resource honours it, for example account keys only
on storage accounts that accept them.

Everything is computed once from the graph and kept until the graph changes, so the
reports, the path panel and the CSV exports always agree. The vault and storage reports share the Azure reach evaluator.
The AKS report retains its cluster-specific settings model.
"""
import json
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from app.db.neo4j import get_neo4j

from .access_resolver import matches

TTL = 900
WIDE = ["management group", "subscription", "resource group"]
PEOPLE = ("person", "guest")


@dataclass(frozen=True)
class Level:
    """A class of access. `caps` maps each capability that gives it to the condition the
    resource must meet for that capability to work (None: always)."""

    field: str  # row and CSV column with the number of resources
    caps: dict[str, str | None]


@dataclass(frozen=True)
class Spec:
    slug: str
    noun: str
    plural: str
    total: str  # column with the number of resources, any access
    names: str  # CSV column with their names
    type: str  # ARM resource type, lower case
    levels: dict[str, Level]  # strongest first; a principal's level is its first
    conditions: dict[str, Callable[[dict], bool]]
    summary: Callable  # (model, rows) → metrics, findings
    # Capability → (ARM operations, whether they are data actions). Without it the
    # capabilities stored on the role definitions are used.
    operations: dict[str, tuple[tuple[str, ...], bool]] = field(default_factory=dict)
    # Grants set on the resources themselves: (neo4j, resources) → grants without a scope.
    own_grants: Callable | None = None
    own_condition: str | None = None
    # A scope below the resource (a namespace, a container) and what still works there.
    part: str | None = None
    part_levels: dict[str, str] = field(default_factory=dict)

    @property
    def reach(self):
        return [*WIDE, self.noun, *([self.part] if self.part else [])]

    @property
    def caps(self):
        return {cap for level in self.levels.values() for cap in level.caps}

    def role_caps(self, role):
        if not self.operations:
            return sorted(self.caps.intersection(role["capabilities"] or []))
        return sorted(cap for cap, (ops, data) in self.operations.items()
                      if any(matches(role["permissions"], op, data) for op in ops))

    def locate(self, arm):
        """(resource id, is it a part of it) for a scope at or below such a resource."""
        head, found, tail = (arm or "").partition("/providers/" + self.type + "/")
        if not found or not tail:
            return None, False
        name, _, below = tail.partition("/")
        return head + found + name, bool(below)


# Resources in a subscription that is gone or can no longer be read are kept in the graph
# as Unavailable; they do not count here, as in the Azure risk rules. (Stale only means
# an Azure pull is running.)
RESOURCES = """
MATCH (v:AzureResource) WHERE toLower(v.type) IN $types
AND coalesce(v.coverage, '') <> 'Unavailable' AND NOT coalesce(v.incomplete, false)
OPTIONAL MATCH (s)-[:CONTAINS*1..10]->(v)
WITH v, collect(DISTINCT elementId(s)) AS scopes
RETURN elementId(v) AS id, toLower(v.type) AS type, v.name AS name, v.arm_id AS arm_id, scopes, coalesce(v.legacy, false) AS legacy,
       v:AzureKeyVault AS vault, coalesce(v.settings_known, false) AS settings_known,
       v.local_accounts AS local_accounts, v.entra AS entra, v.azure_rbac AS azure_rbac,
       v.admin_principals AS admin_principals, v.shared_key AS shared_key, v.public_blobs AS public_blobs,
       v.source_platform_id AS platform, v.uid AS uid, v.authorization_complete AS authorization_complete,
       v.rbac AS rbac, v.vault_current AS vault_current,
       [(v)<-[:CONTAINS*0..10]-()<-[:DENIES_AT]-(d) | d.detail] AS denies"""
ROLES = """
MATCH (r:AzureRoleDefinition)
RETURN elementId(r) AS id, r.arm_id AS arm_id, r.name AS name, r.capabilities AS capabilities, r.detail AS detail"""
# One row per role, scope and status, with everyone holding it: far fewer rows to decode.
GRANTS = """
MATCH (r:AzureRoleDefinition) WHERE elementId(r) IN $roles
MATCH (r)<-[:GRANTS_ROLE]-(a:AzureRoleAssignment)-[:AT_SCOPE]->(s)
WHERE s:AzureManagementGroup OR s:AzureSubscription OR s:AzureResourceGroup
   OR any(t IN $types WHERE s.arm_id CONTAINS t)
WITH r, a, s WHERE coalesce(s.coverage, '') <> 'Unavailable'
OPTIONAL MATCH (h)-[:HAS_AZURE_ASSIGNMENT]->(a)
WITH r, s, CASE WHEN coalesce(a.eligible, false) THEN 'eligible'
                WHEN coalesce(a.conditional, false) THEN 'conditional' ELSE 'active' END AS status,
     collect(DISTINCT elementId(h)) AS holders,
     collect(DISTINCT [elementId(h), a.arm_id, a.principal, a.scope]) AS assignments
RETURN elementId(r) AS role, elementId(s) AS scope, assignments,
       coalesce(s.display_name, s.name, s.arm_id) AS scope_name, s.arm_id AS scope_arm_id,
       CASE WHEN s:AzureManagementGroup THEN 'management group' WHEN s:AzureSubscription THEN 'subscription'
            WHEN s:AzureResourceGroup THEN 'resource group' END AS scope_kind, status, holders,
       s.source_platform_id AS platform, CASE WHEN s:AzureSubscription OR s:AzureManagementGroup OR s:AzureResourceGroup
       THEN [] ELSE [(s)<-[:CONTAINS*0..5]-()<-[:DENIES_AT]-(d) | d.detail] END AS denies"""
MEMBERS = """
UNWIND $groups AS gid
MATCH (g) WHERE elementId(g) = gid
MATCH path = (m)-[:MEMBER_OF*1..6]->(g)
WHERE m:EntraIDUser OR m:EntraIDServicePrincipal
RETURN elementId(m) AS member, gid AS grp, min(length(path)) AS depth"""
NODES = """
UNWIND $ids AS id
MATCH (n) WHERE elementId(n) = id
RETURN id, labels(n) AS labels, n.source_platform_id AS platform_id, coalesce(n.display_name, n.user_principal_name, n.app_id, n.object_id) AS name,
       n.object_id AS object_id, n.app_id AS app_id, n.user_principal_name AS upn,
       n.service_principal_type AS sp_type, n.user_type AS user_type,
       head([(p:Persona)-[:HAS_IDENTITY]->(n) | p.id]) AS persona,
       CASE WHEN size($deny_groups) > 0 THEN [(n)-[:MEMBER_OF*1..6]->(g)
           WHERE toLower(g.object_id) IN $deny_groups | g.object_id] ELSE [] END AS memberships"""


def _kind(node):
    if "EntraIDGroup" in node["labels"]:
        return "group"
    if not node["labels"]:
        return "unresolved"
    if "EntraIDUser" in node["labels"]:
        return "guest" if (node.get("user_type") or "").lower() == "guest" else "person"
    sp_type = node.get("sp_type") or ""
    return {"ManagedIdentity": "managed identity", "Application": "application"}.get(
        sp_type, sp_type.lower() or "application")


def _bits(mask):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


class AccessModel:
    def __init__(self, spec, resources, grants, members, nodes):
        # Resource sets are bit masks over this list: unions of thousands of resources
        # for hundreds of thousands of paths stay cheap.
        self.spec = spec
        self.levels = list(spec.levels)
        self.resources = resources
        self._masks = dict.fromkeys(spec.conditions, 0)
        self._under = defaultdict(int)
        for i, r in enumerate(resources):
            bit = 1 << i
            for name, holds in spec.conditions.items():
                if holds(r):
                    self._masks[name] |= bit
            for scope in (r["id"], r["arm_id"], *r["scopes"]):
                self._under[scope] |= bit
        index = {r["id"]: i for i, r in enumerate(resources)}
        self.nodes = nodes
        self.paths = defaultdict(list)  # principal id → [(grant, via group or None, depth)]
        for grant in grants:
            reach = self._reach(grant)
            if not reach:
                continue
            grant = {**grant, "reach": reach}
            if grant["scope"] is None:
                names = [resources[index[r]]["name"] for r in grant["resources"] if r in index]
                grant["scope_name"] = names[0] if len(names) == 1 else f"{len(names)} {spec.plural}"
            for holder_id in grant["holders"]:
                holder = nodes.get(holder_id)
                if holder is None:
                    continue
                if "EntraIDGroup" in holder["labels"]:
                    for member, depth in members.get(holder_id, ()):
                        self.paths[member].append((grant, holder_id, depth))
                else:
                    self.paths[holder_id].append((grant, None, 0))
        self._index_principals()

    def _index_principals(self):
        self.principals = [self._summary(p, paths) for p, paths in self.paths.items() if p in self.nodes]
        self.principals.sort(key=lambda r: (self.levels.index(r["level"]), -r[self.spec.total], -r["paths"],
                                            r["name"].lower()))
        self.by_key = {r["key"]: r for r in self.principals}

    def _reach(self, grant):
        """Resources (as a bit mask) each access level of one grant works on."""
        spec, result = self.spec, defaultdict(int)
        if grant["scope"] is None:  # set on the resources themselves
            where = 0
            for r in grant["resources"]:
                where |= self._under.get(r, 0)
            if spec.own_condition:
                where &= self._masks[spec.own_condition]
        else:
            where = self._under.get(grant["scope"], 0)
        if not where:
            return {}
        part = grant["scope_kind"] == spec.part
        for name, level in spec.levels.items():
            for cap, condition in level.caps.items():
                if cap not in grant["caps"]:
                    continue
                target = spec.part_levels.get(cap) if part else name
                if target:
                    usable = where if condition is None or grant["scope"] is None else where & self._masks[condition]
                    if usable:
                        result[target] |= usable
        return dict(result)

    def _summary(self, principal, paths):
        node, spec = self.nodes[principal], self.spec
        sets = dict.fromkeys(self.levels, 0)
        # A recorded role can cover zero collected resources at its scope.
        active = {}
        for grant, _, _ in paths:
            for level, found in grant["reach"].items():
                sets[level] |= found
                active[level] = active.get(level, False) or grant["status"] == "active"
        level = next(level for level in self.levels if level in active)
        # Widest scope of the strongest access, from active grants when there are any.
        strongest = [g for g, _, _ in paths if level in g["reach"]]
        strongest = [g for g in strongest if g["status"] == "active"] or strongest
        widest = min(spec.reach.index(g["scope_kind"]) for g in strongest)
        vias = {via is None for _, via, _ in paths}
        everything = 0
        for found in sets.values():
            everything |= found
        return {
            "key": principal,
            "id": node.get("persona") or node.get("object_id"),
            "name": node["name"] or node.get("object_id") or "",
            "app_id": node.get("app_id"),
            "upn": node.get("upn"),
            "object_id": node.get("object_id"),
            "kind": _kind(node),
            "level": level,
            "reach": spec.reach[widest],
            "via": "direct" if vias == {True} else "group" if vias == {False} else "direct and group",
            "status": "active" if active[level] else "eligible only",
            "can": [lv for lv in self.levels if lv in active],
            spec.total: everything.bit_count(),
            **{lv.field: sets[name].bit_count() for name, lv in spec.levels.items()},
            "paths": len(paths),
        }

    # ── Queries used by the reports ───────────────────────────────────────────

    def select(self, filters, search=""):
        search = search.strip().lower()
        exact = {k: v for k, v in filters.items() if k != "can"}
        # Applications, managed identities and older kinds together.
        services = exact.get("kind") == "service principal"
        if services:
            del exact["kind"]
        rows = []
        for row in self.principals:
            if services and row["kind"] in (*PEOPLE, "group", "unresolved") or any(row.get(k) != v for k, v in exact.items()):
                continue
            if filters.get("can") and filters["can"] not in row["can"]:
                continue
            if search and not any(search in (row.get(k) or "").lower()
                                  for k in ("name", "app_id", "upn", "object_id", "id")):
                continue
            rows.append(row)
        return rows

    def groups(self, filters, dims=("kind", "level", "reach", "via", "status")):
        counts = defaultdict(int)
        for row in self.select(filters):
            counts[tuple(row[d] for d in dims)] += 1
        return [{**dict(zip(dims, key)), "n": n} for key, n in counts.items()]

    def _evidence(self, path, indices):
        return {}

    def path_rows(self, key, limit=None):
        nodes, reach = self.nodes, self.spec.reach
        result = []
        for path, via, depth in self.paths.get(key, ()):
            mask = 0
            for found in path["reach"].values():
                mask |= found
            group = nodes.get(via) if via else None
            indices = sorted(_bits(mask), key=lambda i: self.resources[i]["name"] or self.resources[i]["arm_id"] or "")
            names = [self.resources[i]["name"] or self.resources[i]["arm_id"] or "" for i in indices[:limit]]
            result.append({
                "grant": path["name"],
                "type": path["name"].lower() if path["scope"] is None else "role assignment",
                "scope": path["scope_name"],
                "scope_kind": path["scope_kind"],
                "scope_arm_id": path["scope_arm_id"],
                "via": group["name"] if group else "direct",
                "via_id": group.get("object_id") if group else None,
                "nested": depth > 1,
                "status": path["status"],
                "access": [lv for lv in self.levels if lv in path["reach"]],
                "capabilities": sorted(path["caps"]),
                "resources": mask.bit_count(),
                "resource_names": names,
                **self._evidence(path, indices[:limit] if limit is not None else []),
            })
        result.sort(key=lambda r: (self.levels.index(r["access"][0]), reach.index(r["scope_kind"]), -r["resources"]))
        return result


def spec_grants(spec, names, caps, rows):
    """The role assignments that matter for one kind of resource. `caps` has the
    capabilities of each role that gives any."""
    result = []
    for row in rows:
        if row["role"] not in caps:
            continue
        scope, kind, name = row["scope"], row["scope_kind"], row["scope_name"]
        if kind is None:
            scope, part = spec.locate(row["scope_arm_id"])
            if scope is None or part and not spec.part:
                continue
            kind = spec.part if part else spec.noun
            if part:
                name = f"{scope.rsplit('/', 1)[-1]}/{name}"
        result.append({"name": names[row["role"]], "caps": caps[row["role"]], "scope": scope, "scope_name": name,
                       "scope_arm_id": row["scope_arm_id"], "scope_kind": kind, "status": row["status"],
                       "holders": row["holders"], "resources": []})
    return result


def build(neo=None):
    """Every model at once: they share the assignments, groups and accounts."""
    from .access_specs import CLUSTERS, SPECS
    from .reach_report import ReachReport, deny_ids, report_grants, role_caps

    neo = neo or get_neo4j()
    with ThreadPoolExecutor(4) as pool:
        roles = pool.submit(neo.execute_query, ROLES)
        found = pool.submit(neo.execute_query, RESOURCES, {"types": [spec.type for spec in SPECS]})
        roles = [{**r, "permissions": json.loads(r["detail"] or "{}").get("permissions") or []}
                 for r in roles.result()]
        names = {r["id"]: r["name"] for r in roles}
        caps = {spec.slug: {r["id"]: has for r in roles if (has := role_caps(spec, r))} for spec in SPECS}
        rows = pool.submit(neo.execute_query, GRANTS, {
            "roles": sorted(set().union(*caps.values())), "types": [f"/providers/{spec.type}/" for spec in SPECS]})
        resources = {spec.slug: [] for spec in SPECS}
        by_type = {spec.type: spec.slug for spec in SPECS}
        for r in found.result():
            resources[by_type[r["type"]]].append(dict(r))
        own = list(pool.map(
            lambda spec: spec.own_grants(neo, resources[spec.slug]) if spec.own_grants else [], SPECS))
        rows = [dict(r) for r in rows.result()]
    role_by_id = {r["id"]: r for r in roles}
    grants = {}
    for spec, extra in zip(SPECS, own):
        matched = (spec_grants(spec, names, caps[spec.slug], rows) if spec is CLUSTERS
                   else report_grants(spec, role_by_id, caps[spec.slug], rows))
        grants[spec.slug] = [*matched, *extra]
    holders = sorted({h for some in grants.values() for g in some for h in g["holders"]})
    # Only memberships named by a deny or an exclusion can change a decision.
    denies = {d for items in resources.values() for r in items for d in r["denies"]}
    denies.update(d for r in rows for d in r["denies"])
    named = sorted(deny_ids(denies))
    deny_groups = [row["id"] for row in neo.execute_query("""
        MATCH (g:EntraIDGroup) WHERE toLower(g.object_id) IN $named
        RETURN DISTINCT toLower(g.object_id) AS id""", {"named": named})] if named else []

    def principals(ids):
        return neo.execute_query(NODES, {"ids": ids, "deny_groups": deny_groups})

    nodes = {r["id"]: r for r in principals(holders)}
    groups = sorted(h for h in holders if h in nodes and "EntraIDGroup" in nodes[h]["labels"])
    members = defaultdict(list)
    for row in neo.execute_query(MEMBERS, {"groups": groups}):
        members[row["grp"]].append((row["member"], row["depth"]))
    extra = sorted({m for rows in members.values() for m, _ in rows} - nodes.keys())
    chunks = [extra[i:i + 5_000] for i in range(0, len(extra), 5_000)]
    with ThreadPoolExecutor(4) as pool:
        for rows in pool.map(principals, chunks):
            nodes.update({r["id"]: r for r in rows})
    return {spec.slug: (AccessModel if spec is CLUSTERS else ReachReport)(
        spec, resources[spec.slug], grants[spec.slug], members, nodes) for spec in SPECS}


_cache = {"models": None, "version": None, "at": 0.0, "building": False}
_lock = threading.Lock()
_first = threading.Lock()


def _rebuild(version):
    try:
        models = build()
        with _lock:
            _cache.update(models=models, version=version, at=time.monotonic())
    finally:
        with _lock:
            _cache["building"] = False


def current(version):
    """The models for this graph version, by report. After the graph changed, the previous
    ones are served while new ones are built in the background; only the very first
    request waits."""
    with _lock:
        models = _cache["models"]
        fresh = _cache["version"] == version and time.monotonic() - _cache["at"] < TTL
        if models is not None and not fresh and not _cache["building"]:
            _cache["building"] = True
            threading.Thread(target=_rebuild, args=(version,), daemon=True).start()
    if models is not None:
        return models
    with _first:
        if _cache["models"] is None:
            _cache["models"] = build()
            _cache.update(version=version, at=time.monotonic())
        return _cache["models"]
