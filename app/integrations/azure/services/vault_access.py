"""Who can do what on key vaults, and through which paths.

A path is one way a principal (application, managed identity or person) gets access:
an Azure role assignment at some scope, or a vault access policy, held directly or
through a group. A grant works only where the vault honours it: data roles on vaults
that use Azure RBAC, access policies on vaults that use access policies. Control (change
the vault's access or its settings) works on every vault, because it lets the holder
give itself any data access.

Everything is computed once from the graph and kept until the graph changes, so the
report, the path panel and the CSV export always agree.
"""
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from app.db.neo4j import get_neo4j

# Strongest first. A principal's level is the first class it has on any vault.
CLASSES = {
    "control": {"can_modify_vault_access", "can_assign_roles", "can_manage_vault"},
    "change": {"can_modify_secrets", "can_purge_secrets", "can_manage_keys",
               "can_manage_certificates", "can_delete_resources"},
    "read secrets": {"can_read_secrets"},
    "list secrets": {"can_list_secrets"},
    "use keys": {"can_use_keys"},
}
LEVELS = list(CLASSES)
REACH = ["management group", "subscription", "resource group", "vault"]
CAPS = sorted(set().union(*CLASSES.values()))
TTL = 900

# Vaults in a subscription that is gone or can no longer be read are kept in the graph
# as Unavailable; they do not count here, as in the Azure risk rules. (Stale only means
# an Azure pull is running.)
VAULTS = """
MATCH (v:AzureKeyVault)
WHERE coalesce(v.coverage, '') <> 'Unavailable' AND NOT coalesce(v.incomplete, false)
OPTIONAL MATCH (s)-[:CONTAINS*1..10]->(v)
WHERE s:AzureManagementGroup OR s:AzureSubscription OR s:AzureResourceGroup
RETURN elementId(v) AS id, v.name AS name, v.arm_id AS arm_id, coalesce(v.legacy, false) AS legacy,
       collect(DISTINCT elementId(s)) AS scopes"""
SCOPE_KIND = """CASE WHEN s:AzureManagementGroup THEN 'management group' WHEN s:AzureSubscription THEN 'subscription'
            WHEN s:AzureResourceGroup THEN 'resource group' ELSE 'vault' END"""
# One row per role, scope and status, with everyone holding it: far fewer rows to decode.
GRANTS = f"""
MATCH (r:AzureRoleDefinition) WHERE any(c IN r.capabilities WHERE c IN $caps)
MATCH (r)<-[:GRANTS_ROLE]-(a:AzureRoleAssignment)-[:AT_SCOPE]->(s)
WHERE s:AzureManagementGroup OR s:AzureSubscription OR s:AzureResourceGroup OR s:AzureKeyVault
MATCH (h)-[:HAS_AZURE_ASSIGNMENT]->(a)
WITH r, s, CASE WHEN coalesce(a.eligible, false) THEN 'eligible'
                WHEN coalesce(a.conditional, false) THEN 'conditional' ELSE 'active' END AS status,
     collect(DISTINCT elementId(h)) AS holders
RETURN r.name AS name, [c IN r.capabilities WHERE c IN $caps] AS caps, elementId(s) AS scope,
       coalesce(s.display_name, s.name, s.arm_id) AS scope_name, s.arm_id AS scope_arm_id,
       {SCOPE_KIND} AS scope_kind, status, holders, [] AS vaults"""
# Access policies with the same permissions are one path, over all their vaults.
POLICIES = """
MATCH (v:AzureKeyVault)-[:HAS_ACCESS_POLICY]->(p:AzureAccessPolicy)-[:GRANTS_TO]->(h)
WHERE v.legacy AND any(c IN p.capabilities WHERE c IN $caps)
WITH h, apoc.coll.sort([c IN p.capabilities WHERE c IN $caps]) AS caps,
     CASE WHEN coalesce(p.conditional, false) THEN 'conditional' ELSE 'active' END AS status,
     collect(DISTINCT elementId(v)) AS vaults
RETURN 'Access policy' AS name, caps, null AS scope, null AS scope_name, null AS scope_arm_id,
       'vault' AS scope_kind, status, [elementId(h)] AS holders, vaults"""
MEMBERS = """
UNWIND $groups AS gid
MATCH (g) WHERE elementId(g) = gid
MATCH path = (m)-[:MEMBER_OF*1..6]->(g)
WHERE m:EntraIDUser OR m:EntraIDServicePrincipal
RETURN elementId(m) AS member, gid AS grp, min(length(path)) AS depth"""
NODES = """
UNWIND $ids AS id
MATCH (n) WHERE elementId(n) = id
RETURN id, labels(n) AS labels, coalesce(n.display_name, n.user_principal_name, n.app_id, n.object_id) AS name,
       n.object_id AS object_id, n.app_id AS app_id, n.user_principal_name AS upn,
       n.service_principal_type AS sp_type, n.user_type AS user_type,
       head([(p:Persona)-[:HAS_IDENTITY]->(n) | p.id]) AS persona"""


def _kind(node):
    if "EntraIDUser" in node["labels"]:
        return "guest" if (node.get("user_type") or "").lower() == "guest" else "person"
    sp_type = node.get("sp_type") or ""
    return {"ManagedIdentity": "managed identity", "Application": "application"}.get(
        sp_type, sp_type.lower() or "application")


def _grant_vaults(grant, under, legacy, index):
    """Vaults (as a bit mask) each access class of one grant works on."""
    if grant["scope"] is None:  # access policies: their own vaults, if those still use policies
        everything = data = sum(1 << index[v] for v in grant["vaults"] if v in index) & legacy
    else:
        everything = under.get(grant["scope"], 0)
        data = everything & ~legacy
    result = {}
    for level, caps in CLASSES.items():
        if caps.intersection(grant["caps"]):
            vaults = everything if level == "control" else data
            if vaults:
                result[level] = vaults
    return result


def _bits(mask):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


class VaultAccess:
    def __init__(self, vaults, grants, members, nodes):
        # Vault sets are bit masks over this list: unions of thousands of vaults for
        # hundreds of thousands of paths stay cheap.
        self.vaults = vaults
        legacy = 0
        under = defaultdict(int)
        for i, v in enumerate(vaults):
            bit = 1 << i
            legacy |= bit if v["legacy"] else 0
            under[v["id"]] |= bit
            for scope in v["scopes"]:
                under[scope] |= bit
        index = {v["id"]: i for i, v in enumerate(vaults)}
        self.nodes = nodes
        self.grants = []
        self.paths = defaultdict(list)  # principal id → [(grant, via group or None, depth)]
        for grant in grants:
            reach = _grant_vaults(grant, under, legacy, index)
            if not reach:
                continue
            grant = {**grant, "reach": reach}
            if grant["scope"] is None:
                names = [vaults[index[v]]["name"] for v in grant["vaults"] if v in index]
                grant["scope_name"] = names[0] if len(names) == 1 else f"{len(names)} vaults"
            for holder_id in grant["holders"]:
                holder = nodes.get(holder_id)
                if holder is None:
                    continue
                if "EntraIDGroup" in holder["labels"]:
                    for member, depth in members.get(holder_id, ()):
                        self.paths[member].append((grant, holder_id, depth))
                else:
                    self.paths[holder_id].append((grant, None, 0))
        self.principals = [self._summary(p, paths) for p, paths in self.paths.items() if p in nodes]
        self.principals.sort(key=lambda r: (LEVELS.index(r["level"]), -r["vaults"], -r["paths"], r["name"].lower()))
        self.by_key = {r["key"]: r for r in self.principals}

    def _summary(self, principal, paths):
        node = self.nodes[principal]
        sets = {level: 0 for level in LEVELS}
        active = {level: False for level in LEVELS}
        for grant, _, _ in paths:
            for level, vaults in grant["reach"].items():
                sets[level] |= vaults
                active[level] |= grant["status"] == "active"
        level = next(level for level in LEVELS if sets[level])
        # Widest scope of the strongest access, from active grants when there are any.
        strongest = [g for g, _, _ in paths if level in g["reach"]]
        strongest = [g for g in strongest if g["status"] == "active"] or strongest
        widest = min(REACH.index(g["scope_kind"]) for g in strongest)
        vias = {via is None for _, via, _ in paths}
        return {
            "key": principal,
            "id": node.get("persona") or node.get("object_id"),
            "name": node["name"] or node.get("object_id") or "",
            "app_id": node.get("app_id"),
            "upn": node.get("upn"),
            "object_id": node.get("object_id"),
            "kind": _kind(node),
            "level": level,
            "reach": REACH[widest],
            "via": "direct" if vias == {True} else "group" if vias == {False} else "direct and group",
            "status": "active" if active[level] else "eligible only",
            "can": [lv for lv in LEVELS if sets[lv]],
            "vaults": (sets["control"] | sets["change"] | sets["read secrets"] | sets["list secrets"]
                       | sets["use keys"]).bit_count(),
            "control_vaults": sets["control"].bit_count(),
            "change_vaults": sets["change"].bit_count(),
            "read_vaults": sets["read secrets"].bit_count(),
            "list_vaults": sets["list secrets"].bit_count(),
            "paths": len(paths),
        }

    # ── Queries used by the report ────────────────────────────────────────────

    def select(self, filters, search=""):
        search = search.strip().lower()
        rows = []
        for row in self.principals:
            if any(row.get(k) != v for k, v in filters.items() if k != "can"):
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

    def path_rows(self, key, vault_limit=None):
        nodes = self.nodes
        result = []
        for path, via, depth in self.paths.get(key, ()):
            mask = 0
            for vaults in path["reach"].values():
                mask |= vaults
            group = nodes.get(via) if via else None
            names = sorted(self.vaults[i]["name"] or self.vaults[i]["arm_id"] or "" for i in _bits(mask))
            result.append({
                "grant": path["name"],
                "type": "access policy" if path["name"] == "Access policy" else "role assignment",
                "scope": path["scope_name"],
                "scope_kind": path["scope_kind"],
                "scope_arm_id": path["scope_arm_id"],
                "via": group["name"] if group else "direct",
                "via_id": group.get("object_id") if group else None,
                "nested": depth > 1,
                "status": path["status"],
                "access": [lv for lv in LEVELS if lv in path["reach"]],
                "capabilities": sorted(path["caps"]),
                "vaults": mask.bit_count(),
                "vault_names": names if vault_limit is None else names[:vault_limit],
            })
        result.sort(key=lambda r: (LEVELS.index(r["access"][0]), REACH.index(r["scope_kind"]), -r["vaults"]))
        return result


def build(neo=None):
    neo = neo or get_neo4j()
    caps = {"caps": CAPS}
    with ThreadPoolExecutor(3) as pool:
        vaults, grants, policies = pool.map(lambda q: neo.execute_query(*q), (
            (VAULTS,), (GRANTS, caps), (POLICIES, caps)))
    grants = [*grants, *policies]
    holders = sorted({h for g in grants for h in g["holders"]})
    nodes = {r["id"]: r for r in neo.execute_query(NODES, {"ids": holders})}
    groups = sorted(h for h in holders if h in nodes and "EntraIDGroup" in nodes[h]["labels"])
    members = defaultdict(list)
    for row in neo.execute_query(MEMBERS, {"groups": groups}):
        members[row["grp"]].append((row["member"], row["depth"]))
    extra = sorted({m for rows in members.values() for m, _ in rows} - nodes.keys())
    chunks = [extra[i:i + 5_000] for i in range(0, len(extra), 5_000)]
    with ThreadPoolExecutor(4) as pool:
        for rows in pool.map(lambda ids: neo.execute_query(NODES, {"ids": ids}), chunks):
            nodes.update({r["id"]: r for r in rows})
    return VaultAccess(vaults, grants, members, nodes)


_cache = {"model": None, "version": None, "at": 0.0, "building": False}
_lock = threading.Lock()
_first = threading.Lock()


def _rebuild(version):
    try:
        model = build()
        with _lock:
            _cache.update(model=model, version=version, at=time.monotonic())
    finally:
        with _lock:
            _cache["building"] = False


def current(version):
    """The model for this graph version. After the graph changed, the previous model
    is served while a new one is built in the background; only the very first
    request waits."""
    with _lock:
        model = _cache["model"]
        fresh = _cache["version"] == version and time.monotonic() - _cache["at"] < TTL
        if model is not None and not fresh and not _cache["building"]:
            _cache["building"] = True
            threading.Thread(target=_rebuild, args=(version,), daemon=True).start()
    if model is not None:
        return model
    with _first:
        if _cache["model"] is None:
            _cache["model"] = build()
            _cache.update(version=version, at=time.monotonic())
        return _cache["model"]
