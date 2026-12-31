"""Principal-oriented views of the same Azure decisions used by Graph and Inventory.

Group resources with equivalent authorization settings, then intersect grant scopes
with those sets. One decision covers the entire intersection. Members sharing a
grant reuse that decision unless a deny or an exclusion distinguishes them.
"""

import json
from collections import defaultdict
from copy import copy
from dataclasses import replace
from threading import Lock

from app.services.graph.catalog import FAMILY, Filters

from ..reach import CAPABILITIES, _operations, decisions, grant_operations
from .access_resolver import ALL, matches
from .access_specs import CLUSTERS, VAULTS
from .grant_table import GrantTable, assignments
from .resource_access import AccessModel, Level


def role_caps(spec, role):
    if spec is CLUSTERS:
        return spec.role_caps(role)
    return [
        cap
        for cap, (ops, data) in _operations(spec.type).items()
        if cap != "can_read_resources"
        and (
            any(matches(role["permissions"], op, data) for op in ops)
            or not role["permissions"]
            and cap in (role.get("capabilities") or [])
        )
    ]


def report_grants(spec, roles, caps, rows):
    for row in rows:
        role = roles[row["role"]]
        if row["role"] not in caps:
            continue
        scope, kind = row["scope"], row["scope_kind"]
        if not kind:
            arm, part = spec.locate(row["scope_arm_id"])
            if arm is None or part and not spec.part:
                continue
            if part:
                scope = (row["platform"], arm)
            kind = spec.part if part else spec.noun
        yield {
            **row,
            "scope": scope,
            "scope_kind": kind,
            "role": role["detail"],
            "role_id": role.get("arm_id"),
            "policy": None,
            "capabilities": role.get("capabilities"),
            "name": role["name"],
            "mode": "role",
        }


def levels(spec, cap):
    # Discovery of resource metadata alone is outside these data access reports.
    if cap == "can_read_resources":
        return ()
    family = FAMILY[CAPABILITIES[cap]]
    if family == "Control":
        return ("control", "account keys") if cap == "can_get_account_keys" else ("control",)
    if spec.type == VAULTS.type:
        return (
            {
                "can_read_secrets": "read secrets",
                "can_list_secrets": "list secrets",
                "can_decrypt": "decrypt",
                "can_use_keys": "use keys",
            }.get(cap, "change"),
        )
    return ({"can_read_data": "read data", "can_change_data": "change data"}.get(cap, "manage account"),)


def _profiles(resources):
    """Partition by inputs to decisions(). A deny may apply only at its own scope."""
    groups = {}
    under = defaultdict(int)
    for i, resource in enumerate(resources):
        bit = 1 << i
        for scope in (resource["id"], (resource["platform"], resource["arm_id"]), *resource["scopes"]):
            under[scope] |= bit
        key = tuple(
            resource.get(k) for k in ("authorization_complete", "rbac", "legacy", "vault_current", "shared_key")
        )
        # A non-inheriting deny only affects its exact target.
        for text in sorted(filter(None, resource.get("denies", []))):
            deny = json.loads(text)
            if not deny.get("doNotApplyToChildScopes") or deny["scope"].lower() == resource["arm_id"].lower():
                key += (text,)
        if key not in groups:
            groups[key] = [resource, 0]
        groups[key][1] |= bit
    return under, groups.values()


def deny_ids(denies):
    return {
        p["id"].lower()
        for text in denies
        if text
        for d in [json.loads(text)]
        for key in ("principals", "excludePrincipals")
        for p in d.get(key) or []
    } - {ALL}


class ReachReport(AccessModel):
    def __init__(self, spec, resources, grants, members, nodes):
        self.resources, self.nodes = resources, nodes
        self._lock = Lock()
        self._last = None
        extra = (
            {"decrypt": Level("decrypt_vaults", {})}
            if spec.type == VAULTS.type
            else {"manage account": Level("manage_accounts", {})}
        )
        self.spec = replace(spec, levels={**spec.levels, **extra})
        self.levels = list(self.spec.levels)
        self.levels.insert(3, self.levels.pop())
        self.paths = defaultdict(list)
        under, profiles = _profiles(resources)
        self.direct = GrantReport(self, grants, under)
        self.grants = self.direct.table
        for grant in grants:
            if grant["scope"] is None:
                mask = 0
                for vault in grant["resources"]:
                    mask |= under.get(vault, 0)
            else:
                mask = under.get(grant["scope"], 0)
            if not mask:
                continue
            targets = [(r, mask & group) for r, group in profiles if mask & group]
            part = grant["scope_kind"] == spec.part
            denies = list(grant.get("denies") or []) if part else []
            ids = deny_ids(denies + [d for r, _ in targets for d in r.get("denies", [])])
            projected = {}
            for holder in grant["holders"]:
                if holder not in nodes:
                    continue
                via = holder if "EntraIDGroup" in nodes[holder]["labels"] else None
                for who, depth in members.get(holder, ()) if via else [(holder, 0)]:
                    node = nodes.get(who)
                    if not node:
                        continue
                    affected = (
                        frozenset(
                            ids.intersection(
                                x.lower() for x in [node["object_id"], *node.get("memberships", [])] if x
                            )
                        )
                        if ids
                        else frozenset()
                    )
                    if affected not in projected:
                        proofs = defaultdict(int)
                        for resource, bits in targets:
                            row = {
                                **grant,
                                "resource": {"properties": resource},
                                "part": part,
                                "scope": grant["scope_arm_id"],
                                "denies": [*resource.get("denies", []), *denies],
                                "eligible": grant["status"] == "eligible",
                                "conditional": grant["status"] == "conditional",
                                "groups": affected,
                                "via": [],
                                "principal": {"properties": {"object_id": None}},
                            }
                            for cap, operation, certainty in decisions(row):
                                if levels(spec, cap):
                                    proofs[cap, operation, certainty] |= bits
                        projected[affected] = self._project(grant, proofs)
                    if path := projected[affected]:
                        self.paths[who].append((path, via, depth))
        self._index_principals()

    def _project(self, grant, proofs):
        if not proofs:
            return None
        reach = defaultdict(int)
        for (cap, _, _), mask in proofs.items():
            for level in levels(self.spec, cap):
                reach[level] |= mask
        if grant["mode"] == "policy" and grant["scope"] is None:
            mask = 0
            for bits in reach.values():
                mask |= bits
            n = mask.bit_count()
            grant = {
                **grant,
                "scope_name": f"{n} vaults" if n != 1 else self.resources[mask.bit_length() - 1]["name"],
            }
        return {
            key: grant[key]
            for key in ("name", "scope", "scope_kind", "scope_name", "scope_arm_id", "status", "mode")
        } | {"assignment": grant.get("assignment"), "reach": dict(reach), "proofs": proofs, "caps": sorted({key[0] for key in proofs})}

    def filtered(self, filters: Filters):
        if not filters.family and not filters.certainty and not filters.scope:
            return self
        # A filter change triggers simultaneous chart, table and drill-down requests.
        with self._lock:
            if not self._last or self._last[0] != filters:
                self._last = (filters, self._filtered(filters))
            return self._last[1]

    def _filtered(self, filters):
        result = copy(self)
        result._last = None
        result.paths = defaultdict(list)
        cache = {}
        for principal, paths in self.paths.items():
            for grant, via, depth in paths:
                if filters.scope and grant["assignment"] and filters.scope not in (
                    grant["scope_kind"], grant["assignment"].scope_key
                ):
                    continue
                if id(grant) not in cache:
                    proofs = {
                        key: mask
                        for key, mask in grant["proofs"].items()
                        if filters.accepts(CAPABILITIES[key[0]], f"azure.{key[0]}", key[2])
                    }
                    cache[id(grant)] = (
                        grant if len(proofs) == len(grant["proofs"]) else self._project(grant, proofs)
                    )
                if projected := cache[id(grant)]:
                    result.paths[principal].append((projected, via, depth))
        result._index_principals()
        return result

    def _summary(self, principal, paths):
        row = super()._summary(principal, paths)
        strongest = row["level"]
        statuses = {
            status
            for grant, _, _ in paths
            for (cap, _, status) in grant["proofs"]
            if strongest in levels(self.spec, cap)
        }
        row["certainty"] = next(s for s in ("Confirmed", "Potential", "Unknown") if s in statuses)
        if row["status"] != "active" and any(
            g["status"] == "conditional" and strongest in g["reach"] for g, _, _ in paths
        ):
            row["status"] = "conditional"
        return row

    def _evidence(self, path, indices):
        proofs = []
        for (cap, op, status), mask in path["proofs"].items():
            kind = CAPABILITIES[cap]
            proofs.append(
                {
                    "family": FAMILY[kind],
                    "relationship_kind": kind,
                    "native_kind": f"azure.{cap}",
                    "detail": op,
                    "certainty": status,
                    "count": mask.bit_count(),
                    "indices": [j for j, i in enumerate(indices) if mask & (1 << i)],
                }
            )
        return {
            "type": "access policy" if path["mode"] == "policy" else "role assignment",
            "evidence": proofs,
            "targets": [
                {"uid": self.resources[i]["uid"], "platform_id": self.resources[i]["platform"]} for i in indices
            ],
        }

def _grant_summary(model, rows):
    read = "read secrets" if model.spec.type == VAULTS.type else "read data"
    broad = sum(r["level"] == "control" and r["reach"] in ("management group", "subscription") for r in rows)
    groups = sum(r["kind"] == "group" for r in rows)
    unknown = sum(r["kind"] == "unresolved" for r in rows)
    metrics = {
        "Principals": len(rows),
        "Granted " + read: sum(read in r["can"] for r in rows),
        "Granted control": sum(r["level"] == "control" for r in rows),
        "Control from MG or subscription": broad,
    }
    findings = [
        f"{sum(r['paths'] for r in rows)} assignments to {len(rows)} recipients, including {groups} groups.",
        "Resource counts reflect assignment scope. Denies, conditions and resource settings can limit effective access.",
    ]
    if broad:
        findings.append(f"Review the {broad} recipients granted control at management group or subscription scope.")
    if unknown:
        findings.append(f"Check the {unknown} recipients that could not be linked to an identity.")
    return metrics, findings


class GrantReport(ReachReport):
    """Use the same charts, principal summaries and paths at the assignment boundary."""

    def __init__(self, effective, grants, under):
        self.spec = replace(effective.spec, summary=_grant_summary)
        self.resources = effective.resources
        self.levels = effective.levels
        self.nodes = {}
        self.paths = defaultdict(list)
        self._lock = Lock()
        self._last = None
        rows = []
        previous = None
        for source, holder, scope, row in assignments(grants, self.resources, effective.nodes):
            rows.append(row)
            if source is not previous:
                previous = source
                part = source["scope_kind"] == self.spec.part
                certainty = "Confirmed" if row.status == "active" else "Potential"
                operations = [
                    (cap, op or cap.replace("_", " "), certainty if op else "Unknown")
                    for cap, op, _ in grant_operations({**source, "part": part}, self.spec.type)
                    if levels(self.spec, cap)
                ]
            if not operations:
                continue
            node = effective.nodes.get(holder)
            if node is None:
                holder = f"unresolved:{row.platform_id}:{row.principal_id or row.grant_id}"
                node = {"name": row.principal, "object_id": row.principal_id, "labels": []}
            self.nodes[holder] = node
            target = scope if source["mode"] == "policy" else source["scope"]
            bits = under.get(target, 0)
            path = self._project(
                {**source, "scope": target, "scope_name": row.scope, "scope_arm_id": row.scope_id,
                 "assignment": row, "name": row.role},
                dict.fromkeys(operations, bits),
            )
            self.paths[holder].append((path, None, 0))
        self.table = GrantTable(rows)
        self._index_principals()

    def _summary(self, principal, paths):
        row = super()._summary(principal, paths)
        row["platform_id"] = self.nodes[principal].get("platform_id")
        if row["kind"] == "unresolved":
            row["id"] = None
        return row

    def _evidence(self, path, indices):
        row = path["assignment"]
        return super()._evidence(path, indices) | {
            "grant_id": row.grant_id, "role_id": row.role_id, "permissions": row.permissions,
        }
