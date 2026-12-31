"""Project-restricted inventory. Raw responses, variables and connection settings stay out of storage."""

from collections import defaultdict
from dataclasses import dataclass, field
from uuid import UUID

from .client import PREVIEW, Incomplete, segment

LABELS = {
    "organization": "ADOOrganization",
    "project": "ADOProject",
    "identity": "ADOIdentity",
    "group": "ADOGroup",
    "repository": "ADORepository",
    "policy": "ADOPolicy",
    "pipeline": "ADOPipeline",
    "connection": "ADOConnection",
    "variables": "ADOVariableGroup",
    "environment": "ADOEnvironment",
    "pool": "ADOAgentPool",
}
RESOURCES = {
    "connection": ("serviceendpoint/endpoints", "endpoint"),
    "variables": ("distributedtask/variablegroups", "variablegroup"),
    "environment": ("distributedtask/environments", "environment"),
    "pool": ("distributedtask/queues", "queue"),
}


def guid(value):
    try:
        return str(UUID(str(value)))
    except ValueError:
        return None


@dataclass
class Snapshot:
    project: str
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)
    warnings: dict = field(default_factory=dict)
    counts: dict = field(default_factory=lambda: defaultdict(int))

    def add(self, kind, key, name, **props):
        if not key:
            raise Incomplete("Missing identifier")
        ref = f"{kind}:{key}"
        if ref not in self.nodes:
            self.counts[kind] += 1
        self.nodes[ref] = dict(
            object_type=kind, native_id=str(key), display_name=name or str(key), **props
        )
        return ref

    def edge(self, left, relation, right, **props):
        self.edges.append((left, relation, right, props))

    def read(self, dataset, action):
        try:
            return action()
        except Incomplete as exc:
            self.warnings[dataset] = str(exc)
        except (KeyError, TypeError, AttributeError, ValueError):
            self.warnings[dataset] = "Unexpected response structure"


def directory(reader, snap, pid):
    scope = reader.one("graph/descriptors/" + segment(pid), graph=True)["value"]
    if not scope:
        raise Incomplete("Missing project scope")
    subjects = {}
    groups = []

    def add(row):
        descriptor = row["descriptor"]
        kind = row["subjectKind"]
        key = snap.add(
            "group" if kind == "group" else "identity",
            descriptor,
            row.get("displayName"),
            subject_kind=kind,
            origin=row.get("origin"),
            origin_id=guid(row.get("originId")),
            domain=guid(row.get("domain")),
        )
        subjects[descriptor] = key
        return key

    for dataset in ("groups", "users"):

        def load(dataset=dataset):
            for row in reader.rows(
                "graph/" + dataset, graph=True, scopeDescriptor=scope
            ):
                add(row)
                if dataset == "groups":
                    groups.append(row["descriptor"])

        snap.read("group" if dataset == "groups" else "identity", load)
    for group in groups:

        def memberships(group=group):
            for entry in reader.rows(
                "graph/memberships/" + segment(group), graph=True, direction="down"
            ):
                member = entry["memberDescriptor"]
                if entry["containerDescriptor"] != group:
                    raise Incomplete("Invalid membership")
                if member not in subjects:
                    # Only resolve subjects named by this project's groups.
                    route = {
                        "aadgp": "groups",
                        "vssgp": "groups",
                        "aadsp": "serviceprincipals",
                    }.get(member.split(".")[0], "users")
                    row = reader.one(f"graph/{route}/" + segment(member), graph=True)
                    if row.get("descriptor") != member:
                        raise Incomplete("Invalid subject")
                    add(row)
                snap.edge(subjects[member], "ADO_MEMBER_OF", subjects[group])
                snap.counts["memberships"] += 1

        snap.read("memberships", memberships)


def protection(reader, snap, pid, resource, key, node):
    def permissions():
        data = reader.one(
            f"pipelines/pipelinepermissions/{resource}/{segment(key)}",
            project=pid,
            version=PREVIEW,
        )
        if not isinstance(data.get("pipelines"), list) and "allPipelines" not in data:
            raise Incomplete("Missing permissions")
        opened = (data.get("allPipelines") or {}).get("authorized") is True
        allowed = {
            str(row["id"])
            for row in data.get("pipelines") or []
            if row.get("authorized") is True
        }
        snap.nodes[node]["open_access"] = opened
        snap.nodes[node]["authorized_count"] = 0
        for ref, pipeline in snap.nodes.items():
            if pipeline["object_type"] == "pipeline" and (
                opened or pipeline["native_id"] in allowed
            ):
                snap.edge(ref, "ADO_AUTHORIZED", node, all_pipelines=opened)
                snap.nodes[node]["authorized_count"] += 1
                snap.counts["authorizations"] += 1

    def checks():
        rows = list(
            reader.rows(
                "pipelines/checks/configurations",
                project=pid,
                version=PREVIEW,
                resourceType=resource,
                resourceId=key,
            )
        )
        active = [
            r for r in rows if not r.get("isDisabled") and r.get("isEnabled", True)
        ]
        names = [r["type"]["name"] for r in active]
        snap.nodes[node]["checks"] = names
        snap.nodes[node]["gate"] = (
            "Approval"
            if any("approval" in name.lower() for name in names)
            else "Checks"
            if names
            else "None"
        )

    snap.nodes[node]["gate"] = "Unknown"
    snap.read("checks", checks)
    snap.read("authorizations", permissions)
    if snap.nodes[node]["gate"] == "Unknown" or "open_access" not in snap.nodes[node]:
        snap.nodes[node]["partial"] = True


def collect(reader, selected):
    project = reader.one("projects/" + segment(selected))
    pid = project.get("id")
    if not pid or selected.casefold() not in (
        str(pid).casefold(),
        str(project.get("name", "")).casefold(),
    ):
        raise Incomplete("Project mismatch")
    snap = Snapshot(project["name"])
    root = snap.add("project", pid, snap.project, visibility=project.get("visibility"))
    snap.read("directory", lambda: directory(reader, snap, pid))

    def inventory(kind, path):
        params = {"includeAllProperties": "true"} if kind == "pipeline" else {}
        if kind == "environment":
            params["version"] = PREVIEW
        for row in reader.rows(path, project=pid, **params):
            if (row.get("project") or {}).get("id", pid) != pid or row.get(
                "projectId", pid
            ) != pid:
                raise Incomplete("Project mismatch")
            key = row["id"]
            node = snap.add(kind, key, row.get("name"))
            item = snap.nodes[node]
            if kind == "repository":
                item.update(
                    default_branch=row.get("defaultBranch"),
                    disabled=row.get("isDisabled", False),
                )
            elif kind == "policy":
                item.update(
                    display_name=row["type"]["displayName"],
                    blocking=row["isBlocking"],
                    enabled=row["isEnabled"] and not row.get("isDeleted", False),
                )
                for scope in row["settings"].get("scope", []):
                    for ref, repo in snap.nodes.items():
                        if repo["object_type"] != "repository" or scope.get(
                            "repositoryId"
                        ) not in (None, repo["native_id"]):
                            continue
                        branch = scope.get("refName")
                        default = repo.get("default_branch")
                        mode = str(scope.get("matchKind", "")).lower()
                        if default and (
                            mode == "defaultbranch"
                            or (
                                branch
                                and (
                                    default == branch
                                    or (mode == "prefix" and default.startswith(branch))
                                )
                            )
                        ):
                            snap.edge(ref, "ADO_POLICY", node, branch=default)
                            if item["enabled"] and item["blocking"]:
                                repo["protected"] = True
            elif kind == "pipeline":
                item.update(
                    queue_status=row.get("queueStatus"),
                    job_scope=row.get("jobAuthorizationScope"),
                )
                repo = row.get("repository") or {}
                if repo.get("id") and repo.get("type") == "TfsGit":
                    snap.edge(node, "ADO_BUILDS", "repository:" + repo["id"])
                if (row.get("queue") or {}).get("id"):
                    snap.edge(node, "ADO_QUEUED_ON", "pool:" + str(row["queue"]["id"]))
            elif kind == "connection":
                auth = row.get("authorization") or {}
                params = {
                    k.lower(): v for k, v in (auth.get("parameters") or {}).items()
                }
                item.update(
                    type=row.get("type"),
                    scheme=auth.get("scheme"),
                    ready=row.get("isReady"),
                    authentication_type=params.get("authenticationtype"),
                    client_id=guid(params.get("serviceprincipalid")),
                    tenant_id=guid(params.get("tenantid")),
                    subscription_id=guid((row.get("data") or {}).get("subscriptionId")),
                )
            elif kind == "variables":
                variables = row.get("variables") or {}
                item.update(
                    variable_count=len(variables),
                    secret_count=sum(
                        v.get("isSecret") is True for v in variables.values()
                    ),
                )
            elif kind == "pool":
                pool = row["pool"]
                item.update(
                    pool_id=pool["id"],
                    hosted=pool.get("isHosted"),
                    pool_name=pool.get("name"),
                )
            if kind in RESOURCES:
                protection(reader, snap, pid, RESOURCES[kind][1], key, node)

    for kind, path in [
        ("repository", "git/repositories"),
        ("policy", "policy/configurations"),
        ("pipeline", "build/definitions"),
        *((kind, spec[0]) for kind, spec in RESOURCES.items()),
    ]:
        snap.read(kind, lambda kind=kind, path=path: inventory(kind, path))
    for ref, props in snap.nodes.items():
        if (
            props["object_type"] == "repository"
            and "policy" not in snap.warnings
            and props.get("default_branch")
        ):
            props.setdefault("protected", False)
        if props["object_type"] == "repository" and "policy" in snap.warnings:
            props["partial"] = True
        if props["object_type"] == "pipeline" and set(snap.warnings) & {
            "connection",
            "authorizations",
        }:
            props["partial"] = True
        if ref != root:
            snap.edge(root, "CONTAINS", ref)
    return snap
