"""Who can use a resource, what an identity can reach, and what that adds up to.

Everything is worked out from the stored policies, one account at a time. Another account
is only looked at where a policy, grant or trust names one of its principals. The pairs
themselves are never stored; `summarize` keeps counts for lists and risk rules.
"""

import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .policy import NO, UNKNOWN, YES, Audience, Decision, Grant, Guard, Identity, Policy, Resource, decide
from .resources import TYPES, Capability, ResourceType, capabilities
from .services.iam import account_arn, principal_arn, principals

ASSUME = "sts:AssumeRole"
STEPS = 3  # roles taken on one after another
MOST = 500  # entries returned for one question
# A principal's whole account is only listed for this many accounts.
MOST_ACCOUNTS = 5
ORDER = {"allowed": 0, "potential": 1, "unknown": 2, "denied": 3}


@dataclass
class Scope:
    """The account an identity or resource lives in, with the limits set above it."""

    account_id: str
    name: str = ""
    organization_id: Optional[str] = None
    path: Optional[str] = None
    management: bool = False
    limits_known: bool = True  # organization policies were readable, or there are none
    scps: Tuple[Guard, ...] = ()
    rcps: Tuple[Guard, ...] = ()


@dataclass
class Directory:
    """Identities with everything that decides about them, by ARN."""

    identities: Dict[str, Identity] = field(default_factory=dict)
    nodes: Dict[str, Dict[str, Any]] = field(default_factory=dict)


class Loader:
    def __init__(self, conn, platform_id: int):
        self.conn, self.platform = conn, platform_id
        self._scopes: Dict[str, Scope] = {}
        self._directories: Dict[str, Directory] = {}

    def _read(self, query: str, **params) -> List[Dict[str, Any]]:
        return self.conn.execute_query(query, {"p": self.platform, **params})

    def scope(self, account_id: str) -> Scope:
        if account_id not in self._scopes:
            self._scopes[account_id] = self._scope(account_id)
        return self._scopes[account_id]

    def _scope(self, account_id: str) -> Scope:
        rows = self._read("""MATCH (a:AWSAccount {source_platform_id: $p, account_id: $account})
            RETURN a.name AS name, a.organization_id AS organization, a.path AS path, a.management AS management,
                   a.limits_known AS known""", account=account_id)
        if not rows:
            return Scope(account_id, limits_known=False)
        row = rows[0]
        levels: Dict[Tuple[str, int], List[Policy]] = defaultdict(list)
        for limit in self._read("""MATCH path = (a:AWSAccount {source_platform_id: $p, account_id: $account})
                    <-[:CONTAINS*0..12]-(level)
                MATCH (level)-[h:HAS_POLICY]->(x:AWSPolicy) WHERE x.policy_type IN ['scp', 'rcp']
                RETURN length(path) AS depth, x.policy_type AS type, x.arn AS arn, x.name AS name, x.document AS document
                ORDER BY depth, arn""", account=account_id):
            levels[limit["type"], limit["depth"]].append(Policy(limit["arn"], limit["name"], limit["document"]))

        def guards(kind):
            return tuple(Guard(kind, tuple(p)) for (k, _), p in sorted(levels.items(), key=lambda x: x[0]) if k == kind)

        management = bool(row["management"])
        return Scope(account_id, row["name"] or "", row["organization"], row["path"], management,
                     row["known"] is not False, *(((), ()) if management else (guards("scp"), guards("rcp"))))

    def identities(self, account_id: Optional[str] = None, arns: Optional[Iterable[str]] = None) -> Directory:
        """A whole account, or single identities of any account."""
        if arns is None and account_id in self._directories:
            # Access.of_account adds outside principals to its local copy.
            directory = self._directories[account_id]
            return Directory(identities=directory.identities.copy(), nodes=directory.nodes.copy())
        if arns is None:
            who, params = "MATCH (i:AWSObject {source_platform_id: $p, account_id: $account}) WHERE (i:AWSIAMUser OR i:AWSIAMRole)", {"account": account_id}
        else:
            who, params = ("UNWIND $arns AS arn MATCH (i:AWSObject {source_platform_id: $p, arn: arn}) "
                           "WHERE (i:AWSIAMUser OR i:AWSIAMRole)"), {"arns": sorted(arns)}
        nodes = {r["i"]["arn"]: r["i"] for r in self._read(who + """ RETURN i {.arn, .object_id, .name, .object_type,
            .account_id, .unique_id, .tags, .role_kind, .session_tags, .last_used, .password_enabled, .is_admin} AS i""", **params)}
        own: Dict[str, List[str]] = defaultdict(list)
        limits: Dict[str, str] = {}
        for row in self._read(who + """ MATCH (i)-[:MEMBER_OF*0..1]->(holder)-[:HAS_POLICY]->(x:AWSObject)
                RETURN i.arn AS arn, collect(DISTINCT x.arn) AS policies""", **params):
            own[row["arn"]] = sorted(row["policies"])
        for row in self._read(who + " MATCH (i)-[:HAS_PERMISSIONS_BOUNDARY]->(x) RETURN i.arn AS arn, x.arn AS boundary", **params):
            limits[row["arn"]] = row["boundary"]
        documents = self._policies({*limits.values(), *(p for held in own.values() for p in held)})
        found = Directory(nodes=nodes)
        for arn, node in nodes.items():
            scope = self.scope(node["account_id"])
            guards = () if node.get("role_kind") == "service_linked" else scope.scps
            if arn in limits:
                guards = (*guards, Guard("boundary", (documents[limits[arn]],), limits_named_users=False))
            found.identities[arn] = Identity(
                arn=arn, account_id=node["account_id"], kind=node["object_type"], name=node["name"],
                unique_id=node.get("unique_id") or "", tags=json.loads(node.get("tags") or "{}"),
                policies=tuple(documents[p] for p in own.get(arn, ())), guards=guards,
                organization_id=scope.organization_id, organization_path=scope.path,
                session_tags=bool(node.get("session_tags")))
        if arns is None and account_id:
            if len(self._directories) >= 8:
                self._directories.pop(next(iter(self._directories)))
            self._directories[account_id] = Directory(identities=found.identities.copy(), nodes=found.nodes.copy())
        return found

    def _policies(self, arns: Set[str]) -> Dict[str, Policy]:
        rows = self._read("""UNWIND $arns AS arn MATCH (x:AWSObject {source_platform_id: $p, arn: arn})
            RETURN x.arn AS arn, x.name AS name, x.document AS document""", arns=sorted(arns))
        found = {r["arn"]: Policy(r["arn"], r["name"], r["document"]) for r in rows}
        return {arn: found.get(arn) or Policy(arn, arn, None) for arn in arns}

    def resources(self, account_id: Optional[str] = None, arns: Optional[Iterable[str]] = None) -> Dict[str, Dict[str, Any]]:
        if arns is None:
            rows = self._read("MATCH (r:AWSResource {source_platform_id: $p, account_id: $account}) RETURN properties(r) AS r",
                              account=account_id)
        else:
            rows = self._read("""UNWIND $arns AS arn MATCH (r:AWSObject {source_platform_id: $p, arn: arn})
                RETURN properties(r) AS r""", arns=sorted(arns))
        return {r["r"]["arn"]: r["r"] for r in rows}

    def links(self, arns: Iterable[str]) -> Dict[Tuple[str, str], List[str]]:
        """(resource, relation) → what it points at."""
        found = defaultdict(list)
        relations = sorted({n.relation for t in TYPES.values() for c in t.capabilities for n in c.needs})
        if relations:
            for row in self._read(f"""UNWIND $arns AS arn MATCH (r:AWSObject {{source_platform_id: $p, arn: arn}})
                    -[l:{'|'.join(relations)}]->(t) RETURN arn, type(l) AS relation, t.arn AS target""", arns=sorted(arns)):
                found[row["arn"], row["relation"]].append(row["target"])
        return found

    def as_resource(self, node: Dict[str, Any], **values) -> Resource:
        """A node as the engine sees it. One that was never read answers unknown."""
        known = TYPES.get(node.get("object_type"))
        role = node.get("object_type") == "role"
        account_id = node.get("account_id") or node.get("external_account_id") or ""
        scope = self.scope(account_id)
        text, unreadable = node.get("resource_policy"), node.get("policy_unreadable") or not (known or role)
        tags = node.get("tags")
        return Resource(
            arn=node["arn"], account_id=account_id, region=node.get("region"),
            tags=json.loads(tags) if tags else None,
            policy=Policy(node["arn"], "Trust policy" if role else "Resource policy", None if unreadable else text)
            if unreadable or text else None,
            closed=role or known is None or known.closed,
            grants=tuple(Grant(g["id"], g["grantee"], tuple(g["operations"]), tuple(sorted(g["constraint"].items())))
                         for g in json.loads(node.get("grants") or "[]")),
            guards=() if node.get("manager") == "AWS" else scope.rcps,
            organization_id=scope.organization_id, values=values)


def applicable(node, capability):
    usage = node.get("usage")
    if capability.key == "sign":
        return usage == "SIGN_VERIFY"
    if capability.key == "decrypt" and usage:
        return usage == "ENCRYPT_DECRYPT"
    return True


class Access:
    """Answers about the resources of one account."""

    def __init__(self, loader: Loader, account_id: str, directory: Directory):
        self.loader, self.account_id, self.directory = loader, account_id, directory
        self._audiences: Dict[str, Audience] = {}

    @classmethod
    def of_account(cls, loader: Loader, account_id: str, nodes: Iterable[Dict[str, Any]]) -> "Access":
        """The account's identities, and those of other accounts these nodes name."""
        directory = loader.identities(account_id)
        named, accounts = outside(nodes, account_id)
        for found in (loader.identities(arns=named) if named else Directory(),
                      *(loader.identities(a) for a in sorted(accounts)[:MOST_ACCOUNTS])):
            directory.nodes.update(found.nodes)
            directory.identities.update(found.identities)
        return cls(loader, account_id, directory)

    def _audience(self, action: str) -> Audience:
        if action not in self._audiences:
            self._audiences[action] = Audience(list(self.directory.identities.values()), action)
        return self._audiences[action]

    def users_of(self, node: Dict[str, Any], capability: Capability, needed: Dict[Tuple[str, str], List[Dict[str, Any]]]
                 ) -> Dict[str, Decision]:
        """Identity ARN → decision, for everyone not plainly denied."""
        if not applicable(node, capability):
            return {}
        found = {i.arn: d for i, d in self._audience(capability.action).decide(self.loader.as_resource(node))}
        for need in capability.needs:
            if not needed.get((node["arn"], need.relation)):
                missing = Decision(UNKNOWN, need.action, need.relation)
                found = {arn: d.requiring(missing) for arn, d in found.items()}
            for target in needed.get((node["arn"], need.relation), ()):
                if not found:
                    return found
                other = {i.arn: d for i, d in self._audience(need.action).decide(
                    self.loader.as_resource(target, **need.values(node)), only=found)}
                refused = Decision(NO, need.action, target["arn"])
                found = {arn: d.requiring(other.get(arn, refused)) for arn, d in found.items()}
        return {arn: d for arn, d in found.items() if d.answer is not NO}

    def assumers(self, role: Dict[str, Any]) -> Dict[str, Decision]:
        return {i.arn: d for i, d in self._audience(ASSUME).decide(self.loader.as_resource(role)) if i.arn != role["arn"]}


def outside(nodes: Iterable[Dict[str, Any]], account_id: str) -> Tuple[Set[str], Set[str]]:
    """Principals of other accounts that these nodes name → (identities, whole accounts)."""
    named, accounts = set(), set()
    for node in nodes:
        for arn in mentioned(node):
            parts = arn.split(":", 5)
            if len(parts) < 6 or parts[2] != "iam" or parts[4] == account_id:
                continue
            (accounts if parts[5] == "root" else named).add(parts[4] if parts[5] == "root" else arn)
    return named, accounts


def mentioned(node: Dict[str, Any]) -> List[str]:
    partition = node["arn"].split(":")[1]
    found = {principal_arn(kind, value, partition) for kind, value, _ in principals(node.get("resource_policy"))}
    return sorted(found | {g["grantee"] for g in json.loads(node.get("grants") or "[]")})


def needed_by(loader: Loader, nodes: Dict[str, Dict[str, Any]]) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    links = loader.links(nodes)
    missing = {t for targets in links.values() for t in targets if t not in nodes}
    known = {**nodes, **(loader.resources(arns=missing) if missing else {})}
    return {k: [known[t] for t in targets if t in known] for k, targets in links.items()}


def _entry(node: Dict[str, Any], decision: Decision, via: Sequence[Dict[str, Any]] = ()) -> Dict[str, Any]:
    keep = ("arn", "object_id", "name", "object_type", "account_id", "role_kind", "region", "is_admin")
    return {**{k: node.get(k) for k in keep}, **decision.to_dict(), "via": list(via)}


def _openings(loader: Loader, node: Dict[str, Any], action: str, directory: Directory) -> List[Dict[str, Any]]:
    """Principals in the policy that are not identities we can list: services, federated
    sign-in, whole accounts, anyone."""
    from .graph import describe_principal
    from .policy.document import parse

    wanted = {s.index for s in parse(node.get("resource_policy")).about(action)} if node.get("object_type") != "role" else None
    found: Dict[str, Dict[str, Any]] = {}
    partition = node["arn"].split(":")[1]
    own = account_arn(partition, node.get("account_id") or "")
    for kind, value, statement in principals(node.get("resource_policy")):
        arn = principal_arn(kind, value, partition)
        if arn in directory.identities or arn == own:
            continue
        if wanted is not None and statement not in _bodies(node, wanted):
            continue
        entry = found.setdefault(arn, {"arn": arn, "via": kind.lower(), **describe_principal(arn), "conditions": []})
        if statement.get("Condition"):
            entry["conditions"].append(statement["Condition"])
        else:
            entry["unconditional"] = True
        account = entry.get("external_account_id")
        if account:
            scope = loader.scope(account)
            entry["account_name"] = scope.name or None
            home = loader.scope(node.get("account_id") or "").organization_id
            entry["same_organization"] = bool(home and scope.organization_id == home)
    return sorted(found.values(), key=lambda e: (e["principal_kind"], e["arn"]))


def _bodies(node, indexes) -> List[Dict[str, Any]]:
    from .policy.document import as_list

    return [s for i, s in enumerate(as_list(json.loads(node["resource_policy"])["Statement"])) if i in indexes]


def who_can(conn, platform_id: int, node: Dict[str, Any], capability_key: str, chains: bool = True,
            *, loader: Optional[Loader] = None) -> Dict[str, Any]:
    """Everyone who can use one resource, directly or by first becoming another role."""
    loader = loader or Loader(conn, platform_id)
    _, capability = capabilities()[capability_key]
    account = node["account_id"]
    needed = needed_by(loader, {node["arn"]: node})
    related = [node, *(t for targets in needed.values() for t in targets)]
    access = Access.of_account(loader, account, related)
    people = access.directory.nodes
    direct = access.users_of(node, capability, needed)
    entries = [_entry(people[arn], d) for arn, d in direct.items()]
    reached: Dict[str, List[Dict[str, Any]]] = {arn: [] for arn in direct}
    frontier = [arn for arn in direct if people[arn]["object_type"] == "role"]
    roles = loader.resources(arns=frontier) if chains and frontier else {}
    if roles:
        _include(loader, access, roles.values())
        people = access.directory.nodes
    for _ in range(STEPS if roles else 0):
        following = []
        for role_arn in frontier:
            for arn, decision in access.assumers(roles[role_arn]).items():
                if arn in reached:
                    continue
                step = {"arn": role_arn, "object_id": people[role_arn]["object_id"], "name": people[role_arn]["name"]}
                reached[arn] = [step, *reached[role_arn]]
                answer = min((decision.result, *(e["result"] for e in entries if e["arn"] == role_arn)), key=lambda r: -ORDER[r])
                following_decision = next(e for e in entries if e["arn"] == role_arn)
                entries.append({**_entry(people[arn], decision, reached[arn]), "result": answer,
                                "needs": [following_decision]})
                if people[arn]["object_type"] == "role":
                    following.append(arn)
            if len(entries) > MOST:
                break
        more = {a for a in following if a not in roles}
        if more:
            roles.update(loader.resources(arns=more))
        frontier = following
        if not frontier or len(entries) > MOST:
            break
    entries.sort(key=lambda e: (ORDER[e["result"]], len(e["via"]), e["object_type"] != "user", e["name"].lower()))
    scope = loader.scope(account)
    return {
        "capability": capability.key, "title": capability.title, "entries": entries[:MOST],
        "total": len(entries), "limited": len(entries) > MOST, "openings": _openings(loader, node, capability.action, access.directory),
        "trusted": _trusted(loader, access, roles, direct), "limits_known": scope.limits_known,
    }


def _include(loader: Loader, access: Access, nodes: Iterable[Dict[str, Any]]) -> None:
    named, _ = outside(nodes, access.account_id)
    named -= access.directory.identities.keys()
    if named:
        found = loader.identities(arns=named)
        access.directory.nodes.update(found.nodes)
        access.directory.identities.update(found.identities)
        access._audiences.clear()


def _trusted(loader, access, roles, direct) -> List[Dict[str, Any]]:
    """Who else can use the roles with access: services, federated sign-in, other accounts."""
    found = []
    for arn in direct:
        if arn in roles:
            found += [{**o, "role": {"arn": arn, "object_id": roles[arn]["object_id"], "name": roles[arn]["name"]}}
                      for o in _openings(loader, roles[arn], ASSUME, access.directory)]
    return found[:MOST]


def reach_of(conn, platform_id: int, identity: Dict[str, Any], *, include_trust=False) -> Dict[str, Any]:
    """What one identity can use, and which roles it can become."""
    loader = Loader(conn, platform_id)
    arn, account = identity["arn"], identity["account_id"]
    who = loader.identities(arns=[arn]).identities[arn]
    nodes = loader.resources(account)
    elsewhere = [r["arn"] for r in conn.execute_query("""
        MATCH (i:AWSObject {source_platform_id: $p, arn: $arn})<-[:ALLOWS_PRINCIPAL]-(r:AWSResource) RETURN r.arn AS arn
        UNION MATCH (:AWSAccount {source_platform_id: $p, account_id: $account})<-[:ALLOWS_PRINCIPAL]-(r:AWSResource)
        WHERE r.account_id <> $account RETURN r.arn AS arn LIMIT 1000""", {"p": platform_id, "arn": arn, "account": account})]
    nodes.update(loader.resources(arns=[a for a in elsewhere if a not in nodes]))
    needed = needed_by(loader, nodes)
    found = []
    for node in nodes.values():
        for capability in TYPES[node["object_type"]].capabilities if node.get("object_type") in TYPES else ():
            if not applicable(node, capability):
                continue
            decision = decide(who, capability.action, loader.as_resource(node))
            for need in capability.needs if decision.answer is not NO else ():
                if not needed.get((node["arn"], need.relation)):
                    decision = decision.requiring(Decision(UNKNOWN, need.action, need.relation))
                for target in needed.get((node["arn"], need.relation), ()):
                    decision = decision.requiring(decide(who, need.action, loader.as_resource(target, **need.values(node))))
            if decision.answer is not NO:
                found.append({**_entry(node, decision), "capability": capability.key, "title": capability.title})
    roles = {r["r"]["arn"]: r["r"] for r in conn.execute_query("""
        MATCH (r:AWSIAMRole {source_platform_id: $p, account_id: $account}) RETURN properties(r) AS r
        UNION MATCH (i:AWSObject {source_platform_id: $p, arn: $arn})<-[:TRUSTS_PRINCIPAL]-(r:AWSIAMRole) RETURN properties(r) AS r
        UNION MATCH (:AWSAccount {source_platform_id: $p, account_id: $account})<-[:TRUSTS_PRINCIPAL]-(r:AWSIAMRole)
        RETURN properties(r) AS r LIMIT 5000""", {"p": platform_id, "arn": arn, "account": account})}
    become = [_entry(role, d) for role in roles.values() if role["arn"] != arn
              and (d := decide(who, ASSUME, loader.as_resource(role))).answer is not NO]
    if include_trust:
        for role in roles.values():
            # Updating trust is an IAM management action, independent of STS role assumption.
            if role["account_id"] != account:
                continue
            decision = decide(who, "iam:UpdateAssumeRolePolicy", _on(role["arn"], account))
            if decision.answer is not NO:
                found.append({**_entry(role, decision), "capability": "change_role_trust",
                              "title": "can change role trust"})
    order = lambda e: (ORDER[e["result"]], e["name"].lower())  # noqa: E731
    return {"scan_limited": len(elsewhere) >= 1000 or len(roles) >= 5000,
            "resources": sorted(found, key=order)[:MOST], "resources_total": len(found),
            "roles": sorted(become, key=order)[:MOST], "roles_total": len(become),
            "limits_known": loader.scope(account).limits_known}


# ── Facts ────────────────────────────────────────────────────────────────────

ANYTHING = "unhiro:Anything"  # only a full wildcard covers an action that does not exist
OWN = {  # changes to one's own permissions
    "user": ("iam:AttachUserPolicy", "iam:PutUserPolicy"),
    "role": ("iam:AttachRolePolicy", "iam:PutRolePolicy"),
}
TAKE_OVER = {  # ways to act as another identity
    "user": ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"),
    "role": ("iam:UpdateAssumeRolePolicy",),
}
REWRITE = ("iam:CreatePolicyVersion",)  # of a policy it holds
PASS = {  # running code with a role: every action, and the service the role must trust
    "lambda.amazonaws.com": ("lambda:CreateFunction", "lambda:InvokeFunction"),
    "ec2.amazonaws.com": ("ec2:RunInstances",),
    "cloudformation.amazonaws.com": ("cloudformation:CreateStack",),
    "ecs-tasks.amazonaws.com": ("ecs:RegisterTaskDefinition", "ecs:RunTask"),
    "glue.amazonaws.com": ("glue:CreateJob", "glue:StartJobRun"),
}


def _on(arn: str, account_id: str) -> Resource:
    return Resource(arn, account_id, tags=None)


def is_admin(identity: Identity):
    partition, account = identity.arn.split(":")[1], identity.account_id
    probe = decide(identity, ANYTHING, _on(f"arn:{partition}:unhiro:::anything", account)).answer
    if probe is NO:
        return NO
    grants = decide(identity, "iam:AttachRolePolicy", _on(f"arn:{partition}:iam::{account}:role/unhiro-probe", account)).answer
    return grants if grants is not YES else probe


def escalations(identity: Identity, admins: List[Tuple[Dict[str, Any], str]], services: Dict[str, List[str]]) -> List[str]:
    """Actions with which an identity can surely make itself administrator."""
    account = identity.account_id

    def can(action, arn):
        return decide(identity, action, _on(arn, account)).answer is YES

    found = [a for a in OWN[identity.kind] if can(a, identity.arn)]
    found += [a for a in REWRITE for p in identity.policies
              if p.id.split(":")[4:5] == [account] and "#" not in p.id and can(a, p.id)]
    for kind, actions in TAKE_OVER.items():
        targets = [arn for arn, k in admins if k == kind and arn != identity.arn][:20]
        found += [a for a in actions if any(can(a, t) for t in targets)]
    partition = identity.arn.split(":")[1]
    for service, actions in PASS.items():
        if services.get(service) and any(can("iam:PassRole", r) for r in services[service][:20]) and all(
            can(a, f"arn:{partition}:{a.split(':')[0]}:us-east-1:{account}:unhiro-probe") for a in actions
        ):
            found.append(f"iam:PassRole + {actions[0]}")
    return sorted(set(found))


class _Counts:
    def __init__(self):
        self.sure, self.potential = 0, 0

    def add(self, answer):
        if answer is YES:
            self.sure += 1
        else:
            self.potential += 1


def summarize(conn, platform_id: int, account_id: str) -> bool:
    """Store the counts of one account. → whether another account can affect them."""
    loader = Loader(conn, platform_id)
    nodes = loader.resources(account_id)
    access = Access.of_account(loader, account_id, nodes.values())
    needed = needed_by(loader, nodes)
    own = {arn: i for arn, i in access.directory.identities.items() if i.account_id == account_id}
    roles = {r["arn"]: r["trust"] for r in conn.execute_query(
        "MATCH (r:AWSIAMRole {source_platform_id: $p, account_id: $a}) RETURN r.arn AS arn, r.resource_policy AS trust",
        {"p": platform_id, "a": account_id})}

    per_identity: Dict[str, Dict[str, _Counts]] = defaultdict(lambda: defaultdict(_Counts))
    resource_rows, totals = [], defaultdict(int)
    for node in nodes.values():
        kind: ResourceType = TYPES[node["object_type"]]
        facts: Dict[str, Any] = {}
        for capability in kind.capabilities:
            usable = node.get("manager") != "AWS"
            totals[capability.key] += usable
            count = _Counts()
            for arn, decision in access.users_of(node, capability, needed).items():
                count.add(decision.answer)
                if usable and arn in own:
                    per_identity[arn][capability.key].add(decision.answer)
            key = capability.key
            facts |= {f"{key}_identities": count.sure, f"{key}_identities_potential": count.potential}
        facts |= _exposure(loader, node, kind)
        resource_rows.append({"arn": node["arn"], "facts": facts})

    answers = {arn: is_admin(i) for arn, i in own.items()}
    admins = [(arn, own[arn].kind) for arn, a in answers.items() if a is YES]
    admin_roles = {arn for arn, kind in admins if kind == "role"}
    services = defaultdict(list)
    for arn in sorted(admin_roles):
        for kind, value, _ in principals(roles.get(arn)):
            if kind == "Service":
                services[value].append(arn)
    identity_rows = []
    for arn, identity in own.items():
        facts = {"is_admin": answers[arn] is YES, "is_admin_potential": answers[arn] not in (YES, NO)}
        facts["escalation"] = [] if answers[arn] is YES or access.directory.nodes[arn].get("role_kind") == "service_linked" \
            else escalations(identity, admins, services)
        facts["can_escalate"] = bool(facts["escalation"])
        for key in capabilities():
            count = per_identity[arn][key] if arn in per_identity else _Counts()
            facts |= {f"{key}_count": count.sure, f"{key}_potential": count.potential,
                      f"{key}_all": bool(totals[key] and count.sure == totals[key])}
        identity_rows.append({"arn": arn, "facts": facts})
    for role in roles:
        facts = _trust_exposure(loader, role, roles[role], account_id)
        identity_rows.append({"arn": role, "facts": facts})
    for rows in (identity_rows, resource_rows):
        for start in range(0, len(rows), 1000):
            conn.execute_query("""UNWIND $rows AS row MATCH (n:AWSObject {source_platform_id: $p, arn: row.arn})
                SET n += row.facts""", {"p": platform_id, "rows": rows[start:start + 1000]})
    named, accounts = outside(nodes.values(), account_id)
    return bool(named or accounts)


def _outsiders(loader: Loader, account_id: str, found: Iterable[Tuple[str, str, Dict[str, Any]]], partition: str
               ) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """(anyone | account | unknown organization's account id, statement)"""
    home = loader.scope(account_id).organization_id
    for kind, value, statement in found:
        if kind != "AWS":
            continue
        if value == "*":
            yield "*", statement
            continue
        parts = principal_arn(kind, value, partition).split(":", 5)
        other = parts[4] if len(parts) == 6 else ""
        if other and other != account_id:
            theirs = loader.scope(other).organization_id
            if not (home and theirs == home):
                yield other, statement


LIMITS_CALLER = ("aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount", "aws:principalarn", "aws:sourceaccount",
                 "aws:sourcearn", "aws:sourceorgid", "aws:sourceorgpaths", "kms:calleraccount", "aws:sourcevpc", "aws:sourcevpce",
                 "aws:sourceip", "aws:userid", "aws:resourceaccount")


def _keys(statement) -> Set[str]:
    return {k.lower() for block in (statement.get("Condition") or {}).values() for k in block}


def _exposure(loader: Loader, node: Dict[str, Any], kind: ResourceType) -> Dict[str, Any]:
    """Whether the resource's own policy lets in anyone, or accounts outside the organization."""
    from .policy.document import parse

    indexes = {s.index for c in kind.capabilities for s in parse(node.get("resource_policy")).about(c.action)}
    bodies = _bodies(node, indexes) if indexes else []
    anyone, accounts = False, set()
    found = ((k, v, s) for k, v, s in principals(node.get("resource_policy")) if s in bodies)
    for who, statement in _outsiders(loader, node["account_id"], found, node["arn"].split(":")[1]):
        if who == "*":
            anyone |= not _keys(statement) & set(LIMITS_CALLER)
        else:
            accounts.add(who)
    return {"open_to_anyone": anyone, "outside_accounts": sorted(accounts)}


def _trust_exposure(loader: Loader, arn: str, trust: Optional[str], account_id: str) -> Dict[str, Any]:
    anyone, accounts, unprotected, open_oidc = False, set(), set(), False
    for who, statement in _outsiders(loader, account_id, principals(trust), arn.split(":")[1]):
        keys = _keys(statement)
        if who == "*":
            anyone |= not keys & {*LIMITS_CALLER, "sts:externalid"}
        else:
            accounts.add(who)
            if "sts:externalid" not in keys:
                unprotected.add(who)
    for kind, value, statement in principals(trust):
        if kind == "Federated" and "saml-provider" not in value:
            open_oidc |= not any(k.endswith((":sub", ":app_id", ":job_workflow_ref", ":repository", ":amr")) for k in _keys(statement))
    return {"trusts_anyone": anyone, "outside_accounts": sorted(accounts),
            "outside_accounts_without_external_id": sorted(unprotected), "oidc_without_subject": open_oidc}


