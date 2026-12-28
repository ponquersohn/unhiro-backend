"""Whether an identity may perform an action on a resource, and which statements say so.

    allowed = every guard allows it
              and (its own policies allow it, or the resource names it directly)
              and nothing denies it

Guards only limit access: organization policies, permissions boundaries, and whatever is
added later. Across accounts both sides must allow it. Some resources (KMS keys, roles)
are closed unless their own policy opens them, even within the account.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .conditions import ABSENT, SESSION, Context
from .document import Statement, as_list, parse
from .logic import MAYBE, NO, UNKNOWN, YES, Answer, either, every, negate

RESULTS = {YES: "allowed", MAYBE: "potential", UNKNOWN: "unknown", NO: "denied"}


@dataclass(frozen=True)
class Policy:
    """`text` is None when the policy exists but could not be read."""

    id: str
    name: str
    text: Optional[str]

    @property
    def document(self):
        return parse(self.text)


@dataclass(frozen=True)
class Guard:
    """A limit: at least one of its policies has to allow the action.

    `limits_named_users`: also applies when a resource policy names a user directly.
    """

    layer: str
    policies: Tuple[Policy, ...]
    limits_named_users: bool = True


@dataclass
class Identity:
    arn: str
    account_id: str
    kind: str  # user or role
    name: str
    unique_id: str = ""
    tags: Optional[Dict[str, str]] = field(default_factory=dict)
    policies: Tuple[Policy, ...] = ()
    guards: Tuple[Guard, ...] = ()
    organization_id: Optional[str] = None
    organization_path: Optional[str] = None
    session_tags: bool = False  # the role accepts tags chosen when it is assumed

    def context(self) -> Dict[str, Any]:
        values: Dict[str, Any] = {
            "aws:PrincipalArn": self.arn,
            "aws:PrincipalAccount": self.account_id,
            "kms:CallerAccount": self.account_id,
            "aws:PrincipalType": "User" if self.kind == "user" else "AssumedRole",
            "aws:PrincipalIsAWSService": "false",
            "aws:PrincipalServiceName": ABSENT,
            "aws:PrincipalServiceNamesList": ABSENT,
            "aws:username": self.name if self.kind == "user" else ABSENT,
            "aws:SecureTransport": "true",  # AWS only answers over HTTPS
        }
        if self.unique_id:
            values["aws:userid"] = self.unique_id if self.kind == "user" else f"{self.unique_id}:{SESSION}"
        if self.organization_id:
            values["aws:PrincipalOrgID"] = self.organization_id
        if self.organization_path:
            values["aws:PrincipalOrgPaths"] = self.organization_path
        if self.tags is not None:
            values.update({f"aws:PrincipalTag/{k}": v for k, v in self.tags.items()})
            if not self.session_tags:
                values["aws:PrincipalTag/"] = ABSENT  # any other tag is absent
        return values


@dataclass(frozen=True)
class Grant:
    """A KMS grant. `constraint` is the encryption context it is limited to."""

    id: str
    grantee: str
    operations: Tuple[str, ...]
    constraint: Tuple[Tuple[str, str], ...] = ()


@dataclass
class Resource:
    arn: str
    account_id: str
    region: Optional[str] = None
    tags: Optional[Dict[str, str]] = field(default_factory=dict)  # None: not readable
    policy: Optional[Policy] = None
    closed: bool = False  # nothing is allowed unless its own policy says so
    grants: Tuple[Grant, ...] = ()
    guards: Tuple[Guard, ...] = ()
    organization_id: Optional[str] = None
    values: Dict[str, Any] = field(default_factory=dict)  # further condition keys

    def context(self, action: str) -> Dict[str, Any]:
        values: Dict[str, Any] = {"aws:ResourceAccount": self.account_id}
        if self.region:
            values["aws:RequestedRegion"] = self.region
        if self.organization_id:
            values["aws:ResourceOrgID"] = self.organization_id
        if self.tags is not None:
            for prefix in ("aws", action.split(":", 1)[0]):
                values[f"{prefix}:ResourceTag/"] = ABSENT
                values.update({f"{prefix}:ResourceTag/{k}": v for k, v in self.tags.items()})
        return {**values, **self.values}


@dataclass(frozen=True)
class Reason:
    layer: str
    allow: bool
    answer: Answer
    policy_id: Optional[str] = None
    policy_name: Optional[str] = None
    sid: Optional[str] = None
    statement: Optional[int] = None
    unsettled: Tuple[Dict[str, Any], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "layer": self.layer, "effect": "Allow" if self.allow else "Deny", "answer": self.answer.value,
            "policy_id": self.policy_id, "policy_name": self.policy_name, "sid": self.sid,
            "statement": self.statement, "conditions": list(self.unsettled),
        }


@dataclass(frozen=True)
class Decision:
    answer: Answer
    action: str
    resource: str
    reasons: Tuple[Reason, ...] = ()
    needs: Tuple["Decision", ...] = ()  # other permissions the same call depends on

    @property
    def result(self) -> str:
        return RESULTS[self.answer]

    def requiring(self, *others: "Decision") -> "Decision":
        return Decision(every((self.answer, *(o.answer for o in others))), self.action, self.resource,
                        self.reasons, (*self.needs, *others))

    def to_dict(self) -> Dict[str, Any]:
        return {"result": self.result, "action": self.action, "resource": self.resource,
                "reasons": [r.to_dict() for r in self.reasons], "needs": [n.to_dict() for n in self.needs]}


def _mentions(principal, identity: Identity) -> Tuple[Answer, Answer]:
    """How a Principal element refers to the identity → (by name, through its account)."""
    if principal == "*":
        return YES, YES
    if not isinstance(principal, dict):
        return UNKNOWN, UNKNOWN
    named, account = NO, NO
    for text in as_list(principal.get("AWS", [])):
        if text == "*":
            return YES, YES
        if text in (identity.arn, identity.unique_id):
            named = YES
        elif text == identity.account_id or (
            text.endswith(":root") and text.split(":")[4:5] == [identity.account_id]
        ):
            account = YES
        elif identity.kind == "role" and text.startswith(
            f"arn:{identity.arn.split(':')[1]}:sts::{identity.account_id}:assumed-role/{identity.name}/"
        ):
            named = either((named, MAYBE))  # one named session of the role
    return named, account


class _Evaluation:
    def __init__(self, identity: Identity, action: str, resource: Resource, now: Optional[datetime]):
        self.identity, self.action, self.resource = identity, action, resource
        self.context = Context({**identity.context(), **resource.context(action)}, now)
        self.reasons: List[Reason] = []
        self.denies: List[Answer] = []

    def _note(self, layer, policy, statement: Optional[Statement], allow, answer, unsettled=()):
        self.reasons.append(Reason(layer, allow, answer, policy.id, policy.name, statement and statement.sid,
                                   statement.index if statement else None, tuple(unsettled)))

    def _statements(self, layer: str, policy: Policy) -> Iterator[Tuple[Statement, Answer, list]]:
        """Statements that may apply. An unreadable policy may allow or deny anything."""
        if policy.document.broken:
            self.denies.append(UNKNOWN)
            self._note(layer, policy, None, False, UNKNOWN)
            return
        for statement in policy.document.about(self.action):
            answer, unsettled = statement.applies(self.resource.arn, self.context)
            if answer is not NO:
                yield statement, answer, unsettled

    def policies(self, layer: str, policies: Iterable[Policy]) -> Answer:
        allows = []
        for policy in policies:
            if policy.document.broken:
                allows.append(UNKNOWN)
            for statement, answer, unsettled in self._statements(layer, policy):
                (allows if statement.allow else self.denies).append(answer)
                self._note(layer, policy, statement, statement.allow, answer, unsettled)
        return either(allows)

    def resource_policy(self) -> Tuple[Answer, Answer]:
        """→ (allowed by name, allowed through the account)."""
        policy, named, account = self.resource.policy, [], []
        if policy is None:
            return NO, NO
        if policy.document.broken:
            named.append(UNKNOWN)
        for statement, answer, unsettled in self._statements("resource", policy):
            if statement.not_principal is not None:
                by_name, by_account = _mentions(statement.not_principal, self.identity)
                if statement.allow:
                    who = (negate(by_name), NO)
                else:
                    # AWS wants both the identity and its account listed to exempt it.
                    both = (by_name, by_account)
                    who = (NO if both == (YES, YES) else YES if both == (NO, NO) else UNKNOWN, NO)
            else:
                who = _mentions(statement.principal, self.identity)
            if either(who) is NO:
                continue
            if statement.allow:
                named.append(every((answer, who[0])))
                account.append(every((answer, who[1])))
            else:
                self.denies.append(every((answer, either(who))))
            self._note("resource", policy, statement, statement.allow, every((answer, either(who))), unsettled)
        return either(named), either(account)

    def grants(self) -> Answer:
        operation = self.action.split(":", 1)[1].lower()
        answers = []
        for grant in self.resource.grants:
            if grant.grantee != self.identity.arn or operation not in (o.lower() for o in grant.operations):
                continue
            answer = every(self._constraint(k, v) for k, v in grant.constraint)
            if answer is not NO:
                answers.append(answer)
                self.reasons.append(Reason("grant", True, answer, grant.id, "KMS grant"))
        return either(answers)

    def _constraint(self, key, value) -> Answer:
        found = self.context.get(f"kms:EncryptionContext:{key}")
        return found if isinstance(found, Answer) else (YES if value in found else NO)

    def decide(self) -> Decision:
        identity, resource = self.identity, self.resource
        guards, for_named = [], []
        for guard in (*identity.guards, *resource.guards):
            answer = self.policies(guard.layer, guard.policies)
            guards.append(answer)
            if guard.limits_named_users or identity.kind != "user":
                for_named.append(answer)
        own = self.policies("identity", identity.policies)
        named, account = self.resource_policy()
        granted = self.grants()
        own_guarded = every((own, *guards))
        if identity.account_id != resource.account_id:
            allow = either((
                every((own_guarded, either((named, account, granted)))),
                # Not documented whether a grant is enough on its own for another account.
                every((granted, UNKNOWN, *for_named)),
            ))
        else:
            allow = either((
                every((named, *for_named)),
                every((granted, *for_named)),
                every((own_guarded, account)) if resource.closed else own_guarded,
            ))
        answer = every((allow, negate(either(self.denies))))
        # What denies comes first, then what grants, then the limits that merely let it pass.
        self.reasons.sort(key=lambda r: (r.allow, r.layer not in ("identity", "resource", "grant")))
        return Decision(answer, self.action, resource.arn, tuple(self.reasons))


def decide(identity: Identity, action: str, resource: Resource, now: Optional[datetime] = None) -> Decision:
    return _Evaluation(identity, action, resource, now).decide()


def _relevant(identity: Identity, action: str):
    """What decides about the identity apart from the resource → (key, may allow)."""
    key, may_allow, personal = [], False, False
    for policy in identity.policies:
        document = policy.document
        statements = document.about(action)
        if document.broken or statements:
            key.append(policy)
            personal |= any(s.about_identity for s in statements)
            may_allow |= document.broken or any(s.allow for s in statements)
    for guard in identity.guards:
        key.append(guard)
        personal |= any(s.about_identity for p in guard.policies for s in p.document.about(action))
    return tuple(key), may_allow, personal


class Audience:
    """Answers one action for many identities at once.

    Identities with the same relevant policies share an answer. Those whose policies never
    mention the action are only looked at when the resource itself may name them.
    """

    def __init__(self, identities: Sequence[Identity], action: str, now: Optional[datetime] = None):
        self.action, self.now = action, now
        self.identities = identities
        self.groups: Dict[Any, List[Identity]] = {}
        for identity in identities:
            key, may_allow, personal = _relevant(identity, action)
            if may_allow:
                group = (identity.account_id, identity.organization_id, key, identity.arn if personal else None)
                self.groups.setdefault(group, []).append(identity)

    def _personal(self, resource: Resource):
        """Identities the resource singles out, or None when it may single out anyone."""
        if any(s.about_identity for g in resource.guards for p in g.policies for s in p.document.about(self.action)):
            return None
        named = {g.grantee for g in resource.grants}
        if resource.policy is None:
            return named
        if resource.policy.document.broken:
            return None
        for statement in resource.policy.document.about(self.action):
            who = statement.principal
            if statement.about_identity or statement.not_principal is not None:
                return None
            if who == "*" or who == {"AWS": "*"}:
                if statement.allow:
                    return None
                continue  # denying everyone treats them alike
            if not isinstance(who, dict):
                return None
            for text in as_list(who.get("AWS", [])):
                if text == "*":
                    return None
                session = text.split(":assumed-role/")
                named.add(f"{session[0].split(':')[4]}/{session[1].split('/')[0]}" if len(session) == 2 else text)
        return named

    def decide(self, resource: Resource, only=None) -> Iterator[Tuple[Identity, Decision]]:
        """Every identity that is not plainly denied; `only` narrows it to these ARNs."""
        named = self._personal(resource)

        def single(identity: Identity) -> bool:
            return named is None or identity.arn in named or identity.unique_id in named or (
                identity.kind == "role" and f"{identity.account_id}/{identity.name}" in named)

        if named is None or named:
            for identity in self.identities:
                if single(identity) and (only is None or identity.arn in only):
                    decision = decide(identity, self.action, resource, self.now)
                    if decision.answer is not NO:
                        yield identity, decision
        if named is None:
            return
        for members in self.groups.values():
            if named or only is not None:
                members = [m for m in members if (only is None or m.arn in only) and not (named and single(m))]
            if not members:
                continue
            decision = decide(members[0], self.action, resource, self.now)
            if decision.answer is not NO:
                for identity in members:
                    yield identity, decision
