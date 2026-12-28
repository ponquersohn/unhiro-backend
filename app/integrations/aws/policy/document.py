"""Policy documents, parsed once per distinct text."""

import json
import re
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

from .conditions import Context, evaluate
from .logic import MAYBE, NO, UNKNOWN, YES, Answer, either, every, negate, yes
from .patterns import arn_like, like

BY_IDENTITY = re.compile(r"aws:(principal|username|userid)", re.IGNORECASE)


def as_list(value) -> list:
    return value if isinstance(value, list) else [value]


class Statement:
    __slots__ = ("index", "sid", "allow", "actions", "not_actions", "resources", "not_resources",
                 "principal", "not_principal", "condition", "variables", "about_identity")

    def __init__(self, index: int, body: Dict[str, Any], variables: bool):
        self.index = index
        self.sid: Optional[str] = body.get("Sid") or None
        if body.get("Effect") not in ("Allow", "Deny"):
            raise ValueError("Effect")
        self.allow = body["Effect"] == "Allow"
        texts = {}
        for name in ("Action", "NotAction", "Resource", "NotResource"):
            texts[name] = tuple(str(v) for v in as_list(body[name])) if name in body else None
        if (texts["Action"] is None) == (texts["NotAction"] is None):
            raise ValueError("Action")
        self.actions, self.not_actions = texts["Action"], texts["NotAction"]
        self.resources, self.not_resources = texts["Resource"], texts["NotResource"]
        self.principal, self.not_principal = body.get("Principal"), body.get("NotPrincipal")
        self.condition = body.get("Condition") or None
        if self.condition is not None and not (
            isinstance(self.condition, dict) and all(isinstance(v, dict) for v in self.condition.values())
        ):
            raise ValueError("Condition")
        self.variables = variables
        # Whether two identities holding this statement may get different answers.
        self.about_identity = bool(BY_IDENTITY.search(json.dumps([self.condition, self.resources, self.not_resources])))

    def covers_action(self, action: str) -> bool:
        if self.actions is not None:
            return any(like(p, action, True) for p in self.actions)
        return not any(like(p, action, True) for p in self.not_actions)

    def _covers(self, patterns, arn: str, context: Context) -> Answer:
        def one(pattern):
            text, answer = context.fill(pattern) if self.variables else (pattern, YES)
            return NO if answer is NO else every((answer, yes(arn_like(text, arn))))
        return either(one(p) for p in patterns)

    def covers_resource(self, arn: str, context: Context) -> Answer:
        if self.resources is not None:
            return self._covers(self.resources, arn, context)
        if self.not_resources is not None:
            return negate(self._covers(self.not_resources, arn, context))
        return YES  # a trust policy has no resource: it is about the role itself

    def applies(self, arn: str, context: Context) -> Tuple[Answer, List[Dict[str, Any]]]:
        """Resource and conditions; the action has been checked by `Document.about`."""
        resource = self.covers_resource(arn, context)
        if resource is NO:
            return NO, []
        condition, unsettled = evaluate(self.condition, context)
        return every((resource, condition)), unsettled


class Document:
    """`broken` documents answer UNKNOWN, never yes or no."""

    def __init__(self, text: Optional[str]):
        self.statements: Tuple[Statement, ...] = ()
        self.broken = False
        self._about: Dict[str, Tuple[Statement, ...]] = {}
        try:
            body = json.loads(text)
            variables = body.get("Version") == "2012-10-17"
            self.statements = tuple(Statement(i, s, variables) for i, s in enumerate(as_list(body.get("Statement", []))))
        except (ValueError, TypeError, AttributeError, KeyError):
            self.broken = True

    def about(self, action: str) -> Tuple[Statement, ...]:
        found = self._about.get(action)
        if found is None:
            found = self._about[action] = tuple(s for s in self.statements if s.covers_action(action))
        return found


@lru_cache(maxsize=20_000)
def parse(text: Optional[str]) -> Document:
    return Document(text)


__all__ = ["Document", "Statement", "parse", "as_list", "MAYBE", "UNKNOWN"]
