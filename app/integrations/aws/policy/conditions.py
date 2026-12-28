"""Condition blocks of a policy statement.

A `Context` holds what is known about the request. A key it does not hold is looked up
in `FROM_REQUEST`: those depend on how the call is made, so the answer is MAYBE. Any other
key is UNKNOWN. Supporting another key means adding it to the context or to that table.
"""

import re
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Any, Dict, List, Optional, Tuple

from .logic import MAYBE, NO, UNKNOWN, YES, Answer, either, every, negate, yes
from .patterns import arn_like, like

# Known to be missing from the request, unlike a key nobody has looked up.
ABSENT: Tuple[str, ...] = ()
# Stands for the session name a role is used with, which is chosen by the caller.
SESSION = "\0"

FROM_REQUEST = re.compile(
    r"""aws:(sourceip|vpcsourceip|sourcevpc|sourcevpce|sourcevpcarn|vpce(account|orgid|orgpaths)|multifactorauth(present|age)
    |useragent|referer|tokenissuetime|sourceidentity|calledvia(first|last)?|viaawsservice|sourcearn|sourceaccount|sourceorgid
    |sourceorgpaths|federatedprovider|requesttag/.+|tagkeys|ec2instancesourcevpc|ec2instancesourceprivateipv4
    |chatbotsourcearn|principaltag/.+|userid|assumedroot)
    |sts:(externalid|rolesessionname|sourceidentity|transitivetagkeys|durationseconds|authenticationcontext.*)
    |ec2:(roledelivery|sourceinstancearn)
    |secretsmanager:(versionid|versionstage|secretid)
    |kms:(encryptioncontext.*|encryptionalgorithm|requestalias|recipientattestation:.*|viaservice|grantisforawsresource)""",
    re.VERBOSE,
)
VARIABLE = re.compile(r"\$\{([^}]*)\}")


class Context:
    """Request values by lower-case key. `ABSENT` means the request does not carry it."""

    def __init__(self, values: Dict[str, Any], now: Optional[datetime] = None):
        self.values = {k.lower(): v if isinstance(v, (tuple, list)) else (v,) for k, v in values.items()}
        self.now = now or datetime.now(timezone.utc)

    def get(self, key: str):
        """Values, or the Answer that stands in for them."""
        key = key.lower()
        if key in self.values:
            return self.values[key]
        # A tag is looked up per name: when the tags are known, any other name is absent.
        prefix = key.split("/", 1)[0] + "/"
        if "/" in key and prefix in self.values:
            return ABSENT
        return MAYBE if FROM_REQUEST.fullmatch(key) else UNKNOWN

    def fill(self, text: str):
        """Replace policy variables → (text, answer). NO when a variable has no value."""
        answer = YES

        def value(match):
            nonlocal answer
            name = match[1].strip()
            if name in ("*", "?", "$"):
                # A literal character; patterns have no escape, so a private one stands in.
                return name if name == "$" else "?"
            key, _, default = (part.strip() for part in name.partition(","))
            found = self.get(key)
            if isinstance(found, Answer):
                answer = every((answer, found))
                return "*"
            if len(found) == 1:
                return re.sub(r"[*?]", "?", str(found[0]))  # never a wildcard of its own
            if default:
                return default.strip("'")
            answer = NO
            return ""

        return (VARIABLE.sub(value, text), answer) if "${" in text else (text, YES)


def _instant(text: str) -> datetime:
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return datetime.fromtimestamp(float(text), timezone.utc)
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _from_now_on(name: str, limit: datetime, now: datetime) -> Answer:
    """The clock only moves forward: a passed end date never becomes true again."""
    if name.startswith("dateless"):
        return MAYBE if limit > now else NO
    if name.startswith("dategreater"):
        return YES if limit <= now else MAYBE
    if name == "datenotequals":
        return YES if limit < now else MAYBE
    return NO if limit < now else MAYBE


def _address(pattern: str, value: str) -> bool:
    return ip_address(value) in ip_network(pattern, strict=False)


def _string(compare):
    def matches(pattern, value):
        if SESSION not in value:
            return yes(compare(pattern, value))
        known = value.split(SESSION)[0]
        if compare(pattern, value):
            return YES
        return MAYBE if pattern.startswith(known) or like(pattern, known + "x") else NO
    return matches


def _plain(compare):
    return lambda pattern, value: yes(compare(pattern, value))


NUMBER = {
    "equals": lambda p, v: float(v) == float(p), "lessthan": lambda p, v: float(v) < float(p),
    "lessthanequals": lambda p, v: float(v) <= float(p), "greaterthan": lambda p, v: float(v) > float(p),
    "greaterthanequals": lambda p, v: float(v) >= float(p),
}
# name → (comparison of one policy value with one request value, negated)
OPERATORS = {
    "stringequals": (_string(lambda p, v: p == v), False),
    "stringnotequals": (_string(lambda p, v: p == v), True),
    "stringequalsignorecase": (_string(lambda p, v: p.lower() == v.lower()), False),
    "stringnotequalsignorecase": (_string(lambda p, v: p.lower() == v.lower()), True),
    "stringlike": (_string(like), False),
    "stringnotlike": (_string(like), True),
    "arnequals": (_plain(arn_like), False),
    "arnlike": (_plain(arn_like), False),
    "arnnotequals": (_plain(arn_like), True),
    "arnnotlike": (_plain(arn_like), True),
    "bool": (_plain(lambda p, v: p.lower() == v.lower()), False),
    "ipaddress": (_plain(_address), False),
    "notipaddress": (_plain(_address), True),
    **{f"numeric{name}": (_plain(test), False) for name, test in NUMBER.items()},
    "numericnotequals": (_plain(NUMBER["equals"]), True),
}
DATES = {"dateequals", "datenotequals", "datelessthan", "datelessthanequals", "dategreaterthan", "dategreaterthanequals"}


def _texts(values) -> List[str]:
    return [str(v).lower() if isinstance(v, bool) else str(v) for v in (values if isinstance(values, (list, tuple)) else [values])]


def check(operator: str, key: str, wanted, context: Context) -> Answer:
    """One line of a condition block."""
    name, quantifier, optional = operator.lower(), None, False
    if ":" in name:
        quantifier, name = name.split(":", 1)
    if name.endswith("ifexists"):
        name, optional = name[: -len("ifexists")], True
    if name != "null" and name not in OPERATORS and name not in DATES:
        return UNKNOWN
    if quantifier not in (None, "forallvalues", "foranyvalue"):
        return UNKNOWN
    wanted = _texts(wanted)
    if name in DATES and key.lower() in ("aws:currenttime", "aws:epochtime"):
        try:
            return either(_from_now_on(name, _instant(w), context.now) for w in wanted)
        except ValueError:
            return UNKNOWN
    found = context.get(key)
    if isinstance(found, Answer):
        return found
    if name == "null":
        return either(yes((w.lower() == "true") == (len(found) == 0)) for w in wanted)
    if name in DATES:
        return UNKNOWN
    compare, negated = OPERATORS[name]
    if not found:
        return yes(optional or quantifier == "forallvalues" or (negated and quantifier is None))
    try:
        filled = [context.fill(w) for w in wanted]

        def holds(value):
            match = either(every((answer, compare(text, str(value)))) for text, answer in filled)
            return negate(match) if negated else match

        answers = [holds(value) for value in found]
    except ValueError:
        return UNKNOWN
    if quantifier == "forallvalues" or (negated and quantifier is None):
        return every(answers)
    return either(answers)


def evaluate(block: Optional[Dict[str, Dict[str, Any]]], context: Context) -> Tuple[Answer, List[Dict[str, Any]]]:
    """→ the answer, and the lines that leave it open."""
    answers, unsettled = [], []
    for operator, keys in (block or {}).items():
        for key, wanted in keys.items():
            answer = check(operator, key, wanted, context)
            answers.append(answer)
            if answer in (MAYBE, UNKNOWN):
                unsettled.append({"operator": operator, "key": key, "values": _texts(wanted), "answer": answer.value})
    return every(answers), unsettled
