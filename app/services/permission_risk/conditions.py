"""Condition language for permission risk statements.

Grammar (JSON):
    {"all": [cond, ...]}          every child true (empty → true)
    {"any": [cond, ...]}          at least one child true (empty → false)
    {"not": cond}
    {"fact": "grant.kind", "op": "eq", "value": "application"}

Facts are read from a nested dict by dotted path. A missing fact (None) makes
every comparison false except `not_exists`/`ne`/`not_in`, so statements never
fire on data that wasn't collected — express "unknown" explicitly instead.
"""

from fnmatch import fnmatchcase
from typing import Any, Dict, List, Mapping, Optional

OPERATORS = (
    "eq", "ne", "in", "not_in", "contains", "intersects",
    "exists", "not_exists", "gt", "gte", "lt", "lte", "glob",
)
# Operators that take no `value`.
UNARY = {"exists", "not_exists"}
# Allowed operators per fact type (validation + UI operator list).
OPERATORS_BY_TYPE = {
    "string": ["eq", "ne", "in", "not_in", "glob", "exists", "not_exists"],
    "bool": ["eq", "ne", "exists", "not_exists"],
    "number": ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists", "not_exists"],
    "list": ["contains", "intersects", "exists", "not_exists"],
}


def get_fact(facts: Mapping[str, Any], path: str) -> Any:
    node: Any = facts
    for key in path.split("."):
        if not isinstance(node, Mapping) or key not in node:
            return None
        node = node[key]
    return node


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value]


def _compare(op: str, actual: Any, expected: Any) -> bool:
    if op == "exists":
        return actual is not None
    if op == "not_exists":
        return actual is None
    if op == "ne":
        return actual != expected
    if op == "not_in":
        return actual not in _as_list(expected)
    if actual is None:
        return False
    if op == "eq":
        return actual == expected
    if op == "in":
        return actual in _as_list(expected)
    if op == "contains":
        return expected in _as_list(actual)
    if op == "intersects":
        return bool(set(_as_list(actual)) & set(_as_list(expected)))
    if op == "glob":
        return isinstance(actual, str) and any(fnmatchcase(actual, str(p)) for p in _as_list(expected))
    try:
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
    except TypeError:
        return False
    raise ValueError(f"Unknown operator: {op}")


def evaluate(condition: Optional[Mapping[str, Any]], facts: Mapping[str, Any]) -> bool:
    """Evaluate a condition tree against facts. An empty/None condition is true."""
    if not condition:
        return True
    if "all" in condition:
        return all(evaluate(c, facts) for c in condition["all"])
    if "any" in condition:
        return any(evaluate(c, facts) for c in condition["any"])
    if "not" in condition:
        return not evaluate(condition["not"], facts)
    if "fact" in condition:
        return _compare(condition.get("op", "eq"), get_fact(facts, condition["fact"]), condition.get("value"))
    raise ValueError(f"Invalid condition node: {condition!r}")


def validate(condition: Any, catalog: Optional[Mapping[str, Mapping[str, Any]]] = None, path: str = "condition") -> List[str]:
    """Return human-readable errors (empty list = valid).

    `catalog` maps fact name → {"type": ..., "allowed_values": [...]}; when given,
    unknown facts and type-incompatible operators are rejected.
    """
    errors: List[str] = []
    if condition in (None, {}):
        return errors
    if not isinstance(condition, Mapping):
        return [f"{path}: must be an object"]
    keys = [k for k in ("all", "any", "not", "fact") if k in condition]
    if len(keys) != 1:
        return [f"{path}: must have exactly one of all / any / not / fact"]
    key = keys[0]
    if key in ("all", "any"):
        children = condition[key]
        if not isinstance(children, list):
            return [f"{path}.{key}: must be a list"]
        for i, child in enumerate(children):
            errors += validate(child, catalog, f"{path}.{key}[{i}]")
        return errors
    if key == "not":
        return validate(condition["not"], catalog, f"{path}.not")
    fact, op = condition.get("fact"), condition.get("op", "eq")
    if not isinstance(fact, str) or not fact:
        return [f"{path}: fact must be a non-empty string"]
    if op not in OPERATORS:
        errors.append(f"{path}: unknown operator '{op}'")
    if op not in UNARY and "value" not in condition:
        errors.append(f"{path}: operator '{op}' needs a value")
    if catalog is not None:
        definition = catalog.get(fact)
        if definition is None:
            errors.append(f"{path}: unknown fact '{fact}'")
        else:
            allowed_ops = OPERATORS_BY_TYPE.get(definition.get("type", "string"), list(OPERATORS))
            if op in OPERATORS and op not in allowed_ops:
                errors.append(f"{path}: operator '{op}' is not valid for {definition.get('type')} fact '{fact}'")
    return errors
