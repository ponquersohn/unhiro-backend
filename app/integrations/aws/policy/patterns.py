"""AWS wildcards and ARN matching."""

import re
from functools import lru_cache


@lru_cache(maxsize=100_000)
def compiled(pattern: str, ignore_case: bool = False):
    text = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(text, re.DOTALL | (re.IGNORECASE if ignore_case else 0))


def like(pattern: str, value: str, ignore_case: bool = False) -> bool:
    if pattern == "*":
        return True
    return compiled(pattern, ignore_case).fullmatch(value) is not None


def arn_like(pattern: str, value: str) -> bool:
    """A wildcard stays within its part of the ARN, except in the last part given."""
    if pattern == "*":
        return True
    wanted = pattern.split(":", 5)
    given = value.split(":", len(wanted) - 1)
    return len(wanted) == len(given) and all(like(w, g) for w, g in zip(wanted, given))


def account_of(arn: str) -> str:
    parts = arn.split(":", 5)
    return parts[4] if len(parts) == 6 else ""
