"""What Unhiro has to know about one type of AWS resource.

A type is one file with one `ResourceType`. The collector, the coverage and permission
checks, the access engine, the API and the pages all work from these fields; none of them
names a type. Add the type to `TYPES` in `resources/__init__.py` and it is done.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from ..services.client import DENIED, Account, ClientError, code_of


@dataclass(frozen=True)
class Column:
    field: str
    title: str
    kind: str = "text"  # text, date, number or boolean


@dataclass(frozen=True)
class Need:
    """Another permission the same call depends on, on the resource behind `relation`.

    `values` gives the condition keys that call carries, from the first resource's fields."""

    relation: str
    action: str
    values: Callable[[Dict[str, Any]], Dict[str, Any]] = lambda fields: {}


@dataclass(frozen=True)
class Capability:
    key: str
    title: str  # completes "Who …" and "This identity …": "can read the secret"
    action: str
    needs: Tuple[Need, ...] = ()


@dataclass
class Item:
    """One resource as read. `policy` is its own policy document as text."""

    arn: str
    name: str
    fields: Dict[str, Any] = field(default_factory=dict)
    tags: Optional[Dict[str, str]] = field(default_factory=dict)  # None: not readable
    policy: Optional[str] = None
    policy_unreadable: bool = False
    grants: List[Dict[str, Any]] = field(default_factory=list)
    links: List[Tuple[str, str]] = field(default_factory=list)  # (relation, ARN)


class Reader:
    """Calls for one account and region. Remembers what single items did not allow."""

    def __init__(self, account: Account, account_id: str, partition: str, region: Optional[str], shared: Optional[dict] = None):
        self.account, self.account_id, self.partition, self.region = account, account_id, partition, region
        self.shared = {} if shared is None else shared  # what is the same in every account, for the whole run
        self.issues: Dict[str, int] = {}

    def client(self, service: str):
        return self.account.client(service, self.region)

    def pages(self, service: str, operation: str, key: str, **params) -> Iterable[Any]:
        for page in self.client(service).get_paginator(operation).paginate(**params):
            yield from page.get(key) or ()

    def map(self, function, items) -> List[Any]:
        return self.account.map(function, items)

    def optional(self, permission: str, call: Callable[[], Any], missing: Iterable[str] = ()) -> Tuple[Any, bool]:
        """→ (result, readable). A refusal for one item is noted and does not stop the read."""
        try:
            return call(), True
        except ClientError as error:
            code = code_of(error)
            if code in missing:
                return None, True
            if code in DENIED:
                self.issues[permission] = self.issues.get(permission, 0) + 1
                return None, False
            raise


@dataclass(frozen=True)
class ResourceType:
    key: str
    label: str
    title: str
    singular: str
    icon: str
    permissions: Tuple[str, ...]
    read: Callable[[Reader], List[Item]]
    capabilities: Tuple[Capability, ...]
    columns: Tuple[Column, ...] = ()
    relations: Tuple[str, ...] = ()
    regional: bool = True
    closed: bool = False  # nothing is allowed unless the resource's own policy says so
    # Calls that return contents. Setup denies them, and tests assert they are never made.
    contents: Tuple[str, ...] = ()
