"""Read-only LDAPS access to one domain controller."""

import ssl
import time
from typing import Dict, Iterator, List, Optional, Sequence
from urllib.parse import urlsplit

from ldap3 import BASE, NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

from .security_descriptor import sid_text

PAGED = "1.2.840.113556.1.4.319"
# Owner, group and DACL; asking for the SACL would need extra privileges.
SECURITY_DESCRIPTOR = ("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x07")
# Names carry <GUID=…>;<SID=…>, so members of other domains can be identified.
EXTENDED_NAMES = ("1.2.840.113556.1.4.529", True, b"\x30\x03\x02\x01\x01")

TIMEOUT = 30  # seconds without an answer before a search is split
PARTS = 16
RECONNECTS = 6  # attempts to reach the server again in the middle of a pull
RECONNECT_WAIT = 20  # seconds between them
RESTARTS = 5  # times one search may begin again: another controller, or one object not answered
TOO_MUCH = {"timeLimitExceeded", "adminLimitExceeded", "sizeLimitExceeded", "unavailable", "busy"}


class DirectoryError(RuntimeError):
    """Safe to show: never holds names or values from the directory."""


class _Unreachable(DirectoryError):
    """No connection; a refused sign-in is never one, so it is not repeated."""


class _Stalled(Exception):
    pass


class Entry:
    def __init__(self, raw):
        self.dn: str = raw["dn"].rsplit(">;", 1)[-1]
        self.values: Dict[str, List[bytes]] = {k.lower(): list(v or ()) for k, v in raw["raw_attributes"].items()}

    def all(self, name: str) -> List[bytes]:
        return self.values.get(name.lower()) or []

    def raw(self, name: str) -> Optional[bytes]:
        return next(iter(self.all(name)), None)

    def text(self, name: str) -> Optional[str]:
        value = self.raw(name)
        return value.decode("utf-8", "replace") if value else None

    def texts(self, name: str) -> List[str]:
        return [v.decode("utf-8", "replace") for v in self.all(name)]

    def number(self, name: str) -> int:
        return int(self.raw(name) or 0)

    def sid(self, name: str = "objectSid") -> Optional[str]:
        value = self.raw(name)
        return sid_text(value) if value else None


class Directory:
    def __init__(self, url: str, username: str, password: str, verify: bool = True):
        address = urlsplit(url)
        self.server = Server(
            address.hostname, port=address.port or 636, use_ssl=True, get_info=NONE, connect_timeout=15,
            tls=Tls(validate=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE),
        )
        self.username, self.password = username, password
        self.connection: Optional[Connection] = None
        self.host: Optional[str] = None
        self._connect()

    def _connect(self):
        self.close()
        try:
            self.connection = Connection(
                self.server, user=self.username, password=self.password,
                receive_timeout=TIMEOUT, auto_referrals=False, read_only=True,
                # ldap3's own reading of ranges drops the rest of a large group in silence; `members` does it.
                auto_range=False, return_empty_attributes=False,
            )
            if not self.connection.bind():
                raise DirectoryError(
                    "The domain controller refused the sign-in. Use DOMAIN\\user or user@domain as the username."
                )
            self.connection.search(
                "", "(objectClass=*)", BASE,
                attributes=["defaultNamingContext", "configurationNamingContext", "schemaNamingContext",
                            "dnsHostName", "highestCommittedUSN", "domainFunctionality"],
            )
            root = Entry(self.connection.response[0])
        except LDAPException as error:
            if "certificate" in f"{type(error).__name__} {error}".lower():
                raise DirectoryError(
                    "The domain controller's certificate was not accepted. It must be valid, match the host name "
                    "in the address and come from a trusted authority."
                ) from None
            raise _Unreachable(f"Could not connect to the domain controller ({type(error).__name__})") from None
        if self.host and self.base != root.text("defaultNamingContext"):
            raise DirectoryError("The address now leads to a different domain")
        self.host = root.text("dnsHostName")
        self.root = root
        self.base = root.text("defaultNamingContext")
        self.configuration = root.text("configurationNamingContext")
        self.schema = root.text("schemaNamingContext")

    def _reconnect(self):
        """May end on another controller of the domain; `search` then begins again."""
        for attempt in range(RECONNECTS):
            if attempt:
                time.sleep(RECONNECT_WAIT)
            try:
                return self._connect()
            except _Unreachable:
                if attempt == RECONNECTS - 1:
                    raise

    def close(self):
        if self.connection:
            try:
                self.connection.unbind()
            except LDAPException:
                pass
        self.connection = None

    def _search(self, base, query, attributes, controls, scope, size) -> Iterator[Entry]:
        cookie = None
        connection = self.connection
        while True:
            if self.connection is not connection:
                raise _Stalled  # a search between two pages reconnected; the cookie is void
            try:
                self.connection.search(
                    base, query, scope, attributes=list(attributes), controls=list(controls) or None,
                    paged_size=size, paged_cookie=cookie,
                )
            except LDAPException:
                self._reconnect()
                raise _Stalled from None
            # Kept here: reading a large group between two entries searches again.
            result, response = self.connection.result, self.connection.response
            outcome = result["description"]
            if outcome in TOO_MUCH:
                raise _Stalled
            if outcome != "success":
                raise DirectoryError(f"The domain controller answered {outcome}")
            for item in response:
                if item["type"] == "searchResEntry":
                    yield Entry(item)
            cookie = result.get("controls", {}).get(PAGED, {}).get("value", {}).get("cookie")
            if not cookie:
                return

    def search(self, query: str, attributes: Sequence[str], base: Optional[str] = None,
               controls=(), scope=SUBTREE, size: int = 500) -> Iterator[Entry]:
        """Every match, once. A search the server cannot finish is split by `uSNCreated`,
        which is indexed and set on every object. These numbers belong to one controller,
        so on another one the search begins again. Raises unless everything was read."""
        base = base or self.base
        attributes = list(dict.fromkeys([*attributes, "objectGUID"]))
        seen = set()
        slices = [None]
        host, restarts = self.host, 0
        while slices:
            part = slices.pop()
            limited = query if part is None else f"(&{query}(uSNCreated>={part[0]})(uSNCreated<={part[1]}))"
            try:
                for entry in self._search(base, limited, attributes, controls, scope, size):
                    key = entry.raw("objectGUID")
                    if key not in seen:
                        seen.add(key)
                        yield entry
            except _Stalled:
                if self.host != host or scope == BASE:
                    restarts += 1
                    if restarts > RESTARTS:
                        raise DirectoryError("The domain controller stopped answering") from None
                    host, slices = self.host, [None]
                    continue
                low, high = part or (0, self.root.number("highestCommittedUSN"))
                if low >= high:
                    raise DirectoryError("The domain controller stopped answering") from None
                step = (high - low) // PARTS + 1
                slices += reversed([(at, min(at + step - 1, high)) for at in range(low, high + 1, step)])

    def get(self, dn: str, attributes: Sequence[str], controls=()) -> Optional[Entry]:
        return next(self.search("(objectClass=*)", attributes, dn, controls, BASE), None)

    def members(self, group: Entry) -> Iterator[str]:
        """All members; large groups are handed out in ranges."""
        while True:
            name = next((k for k in group.values if k.startswith("member;range=")), None)
            yield from group.texts(name or "member")
            if not name or name.endswith("*"):
                return
            start = int(name.rsplit("-", 1)[1]) + 1
            group = self.get(group.dn, [f"member;range={start}-*"], [EXTENDED_NAMES])
            if not group:
                raise DirectoryError("A group disappeared while its members were read")
