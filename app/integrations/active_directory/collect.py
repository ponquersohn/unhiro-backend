"""Read one domain and write it to the graph."""

import pickle
import re
import tempfile
from collections import Counter
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from .graph import RELATIONS, Graph
from .services import records
from .services.client import EXTENDED_NAMES, SECURITY_DESCRIPTOR, Directory, DirectoryError
from .services.security_descriptor import access, allowed_sids, sid_text

_SID = re.compile(r"<SID=(S-[\d-]+)>")
BATCH = 1000


class Spool:
    """Relationships wait on disk until every object they join exists."""

    def __init__(self):
        self.file = tempfile.TemporaryFile()
        self.rows: Dict[Tuple[str, bool, bool], List[dict]] = {}

    def add(self, relation, start, end, from_sid=False, to_sid=False, **props):
        key = (relation, from_sid, to_sid)
        rows = self.rows.setdefault(key, [])
        rows.append({"start": start, "end": end, "props": props})
        if len(rows) >= 2000:
            pickle.dump((key, rows), self.file)
            self.rows[key] = []

    def read(self) -> Iterator[Tuple[Tuple[str, bool, bool], List[dict]]]:
        for key, rows in self.rows.items():
            if rows:
                pickle.dump((key, rows), self.file)
        self.rows = {}
        self.file.seek(0)
        while True:
            try:
                yield pickle.load(self.file)  # noqa: S301 - our own unnamed file
            except EOFError:
                return


class Collector:
    def __init__(self, directory: Directory, config, progress: Callable[[str, float, str], None]):
        self.directory, self.config, self.progress = directory, config, progress
        self.spool = Spool()
        self.counts: Counter = Counter()
        self.names: Dict[str, str] = {}  # referenced SID → a name to show if the object is unknown
        self.places: Dict[str, str] = {}  # DN of domain, OU, container or policy → objectGUID
        self.hosts: Dict[str, str] = {}  # computer name → objectGUID
        self.templates: Dict[str, str] = {}
        self.delegations: List[Tuple[str, List[str]]] = []
        self.links: List[Tuple[str, Tuple[str, bool]]] = []
        self.parents: List[Tuple[str, str]] = []
        self.published: List[Tuple[str, List[str]]] = []
        self.classes: Dict[str, str] = {}
        self.laps: Set[str] = set()
        self.domain_sid = ""

    # ── Schema ───────────────────────────────────────────────────────────

    def read_schema(self):
        wanted = {name.lower() for name in [*self.config.user_attributes, *self.config.group_attributes,
                                           *self.config.computer_attributes]}
        known = set()
        laps = {name.lower() for name in records.LAPS}
        for entry in self.directory.search("(schemaIDGUID=*)", ["lDAPDisplayName", "schemaIDGUID"], self.directory.schema):
            name, guid = entry.text("lDAPDisplayName"), records.guid(entry.raw("schemaIDGUID"))
            known.add(name.lower())
            if name in records.CLASSES:
                self.classes[guid] = records.CLASSES[name]
            if name.lower() in laps:
                self.laps.add(guid)
        if unknown := sorted(wanted - known):
            raise DirectoryError("The directory has no attribute named " + ", ".join(unknown))

    # ── Objects ──────────────────────────────────────────────────────────

    def refer(self, sid: str, name: str = "") -> str:
        if name or sid not in self.names:
            self.names[sid] = name or records.WELL_KNOWN.get(sid, sid)
        return sid

    def read_access(self, kind, entry, props):
        raw = entry.raw("nTSecurityDescriptor")
        if not raw:
            self.counts["objects without readable permissions"] += 1
            return
        found = access(raw, kind, self.classes, self.laps)
        props["acl_protected"], props["has_deny_entries"] = found.protected, found.has_deny
        for sid, rights in found.direct.items():
            self.spool.add("HAS_AD_RIGHT", self.refer(sid), props["object_id"], from_sid=True, rights=sorted(rights))
        for (sid, applies_to, one_level), rights in found.inheritable.items():
            # Every object carries entries for classes it can never contain.
            if kind in ("domain", "ou", "container", "builtin"):
                self.spool.add("HAS_INHERITABLE_AD_RIGHT", self.refer(sid), props["object_id"], from_sid=True,
                               rights=sorted(rights), applies_to=applies_to, one_level=one_level)

    def relate(self, kind, entry, props):
        id = props["object_id"]
        if kind in ("domain", "ou", "container", "builtin", "gpo"):
            self.places[entry.dn.lower()] = id
        if kind in ("domain", "ou"):
            self.links += [(id, link) for link in records.policy_links(entry.text("gPLink"))]
        if kind == "group":
            for member in self.directory.members(entry):
                sid = _SID.search(member)
                if not sid:
                    self.counts["members without a security ID"] += 1  # contacts
                    continue
                name = re.split(r"(?<!\\),", member.rsplit(">;", 1)[-1], maxsplit=1)[0].partition("=")[2]
                self.spool.add("MEMBER_OF", self.refer(sid.group(1), name), id, from_sid=True, primary=False)
        if kind in ("user", "computer", "service_account"):
            if primary := entry.number("primaryGroupID"):
                self.spool.add("MEMBER_OF", id, self.refer(f"{self.domain_sid}-{primary}"), to_sid=True, primary=True)
            if targets := entry.texts("msDS-AllowedToDelegateTo"):
                self.delegations.append((id, targets))
            if raw := entry.raw("msDS-AllowedToActOnBehalfOfOtherIdentity"):
                for sid in allowed_sids(raw):
                    self.spool.add("ALLOWED_TO_ACT", self.refer(sid), id, from_sid=True)
        if raw := entry.raw("msDS-GroupMSAMembership"):
            for sid in allowed_sids(raw):
                self.spool.add("CAN_READ_PASSWORD", self.refer(sid), id, from_sid=True)
        for raw in entry.all("sIDHistory"):
            self.spool.add("HAS_SID_HISTORY", id, self.refer(sid_text(raw)), to_sid=True)
        if kind in ("computer", "service_account"):
            for name in (props["dns_host_name"], (props["sam_account_name"] or "").lower().rstrip("$")):
                if name:
                    self.hosts[name] = id
        if kind == "certificate_template":
            self.templates[entry.text("cn").lower()] = id
        if kind == "certificate_authority":
            self.published.append((id, entry.texts("certificateTemplates")))

    def read(self, graph: Graph, kind: str, query: str, attributes, base=None, scope=None):
        extra = {"user": self.config.user_attributes, "group": self.config.group_attributes,
                 "computer": self.config.computer_attributes}.get(kind, [])
        controls, wanted = [], [*records.COMMON, *attributes, *extra]
        if self.config.permissions and kind != "external":
            controls.append(SECURITY_DESCRIPTOR)
            wanted.append("nTSecurityDescriptor")
        if kind == "group":
            controls.append(EXTENDED_NAMES)
        rows = []

        def flush():
            graph.nodes(kind, rows)
            rows.clear()

        options = {} if scope is None else {"scope": scope}
        for entry in self.directory.search(query, wanted, base, controls, size=200, **options):
            if kind == "container" and records.skipped_container(entry.dn):
                continue
            props = {**records.properties(kind, entry), **records.extras(entry, extra)}
            if kind == "domain":
                self.domain_sid = props["sid"]
                props["display_name"] = self.domain
                props["functional_level"] = self.directory.root.number("domainFunctionality")
                props["extra_keys"] = self.extra_keys
            if self.config.permissions and kind != "external":
                self.read_access(kind, entry, props)
            self.relate(kind, entry, props)
            if kind not in ("domain", "certificate_template", "certificate_authority", "certificate_store"):
                self.parents.append((props["object_id"], records.parent(entry.dn).lower()))
            rows.append(props)
            self.counts[kind] += 1
            if len(rows) >= BATCH:
                flush()
                self.progress("reading", self.percent, f"Read {self.counts[kind]:,} {LABEL[kind]}")
        flush()

    def read_trusts(self):
        for entry in self.directory.search(
            "(objectCategory=trustedDomain)",
            ["securityIdentifier", "trustPartner", "trustDirection", "trustAttributes"],
        ):
            sid, flags = entry.sid("securityIdentifier"), entry.number("trustAttributes")
            if not sid:
                self.counts["trusts without a security ID"] += 1
                continue
            self.refer(sid, entry.text("trustPartner"))
            # Old domains mark the trust with their parent or tree root by 0x400000 or 0x800000 instead of 0x20.
            props = {"transitive": not flags & 0x1, "sid_filtering": bool(flags & 0x4),
                     "within_forest": bool(flags & 0xC00020),
                     "forest_transitive": bool(flags & 0x8)}
            direction = entry.number("trustDirection")
            # The trusting domain points at the one whose accounts it lets in.
            if direction & 2:
                self.spool.add("TRUSTS", self.domain_sid, sid, True, True, **props)
            if direction & 1:
                self.spool.add("TRUSTS", sid, self.domain_sid, True, True, **props)
            self.counts["trust"] += 1

    # ── Everything ───────────────────────────────────────────────────────

    def run(self, graph_for: Callable[[str], Graph]) -> Dict[str, Any]:
        from ldap3 import BASE

        self.domain = ".".join(re.findall(r"DC=([^,]+)", self.directory.base, re.IGNORECASE)).lower()
        self.extra_keys = sorted({records.extra_key(name) for name in [
            *self.config.user_attributes, *self.config.group_attributes, *self.config.computer_attributes]})
        self.percent = 2
        self.progress("reading", 2, "Reading the schema")
        self.read_schema()

        graph = graph_for(self.domain)
        previous = graph.domain()
        top = self.directory.get(self.directory.base, ["objectSid"])
        if not top or not top.sid():
            raise DirectoryError("The domain object could not be read")
        if previous and previous["sid"] != top.sid():
            raise DirectoryError("This address leads to a different domain. Add a new platform for it.")
        self.read(graph, "domain", "(objectClass=*)", records.DOMAIN, self.directory.base, BASE)

        kinds = [(kind, spec, None) for kind, spec in records.TYPES.items()]
        if self.config.certificate_services:
            base = "CN=Public Key Services,CN=Services," + self.directory.configuration
            kinds += [(kind, spec, base) for kind, spec in records.CERTIFICATE_TYPES.items()]
        for number, (kind, (query, attributes), base) in enumerate(kinds):
            self.percent = 5 + 60 * number / len(kinds)
            self.progress("reading", self.percent, f"Reading {LABEL[kind]}")
            self.read(graph, kind, query, attributes, base)
        self.read_trusts()
        # No users or groups is a broken read or a missing permission, never an empty domain.
        if not self.counts["user"] or not self.counts["group"]:
            raise DirectoryError("No users or groups were readable; nothing was removed")
        self.directory.close()

        self.progress("linking", 70, "Writing relationships")
        self.connect()
        self.counts["external principals"] = graph.external(self.names)
        for (relation, from_sid, to_sid), rows in self.spool.read():
            written = graph.edges(relation, rows, from_sid, to_sid)
            self.counts[relation] += written
            self.counts["unresolved relationships"] += len(rows) - written
            self.progress("linking", 75, f"Wrote {sum(self.counts[r] for r in RELATIONS):,} relationships")
        self.progress("cleaning", 94, "Removing what is gone")
        removed = graph.sweep(set(previous.get("extra_keys") or []) - set(self.extra_keys))
        return {"domain": self.domain, "counts": dict(self.counts), "removed": removed}

    def connect(self):
        """Relationships that need the objects of other types."""
        for id, place in self.parents:
            if place in self.places:
                self.spool.add("CONTAINS", self.places[place], id)
            else:
                self.counts["objects outside known containers"] += 1
        for id, (dn, enforced) in self.links:
            if dn in self.places:
                self.spool.add("APPLIES_POLICY_TO", self.places[dn], id, enforced=enforced)
        for id, spns in self.delegations:
            for host, services in records.delegation_hosts(spns).items():
                target = self.hosts.get(host) or self.hosts.get(host.split(".")[0])
                if target:
                    self.spool.add("ALLOWED_TO_DELEGATE", id, target, services=services)
                else:
                    self.counts["delegations to unknown hosts"] += 1
        for id, names in self.published:
            for name in names:
                if name.lower() in self.templates:
                    self.spool.add("PUBLISHED_BY", self.templates[name.lower()], id)


LABEL = {
    "domain": "the domain", "ou": "organizational units", "container": "containers", "builtin": "built-in containers",
    "gpo": "group policies", "external": "foreign principals", "service_account": "managed service accounts",
    "computer": "computers", "group": "groups", "user": "users", "certificate_template": "certificate templates",
    "certificate_authority": "certificate authorities", "certificate_store": "certificate stores",
}
