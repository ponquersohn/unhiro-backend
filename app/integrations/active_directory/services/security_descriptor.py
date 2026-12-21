"""Windows security descriptors (MS-DTYP 2.4) reduced to the rights that matter.

Inherited entries are skipped: the same entry is explicit on the container that
defines it, and is recorded there as inheritable.
"""

import struct
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

ALLOW, DENY, ALLOW_OBJECT, DENY_OBJECT = 0x00, 0x01, 0x05, 0x06
CONTAINER_INHERIT, NO_PROPAGATE, INHERIT_ONLY, INHERITED = 0x02, 0x04, 0x08, 0x10
DACL_PROTECTED = 0x1000

SELF, WRITE_PROPERTY, EXTENDED_RIGHT = 0x8, 0x20, 0x100
WRITE_DACL, WRITE_OWNER = 0x40000, 0x80000
FULL_CONTROL, GENERIC_ALL, GENERIC_WRITE = 0xF01FF, 0x10000000, 0x40000000

# Creator owner/group, owner rights, self and SYSTEM name no one in particular.
IGNORED_SIDS = {"S-1-3-0", "S-1-3-1", "S-1-3-4", "S-1-5-10", "S-1-5-18"}

EXTENDED_RIGHTS = {
    "00299570-246d-11d0-a768-00aa006e0529": "ForceChangePassword",
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "GetChanges",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "GetChangesAll",
    "89e95b76-444d-4c62-991a-0facbeda640c": "GetChangesInFilteredSet",
    "0e10c968-78fb-11d2-90d4-00c04f79dc55": "Enroll",
    "a05b8cc2-17bc-4802-a710-e7c15ab866a2": "AutoEnroll",
}
MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
WRITABLE = {
    MEMBER: "AddMember",
    "bc0ac240-79a9-11d0-9020-00c04fc2d4cf": "AddMember",  # the membership property set
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "WriteSPN",
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": "AddKeyCredentialLink",
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "AddAllowedToAct",
    "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "WriteGPLink",
    "4c164200-20c0-11d0-a768-00aa006e0529": "WriteAccountRestrictions",
}


def sid_text(raw: bytes) -> str:
    count = raw[1]
    parts = struct.unpack_from(f"<{count}I", raw, 8)
    return "-".join(["S", str(raw[0]), str(int.from_bytes(raw[2:8], "big")), *map(str, parts)])


@dataclass(frozen=True)
class Ace:
    allow: bool
    flags: int
    mask: int
    object_type: Optional[str]
    inherited_type: Optional[str]
    sid: str


@dataclass
class Descriptor:
    owner: Optional[str]
    protected: bool
    aces: List[Ace]


def _explicit(raw: bytes, offset: int) -> Iterator[Ace]:
    count = struct.unpack_from("<H", raw, offset + 4)[0]
    at = offset + 8
    for _ in range(count):
        kind, flags, size = struct.unpack_from("<BBH", raw, at)
        if not flags & INHERITED and kind in (ALLOW, DENY, ALLOW_OBJECT, DENY_OBJECT):
            mask = struct.unpack_from("<I", raw, at + 4)[0]
            body, types = at + 8, [None, None]
            if kind in (ALLOW_OBJECT, DENY_OBJECT):
                present = struct.unpack_from("<I", raw, body)[0]
                body += 4
                for i, bit in enumerate((1, 2)):
                    if present & bit:
                        types[i] = str(uuid.UUID(bytes_le=raw[body:body + 16]))
                        body += 16
            yield Ace(kind in (ALLOW, ALLOW_OBJECT), flags, mask, types[0], types[1], sid_text(raw[body:at + size]))
        at += size


def parse(raw: bytes) -> Descriptor:
    control, owner, _group, _sacl, dacl = struct.unpack_from("<HIIII", raw, 2)
    return Descriptor(
        sid_text(raw[owner:]) if owner else None,
        bool(control & DACL_PROTECTED),
        list(_explicit(raw, dacl)) if dacl else [],
    )


def rights(ace: Ace, laps: Set[str] = frozenset()) -> Set[str]:
    """Names follow the common names of Active Directory attack paths. Read-only access is not a right worth keeping."""
    mask, target = ace.mask, ace.object_type
    if not target and (mask & GENERIC_ALL or mask & FULL_CONTROL == FULL_CONTROL):
        return {"GenericAll"}
    found = set()
    if mask & WRITE_DACL:
        found.add("WriteDacl")
    if mask & WRITE_OWNER:
        found.add("WriteOwner")
    if not target:
        if mask & (WRITE_PROPERTY | GENERIC_WRITE):
            found.add("GenericWrite")
        if mask & EXTENDED_RIGHT:
            found.add("AllExtendedRights")
        return found
    if mask & EXTENDED_RIGHT and target in EXTENDED_RIGHTS:
        found.add(EXTENDED_RIGHTS[target])
    if mask & EXTENDED_RIGHT and target in laps:
        found.add("ReadLAPSPassword")
    if mask & WRITE_PROPERTY and target in WRITABLE:
        found.add(WRITABLE[target])
    if mask & SELF and target == MEMBER:
        found.add("AddSelf")
    return found


@dataclass
class Access:
    """Who may do what: on the object itself, and on what is below it."""

    owner: Optional[str]
    protected: bool
    has_deny: bool
    direct: Dict[str, Set[str]] = field(default_factory=dict)  # sid → rights
    # (sid, class or "all", children only) → rights
    inheritable: Dict[Tuple[str, str, bool], Set[str]] = field(default_factory=dict)


def access(raw: bytes, object_type: str, classes: Dict[str, str], laps: Set[str] = frozenset()) -> Access:
    """`classes` maps schema GUIDs to our object types."""
    parsed = parse(raw)
    result = Access(parsed.owner, parsed.protected, any(not a.allow for a in parsed.aces))
    if parsed.owner and parsed.owner not in IGNORED_SIDS:
        result.direct[parsed.owner] = {"Owns"}
    for ace in parsed.aces:
        if not ace.allow or ace.sid in IGNORED_SIDS or not (found := rights(ace, laps)):
            continue
        applies = classes.get(ace.inherited_type) if ace.inherited_type else "all"
        if not ace.flags & INHERIT_ONLY and applies in ("all", object_type):
            result.direct.setdefault(ace.sid, set()).update(found)
        if ace.flags & CONTAINER_INHERIT and applies:
            key = (ace.sid, applies, bool(ace.flags & NO_PROPAGATE))
            result.inheritable.setdefault(key, set()).update(found)
    return result


def allowed_sids(raw: bytes) -> Set[str]:
    """Everyone a descriptor stored in an attribute lets in (delegation, gMSA password)."""
    return {a.sid for a in parse(raw).aces if a.allow and a.sid not in IGNORED_SIDS}
