"""Offline Active Directory tests. Every name and SID here is made up."""

import struct
import uuid

import pytest
from pydantic import ValidationError

from app.integrations.active_directory.collect import Collector
from app.integrations.active_directory.definition import ActiveDirectoryConfig
from app.integrations.active_directory.rules import RULES
from app.integrations.active_directory.services import client, records
from app.integrations.active_directory.services import security_descriptor as sd
from app.services.risk_engine import ENTITY_CONFIG, validate_cypher

DOMAIN = "S-1-5-21-1-2-3"
USER_CLASS, GROUP_CLASS, LAPS = (str(uuid.UUID(int=n)) for n in (1, 2, 3))
CLASSES = {USER_CLASS: "user", GROUP_CLASS: "group"}


def sid(text):
    parts = [int(p) for p in text.split("-")[1:]]
    return bytes([parts[0], len(parts) - 2]) + parts[1].to_bytes(6, "big") + struct.pack(f"<{len(parts) - 2}I", *parts[2:])


def ace(who, mask, kind=0, flags=0, object_type=None, inherited_type=None):
    body = struct.pack("<I", mask)
    if kind in (5, 6):
        body += struct.pack("<I", bool(object_type) | bool(inherited_type) << 1)
        body += b"".join(uuid.UUID(g).bytes_le for g in (object_type, inherited_type) if g)
    body += sid(who)
    return struct.pack("<BBH", kind, flags, len(body) + 4) + body


def descriptor(*aces, owner=f"{DOMAIN}-512", control=0x8004):
    who, entries = sid(owner), b"".join(aces)
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(entries), len(aces), 0) + entries
    return struct.pack("<BBHIIII", 1, 0, control, 20, 0, 0, 20 + len(who)) + who + acl


def access(*aces, kind="user", **kwargs):
    return sd.access(descriptor(*aces, **kwargs), kind, CLASSES, {LAPS})


def test_sid_round_trip():
    assert sd.sid_text(sid(f"{DOMAIN}-1105")) == f"{DOMAIN}-1105"


def test_direct_rights():
    reset = next(g for g, n in sd.EXTENDED_RIGHTS.items() if n == "ForceChangePassword")
    found = access(
        ace("S-1-5-21-9-9-9-1", 0xF01FF),
        ace("S-1-5-21-9-9-9-2", sd.WRITE_DACL | sd.WRITE_PROPERTY),
        ace("S-1-5-21-9-9-9-3", sd.EXTENDED_RIGHT, kind=5, object_type=reset),
        ace("S-1-5-21-9-9-9-4", sd.EXTENDED_RIGHT, kind=5, object_type=LAPS),
        ace("S-1-5-21-9-9-9-5", 0x20094),  # read only
        ace("S-1-5-10", 0xF01FF),  # self
    )
    assert found.direct == {
        f"{DOMAIN}-512": {"Owns"},
        "S-1-5-21-9-9-9-1": {"GenericAll"},
        "S-1-5-21-9-9-9-2": {"WriteDacl", "GenericWrite"},
        "S-1-5-21-9-9-9-3": {"ForceChangePassword"},
        "S-1-5-21-9-9-9-4": {"ReadLAPSPassword"},
    }
    assert not found.inheritable and not found.protected


def test_inherited_entries_are_left_to_the_container():
    assert set(access(ace("S-1-5-21-9-9-9-1", 0xF01FF, flags=sd.INHERITED)).direct) == {f"{DOMAIN}-512"}


def test_inheritable_rights_name_the_class_they_reach():
    who = "S-1-5-21-9-9-9-1"
    found = access(
        ace(who, 0xF01FF, kind=5, flags=sd.CONTAINER_INHERIT | sd.INHERIT_ONLY, inherited_type=USER_CLASS),
        ace(who, sd.WRITE_DACL, flags=sd.CONTAINER_INHERIT),
        ace(who, sd.WRITE_OWNER, kind=5, flags=sd.CONTAINER_INHERIT | sd.NO_PROPAGATE, inherited_type=GROUP_CLASS),
        ace(who, sd.WRITE_OWNER, kind=5, flags=sd.CONTAINER_INHERIT, inherited_type=str(uuid.UUID(int=9))),
        kind="ou",
    )
    assert found.direct[who] == {"WriteDacl"}
    assert found.inheritable == {
        (who, "user", False): {"GenericAll"}, (who, "all", False): {"WriteDacl"}, (who, "group", True): {"WriteOwner"},
    }


def test_deny_and_protection_are_flagged_not_granted():
    found = access(ace("S-1-5-21-9-9-9-1", 0xF01FF, kind=1), control=0x9004)
    assert found.has_deny and found.protected and set(found.direct) == {f"{DOMAIN}-512"}


def entry(dn="CN=Jane Doe,OU=Staff,DC=example,DC=com", **values):
    return client.Entry({"dn": dn, "raw_attributes": {
        "objectGUID": [uuid.UUID(int=7).bytes_le], "objectSid": [sid(f"{DOMAIN}-1105")],
        **{k.replace("_", "-"): v if isinstance(v, list) else [v] for k, v in values.items()}}})


def test_user_properties():
    props = records.properties("user", entry(
        userAccountControl=str(0x200 | 0x2 | 0x400000).encode(), servicePrincipalName=b"HTTP/web", mail=b"Jane@Example.com",
        employeeID=b"12345678", pwdLastSet=b"0", lastLogonTimestamp=b"132223104000000000", whenCreated=b"20200102030405.0Z"))
    assert (props["object_id"], props["sid"]) == (str(uuid.UUID(int=7)), f"{DOMAIN}-1105")
    assert not props["account_enabled"] and props["preauth_not_required"] and props["has_spn"]
    assert (props["mail"], props["employee_id"]) == ("jane@example.com", "12345678")
    assert props["password_last_set"] is None and props["last_logon"].year == 2020
    assert props["job_title"] is None  # clears a value removed in the directory


def test_extra_attributes():
    item = entry(extensionAttribute1=[b"a", b"b"], info=b"one", ms_key=b"\xff\x00")
    assert records.extras(item, ["extensionAttribute1", "info", "ms-key", "missing"]) == {
        "extra_extensionAttribute1": ["a", "b"], "extra_info": "one", "extra_ms_key": "/wA=", "extra_missing": None}


def test_names_and_links():
    assert records.parent(r"CN=Doe\, Jane,OU=Staff,DC=example,DC=com") == "OU=Staff,DC=example,DC=com"
    links = "[LDAP://cn={A},cn=policies;0][LDAP://cn={B},cn=policies;1][LDAP://cn={C},cn=policies;2]"
    assert records.policy_links(links) == [("cn={a},cn=policies", False), ("cn={c},cn=policies", True)]
    assert records.delegation_hosts(["cifs/fs1.example.com:445", "http/fs1.example.com", "bad"]) == {
        "fs1.example.com": ["cifs/fs1.example.com:445", "http/fs1.example.com"]}


def directory(search):
    item = client.Directory.__new__(client.Directory)
    item.base, item.root, item._search = "DC=example,DC=com", entry(highestCommittedUSN=b"1599"), search
    item.host, item.connection = "dc1.example.com", None
    return item


def numbered(number):
    return client.Entry({"dn": f"CN={number}", "raw_attributes": {"objectGUID": [uuid.UUID(int=number).bytes_le]}})


def test_stalled_search_is_split_and_complete():
    objects = {usn: numbered(usn) for usn in range(0, 1600, 7)}

    def search(base, query, *_):
        low, high = 0, 1599
        if "uSNCreated" in query:
            low, high = (int(part.split(")")[0]) for part in query.split("=")[-2:])
            low = int(query.split("uSNCreated>=")[1].split(")")[0])
        matched = [o for usn, o in objects.items() if low <= usn <= high]
        yield from matched[:3]  # what arrived before the stall must not be repeated
        if len(matched) > 10:
            raise client._Stalled
        yield from matched[3:]

    found = [e.dn for e in directory(search).search("(x=y)", [])]
    assert len(found) == len(set(found)) == len(objects)


def test_search_that_cannot_finish_fails():
    def search(*_):
        raise client._Stalled
        yield

    with pytest.raises(client.DirectoryError):
        list(directory(search).search("(x=y)", []))


def test_search_begins_again_on_another_controller():
    queries = []

    def search(base, query, *_):
        queries.append(query)
        yield numbered(1)
        if len(queries) == 1:
            item.host = "dc2.example.com"  # what a reconnect behind one address can do
            raise client._Stalled
        yield numbered(2)

    item = directory(search)
    assert [e.dn for e in item.search("(x=y)", [])] == ["CN=1", "CN=2"]
    assert queries == ["(x=y)", "(x=y)"]  # whole again: slices of dc1 mean nothing on dc2


def test_one_object_is_asked_for_again_but_not_forever():
    calls = []

    def search(*_):
        calls.append(1)
        if len(calls) != 2:
            raise client._Stalled
        yield numbered(1)

    item = directory(search)
    assert item.get("CN=1", []).dn == "CN=1"
    with pytest.raises(client.DirectoryError, match="stopped answering"):
        item.get("CN=1", [])
    assert len(calls) == 2 + client.RESTARTS + 1


def test_reconnect_waits_for_the_network_but_never_repeats_a_refused_sign_in(monkeypatch):
    item, calls = directory(None), []
    monkeypatch.setattr(client.time, "sleep", lambda _: None)

    def connect(errors):
        calls.append(1)
        if errors:
            raise errors.pop(0)

    item._connect = lambda e=[client._Unreachable("down"), client._Unreachable("down")]: connect(e)
    item._reconnect()
    assert len(calls) == 3
    calls.clear()
    item._connect = lambda e=[client.DirectoryError("refused")]: connect(e)
    with pytest.raises(client.DirectoryError, match="refused"):
        item._reconnect()
    assert len(calls) == 1


def test_pages_of_a_lost_connection_are_not_continued():
    class Connection:
        result = {"description": "success", "controls": {client.PAGED: {"value": {"cookie": b"next"}}}}
        response = [{"type": "searchResEntry", "dn": "CN=1", "raw_attributes": {}}]

        def search(self, *_, **__):
            pass

    item = client.Directory.__new__(client.Directory)
    item.connection = Connection()
    pages = item._search("", "(x=y)", [], (), None, 1)
    next(pages)
    item.connection = Connection()
    with pytest.raises(client._Stalled):
        next(pages)


def test_every_member_of_a_large_group_is_read(monkeypatch):
    options, members = {}, [f"CN={n}".encode() for n in range(3200)]

    class Connection:
        def __init__(self, *_, **kwargs):
            options.update(kwargs)
            self.response = [{"dn": "", "raw_attributes": {"dnsHostName": [b"dc1"],
                                                       "defaultNamingContext": [b"DC=example"]}}]

        def bind(self):
            return True

        def search(self, *_, **__):
            pass

    monkeypatch.setattr(client, "Connection", Connection)
    item = client.Directory("ldaps://dc1.example.com", "user", "password")
    # ldap3 reads ranges itself by default and keeps the first 1,500 when that fails.
    assert options["auto_range"] is False

    def part(start):
        last = start + 1500 >= len(members)
        name = f"member;range={start}-{'*' if last else start + 1499}"
        return client.Entry({"dn": "CN=g", "raw_attributes": {"member": None, name: members[start:start + 1500]}})

    item.get = lambda dn, names, controls: part(int(names[0].split("=")[1].split("-")[0]))
    assert list(item.members(part(0))) == [m.decode() for m in members]


def test_rules_are_read_only_and_resolvable():
    assert len({r["name"] for r in RULES}) == len(RULES)
    for rule in RULES:
        validate_cypher(rule["condition_query"])
        assert ("active_directory", rule["entity_type"]) in ENTITY_CONFIG
        for name in rule["condition_params"]:
            assert f"${name}" in rule["condition_query"]


def test_managed_service_accounts_are_not_read_as_computers():
    # Their account type is that of a computer, so the category has to tell them apart.
    from app.integrations.active_directory.services.records import TYPES

    assert "(objectCategory=computer)" in TYPES["computer"][0]
