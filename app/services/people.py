"""Decide which person every account belongs to, across all platforms.

The answer depends only on what is in the graph, never on which platform was read
last. For one account, the first of these that applies:

1. `manual`          a link someone set by hand is never changed
2. `sid`             the Entra account is synced from this Active Directory account
3. `home_object_id`  a guest belongs to the person behind the account in its home tenant
4. `email`           unless several accounts of the same domain share the address
5. `upn`

An AWS user only joins a person known from another platform: a user name that looks like a
mail address does not prove that somebody signs in with it.
"""

from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, Iterator, List, Tuple

from app.integrations.entraid.person import person_key

BATCH = 5_000

CURRENT = "[(p:Persona {kind:'person'})-[r:HAS_IDENTITY]->(u) | [p.id, r.matched_by]] AS current"
ENTRA = f"""MATCH (u:EntraIDUser)
RETURN u.object_id AS id, u.source_platform_id AS platform, u.user_principal_name AS upn, u.mail AS mail,
       u.user_type AS user_type, u.external_user_state AS external_user_state, u.home_object_id AS home,
       u.on_premises_security_identifier AS sid, {CURRENT}"""
DIRECTORY = f"""MATCH (u:ADUser)
RETURN u.object_id AS id, u.source_platform_id AS platform, u.user_principal_name AS upn, u.mail AS mail,
       u.sid AS sid, {CURRENT}"""

AWS = f"""MATCH (u:AWSIAMUser) WHERE u.email IS NOT NULL
RETURN u.object_id AS id, u.source_platform_id AS platform, u.email AS mail, {CURRENT}"""

WRITE = """UNWIND $rows AS row
MATCH (u:%s {object_id: row.id, source_platform_id: row.platform})
MERGE (p:Persona {id: row.person})
ON CREATE SET p.kind = 'person', p.created_at = datetime()
WITH u, p, row WHERE p.kind = 'person'
SET p.updated_at = datetime(), p.last_seen_at = datetime()
WITH u, p, row
CALL (u, p) {
    MATCH (other:Persona {kind: 'person'})-[previous:HAS_IDENTITY]->(u) WHERE other <> p
    DELETE previous
}
MERGE (p)-[r:HAS_IDENTITY]->(u)
SET r.matched_by = row.how, r.updated_at = datetime()
RETURN count(u) AS count"""

Account = Dict[str, Any]
Match = Tuple[Account, str, str]  # account, person, how it was matched


def match(entra: List[Account], directory: List[Account], aws: Iterable[Account] = ()) -> Iterator[Tuple[str, Match]]:
    """(node label, match) for every account that identifies a person."""
    own, homes = {}, defaultdict(list)
    wanted = {u["home"] for u in entra if u["home"]}
    for u in entra:
        key = own[u["platform"], u["id"]] = person_key(u)
        if key and u["id"] in wanted:
            homes[u["id"]].append((u["platform"], key))

    synced: Dict[str, str] = {}
    mails: Dict[str, set] = defaultdict(set)
    for u in entra:
        key = own[u["platform"], u["id"]]
        how = "email" if key and key == (u["mail"] or "").strip().lower() else "upn"
        home = min((h for h in homes.get(u["home"], ()) if h[0] != u["platform"]), default=None)
        if home:
            key, how = home[1], "home_object_id"
        if not key:
            continue
        if u["sid"]:
            synced[u["sid"]] = min(key, synced.get(u["sid"], key))
        if u["mail"]:
            mails[u["mail"].strip().lower()].add(key)
        yield "EntraIDUser", (u, key, how)

    # A mailbox shared within a domain usually belongs to the owner of an admin or
    # service account. The same address in two domains is one person with two accounts.
    used = Counter((a["platform"], a["mail"]) for a in directory if a["mail"])
    known = {key: key for key in own.values() if key}

    def person(account, who, how):
        known.setdefault(who, who)
        return "ADUser", (account, who, how)

    for a in directory:
        mail, upn = a["mail"], a["upn"]
        if a["sid"] in synced:
            yield person(a, synced[a["sid"]], "sid")
        elif mail and used[a["platform"], mail] == 1:
            # The person may go by another name than this address.
            owners = mails.get(mail, ())
            yield person(a, next(iter(owners)) if len(owners) == 1 else mail, "email")
        elif upn:
            yield person(a, upn, "upn")

    for a in aws:
        owners = mails.get(a["mail"], ())
        who = next(iter(owners)) if len(owners) == 1 else known.get(a["mail"])
        if who:
            yield "AWSIAMUser", (a, who, "email")


def changes(matches: Iterable[Tuple[str, Match]]) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for label, (account, person, how) in matches:
        current = account["current"]
        if any(link[1] == "manual" for link in current) or current == [[person, how]]:
            continue
        yield label, {"id": account["id"], "platform": account["platform"], "person": person, "how": how,
                      "moved": [link[0] for link in current] != [person]}


def link(conn) -> Dict[str, int]:
    """Bring every person link up to date and remove people without accounts."""
    counts: Counter = Counter()
    pending: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    def flush(label):
        conn.execute_query(WRITE % label, {"rows": pending.pop(label)})

    entra, directory = list(conn.iter_query(ENTRA)), list(conn.iter_query(DIRECTORY))
    aws = list(conn.iter_query(AWS))
    counts["accounts"] = len(entra) + len(directory) + len(aws)
    for label, row in changes(match(entra, directory, aws)):
        counts["moved" if row.pop("moved") else "relabelled"] += 1
        pending[label].append(row)
        if len(pending[label]) >= BATCH:
            flush(label)
    for label in list(pending):
        flush(label)

    empty = "MATCH (p:Persona {kind: 'person'}) WHERE NOT (p)-[:HAS_IDENTITY]->() "
    with conn.get_session() as session:
        session.run(empty + """MATCH (p)-[:HAS_FINDING]->(f:RiskFinding)
            CALL { WITH f DETACH DELETE f } IN TRANSACTIONS OF 1000 ROWS""").consume()
        counts["people removed"] = session.run(
            empty + "CALL { WITH p DETACH DELETE p } IN TRANSACTIONS OF 1000 ROWS").consume().counters.nodes_deleted
    return dict(counts)
