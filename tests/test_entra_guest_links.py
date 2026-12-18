import asyncio
import os
import uuid
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest

from app.integrations.entraid.services.guest_links import LINK_GUESTS, STORE_GUESTS, home_object_id, link_guests

HOME = "aaaaaaaa-0000-0000-0000-000000000001"


def test_home_id_only_from_accepted_unambiguous_guid():
    guest = {"externalUserState": "Accepted", "inviteTicket": [{"type": "Invite", "ticket": HOME.upper()}]}
    assert home_object_id(guest) == HOME
    other = {"type": "Invite", "ticket": "aaaaaaaa-0000-0000-0000-000000000002"}
    for override in ({"externalUserState": "PendingAcceptance"}, {"externalUserState": None}, {"inviteTicket": None},
                     {"inviteTicket": [{"ticket": "not-a-guid"}]}, {"inviteTicket": guest["inviteTicket"] + [other]}):
        assert home_object_id(guest | override) is None


def test_beta_failure_does_not_fail_poll_and_still_links_stored_ids():
    async def pages(path):
        assert path.startswith("https://graph.microsoft.com/beta/users?")
        raise RuntimeError("beta unavailable")
        yield

    conn = Mock()
    conn.execute_query.return_value = [{"count": 3}]
    graph = NS(base_url="https://graph.microsoft.com/v1.0", pages=pages)
    result = asyncio.run(link_guests(NS(graph=graph), conn, 1))
    assert result["error"] == "beta unavailable" and result["linked_by_home_id_all_platforms"] == 3
    conn.execute_query.assert_called_once_with(LINK_GUESTS)


@pytest.mark.skipif(os.getenv("RUN_NEO4J_TESTS") != "1", reason="Set RUN_NEO4J_TESTS=1 (transaction is rolled back)")
def test_home_id_outranks_email_and_removes_orphan_persona():
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j

    platform, tag = -int(uuid.uuid4().int % 1_000_000_000) - 2, str(uuid.uuid4())
    home = str(uuid.uuid4())
    with get_neo4j().get_session() as session:
        tx = session.begin_transaction()
        try:
            tx.run("""CREATE (:Persona {id:$t+'home', kind:'person'})-[:HAS_IDENTITY]->(:EntraIDUser {object_id:$home, source_platform_id:$p})
                CREATE (:Persona {id:$t+'guest', kind:'person'})-[:HAS_IDENTITY {matched_by:'email'}]->(:EntraIDUser {object_id:$t+'g', source_platform_id:$p-1})
                CREATE (:EntraIDUser {object_id:$t+'bare', source_platform_id:$p-1})""", t=tag, home=home, p=platform).consume()
            tx.run(STORE_GUESTS, platform=platform - 1, rows=[
                {"id": tag + "g", "state": "Accepted", "home": home}, {"id": tag + "bare", "state": "Accepted", "home": home}]).consume()
            for _ in range(2):  # idempotent
                tx.run(LINK_GUESTS).consume()
            rows = tx.run("""MATCH (p:Persona)-[r:HAS_IDENTITY]->(u) WHERE p.id STARTS WITH $t
                RETURN p.id AS p, count(u) AS n, count(CASE WHEN r.matched_by='home_object_id' THEN 1 END) AS by_id""", t=tag).data()
            assert rows == [{"p": tag + "home", "n": 3, "by_id": 2}]
            assert tx.run("MATCH (p:Persona {id:$i}) RETURN count(p) AS c", i=tag + "guest").single()["c"] == 0
        finally:
            tx.rollback()
