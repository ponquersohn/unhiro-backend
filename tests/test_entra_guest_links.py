import asyncio
from types import SimpleNamespace as NS
from unittest.mock import Mock

from app.integrations.entraid.services.guest_links import collect_homes, home_object_id

HOME = "aaaaaaaa-0000-0000-0000-000000000001"


def test_home_id_only_from_accepted_unambiguous_guid():
    guest = {"externalUserState": "Accepted", "inviteTicket": [{"type": "Invite", "ticket": HOME.upper()}]}
    assert home_object_id(guest) == HOME
    other = {"type": "Invite", "ticket": "aaaaaaaa-0000-0000-0000-000000000002"}
    for override in ({"externalUserState": "PendingAcceptance"}, {"externalUserState": None}, {"inviteTicket": None},
                     {"inviteTicket": [{"ticket": "not-a-guid"}]}, {"inviteTicket": guest["inviteTicket"] + [other]}):
        assert home_object_id(guest | override) is None


def test_beta_failure_does_not_fail_poll_and_keeps_stored_ids():
    async def pages(path):
        assert path.startswith("https://graph.microsoft.com/beta/users?")
        raise RuntimeError("beta unavailable")
        yield

    conn = Mock()
    graph = NS(base_url="https://graph.microsoft.com/v1.0", pages=pages)
    result = asyncio.run(collect_homes(NS(graph=graph), conn, 1))
    assert result["error"] == "beta unavailable"
    conn.execute_query.assert_not_called()
