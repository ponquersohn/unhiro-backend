"""Azure access flags from stored coverage and the linked directory's memberships."""
from types import SimpleNamespace as NS
from unittest.mock import Mock

from app.integrations.azure.services import authorization

AVAILABLE = {k: "Available" for k in ("subscriptions", "resource-groups", "resources", "role-definitions",
                                      "role-assignments", "role-eligibilities", "denies", "key-vaults")}
CFG = {"linked_platform_id": 1, "groups": True, "management_groups": True, "resources": True,
       "key_vaults": True, "rbac": True}


class Graph:
    def __init__(self, coverage, hit=False):
        self.coverage, self.hit, self.writes, self.queries = coverage, hit, [], []

    def execute_query(self, query, params):
        self.queries.append(query)
        if "DirectoryCoverage" in query:
            return [self.coverage] if self.coverage else []
        return [{"hit": self.hit}]

    def execute_write(self, query, params):
        self.writes.append(params)


def db(rows=(), linked_config=None):
    linked = NS(config=linked_config or {"sync_users_and_groups": True})
    session = Mock()
    session.get.return_value = linked
    session.query.return_value.filter_by.return_value.all.return_value = list(rows)
    return session


def test_complete_memberships_are_ready():
    assert authorization.directory_ready(db(), Graph({"state": "Complete", "unread_only": False}), CFG, 3)


def test_memberships_not_synced_are_not_ready():
    graph = Graph({"state": "Complete", "unread_only": False})
    assert not authorization.directory_ready(db(linked_config={"sync_users_and_groups": False}), graph, CFG, 3)


def test_unread_groups_without_azure_access_do_not_block():
    assert authorization.directory_ready(db(), Graph({"state": "Partial", "unread_only": True}, hit=False), CFG, 3)


def test_unread_groups_with_azure_access_block():
    assert not authorization.directory_ready(db(), Graph({"state": "Partial", "unread_only": True}, hit=True), CFG, 3)


def test_other_gaps_block_without_looking_at_groups():
    graph = Graph({"state": "Partial", "unread_only": False})
    assert not authorization.directory_ready(db(), graph, CFG, 3)
    assert len(graph.queries) == 1


def test_flags():
    assert authorization.flags(AVAILABLE, "Available", True) == ("Complete", True, True)
    assert authorization.flags({**AVAILABLE, "role-eligibilities": "Unavailable"}, "Available", True) == ("Complete", True, True)
    assert authorization.flags({**AVAILABLE, "denies": "Partial"}, "Available", True) == ("Partial", False, True)
    assert authorization.flags(AVAILABLE, "Available", False) == ("Partial", False, True)


def test_refresh_sets_flags_from_stored_coverage_after_memberships_complete():
    rows = [NS(subscription="s1", dataset=k, state=v) for k, v in AVAILABLE.items()]
    rows += [NS(subscription="tenant", dataset="management-groups", state="Available"),
             NS(subscription="gone", dataset="subscriptions", state="Unavailable")]
    graph = Graph({"state": "Complete", "unread_only": False})
    done = authorization.refresh(db(rows), graph, NS(id=3, config=CFG))
    assert done == {"subscriptions": 1, "authorized": 1}
    assert graph.writes == [{"p": 3, "sub": "s1", "coverage": "Complete", "auth": True, "vault": True}]


def test_refresh_treats_a_dataset_never_collected_as_partial():
    rows = [NS(subscription="s1", dataset=k, state=v) for k, v in AVAILABLE.items() if k != "denies"]
    graph = Graph({"state": "Complete", "unread_only": False})
    authorization.refresh(db(rows), graph, NS(id=3, config={**CFG, "management_groups": False}))
    assert graph.writes[0]["auth"] is False and graph.writes[0]["coverage"] == "Partial"
