"""Whether an Azure subscription's access data is complete enough for rules.

`coverage` and `authorization_complete` on every AzureObject come from two things:
the per-dataset collection state of the subscription (Postgres `azure_coverage`)
and the linked Entra ID platform's group memberships (`DirectoryCoverage`). The
Azure poll sets them per subscription; the link run sets them again after any poll
(`refresh`), so a later Entra poll that completes memberships takes effect without
another Azure poll.
"""
from typing import Any, Dict, Optional, Tuple

from app.models.db import Coverage, Platform

from .arm_collector import DATASETS

FLAGS = {"resources": "resources", "resource-groups": "resources", "key-vaults": "key_vaults"}

# Groups whose member list the last Entra poll could not read, and the groups they are
# nested in: Azure access granted to one of these may be missing members.
AFFECTED = """MATCH (u:EntraIDGroup {source_platform_id:$linked}) WHERE u.members_current = false
MATCH (u)-[:MEMBER_OF*0..6]->(g:EntraIDGroup)
WITH collect(DISTINCT toLower(g.object_id)) AS affected
RETURN size(affected) > 0 AND EXISTS {
    MATCH (a:AzureObject {source_platform_id:$p}) WHERE a.principal IN affected } AS hit"""


def directory_ready(db, graph, cfg: Dict[str, Any], p: int) -> bool:
    """Group memberships of the linked Entra platform are known for this Azure platform.

    Complete memberships, or memberships whose only gap is groups that could not be
    read and that grant no Azure access here (directly or through nesting).
    """
    linked: Optional[Platform] = db.get(Platform, cfg["linked_platform_id"])
    if not (
        cfg["groups"]
        and linked
        and linked.config.get("sync_users_and_groups", False)
        and linked.config.get("sync_group_memberships", True)
    ):
        return False
    rows = graph.execute_query(
        """MATCH (d:DirectoryCoverage {source_platform_id:$linked})
           RETURN d.memberships AS state, coalesce(d.unread_only, false) AS unread_only""",
        {"linked": cfg["linked_platform_id"]},
    )
    if not rows:
        return False
    if rows[0]["state"] == "Complete":
        return True
    if rows[0]["state"] != "Partial" or not rows[0]["unread_only"]:
        return False
    hit = graph.execute_query(AFFECTED, {"linked": cfg["linked_platform_id"], "p": p})
    return not (hit and hit[0]["hit"])


def flags(states: Dict[str, str], hierarchy: str, directory: bool) -> Tuple[str, bool, bool]:
    """(coverage, authorization_complete, vault_current) for one subscription."""
    # PIM needs a licence some tenants lack; without it only potential access is unknown.
    complete = (
        all(v == "Available" for k, v in states.items() if k != "role-eligibilities")
        and hierarchy == "Available"
        and directory
    )
    auth = all(states.get(k) == "Available" for k in ("role-assignments", "role-definitions", "denies")) and directory
    return ("Complete" if complete else "Partial"), auth, states.get("key-vaults") == "Available"


def write(graph, p: int, sub: str, coverage: str, auth: bool, vault: bool) -> None:
    graph.execute_write(
        """MATCH (n:AzureObject {source_platform_id:$p,subscription:$sub})
        WITH n, $auth AND (NOT n:AzureKeyVault OR $vault) AS auth
        WHERE n.coverage IS NULL OR n.coverage<>$coverage OR n.vault_current IS NULL OR n.vault_current<>$vault
           OR n.authorization_complete IS NULL OR n.authorization_complete<>auth
        CALL { WITH n, auth
            SET n.coverage=$coverage,n.authorization_complete=auth,
            n.vault_current=$vault }
        IN TRANSACTIONS OF 500 ROWS""",
        {"p": p, "sub": sub, "coverage": coverage, "auth": auth, "vault": vault},
    )


def refresh(db, graph, platform: Platform) -> Dict[str, int]:
    """Set the flags of every collected subscription again from stored coverage."""
    cfg, p = platform.config, platform.id
    rows = db.query(Coverage).filter_by(platform_id=p).all()
    by_sub: Dict[str, Dict[str, str]] = {}
    for row in rows:
        by_sub.setdefault(row.subscription, {})[row.dataset] = row.state
    hierarchy = by_sub.pop("tenant", {}).get("management-groups", "Partial") if cfg["management_groups"] else "Disabled"
    directory = directory_ready(db, graph, cfg, p)
    done = {"subscriptions": 0, "authorized": 0}
    for sub, stored in by_sub.items():
        if stored.get("subscriptions") != "Available":
            continue  # not collected, or no longer reachable: leave as the poll left it
        states = {
            "subscriptions": "Available",
            **{dataset: stored.get(dataset, "Partial") if cfg[FLAGS.get(dataset, "rbac")] else "Disabled"
               for dataset in DATASETS},
        }
        coverage, auth, vault = flags(states, hierarchy, directory)
        write(graph, p, sub, coverage, auth, vault)
        done["subscriptions"] += 1
        done["authorized"] += auth
    return done
