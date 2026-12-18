"""Read-only development benchmark. Run with python -m scripts.benchmark_risk."""

import logging
from types import SimpleNamespace
from app.api.common import FilterParams, PaginationParams, SortParams
from app.api.inventory_query import InventoryGridParams
from app.integrations.entraid.api.v1.users import list_users
from app.integrations.entraid.api.v1.apps import list_apps
from app.integrations.azure.api import inventory
from time import perf_counter

from app.db.control_rules import control_rules
from app.db.neo4j import get_neo4j
from app.integrations.entraid.services.entity_details import (
    entity_details,
    relationship_page,
    locate,
)
from app.services.risk_service import FindingService


def measure(label, operation):
    for _ in range(2):
        start = perf_counter()
        result = operation()
        duration = round((perf_counter() - start) * 1000)
    print(
        label,
        duration,
        "ms",
        len(result) if isinstance(result, list) else "",
        flush=True,
    )


def main():
    logging.disable(logging.WARNING)
    graph = get_neo4j()
    sample = graph.execute_query("""
        MATCH (a:EntraIDAppRegistration {risk_level:'critical'})<-[:HAS_REGISTRATION]-
              (p:Persona)-[:OWNED_BY]->(u:EntraIDUser)
        RETURN a.app_id AS app,a.source_platform_id AS platform,u.object_id AS user LIMIT 1
        """)[0]
    app = locate(graph, "apps", sample["app"], sample["platform"])[0]
    user = locate(graph, "users", sample["user"], sample["platform"])[0]
    grid = InventoryGridParams(None, None, "asc")
    measure(
        "inventory/users",
        lambda: list_users(grid, PaginationParams(), FilterParams(), None).items,
    )
    measure(
        "inventory/apps",
        lambda: list_apps(
            grid, SortParams(), FilterParams(), None, None, None, None, False, 1, 50
        ),
    )
    platform = graph.execute_query(
        "MATCH (n:AzureResource) RETURN n.source_platform_id AS id LIMIT 1"
    )[0]["id"]
    measure(
        "inventory/azure",
        lambda: inventory("AzureResource")(
            SimpleNamespace(id=platform), graph, 1, 50, grid
        )["items"],
    )
    measure(
        "application detail",
        lambda: entity_details(graph, "apps", sample["app"], sample["platform"]),
    )
    measure(
        "user detail",
        lambda: entity_details(graph, "users", sample["user"], sample["platform"]),
    )
    for entity, relation in ((app, "CONTROLLED_BY"), (user, "CONTROLS")):
        measure(
            relation,
            lambda: relationship_page(graph, entity, relation=relation)["items"],
        )
    service = FindingService(graph)
    for rule in control_rules():
        measure(
            rule["name"],
            lambda: service.dry_run_rule(
                rule["condition_query"], rule["condition_params"]
            ),
        )


if __name__ == "__main__":
    main()
