"""Refresh delegated consent using the platform's existing full-poll credential.

Run from the backend root: PYTHONPATH=. python scripts/sync_delegations.py --platform-id 2
No permissions or consents are modified in Microsoft Graph.
"""

import argparse
import asyncio
import json
import logging
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / ".env")


async def main(platform_id, evaluate, roles_only=False):
    from app.db.neo4j import get_neo4j
    from app.db.postgres import SessionLocal
    from app.models.db.platform import Platform
    from app.integrations.entraid.tasks.full_poll import FullEntraPollTask
    from app.integrations.entraid.services.entra_collector import EntraIDCollector
    from app.integrations.entraid.services.delegation_sync import (
        sync_delegations,
        refresh_user_role_context,
    )

    with SessionLocal() as db:
        platform = db.query(Platform).filter_by(id=platform_id, platform_type="entraid", enabled=True).one()
        credentials = FullEntraPollTask().get_credentials_for_task(db, platform_id)
        context = {
            "platform_id": platform.id,
            "platform_type": "entraid",
            "platform_name": platform.display_name,
            "tenant_id": credentials["tenant_id"],
        }
    collector = EntraIDCollector(
        tenant_id=credentials["tenant_id"],
        client_id=credentials["client_id"],
        client_secret=credentials["client_secret"],
    )
    result = (
        {"role_assignments": await refresh_user_role_context(collector, get_neo4j(), platform_id)}
        if roles_only
        else await sync_delegations(collector, get_neo4j(), context)
    )
    from app.integrations.entraid.services.permission_statement_resolver import resolve

    with SessionLocal() as db:
        summary = resolve(get_neo4j(), db, platform_id=platform_id)
    result["permission_edges_evaluated"] = summary["edges"]
    if evaluate:
        from app.services.risk_service import enqueue_evaluation

        with SessionLocal() as db:
            run = enqueue_evaluation(db, scope="full", skip_if_active=True)
            result["evaluation_run_id"] = str(run.id) if run else None
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-id", type=int, required=True)
    parser.add_argument("--evaluate", action="store_true", help="Queue a full risk evaluation after refreshing consent")
    parser.add_argument(
        "--roles-only", action="store_true", help="Refresh current user roles without re-reading consent grants"
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main(args.platform_id, args.evaluate, args.roles_only))
