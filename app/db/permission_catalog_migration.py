"""Reconcile observed permissions with the packaged catalog before full risk evaluation."""

import argparse
import logging

from app.services.known_permissions import BY_ID, CATALOG_VERSION, by_id, by_name

logger = logging.getLogger(__name__)
LABELS = {"Application": "EntraIDAppRole", "Delegated": "EntraIDOAuthScope"}
APIS = sorted({api for api, _, _ in BY_ID})


def changes(tx):
    """Plan by immutable, resource-scoped IDs. Never invent an observed permission."""
    updates = []
    for kind, label in LABELS.items():
        rows = tx.run(f"""
            MATCH (p:{label})
            WHERE p.api_app_id IN $apis AND p.permission_type=$kind
            RETURN p.api_app_id AS api, p.permission_id AS id, p.permission_name AS name,
                   p.api_name AS resource, p.description AS description,
                   p.admin_consent_required AS admin, p.catalog_version AS version
        """, apis=APIS, kind=kind)
        for row in rows:
            api, guid, name = row["api"], row["id"], row["name"]
            if (row["version"] or 0) > CATALOG_VERSION:
                raise RuntimeError("The installed permission catalog is newer than this worker")
            alias = kind == "Delegated" and guid == f"{api}:{name}"
            entry = by_name(api, kind, name) if alias else by_id(api, kind, guid)
            if not entry:
                continue
            props = {
                "api_name": entry.api_name, "permission_name": entry.permission_name,
                "admin_consent_required": entry.admin_consent_required,
            }
            if entry.description or (row["description"] or "").startswith(("Permission ID not found", "Service principal not found")):
                props["description"] = entry.description
            if (alias or name != entry.permission_name or row["resource"] != entry.api_name
                    or row["admin"] != entry.admin_consent_required
                    or props.get("description", row["description"]) != row["description"]):
                updates.append({"kind": kind, "api": api, "id": guid, "target": entry.permission_id,
                                "alias": alias, "props": props})
    return updates


def _merge_alias(tx, row):
    # Synthetic API:name scopes were used when Entra omitted the definition.
    match = """
        MATCH (old:EntraIDOAuthScope {permission_id:$id, api_app_id:$api})
        MATCH (p:EntraIDOAuthScope {permission_id:$target, api_app_id:$api, permission_type:'Delegated'})
    """
    target = tx.run("""
        MATCH (p:EntraIDOAuthScope {permission_id:$target})
        RETURN p.api_app_id AS api, p.permission_type AS kind
    """, row).single()
    if not target:
        tx.run("""
            MATCH (p:EntraIDOAuthScope {permission_id:$id, api_app_id:$api})
            SET p.permission_id=$target
        """, row).consume()
        return
    if target["api"] != row["api"] or target["kind"] != "Delegated":
        raise RuntimeError(f"Scope ID collision for {row['target']}")
    for rel in ("GRANTS_SCOPE", "GRANTED_SCOPE", "REQUESTS_PERMISSION"):
        tx.run(match + f"""
            MATCH (s)-[r:{rel}]->(old)
            MERGE (s)-[copy:{rel}]->(p)
            ON CREATE SET copy=properties(r)
            DELETE r
        """, row).consume()
    # Plain DELETE deliberately fails on unexpected relationships, rolling back the transaction.
    tx.run(match + """
        OPTIONAL MATCH (old)-[r:DEFINED_BY]->(s)
        FOREACH (_ IN CASE WHEN r IS NULL THEN [] ELSE [1] END |
            MERGE (p)-[copy:DEFINED_BY]->(s) ON CREATE SET copy=properties(r) DELETE r)
        WITH DISTINCT old DELETE old
    """, row).consume()


def migrate(tx):
    updates = changes(tx)
    for row in updates:
        if row["alias"]:
            _merge_alias(tx, row)
    for kind, label in LABELS.items():
        rows = [r for r in updates if r["kind"] == kind]
        if not rows:
            continue
        tx.run(f"""
            UNWIND $rows AS row
            MATCH (p:{label} {{permission_id:row.target, api_app_id:row.api}})
            SET p += row.props, p.catalog_version=$version, p.updated_at=datetime()
        """, rows=rows, version=CATALOG_VERSION).consume()
        if kind == "Delegated":
            tx.run("""
                MATCH (a:EntraIDAppRegistration)-[r:REQUESTS_PERMISSION]->(p:EntraIDOAuthScope)
                WHERE p.permission_id IN $ids
                SET r.consent_granted=EXISTS {
                    MATCH (a)<-[:REALIZES]-(s:EntraIDServicePrincipal)-[:HAS_DELEGATED_GRANT]->
                          (g:EntraIDDelegatedGrant {consent_type:'AllPrincipals'})-[:GRANTS_SCOPE]->(p)
                    MATCH (snapshot:EntraIDConsentSnapshot {source_platform_id:g.source_platform_id})
                    WHERE g.snapshot_id=snapshot.snapshot_id AND s.source_platform_id=a.source_platform_id
                }
            """, ids=list({r["target"] for r in rows})).consume()
    return len(updates)


def reconcile(db, neo4j):
    from app.db.refresh_seeds import refresh_builtin_permission_statements

    with neo4j.get_session() as session:
        count = session.execute_write(migrate)
    refresh_builtin_permission_statements(db)
    logger.info("Permission catalog v%d reconciled %d records", CATALOG_VERSION, count)
    return {"version": CATALOG_VERSION, "updated": count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Apply changes and run full risk evaluation")
    args = parser.parse_args()
    from app.db.neo4j import get_neo4j

    neo = get_neo4j()
    with neo.get_session() as session:
        plan = session.execute_read(changes)
    print(f"Catalog v{CATALOG_VERSION}: {len(BY_ID)} definitions, {len(plan)} pending graph updates")
    for row in plan:
        print(row["api"], row["kind"], row["id"], "->", row["props"]["permission_name"])
    if not args.apply:
        return

    from app.db.postgres import SessionLocal
    from app.integrations.risk.tasks.risk_evaluation import evaluate_risk
    from app.models.db.risk_evaluation_run import RiskEvaluationRun
    from app.services.risk_service import RunService

    with SessionLocal() as db:
        if db.query(RiskEvaluationRun).filter(RiskEvaluationRun.status.in_(("running", "cancelling"))).first():
            raise SystemExit("Another evaluation is active. Retry after it completes.")
        run_id = str(RunService(db).create_run(scope="full").id)
    print(f"Full evaluation {run_id}", flush=True)
    result = evaluate_risk.run(run_id)
    if result.get("status") != "success":
        raise SystemExit(f"Evaluation did not complete: {result}")
    print(result)


if __name__ == "__main__":
    main()
