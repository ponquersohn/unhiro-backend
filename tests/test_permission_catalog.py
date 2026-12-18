import os
from pathlib import Path
from uuid import uuid4

import pytest

from app.db import permission_catalog_migration as migration
from app.services.known_permissions import BY_ID, BY_NAME, Definition, by_id, by_name


def test_catalog_is_resource_and_type_scoped():
    assert len(BY_ID) == len(BY_NAME) >= 1689
    for entry in BY_ID.values():
        assert by_name(entry.api_app_id, entry.permission_type, entry.permission_name) == entry
        assert by_id(entry.api_app_id, entry.permission_type, entry.permission_id.upper()) == entry
    guid = "089fe4d0-434a-44c5-8827-41ba8a0b17f5"
    assert by_id("00000002-0000-0ff1-ce00-000000000000", "Application", guid).api_name == "Office 365 Exchange Online"
    assert by_id("00000003-0000-0000-c000-000000000000", "Application", guid).api_name == "Microsoft Graph"
    assert by_id("custom", "Application", guid) is None
    assert by_id("00000002-0000-0ff1-ce00-000000000000", "Delegated", guid) is None


@pytest.mark.skipif(os.getenv("RUN_NEO4J_TESTS") != "1", reason="Rollback-only Neo4j test")
def test_migration_joins_old_grants_and_requests_once(monkeypatch):
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
    from app.db.neo4j import get_neo4j

    api, guid = str(uuid4()), str(uuid4())
    entry = Definition(api, "Fixture", "Delegated", guid, "Example.Read", False)
    monkeypatch.setitem(BY_ID, (api, "Delegated", guid), entry)
    monkeypatch.setitem(BY_NAME, (api, "Delegated", entry.permission_name), entry)
    monkeypatch.setattr(migration, "APIS", [api])
    with get_neo4j().get_session() as session, session.begin_transaction() as tx:
        try:
            tx.run("""
                CREATE (p:EntraIDOAuthScope {permission_id:$guid, api_app_id:$api,
                    permission_type:'Delegated', permission_name:'Unknown:example'})
                CREATE (old:EntraIDOAuthScope {permission_id:$alias, api_app_id:$api,
                    permission_type:'Delegated', permission_name:'Example.Read'})
                CREATE (a:EntraIDAppRegistration {source_platform_id:-321})-[:REQUESTS_PERMISSION]->(p)
                CREATE (s:EntraIDServicePrincipal {source_platform_id:-321})-[:REALIZES]->(a)
                CREATE (s)-[:GRANTED_SCOPE {risk_score:40}]->(old)
                CREATE (s)-[:HAS_DELEGATED_GRANT]->(g:EntraIDDelegatedGrant
                    {consent_type:'AllPrincipals', source_platform_id:-321, snapshot_id:$api})
                CREATE (:EntraIDConsentSnapshot {source_platform_id:-321, snapshot_id:$api})
                CREATE (g)-[:GRANTS_SCOPE {risk_score:40}]->(old)
                CREATE (old)-[:DEFINED_BY]->(s)
            """, guid=guid, api=api, alias=api + ":Example.Read").consume()
            assert len(migration.changes(tx)) == 2
            assert migration.migrate(tx) == 2
            assert migration.migrate(tx) == 0
            row = tx.run("""
                MATCH (p:EntraIDOAuthScope {api_app_id:$api})<- [r:REQUESTS_PERMISSION]-()
                MATCH (p)<-[g:GRANTS_SCOPE]-(), (p)<-[s:GRANTED_SCOPE]-(), (p)-[:DEFINED_BY]->()
                RETURN p.permission_id,p.permission_name,r.consent_granted,g.risk_score,s.risk_score
            """, api=api).single(strict=True)
            assert list(row) == [guid, "Example.Read", True, 40, 40]
        finally:
            tx.rollback()


def test_synthetic_id_matcher_remains_scoped_after_upgrade():
    from app.integrations.entraid.services.powerbi_scopes import POWER_BI_APP_ID
    from app.services.permission_risk.engine import CompiledStatement

    rule = CompiledStatement.from_row({
        "name": "local", "risk_level": "high", "permission_id": POWER_BI_APP_ID + ":Group.Read",
    })
    permission = {"type": "Delegated", "id": "a65a6bd9-0978-46d6-a261-36b3e6fdd32e", "api_app_id": POWER_BI_APP_ID}
    assert rule.matches_permission(permission, {})
    assert not rule.matches_permission({**permission, "type": "Application"}, {})
    assert not rule.matches_permission({**permission, "api_app_id": "custom"}, {})
