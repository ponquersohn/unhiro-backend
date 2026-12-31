"""AskAI connections are workspace settings, never collection platforms."""

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.schemas.platforms import AllPlatformRequests
from app.api.v1 import ai
from app.core.config import settings
from app.integrations.anthropic import connection
from app.integrations.registry import PlatformRegistry
from app.models.db.ai_feature import AIFeature
from app.models.db.platform import Platform
from app.security.policy import POLICY
from app.services.platform_service import PlatformService


@pytest.fixture
def db(monkeypatch):
    engine = create_engine("sqlite://")
    Platform.__table__.create(engine)
    AIFeature.__table__.create(engine)
    monkeypatch.setattr(settings, "UNHIRO_ASKAI_CONNECTION_TYPES", ["gateway", "direct"])
    monkeypatch.setattr(settings, "UNHIRO_ANTHROPIC_GATEWAY_URL", "https://gateway.test/anthropic/")
    monkeypatch.setattr(connection, "credential_key", lambda db, key: "test-secret")
    monkeypatch.setattr(connection, "list_models", lambda provider: [{"id": "test", "name": "Test"}])
    with Session(engine) as session:
        yield session


def draft(kind="gateway"):
    return ai.AskAIAssignment(provider="anthropic", connection_type=kind, credential_id=4, model_id="test")


@pytest.mark.parametrize("kind", ["direct", "gateway"])
def test_discovery_save_and_disable(db, kind):
    body = draft(kind)
    assert ai.discover_models(body, db)[0]["id"] == "test"
    assert db.query(Platform).count() == 0
    ai.save_askai(body, db)
    saved = ai.askai_settings(db)
    assert saved["assignment"] == body
    assert "test-secret" not in str(saved)
    platform_id = ai.assignment(db).platform_id
    provider = connection.resolve(db, platform_id)
    if kind == "direct":
        assert provider.base_url == "https://api.anthropic.com"
        assert provider.headers() == {"x-api-key": "test-secret"}
    else:
        assert provider.base_url == "https://gateway.test/anthropic"
        assert provider.headers() == {"Authorization": "Bearer test-secret"}
    ai.disable(db)
    assert not ai.askai_settings(db)["configured"]
    ai.save_askai(body, db)
    assert ai.assignment(db).platform_id == platform_id
    assert db.query(Platform).count() == 1


def test_preexisting_assignment_is_private_and_reused(db):
    platform = Platform(name="original", display_name="Existing", platform_type="anthropic",
                        config={"credential_id": 4, "use_gateway": True})
    db.add(platform)
    db.flush()
    ai.save_assignment(db, ai.Assignment(platform_id=platform.id, model_id="test"))
    assert ai.askai_settings(db)["assignment"] == draft()
    assert "anthropic" not in AllPlatformRequests
    assert PlatformRegistry().get_platform("anthropic") is None
    service = PlatformService(db)
    assert service.list_platforms() == ([], 0)
    assert service.get_platform(platform.id) is None
    assert not service.delete_platform(platform.id)
    ai.save_askai(draft(), db)
    assert ai.assignment(db).platform_id == platform.id


def test_gateway_only_applies_to_drafts_legacy_and_chat(db, monkeypatch):
    ai.save_askai(draft("direct"), db)
    previous = ai.assignment(db)
    monkeypatch.setattr(settings, "UNHIRO_ASKAI_CONNECTION_TYPES", ["gateway"])
    monkeypatch.setattr(connection, "credential_key", lambda *_: pytest.fail("read a blocked credential"))
    assert ai.askai_settings(db)["connection_types"] == ["gateway"]
    for action in (lambda: ai.discover_models(draft("direct"), db),
                   lambda: ai.save_askai(draft("direct"), db),
                   lambda: ai.available_models(db, previous.platform_id),
                   lambda: ai.configured_connection(db, previous.platform_id)):
        with pytest.raises(HTTPException, match="disabled"):
            action()
    assert ai.assignment(db) == previous


@pytest.mark.parametrize("url", ["https://user:secret@gateway.test", "https://gateway.test:bad", "http://gateway.test", ""])
def test_invalid_gateway_never_falls_back_to_direct(db, monkeypatch, url):
    monkeypatch.setattr(settings, "UNHIRO_ASKAI_CONNECTION_TYPES", ["gateway"])
    monkeypatch.setattr(settings, "UNHIRO_ANTHROPIC_GATEWAY_URL", url)
    result = ai.askai_settings(db)
    assert result["gateway_url"] is None and not result["connection_types"]
    with pytest.raises(HTTPException, match="HTTPS"):
        ai.discover_models(draft(), db)
    with pytest.raises(ValidationError):
        ai.AskAIConnection(provider="anthropic", connection_type="gateway", credential_id=4, gateway_url="https://other.test")


def test_failed_changes_preserve_assignment(db, monkeypatch):
    ai.save_askai(draft(), db)
    with pytest.raises(HTTPException, match="available"):
        ai.save_askai(draft("direct").model_copy(update={"model_id": "missing"}), db)

    def rejected(provider):
        httpx.Response(401, request=httpx.Request("GET", provider.base_url), text="private").raise_for_status()

    monkeypatch.setattr(connection, "list_models", rejected)
    with pytest.raises(HTTPException, match="gateway rejected") as caught:
        ai.save_askai(draft(), db)
    assert "private" not in caught.value.detail
    assert ai.askai_settings(db)["assignment"] == draft()
    assert db.query(Platform).count() == 1


def test_permissions():
    assert POLICY["GET /settings/askai"] == POLICY["DELETE /settings/askai"] == "platforms.manage"
    assert POLICY["POST /settings/askai/models"] == POLICY["PUT /settings/askai"] == "platforms.manage credentials.manage"


def test_enabled_credentials_for_askai(monkeypatch):
    from cryptography.fernet import Fernet

    from app.api.schemas.credentials import TokenCredential
    from app.models.db.credential import Credential
    from app.services.credential_service import CredentialManager

    monkeypatch.setattr(settings, "ENCRYPTION_KEY", Fernet.generate_key().decode())
    engine = create_engine("sqlite://")
    Credential.__table__.create(engine)
    with Session(engine) as db:
        manager = CredentialManager(db)
        for name in ("active", "disabled", "other"):
            token = TokenCredential(name=name, enabled=name != "disabled", token="test-token",
                                    token_type="Anthropic API key" if name != "other" else "Azure DevOps PAT")
            db.add(manager.credential_to_db_credential(token))
        db.flush()
        for skip, expected in enumerate(("active", "other")):
            page, total = manager.list_credentials(enabled_only=True, limit=1, skip=skip)
            assert total == 2 and [c.name for c in page] == [expected]
        assert connection.credential_key(db, 1) == "test-token"
        for invalid in (2, 3):
            with pytest.raises(ValueError, match="enabled AskAI credential"):
                connection.credential_key(db, invalid)
