"""The tenant is a platform setting; credentials hold only a client ID and secret."""

from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest

from app.api.schemas.credentials import AppRegistrationCredential
from app.api.schemas.platforms import EntraIDPlatformRequest
from app.services import microsoft
from app.services.credential_resolver import CredentialResolver
from app.services.platform_service import PlatformService


def test_credential_has_no_tenant():
    public, secret = AppRegistrationCredential(name="x", client_id="c", client_secret="s", tenant_id="old").convert_to_db()
    assert public == {"client_id": "c"} and secret == {"client_secret": "s"}


def test_platform_tenant_wins_over_an_old_credential(monkeypatch):
    db = MagicMock()
    db.get.return_value = NS(config={"tenant_id": "platform-tenant"})
    monkeypatch.setattr(CredentialResolver, "get_credential_for_task",
                        lambda *a: NS(id=1, credential_type="client_secret", name="x"))
    monkeypatch.setattr(microsoft.CredentialResolver, "__init__", lambda self, session: (
        setattr(self, "db", session), setattr(self, "credential_manager", NS(
            get_decrypted_config=lambda i: {"client_id": "c", "tenant_id": "old"},
            get_decrypted_credentials=lambda i: {"client_secret": "s"})))[0])
    assert microsoft.assigned(db, 1, "task")["tenant_id"] == "platform-tenant"
    assert CredentialResolver(db).get_azure_credential(1, "task") == ("platform-tenant", "c", "s")
    db.get.return_value = NS(config={})
    with pytest.raises(ValueError, match="tenant ID on the platform"):
        microsoft.provider(microsoft.assigned(db, 1, "task"))


def config(previous=None, **settings):
    request = EntraIDPlatformRequest(display_name="x", config=settings)
    return PlatformService._config(MagicMock(), request, previous)


def test_entra_platform_needs_and_keeps_its_tenant():
    with pytest.raises(ValueError, match="Enter the tenant ID"):
        config()
    assert config(tenant_id=" t1 ")["tenant_id"] == "t1"
    # An edit that does not mention the tenant must not lose it.
    assert config({"tenant_id": "t1"}, sync_users_and_groups=True)["tenant_id"] == "t1"
    with pytest.raises(ValueError, match="change tenants"):
        config({"tenant_id": "t1"}, tenant_id="t2")
