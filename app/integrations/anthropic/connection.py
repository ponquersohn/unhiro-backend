from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.db.credential import Credential
from app.models.db.platform import Platform
from app.services.credential_service import CredentialManager


@dataclass(frozen=True)
class AnthropicConnection:
    key: str = field(repr=False)
    base_url: str = "https://api.anthropic.com"
    use_gateway: bool = False

    def headers(self) -> dict[str, str]:
        if self.use_gateway:
            return {"Authorization": f"Bearer {self.key}"}
        return {"x-api-key": self.key}

    def agent_environment(self) -> dict[str, str]:
        key_name = "ANTHROPIC_AUTH_TOKEN" if self.use_gateway else "ANTHROPIC_API_KEY"
        return {"ANTHROPIC_BASE_URL": self.base_url, key_name: self.key}


def credential_key(db: Session, credential_id: int) -> str:
    record = db.get(Credential, credential_id)
    if not record or not record.enabled or record.credential_type != "token":
        raise ValueError("Select an enabled Anthropic API key")
    credential = CredentialManager(db).credential_from_db_credential(record)
    if credential.token_type != "Anthropic API key" or not credential.token:
        raise ValueError("Select an enabled Anthropic API key")
    return credential.token


def gateway_url() -> str:
    base_url = (settings.UNHIRO_ANTHROPIC_GATEWAY_URL or "").strip().rstrip("/")
    url = urlsplit(base_url)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("The server needs an HTTPS Anthropic gateway URL")
    return base_url


def resolve(db: Session, platform_id: int) -> AnthropicConnection:
    platform = db.get(Platform, platform_id)
    if not platform or platform.platform_type != "anthropic" or not platform.enabled:
        raise ValueError("Select an enabled Anthropic platform")
    key = credential_key(db, platform.config["credential_id"])
    if platform.config.get("use_gateway"):
        return AnthropicConnection(key, gateway_url(), use_gateway=True)
    return AnthropicConnection(key)


def list_models(provider: AnthropicConnection) -> list[dict[str, str]]:
    models = []
    params = {"limit": "100"}
    with httpx.Client(timeout=10, trust_env=False) as client:
        for _ in range(10):
            response = client.get(
                f"{provider.base_url}/v1/models",
                params=params,
                headers={**provider.headers(), "anthropic-version": "2023-06-01"},
            )
            response.raise_for_status()
            page = response.json()
            models.extend({"id": model["id"], "name": model["display_name"]} for model in page["data"])
            if not page["has_more"]:
                return models
            params["after_id"] = page["last_id"]
    raise ValueError("Anthropic returned too many model pages")
