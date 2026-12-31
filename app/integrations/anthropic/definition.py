from typing import Literal

from pydantic import BaseModel, Field

from app.api.schemas.base import AuditableSchema
from app.integrations.base import Access, PlatformDefinition


class AnthropicConfig(BaseModel):
    use_gateway: bool = Field(False, title="Use configured gateway")
    credential_id: int = Field(
        gt=0, title="API key", description="Credential used to call Anthropic.",
        json_schema_extra={"ui": {"hidden": True}},
    )


class AnthropicPlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    platform_type: Literal["anthropic"] = "anthropic"
    enabled: bool
    config: AnthropicConfig
    credential_assignment_mode: str = "basic"


class AnthropicDefinition(PlatformDefinition):
    platform_type = "anthropic"
    display_name = "Anthropic"
    version = "1.0.0"
    description = "Claude models for AskAI."
    access = (
        Access("Anthropic API key", "Sends AskAI questions, and the context a user shares with them, to Claude."),
    )
    access_note = "Save it as an Anthropic API key credential. The connection collects nothing."
    supports_default_task = False
    supports_test_connection = False
