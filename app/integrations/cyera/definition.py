from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from app.api.schemas.base import AuditableSchema
from app.integrations.base import Access, PlatformDefinition

from .tasks.import_facts import CyeraImportTask


class CyeraConfig(BaseModel):
    region: Literal["us", "eu"] = Field("us", title="Region", description="Where your Cyera account is hosted.")
    min_records: int = Field(
        1_000_000,
        ge=1,
        title="Minimum records",
        description="Read users with at least this many records above the shared amount. Rules below it cannot match.",
    )
    report_only: bool = Field(True, title="Report only", description="Report the number of users per level without saving anything on them")


class CyeraPlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    platform_type: Literal["cyera"] = "cyera"
    enabled: bool
    config: CyeraConfig = Field(default_factory=CyeraConfig)
    credential_assignment_mode: str = "basic"


class CyeraDefinition(PlatformDefinition):
    """A fact source, not an identity platform: it owns no nodes in the graph."""

    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "live_details.view import.execute")[1]

    platform_type = "cyera"
    display_name = "Cyera"
    version = "1.0.0"
    description = "Sensitive data each user can reach, for the Data Blast Radius."
    access = (
        Access("Cyera API client", "Its client ID and secret, able to read identities and datastores."),
    )
    access_note = "Save it as a Client ID and secret credential. Unhiro only reads from Cyera."
    default_task = CyeraImportTask()
    available_tasks: ClassVar = [default_task]
