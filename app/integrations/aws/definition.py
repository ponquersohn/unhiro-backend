import re
import secrets
from typing import ClassVar, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import Access, PlatformDefinition

from .resources import TYPES
from .tasks.full_poll import AWSPollTask

ROLE = "UnhiroReadOnly"


def _ui(**hints):
    return {"ui": hints}


class AWSConfig(BaseModel):
    accounts: Literal["one", "list", "organization"] = Field(
        "one", title="Accounts",
        description="An organization is looked up on every run, so new accounts are included by themselves.",
        json_schema_extra=_ui(labels={"one": "The account of the access key", "list": "Accounts I list",
                                      "organization": "The whole organization"}),
    )
    account_ids: list[str] = Field(
        default_factory=list, title="Account IDs", description="12 digits each, one per line.",
        json_schema_extra=_ui(required=True, when={"accounts": "list"}),
    )
    include: list[str] = Field(
        default_factory=list, title="Only these OUs or accounts",
        description="IDs such as ou-ab12-34567890, one per line. Everything below an OU is included. Empty: the whole organization.",
        json_schema_extra=_ui(when={"accounts": "organization"}),
    )
    exclude: list[str] = Field(
        default_factory=list, title="Leave out these OUs or accounts",
        json_schema_extra=_ui(when={"accounts": "organization"}),
    )
    role_name: str = Field(
        "", title="Role to use in each account",
        description=f"The read-only role, for example {ROLE}. With one account it may stay empty: the access key is used directly.",
    )
    external_id: str = Field(
        default_factory=lambda: secrets.token_urlsafe(24), title="External ID",
        description="Put this in the trust policy of the role, so nobody else can have Unhiro use it.",
    )
    regions: list[str] = Field(
        default_factory=list, title="Regions", description="One per line. Empty: every region enabled in each account.",
        json_schema_extra=_ui(section="What to collect"),
    )
    resource_types: list[str] = Field(
        default_factory=list, title="Resource types",
        description="Empty: all of them. Available: " + ", ".join(TYPES) + ".",
        json_schema_extra=_ui(section="What to collect"),
    )
    account_id: str = Field("", title="Account", json_schema_extra=_ui(hidden=True))
    organization_id: str = Field("", title="Organization", json_schema_extra=_ui(hidden=True))

    @field_validator("account_ids")
    @classmethod
    def valid_accounts(cls, values):
        for value in values:
            if not re.fullmatch(r"\d{12}", value):
                raise ValueError(f"{value} is not a 12-digit account ID")
        return list(dict.fromkeys(values))

    @field_validator("include", "exclude")
    @classmethod
    def valid_targets(cls, values):
        for value in values:
            if not re.fullmatch(r"\d{12}|ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}|r-[a-z0-9]{4,32}", value):
                raise ValueError(f"{value} is not an OU or account ID")
        return list(dict.fromkeys(values))

    @field_validator("regions")
    @classmethod
    def valid_regions(cls, values):
        for value in values:
            if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", value):
                raise ValueError(f"{value} is not a region, for example eu-west-1")
        return list(dict.fromkeys(values))

    @field_validator("resource_types")
    @classmethod
    def valid_types(cls, values):
        for value in values:
            if value not in TYPES:
                raise ValueError(f"{value} is not one of: {', '.join(TYPES)}")
        return list(dict.fromkeys(values))

    @field_validator("role_name")
    @classmethod
    def valid_role(cls, value):
        value = value.strip().strip("/")
        if value and not re.fullmatch(r"[\w+=,.@/-]{1,512}", value):
            raise ValueError("Enter the name of the role, not its ARN")
        return value

    @field_validator("external_id")
    @classmethod
    def valid_external_id(cls, value):
        if value and not re.fullmatch(r"[\w+=,.@:/-]{2,1224}", value):
            raise ValueError("The external ID has characters AWS does not accept")
        return value

    @model_validator(mode="after")
    def reachable(self):
        if self.accounts != "one" and not self.role_name:
            raise ValueError("Enter the role to use in each account")
        if self.accounts == "list" and not self.account_ids:
            raise ValueError("Enter at least one account ID")
        return self


class AWSPlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    platform_type: Literal["aws"] = "aws"
    enabled: bool
    config: AWSConfig
    credential_assignment_mode: str = "basic"


class AWSDefinition(PlatformDefinition):
    relationship_labels = ("AWSObject",)
    relationships = {
        "CONTAINS": "CONTAINS",
        "MEMBER_OF": "MEMBER_OF",
        "HAS_CREDENTIAL": "HAS_CREDENTIAL",
        "HAS_POLICY": "HAS_POLICY",
        "HAS_PERMISSIONS_BOUNDARY": "RESTRICTED_BY",
        "TRUSTS_PRINCIPAL": "TRUSTS",
        "ALLOWS_PRINCIPAL": "HAS_GRANT",
        "ENCRYPTED_BY": "ENCRYPTED_BY",
    }
    relationship_variants = {
        "HAS_POLICY": ("policy_type", ("scp", "rcp"), "identity_policy_attachment",
                       "organization_policy_attachment", "RESTRICTED_BY"),
    }
    reach_provider = "app.integrations.aws.reach"

    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "inventory.view collection.execute")[1]

    platform_type = "aws"
    display_name = "Amazon Web Services"
    version = "1.0.0"
    description = ("Accounts, identities, policies, secrets and keys, and who can use them, in one account or a whole organization.")
    access = (
        Access("SecurityAudit", "Policy by AWS, for describe and list calls."),
        Access("Unhiro read policy", "The exact calls Unhiro makes for IAM, secrets, KMS keys and regions. Reading contents, such as the value of a secret, is denied."),
        Access("Organization read calls", "For an organization: its accounts, OUs and policies.", False),
    )
    access_note = "You don't have to put this together: Connect has ready commands and a CloudFormation template that create it."
    default_task = AWSPollTask()
    available_tasks: ClassVar = [default_task]

    @classmethod
    def register_routes(cls, app):
        from .api import router

        app.include_router(router, prefix=settings.API_PREFIX + "/aws", tags=["AWS"])
