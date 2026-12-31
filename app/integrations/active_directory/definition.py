from typing import ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from app.api.schemas.base import AuditableSchema
from app.core.config import settings
from app.integrations.base import Access, PlatformDefinition

from .services.records import ATTRIBUTE, SECRET
from .tasks.full_poll import ActiveDirectoryPollTask


def _attributes(title: str, example: str):
    return Field(
        default_factory=list, title=title,
        description=f"LDAP names, one per line, for example {example}. Saved on the object as extra_<name>.",
        json_schema_extra={"ui": {"section": "Additional fields"}},
    )


class ActiveDirectoryConfig(BaseModel):
    url: str = Field(
        title="Domain controller",
        description="ldaps://host:port of one domain controller. Add a platform for each domain.",
        json_schema_extra={"ui": {"required": True}},
    )
    verify_certificate: bool = Field(
        True, title="Verify the server certificate",
        description="Turn off only when the connection goes through a proxy or tunnel you trust: "
        "without it, whoever answers at this address receives the password.",
    )
    permissions: bool = Field(
        True, title="Permissions on objects",
        description="Who can change, reset or take over each object. Needed for attack paths; most of the reading time.",
        json_schema_extra={"ui": {"section": "What to collect"}},
    )
    certificate_services: bool = Field(
        True, title="Certificate services",
        description="Certificate authorities and templates. They are shared by the whole forest, so one platform per forest is enough.",
        json_schema_extra={"ui": {"section": "What to collect"}},
    )
    user_attributes: list[str] = _attributes("User fields", "employeeNumber or extensionAttribute1")
    group_attributes: list[str] = _attributes("Group fields", "info or managedBy")
    computer_attributes: list[str] = _attributes("Computer fields", "location or managedBy")

    @field_validator("url")
    @classmethod
    def secure_url(cls, value):
        value = value.strip().rstrip("/")
        address = urlsplit(value)
        try:
            valid = address.scheme == "ldaps" and address.hostname and not (address.path or address.username or address.query)
            address.port  # noqa: B018 - raises when it is not a port number
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("Enter an address like ldaps://dc1.example.com:636")
        return value

    @field_validator("user_attributes", "group_attributes", "computer_attributes")
    @classmethod
    def readable_attributes(cls, values):
        for name in values:
            if not ATTRIBUTE.fullmatch(name):
                raise ValueError(f"{name} is not an LDAP attribute name")
            if name.lower() in SECRET:
                raise ValueError(f"{name} holds a secret and is never collected")
        return list({name.lower(): name for name in values}.values())


class ActiveDirectoryPlatform(AuditableSchema):
    id: int
    name: str
    display_name: str
    platform_type: Literal["active_directory"] = "active_directory"
    enabled: bool
    config: ActiveDirectoryConfig
    credential_assignment_mode: str = "basic"


class ActiveDirectoryDefinition(PlatformDefinition):
    relationship_variants = {
        "MEMBER_OF": ("primary", (True,), "member_of", "primary_group", "MEMBER_OF"),
    }
    relationship_labels = ("ADObject",)
    relationships = {
        "CONTAINS": "CONTAINS",
        "MEMBER_OF": "MEMBER_OF",
        "HAS_AD_RIGHT": "GRANTED_PERMISSION",
        "HAS_INHERITABLE_AD_RIGHT": "GRANTED_PERMISSION",
        "APPLIES_POLICY_TO": "APPLIES_POLICY_TO",
        "TRUSTS": "TRUSTS",
        "ALLOWED_TO_DELEGATE": "DELEGATION_CONFIGURED",
        "ALLOWED_TO_ACT": "DELEGATION_CONFIGURED",
        "CAN_READ_PASSWORD": "CAN_READ",
        "HAS_SID_HISTORY": "CARRIES_IDENTIFIER",
        "PUBLISHED_BY": "PUBLISHED_BY",
    }

    @classmethod
    def security(cls):
        from app.security.registry import integration
        return integration(cls.platform_type, "inventory.view collection.execute")[1]

    platform_type = "active_directory"
    display_name = "Windows Active Directory"
    version = "1.0.0"
    description = "Accounts, groups, computers and who controls them in one domain."
    access = (
        Access("Domain account with read access", "Reads objects and their permissions over LDAPS. An ordinary domain account usually has this; it does not need to be an administrator."),
        Access("Connection to the domain controller", "The Unhiro worker must reach the LDAPS port, usually 636, and trust its certificate."),
    )
    access_note = "Save the account as a Username and password credential. Unhiro only reads and refuses attributes that hold passwords."
    default_task = ActiveDirectoryPollTask()
    available_tasks: ClassVar = [default_task]

    @classmethod
    def register_routes(cls, app):
        from .api import router

        app.include_router(router, prefix=settings.API_PREFIX + "/active-directory", tags=["Active Directory"])
