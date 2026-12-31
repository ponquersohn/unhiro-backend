"""
Pydantic schemas for credential management with type-specific validation.

Uses discriminated unions to handle different credential types with their
specific required fields. The database stores them as generic public/secret
JSON blobs, but the API provides type-safe, validated interfaces.
"""

from typing import Any, Dict, Literal, Optional, Union, get_args

from app.api.schemas.base import AuditableSchema
from pydantic import BaseModel, Field


class CredentialBase(AuditableSchema):
    """Base credential model with common fields."""

    id: Optional[int] = Field(None, description="Credential ID (set by database)")
    name: str = Field(..., description="Unique credential name")
    description: Optional[str] = Field(None, description="Credential description")
    enabled: bool = Field(True, description="Whether the credential is enabled")

    @property
    def is_editable(self) -> bool:
        """Whether this credential type can be edited. Override in subclasses if needed."""
        return True


class AppRegistrationCredential(CredentialBase):
    """A client ID and secret, for any integration. The tenant is set on the platform."""

    credential_type: Literal["client_secret"] = Field("client_secret", description="Credential type identifier")
    client_id: Optional[str] = Field(None, description="Client ID")
    client_secret: Optional[str] = Field(None, description="Client secret")

    class Config:
        from_attributes = True

    def convert_to_db(self) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """Convert credential to (public, secret) dict pair for database storage."""
        public = {"client_id": self.client_id}
        secret = {"client_secret": self.client_secret}
        return public, secret

    def convert_from_db(
        self,
        public: Dict[str, Any],
        secret: Dict[str, Any],
    ) -> "AppRegistrationCredential":
        """Create credential from (public, secret) dict pair from database."""
        self.client_id = public.get("client_id")
        self.client_secret = secret.get("client_secret")

    def without_secrets(self) -> "AppRegistrationCredential":
        """Return a copy with secret fields removed."""
        return self.model_copy(update={"client_secret": ""})


class ManagedIdentityCredential(CredentialBase):
    """Azure Managed Identity (no explicit credentials needed)."""

    credential_type: Literal["msi"] = Field("msi", description="Credential type identifier")

    tenant_id: Optional[str] = None
    client_id: Optional[str] = None

    def convert_to_db(self):
        return {"tenant_id": self.tenant_id, "client_id": self.client_id}, {}

    def convert_from_db(self, public, secret):
        self.tenant_id = public.get("tenant_id")
        self.client_id = public.get("client_id")
        return self

    def without_secrets(self):
        return self.model_copy()


class CliCredential(ManagedIdentityCredential):
    credential_type: Literal["azure_cli"] = "azure_cli"


class WorkloadCredential(ManagedIdentityCredential):
    credential_type: Literal["workload_identity"] = "workload_identity"


class UsernamePasswordCredential(CredentialBase):
    """Username and password credentials."""

    credential_type: Literal["username_password"] = Field("username_password", description="Credential type identifier")
    username: Optional[str] = Field(None, description="Username")
    password: Optional[str] = Field(None, description="Password")

    class Config:
        from_attributes = True

    def convert_to_db(self) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """Convert credential to (public, secret) dict pair for database storage."""
        public = {"username": self.username}
        secret = {"password": self.password}
        return public, secret

    def convert_from_db(
        self,
        public: Dict[str, Any],
        secret: Dict[str, Any],
    ) -> "UsernamePasswordCredential":
        """Create credential from (public, secret) dict pair from database."""
        self.username = public.get("username")
        self.password = secret.get("password")

    def without_secrets(self) -> "UsernamePasswordCredential":
        """Return a copy with secret fields removed."""
        return self.model_copy(update={"password": ""})


class CertificateCredential(CredentialBase):
    """Certificate-based credentials."""

    credential_type: Literal["certificate"] = Field("certificate", description="Credential type identifier")
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    password: Optional[str] = None
    thumbprint: Optional[str] = Field(None, description="Certificate thumbprint")
    certificate_pem: Optional[str] = Field(None, description="Certificate in PEM format")
    subject: Optional[str] = Field(None, description="Certificate subject")

    class Config:
        from_attributes = True

    def convert_to_db(self) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """Convert credential to (public, secret) dict pair for database storage."""
        public = {
            "thumbprint": self.thumbprint,
            "tenant_id": self.tenant_id,
            "client_id": self.client_id,
            "subject": self.subject,
        }
        secret = {"certificate_pem": self.certificate_pem, "password": self.password}
        return public, secret

    def convert_from_db(
        self,
        public: Dict[str, Any],
        secret: Dict[str, Any],
    ) -> "CertificateCredential":
        """Create credential from (public, secret) dict pair from database."""
        self.tenant_id = public.get("tenant_id")
        self.client_id = public.get("client_id")
        self.password = secret.get("password")
        self.thumbprint = public.get("thumbprint")
        self.subject = public.get("subject")
        self.certificate_pem = secret.get("certificate_pem")

    def without_secrets(self) -> "CertificateCredential":
        """Return a copy with secret fields removed."""
        return self.model_copy(update={"certificate_pem": "", "password": ""})


class TokenCredential(CredentialBase):
    """Pre-generated token credentials."""

    credential_type: Literal["token"] = Field("token", description="Credential type identifier")
    token: Optional[str] = Field(None, description="Authentication token")
    token_type: Optional[str] = Field("Bearer", description="Token type (Bearer, etc.)")

    class Config:
        from_attributes = True

    def convert_to_db(self) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """Convert credential to (public, secret) dict pair for database storage."""
        public = {"token_type": self.token_type or "Bearer"}
        secret = {"token": self.token}
        return public, secret

    def convert_from_db(
        self,
        public: Dict[str, Any],
        secret: Dict[str, Any],
    ) -> "TokenCredential":
        """Create credential from (public, secret) dict pair from database."""
        self.token_type = public.get("token_type", "Bearer")
        self.token = secret.get("token")

    def without_secrets(self) -> "TokenCredential":
        """Return a copy with secret fields removed."""
        return self.model_copy(update={"token": ""})


class AWSAccessKeyCredential(CredentialBase):
    """An AWS access key, long-lived or temporary."""

    credential_type: Literal["aws_access_key"] = Field("aws_access_key", description="Credential type identifier")
    access_key_id: Optional[str] = Field(None, description="Access key ID")
    secret_access_key: Optional[str] = Field(None, description="Secret access key")
    session_token: Optional[str] = Field(None, description="Session token, for temporary credentials only")

    class Config:
        from_attributes = True

    def convert_to_db(self) -> tuple[Dict[str, Any], Dict[str, Any]]:
        """Convert credential to (public, secret) dict pair for database storage."""
        return {"access_key_id": self.access_key_id}, {
            "secret_access_key": self.secret_access_key, "session_token": self.session_token}

    def convert_from_db(self, public: Dict[str, Any], secret: Dict[str, Any]) -> None:
        """Create credential from (public, secret) dict pair from database."""
        self.access_key_id = public.get("access_key_id")
        self.secret_access_key = secret.get("secret_access_key")
        self.session_token = secret.get("session_token")

    def without_secrets(self) -> "AWSAccessKeyCredential":
        """Return a copy with secret fields removed."""
        return self.model_copy(update={"secret_access_key": "", "session_token": ""})


AnyCredential = Union[
    AppRegistrationCredential,
    ManagedIdentityCredential,
    CliCredential,
    WorkloadCredential,
    UsernamePasswordCredential,
    CertificateCredential,
    TokenCredential,
    AWSAccessKeyCredential,
]

AllCredentials = {cls(name="dummy").credential_type: cls for cls in get_args(AnyCredential)}


class CredentialRequest(BaseModel):
    """Request schema for creating a credential."""

    credential: AnyCredential = Field(..., description="Credential data with type-specific fields")
