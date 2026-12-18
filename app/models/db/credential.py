"""Credential models - credentials storage and mapping."""

from app.db.postgres import Base
from app.models.db.base_model import Auditable
from app.models.db.table_names import TABLE_CREDENTIALS
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text
from sqlalchemy.orm import relationship


class Credential(Base, Auditable):
    """Global, shared, multi-purpose credentials."""

    __tablename__ = TABLE_CREDENTIALS

    id = Column(Integer, primary_key=True, index=True)

    # Identity (globally unique)
    name = Column(String(255), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)

    # Credential Type (determines JSON schema of public/secret)
    credential_type = Column(String(50), nullable=False, index=True)
    # Supported types: "client_secret", "username_password", "certificate", "token", "msi"

    # Encrypted payloads (structure varies by credential_type)
    public = Column(Text, nullable=False)
    # Example for client_secret: {tenant_id, client_id}
    # Example for username_password: {username}
    # Example for certificate: {tenant_id, client_id, thumbprint}

    secret = Column(Text, nullable=False)
    # Example for client_secret: {client_secret}
    # Example for username_password: {password}
    # Example for certificate: {certificate_pem}
    # Example for msi: {} (empty)

    # Status
    enabled = Column(Boolean, default=True, nullable=False, index=True)

    # Validation
    last_validated_at = Column(DateTime(timezone=True), nullable=True, index=True)
    validation_status = Column(String(50), nullable=True)  # "success", "failed", "pending"
    last_validation_error = Column(Text, nullable=True)

    # Relationships
    tasks = relationship("Task", back_populates="credential")

    def __repr__(self):
        return f"<Credential(id={self.id}, name={self.name}, credential_type={self.credential_type}, enabled={self.enabled})>"  # noqa
