"""
Credential Management Service

Handles CRUD operations, encryption/decryption, validation, and audit logging
for global, shared, multi-purpose credentials.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.api.schemas.credentials import AllCredentials, AnyCredential
from app.core.config import settings
from app.models.db.credential import Credential
from cryptography.fernet import Fernet
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class CredentialManager:
    """Service for managing global credentials with encryption and audit logging."""

    def credential_to_db_credential(
        self,
        credential: AnyCredential,
    ) -> Credential:
        """Convert a Pydantic credential to a database Credential model."""
        public, secret = credential.convert_to_db()
        db_credential = Credential(
            name=credential.name,
            description=credential.description,
            credential_type=credential.credential_type,
            public=json.dumps(public),
            secret=self.encrypt_value(secret),
            enabled=credential.enabled,
            created_at=credential.created_at or datetime.utcnow(),
            updated_at=credential.updated_at or datetime.utcnow(),
            created_by=credential.created_by,
            updated_by=credential.updated_by,
        )
        return db_credential

    def credential_from_db_credential(
        self,
        db_credential: Credential,
    ) -> AnyCredential:
        """Convert a database Credential model to a Pydantic credential.

        Contract:
        - public field: Plain JSON dict (unencrypted)
        - secret field: Encrypted JSON dict
        """
        # Handle empty public/secret fields (treat as empty JSON objects)
        public = json.loads(db_credential.public) if db_credential.public else {}
        secret = self.decrypt_value(db_credential.secret) if db_credential.secret else {}

        credential_class = AllCredentials[db_credential.credential_type]  # type: ignore

        if not credential_class:
            raise ValueError(f"Unknown credential type: {db_credential.credential_type}")

        # Create credential instance with metadata fields
        credential = credential_class(
            id=db_credential.id,
            name=db_credential.name,
            description=db_credential.description,
            enabled=db_credential.enabled,
            created_at=db_credential.created_at,
            updated_at=db_credential.updated_at,
            created_by=db_credential.created_by,
            updated_by=db_credential.updated_by,
        )

        # Use schema's convert_from_db to properly populate credential-specific fields
        credential.convert_from_db(public, secret)

        return credential

    def __init__(self, db: Session):
        self.db = db
        self.cipher = Fernet(settings.ENCRYPTION_KEY.encode())

    def encrypt_value(self, value: Dict[str, Any]) -> str:
        """Encrypt a dictionary to JSON string."""
        json_str = json.dumps(value)
        encrypted = self.cipher.encrypt(json_str.encode())
        return encrypted.decode()

    def decrypt_value(self, encrypted: str) -> Dict[str, Any]:
        """Decrypt a string back to dictionary."""
        decrypted = self.cipher.decrypt(encrypted.encode())
        return json.loads(decrypted.decode())

    def create_credential(
        self,
        credential: AnyCredential,
    ) -> AnyCredential:
        """
        Create a credential from a Pydantic credential schema.

        Handles all conversion internally - routes don't need to know about conversion.

        Args:
            name: Credential name
            credential: Pydantic credential instance (any AnyCredential type)
            created_by: Who created this credential

        Returns:
            Created Credential model
        """
        db_credential = self.credential_to_db_credential(credential)
        db_credential.id = None  # Ensure ID is None for new record
        try:

            self.db.add(db_credential)
            self.db.commit()
            self.db.refresh(db_credential)

            logger.info(f"Created credential: {db_credential.name} (credential_type={db_credential.credential_type})")
            return self.credential_from_db_credential(db_credential)

        except IntegrityError:
            self.db.rollback()
            logger.error(f"Credential with name '{db_credential.name}' already exists")
            raise ValueError(f"Credential with name '{db_credential.name}' already exists")

    def get_credential(self, credential_id: int) -> Optional[AnyCredential]:
        """Get a credential by ID."""
        db_credential = self.db.query(Credential).filter(Credential.id == credential_id).first()
        if not db_credential:
            return None
        return self.credential_from_db_credential(db_credential)

    def _get_credential(self, credential_id: int) -> Optional[Credential]:
        """Get a credential by ID."""
        return self.db.query(Credential).filter(Credential.id == credential_id).first()

    def get_credential_by_name(self, name: str) -> Optional[AnyCredential]:
        """Get a credential by name."""
        db_credential = self.db.query(Credential).filter(Credential.name == name).first()
        if not db_credential:
            return None
        return self.credential_from_db_credential(db_credential)

    def _get_credential_by_name(self, name: str) -> Optional[Credential]:
        """Get a credential by name."""
        return self.db.query(Credential).filter(Credential.name == name).first()

    def list_credentials(
        self, enabled_only: bool = False, skip: int = 0, limit: int = 50
    ) -> tuple[List[AnyCredential], int]:
        """
        List credentials with pagination, optionally filtered by enabled status.

        Args:
            enabled_only: Filter to only enabled credentials
            skip: Number of records to skip
            limit: Number of records to return

        Returns:
            Tuple of (credentials, total_count)
        """
        db_credentials = self._list_credentials(enabled_only=enabled_only, skip=skip, limit=limit)
        total = self._count_credentials(enabled_only=enabled_only)
        return [self.credential_from_db_credential(db_cred) for db_cred in db_credentials], total

    def _list_credentials(self, enabled_only: bool = False, skip: int = 0, limit: int = 50) -> List[Credential]:
        """List credentials with pagination, optionally filtered by enabled status."""
        query = self.db.query(Credential)
        if enabled_only:
            query = query.filter(Credential.enabled.is_(True))
        return query.order_by(Credential.id).offset(skip).limit(limit).all()

    def _count_credentials(self, enabled_only: bool = False) -> int:
        """Count total credentials, optionally filtered by enabled status."""
        query = self.db.query(Credential)
        if enabled_only:
            query = query.filter(Credential.enabled.is_(True))
        return query.count()

    def update_credential(
        self,
        credential: Optional[AnyCredential] = None,
    ) -> AnyCredential:
        """
        Update a credential from a Pydantic credential schema.

        Handles all conversion internally - routes don't need to know about conversion.

        Returns:
            Updated Credential model
        """
        db_credential = self._get_credential(credential.id)

        if not db_credential:
            raise ValueError(f"Credential {credential.id} not found")
        updated_credential = self.credential_to_db_credential(credential)

        db_credential.description = updated_credential.description
        db_credential.public = updated_credential.public
        db_credential.secret = updated_credential.secret
        db_credential.enabled = updated_credential.enabled
        db_credential.updated_at = datetime.now(tz=timezone.utc)

        self.db.commit()
        self.db.refresh(db_credential)

        logger.info(f"Updated credential: {db_credential.name}")
        return self.credential_from_db_credential(db_credential)

    def get_decrypted_config(self, credential_id: int) -> Dict[str, Any]:
        """Return the public (non-secret) config for a credential (e.g. tenant_id, client_id)."""
        cred = self._get_credential(credential_id)
        if not cred:
            raise ValueError(f"Credential {credential_id} not found")
        return json.loads(cred.public) if cred.public else {}

    def get_decrypted_credentials(self, credential_id: int) -> Dict[str, Any]:
        """Return the decrypted secret payload for a credential (e.g. client_secret, password)."""
        cred = self._get_credential(credential_id)
        if not cred:
            raise ValueError(f"Credential {credential_id} not found")
        return self.decrypt_value(cred.secret) if cred.secret else {}

    def delete_credential(self, credential_id: int, deleted_by: str = "system") -> bool:
        """Delete a credential (hard delete)."""
        db_credential = self._get_credential(credential_id)
        if not db_credential:
            raise ValueError(f"Credential {credential_id} not found")

        self.db.delete(db_credential)
        self.db.commit()

        logger.info(f"Deleted credential: {db_credential.name}")
        return True
