"""
Credential Resolver Service

Resolves which credentials to use for a given task on a platform.
Integrates with the credential management system to support multiple
auth types and decryption.
"""

import logging
from typing import Any, Dict, Optional, Tuple

from app.models.db.credential import Credential
from app.services.credential_service import CredentialManager
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class CredentialResolver:
    """Service for resolving credentials needed by tasks."""

    def __init__(self, db: Session):
        self.db = db
        self.credential_manager = CredentialManager(db)

    def get_credential_for_task(
        self,
        platform_id: int,
        task_name: str,
    ) -> Credential:
        """
        Get the credential assigned to a task by looking up the Task record.

        Args:
            platform_id: Platform DB ID
            task_name: Full Celery task name (task_definition_name)

        Returns:
            Credential DB object

        Raises:
            ValueError: If no task or credential found, or credential disabled
        """
        from app.models.db.task import Task

        task = (
            self.db.query(Task)
            .filter(
                Task.platform_id == platform_id,
                Task.task_definition_name == task_name,
            )
            .first()
        )

        if not task:
            raise ValueError(
                f"No task '{task_name}' configured for platform {platform_id}."
            )

        if not task.credential_id:
            raise ValueError(
                f"Task '{task_name}' on platform {platform_id} has no credential assigned."
            )

        credential = self.db.query(Credential).filter(Credential.id == task.credential_id).first()

        if not credential:
            raise ValueError(
                f"Credential id={task.credential_id} for task '{task_name}' not found."
            )

        if credential.enabled is False:
            raise ValueError(
                f"Credential '{credential.name}' is disabled. "
                f"Enable it or assign a different credential to task '{task_name}'."
            )

        return credential

    def platform_tenant(self, platform_id: int) -> Optional[str]:
        """The tenant is a setting of the platform, never of its credential."""
        from app.models.db.platform import Platform

        platform = self.db.get(Platform, platform_id)
        return ((platform.config if platform else None) or {}).get("tenant_id") or None

    def get_azure_credential(
        self,
        platform_id: int,
        task_name: str,
    ) -> Tuple[str, str, str] | None:
        """
        Get Azure credentials (tenant_id, client_id, client_secret) for a task.

        This is a convenience method for Azure-specific tasks that need
        client_secret authentication.

        Args:
            platform_id: Database ID of the Azure platform
            task_name: Full task name

        Returns:
            Tuple of (tenant_id, client_id, client_secret)

        Raises:
            ValueError: If credential not found, disabled, or wrong auth type
        """
        credential = self.get_credential_for_task(platform_id, task_name)
        if not credential:
            # I dont know if we should fail or return None, let's return None for now
            return None

        if str(credential.credential_type) != "client_secret":
            raise ValueError(
                f"Credential '{credential.name}' uses "
                f"credential_type '{credential.credential_type}', "
                f"but task requires 'client_secret' auth. "
                f"Please assign a 'client_secret' credential to this task."
            )

        try:
            config = self.credential_manager.get_decrypted_config(credential.id)
            credentials = self.credential_manager.get_decrypted_credentials(credential.id)

            tenant_id = self.platform_tenant(platform_id)
            client_id: str = config.get("client_id")
            client_secret: str = credentials.get("client_secret")

            if not all([tenant_id, client_id, client_secret]):
                raise ValueError(
                    f"Credential '{credential.name}' is missing required fields: "
                    f"tenant_id={bool(tenant_id)}, client_id={bool(client_id)}, "
                    f"client_secret={bool(client_secret)}"
                )

            logger.debug(f"Resolved Azure credentials for task '{task_name}'")
            return tenant_id, client_id, client_secret

        except Exception as e:
            logger.error(f"Failed to decrypt credentials for '{credential.name}': {e}")
            raise ValueError(f"Failed to access credentials for task '{task_name}': {str(e)}")

    def get_credential_config(
        self,
        platform_id: int,
        task_name: str,
    ) -> Dict[str, Any]:
        """
        Get decrypted config for a credential.

        Config includes things like tenant_id, client_id, username, etc.
        depending on the auth_type.

        Args:
            platform_id: Database ID of the platform
            task_name: Full task name

        Returns:
            Dictionary with decrypted config

        Raises:
            ValueError: If credential not found or decryption fails
        """
        credential = self.get_credential_for_task(platform_id, task_name)

        try:
            config = self.credential_manager.get_decrypted_config(credential.id)
            logger.debug(
                f"Retrieved config for credential '{credential.name}' "
                f"(credential_type={credential.credential_type})"
            )
            return config
        except Exception as e:
            logger.error(f"Failed to decrypt config for '{credential.name}': {e}")
            raise ValueError(f"Failed to access credential config for task '{task_name}': {str(e)}")

    def get_credential_secrets(
        self,
        platform_id: int,
        task_name: str,
    ) -> Dict[str, Any]:
        """
        Get decrypted secrets for a credential.

        Secrets include things like client_secret, password, certificate, etc.
        depending on the auth_type.

        Args:
            platform_id: Database ID of the platform
            task_name: Full task name

        Returns:
            Dictionary with decrypted secrets

        Raises:
            ValueError: If credential not found or decryption fails
        """
        credential = self.get_credential_for_task(platform_id, task_name)

        try:
            secrets = self.credential_manager.get_decrypted_credentials(credential.id)
            logger.debug(
                f"Retrieved secrets for credential '{credential.name}' "
                f"(credential_type={credential.credential_type})"
            )
            return secrets
        except Exception as e:
            logger.error(f"Failed to decrypt secrets for '{credential.name}': {e}")
            raise ValueError(f"Failed to access credential secrets for task '{task_name}': {str(e)}")

    def get_full_credential(
        self,
        platform_id: int,
        task_name: str,
    ) -> Tuple[Credential, Dict[str, Any], Dict[str, Any]]:
        """
        Get the full credential object along with decrypted config and secrets.

        This is the most complete method - use when you need everything.

        Args:
            platform_id: Database ID of the platform
            task_name: Full task name

        Returns:
            Tuple of (credential_object, config_dict, secrets_dict)

        Raises:
            ValueError: If credential not found or decryption fails
        """
        credential = self.get_credential_for_task(platform_id, task_name)

        try:
            config = self.credential_manager.get_decrypted_config(credential.id)
            secrets = self.credential_manager.get_decrypted_credentials(credential.id)

            logger.debug(
                f"Retrieved full credential '{credential.name}' "
                f"for task '{task_name}' (credential_type={credential.credential_type})"
            )

            return credential, config, secrets

        except Exception as e:
            logger.error(f"Failed to retrieve full credential '{credential.name}': {e}")
            raise ValueError(f"Failed to access credentials for task '{task_name}': {str(e)}")

    def log_credential_usage(
        self,
        platform_id: int,
        credential_id: int,
        task_name: str,
        task_id: str,
        status: str,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        http_status: Optional[int] = None,
        response_time_ms: Optional[int] = None,
    ) -> None:
        """
        Log that a credential was used by a task.

        This creates an audit trail of which credentials are being used
        by which tasks.

        Args:
            platform_id: Database ID of the platform
            credential_id: Database ID of the credential
            task_name: Full task name
            task_id: Celery task ID
            status: "success" or "failed"
            error_code: Optional error code from API
            error_message: Optional error message
            http_status: Optional HTTP status code
            response_time_ms: Optional response time in milliseconds
        """
        try:
            self.credential_manager.log_usage(
                credential_id=credential_id,
                platform_id=platform_id,
                task_name=task_name,
                task_id=task_id,
                status=status,
                error_code=error_code,
                error_message=error_message,
                http_status=http_status,
                response_time_ms=response_time_ms,
            )
            logger.debug(
                f"Logged credential usage: credential_id={credential_id}, " f"task={task_name}, status={status}"
            )
        except Exception as e:
            logger.error(f"Failed to log credential usage: {e}")
            # Don't raise - logging failures shouldn't break the task


# Deprecated but still kept for the sake of existing code references, DO NOT USE
def credential_helper(platform_id: int, task_name: str):
    from app.db.postgres import SessionLocal

    db = SessionLocal()
    resolver = CredentialResolver(db)
    try:
        tenant_id, client_id, client_secret = resolver.get_azure_credential(
            platform_id=platform_id,
            task_name=task_name,
        )
        credential_id = resolver.credential_manager.get_credential_for_task(platform_id, task_name).id
        logger.info(f"Task '{task_name}' using credential_id={credential_id}")
    except ValueError as e:
        logger.error(f"Credential resolution failed: {e}")
        raise
    finally:
        db.close()
