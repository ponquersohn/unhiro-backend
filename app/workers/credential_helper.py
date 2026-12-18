"""
Celery Task Credential Helper

Provides convenient decorators and utilities for Celery tasks that need
credentials from the credential management system.
"""

import logging
import time
from functools import wraps
from typing import Callable, Optional

from app.db.postgres import SessionLocal
from app.services.credential_resolver import CredentialResolver

logger = logging.getLogger(__name__)


def with_credentials(
    credential_required: bool = True,
):
    """
    Decorator for Celery tasks that need credentials.

    Automatically resolves and provides credentials to the task.
    Logs credential usage before and after execution.

    Usage:
        @celery_app.task(bind=True)
        @with_credentials(credential_required=True)
        def my_task(self, platform_id: int, *args, **kwargs):
            # kwargs will contain 'credentials' dict
            tenant_id, client_id, client_secret = kwargs['credentials']
            # do work...

    Args:
        credential_required: If True, task fails if no credential found.
                           If False, task proceeds without credentials.
    """

    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(self, platform_id: int, *args, **kwargs):
            db = SessionLocal()
            resolver = CredentialResolver(db)
            start_time = time.time()

            try:
                # Get the full task name from Celery
                task_name = self.name

                # Resolve credentials
                try:
                    tenant_id, client_id, client_secret = resolver.get_azure_credential(
                        platform_id=platform_id,
                        task_name=task_name,
                    )

                    credential_id = resolver.credential_manager.get_credential_for_task(
                        platform_id, task_name
                    ).id

                    # Add credentials to kwargs so task can use them
                    kwargs["credentials"] = {
                        "tenant_id": tenant_id,
                        "client_id": client_id,
                        "client_secret": client_secret,
                    }
                    kwargs["credential_id"] = credential_id

                    logger.info(
                        f"Task '{task_name}' using credential_id={credential_id}"
                    )

                except ValueError as e:
                    if credential_required:
                        logger.error(f"Credential resolution failed: {e}")
                        resolver.log_credential_usage(
                            platform_id=platform_id,
                            credential_id=None,
                            task_name=task_name,
                            task_id=self.request.id,
                            status="failed",
                            error_message=str(e),
                        )
                        raise
                    else:
                        logger.warning(f"Credential not found: {e}")
                        # Proceed without credentials
                        kwargs["credentials"] = None
                        kwargs["credential_id"] = None

                # Execute the task
                result = func(self, platform_id, *args, **kwargs)

                # Log successful usage
                if kwargs.get("credential_id"):
                    elapsed_ms = int((time.time() - start_time) * 1000)
                    resolver.log_credential_usage(
                        platform_id=platform_id,
                        credential_id=kwargs["credential_id"],
                        task_name=task_name,
                        task_id=self.request.id,
                        status="success",
                        response_time_ms=elapsed_ms,
                    )

                return result

            except Exception as e:
                # Log failed usage
                if kwargs.get("credential_id"):
                    error_msg = str(e)
                    resolver.log_credential_usage(
                        platform_id=platform_id,
                        credential_id=kwargs.get("credential_id"),
                        task_name=self.name,
                        task_id=self.request.id,
                        status="failed",
                        error_message=error_msg,
                    )
                raise

            finally:
                db.close()

        return wrapper

    return decorator


def resolve_credentials_for_task(
    platform_id: int,
    task_name: str,
    credential_type: str = "client_secret",
) -> Optional[dict]:
    """
    Standalone function to resolve credentials for a task.

    Use this if you can't use the decorator.

    Args:
        platform_id: Database ID of the platform
        task_name: Full task name
        credential_type: Expected credential type (currently only "client_secret")

    Returns:
        Dictionary with credentials, or None if not found

    Example:
        credentials = resolve_credentials_for_task(
            platform_id=1,
            task_name="app.integrations.entraid.tasks.azure_full_scan",
        )
        if credentials:
            tenant_id = credentials["tenant_id"]
            client_id = credentials["client_id"]
            client_secret = credentials["client_secret"]
    """
    db = SessionLocal()
    try:
        resolver = CredentialResolver(db)

        if credential_type == "client_secret":
            tenant_id, client_id, client_secret = resolver.get_azure_credential(
                platform_id=platform_id,
                task_name=task_name,
            )
            return {
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": client_secret,
            }
        else:
            # For other auth types, get config and secrets separately
            config = resolver.get_credential_config(platform_id, task_name)
            secrets = resolver.get_credential_secrets(platform_id, task_name)
            return {**config, **secrets}

    except ValueError as e:
        logger.error(f"Failed to resolve credentials: {e}")
        return None

    finally:
        db.close()
