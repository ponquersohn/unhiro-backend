"""
Abstract base classes for the platform system.
"""

import logging
from abc import abstractmethod
from typing import Any, Dict, List, Optional

from app.models.db.credential import Credential
# from app.services.credential_resolver import CredentialResolver
from app.workers.base_task import BaseTask
from fastapi import FastAPI

logger = logging.getLogger(__name__)


class PlatformDefinition:
    """Metadata about a platform."""

    platform_type: str
    display_name: str
    version: str
    description: str
    supports_test_connection: bool = True
    supports_default_task: bool = True
    default_task: Optional["PlatformTask"] = None
    available_tasks: List["PlatformTask"] = []

    config: dict = None  # for now lets make it dict but we may need PlatformConfig

    @classmethod
    def register_routes(cls, app: FastAPI):
        """Register all API routes with the FastAPI application."""

    @classmethod
    def to_dict(cls) -> Dict[str, Any]:
        """Convert to dict for API responses."""
        return {
            "platform_type": cls.platform_type,
            "display_name": cls.display_name,
            "version": cls.version,
            "description": cls.description,
            "supports_test_connection": cls.supports_test_connection,
            "supports_default_task": cls.supports_default_task,
            "default_task": cls.default_task.to_dict() if cls.default_task else None,
            "available_tasks": [task.to_dict() for task in cls.available_tasks],
            "config": cls.config,
        }


class PlatformTask(BaseTask):
    """
    Generic base class for all platform tasks.

    Provides metadata, registration, and execution framework.
    """

    evaluation_scope: str = "full"
    requires_credential: bool = True  # Whether credentials are needed
    accepted_credential_types: list = []  # List of accepted credential types

    @abstractmethod
    def run(self, platform_id: int, *args, **kwargs):
        pass

    def on_success(self, retval, task_id, args, kwargs):
        """On successful scan completion, auto-queue a risk evaluation so
        findings reflect the freshly-scanned graph.

        Best-effort: the scan's own TaskExecution is marked SUCCESS by
        super() first, and any failure here is logged but never propagated,
        so the scan never fails because of the risk trigger."""
        super().on_success(retval, task_id, args, kwargs)
        try:
            from app.db.postgres import SessionLocal
            from app.services.risk_service import enqueue_evaluation

            db = SessionLocal()
            try:
                platform_id = args[0] if args else None
                run = enqueue_evaluation(
                    db, scope=self.evaluation_scope, triggered_by=platform_id, skip_if_active=True
                )
                if run is None:
                    logger.info(f"[{self.name}] risk eval already running; skipped auto-trigger")
                else:
                    logger.info(f"[{self.name}] auto-queued risk eval run={run.id}")
            finally:
                db.close()
        except Exception as e:
            logger.error(f"[{self.name}] failed to auto-trigger risk eval: {e}")

    def before_start(self, task_id, args, kwargs):
        """Hook before task starts.

        This function should load the required credentials for the task."""
        self.credential: Credential = None
        if self.requires_credential:
            # Load and validate credentials here if needed
            raise NotImplementedError("Need to implement this :).")
        super().before_start(task_id, args, kwargs)

    def get_credentials_for_task(self, db, platform_id: int) -> Optional[dict]:
        """
        Resolve credentials for this task.

        Args:
            db: Database session
            platform_id: Platform ID to get credentials for

        Returns:
            Dictionary with credentials or None if not required

        Raises:
            ValueError: If credentials are required but not found/invalid
        """
        if not self.requires_credential:
            return None

        from app.services.credential_resolver import CredentialResolver

        resolver = CredentialResolver(db)
        task_name = self.name

        try:
            credential = resolver.get_credential_for_task(platform_id, task_name)
            tenant_id, client_id, client_secret = resolver.get_azure_credential(
                platform_id=platform_id,
                task_name=task_name,
            )

            return {
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": client_secret,
                "credential_id": credential.id,
                "credential_name": credential.name,
            }

        except ValueError as e:
            raise ValueError(f"Failed to resolve credentials for task '{task_name}': {e}")

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dict for API responses."""
        return {
            "task_type": self.task_type,
            "identifier": self.task_type.split(".")[-1].removesuffix("Task").lower(),
            "label": self.label,
            "description": self.description,
            "estimated_duration_seconds": self.estimated_duration_seconds,
            "requires_credential": self.requires_credential,
            "accepts_credential": self.accepted_credential_types,
        }
