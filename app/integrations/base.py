"""
Abstract base classes for the platform system.
"""

import inspect
import logging
from abc import abstractmethod
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.models.db.credential import Credential
# from app.services.credential_resolver import CredentialResolver
from app.workers.base_task import BaseTask
from fastapi import FastAPI

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Access:
    """One permission a platform needs, in the words of the product that grants it."""

    name: str
    purpose: str
    required: bool = True


class PlatformDefinition:
    """Metadata about a platform."""

    platform_type: str
    display_name: str
    version: str
    description: str
    # Shown when a platform is added or edited: what its credential must be allowed to do.
    access: tuple[Access, ...] = ()
    access_note: str = ""
    relationship_labels: tuple[str, ...] = ()
    relationships: dict[str, str] = {}
    # Native property, matching values, default mechanism, variant mechanism and shared kind.
    relationship_variants: dict[str, tuple[str, tuple, str, str, str]] = {}
    reach_provider = None
    supports_test_connection: bool = True
    supports_default_task: bool = True
    default_task: Optional["PlatformTask"] = None
    available_tasks: List["PlatformTask"] = []

    config: dict = None  # for now lets make it dict but we may need PlatformConfig

    @classmethod
    def register_routes(cls, app: FastAPI):
        """Register all API routes with the FastAPI application."""

    @classmethod
    def guide(cls) -> str:
        """Setup guide for the portal: `guide.md` beside the definition, written for its users."""
        path = Path(inspect.getfile(cls)).with_name("guide.md")
        return path.read_text(encoding="utf-8") if path.exists() else ""

    @classmethod
    def to_dict(cls) -> Dict[str, Any]:
        """Convert to dict for API responses."""
        return {
            "platform_type": cls.platform_type,
            "display_name": cls.display_name,
            "version": cls.version,
            "description": cls.description,
            "access": [asdict(a) for a in cls.access],
            "access_note": cls.access_note,
            "guide": cls.guide(),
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

    def scope_after(self, retval) -> Optional[str]:
        """Risk evaluation wanted after this run; None for none."""
        return self.evaluation_scope

    def on_success(self, retval, task_id, args, kwargs):
        """Connect the new data with the other platforms; a risk evaluation follows.

        The run itself is already marked SUCCESS, and stays so if this fails."""
        super().on_success(retval, task_id, args, kwargs)
        from app.db.postgres import SessionLocal
        from app.services import linking

        try:
            with SessionLocal() as db:
                linking.request(db, self.scope_after(retval))
        except Exception as e:
            logger.error(f"[{self.name}] could not queue linking: {e}")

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
