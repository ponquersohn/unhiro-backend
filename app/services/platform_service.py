"""
Platform Management Service

Handles CRUD operations for platform instances, auto-generation of unique names,
automatic creation of default tasks, and conversion between database models and schemas.
"""

import logging
import re
from typing import List, Optional, Tuple

from app.api.schemas.platforms import (AllPlatforms, AnyPlatform,
                                       AnyPlatformRequest)
from app.core.config import settings
from app.integrations.registry import PlatformRegistry
from app.models.db.platform import Platform
from app.models.db.task import Task
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


class PlatformService:
    """Service for managing platform instances."""

    def __init__(self, db: Session):
        self.db = db
        self.registry = PlatformRegistry()

    def platform_from_db_platform(
        self,
        db_platform: Platform,
    ) -> AnyPlatform:
        """Convert a database Platform model to a Pydantic platform schema.

        Contract:
        - config field: JSON dict stored in database
        """

        platform_class = AllPlatforms.get(db_platform.platform_type)  # type: ignore

        if not platform_class:
            raise ValueError(f"Unknown platform type: {db_platform.platform_type}")

        # Create platform instance with metadata fields
        platform = platform_class(
            id=db_platform.id,
            name=db_platform.name,
            display_name=db_platform.display_name,
            platform_type=db_platform.platform_type,
            enabled=db_platform.enabled,
            config={
                k: v
                for k, v in (db_platform.config or {}).items()
                if k in platform_class.model_fields["config"].annotation.model_fields
            },
            credential_assignment_mode=db_platform.credential_assignment_mode,
            created_at=db_platform.created_at,
            updated_at=db_platform.updated_at,
            created_by=db_platform.created_by,
            updated_by=db_platform.updated_by,
        )

        # Use schema's from_db to properly hydrate the config
        # config = platform_class.from_db(config_dict)
        # platform.config = config

        return platform

    def generate_unique_name(self, display_name: str) -> str:
        """
        Generate a sanitized unique name from a display name.

        Rules:
        - Convert to lowercase
        - Replace spaces with hyphens
        - Remove all non-alphanumeric chars except hyphens
        - If conflict exists, add _1, _2, etc.

        Args:
            display_name: The user-friendly display name

        Returns:
            A unique, sanitized name for the platform
        """
        # Convert to lowercase and remove leading/trailing spaces
        sanitized = display_name.lower().strip()

        # Replace spaces with hyphens
        sanitized = sanitized.replace(" ", "-")

        # Keep only alphanumeric and hyphen chars
        sanitized = re.sub(r"[^a-z0-9\-]", "", sanitized)

        # Ensure the name is not empty
        if not sanitized:
            raise ValueError("Unable to create unique name - at least one alphanum char is required.")

        # Check for uniqueness and add suffix if needed
        base_name = sanitized
        suffix = 1

        while self.get_platform_by_name(sanitized):
            sanitized = f"{base_name}_{suffix}"
            suffix += 1

        return sanitized

    def _config(self, request, previous=None):
        config = request.config.model_dump(mode="json")
        if request.platform_type == "entraid":
            known = (previous or {}).get("tenant_id")
            tenant = (config.get("tenant_id") or "").strip() or known
            if not tenant:
                raise ValueError("Enter the tenant ID")
            if known and tenant.lower() != known.lower():
                raise ValueError("Create a new platform to change tenants")
            config["tenant_id"] = tenant
        if request.platform_type == "azure_devops" and previous and previous["organization"] != config["organization"]:
            raise ValueError("Create a new platform to change organizations")
        if request.platform_type in ("azure", "azure_devops"):
            from app.services.microsoft import linked_tenant

            config["tenant_id"] = linked_tenant(self.db, config["linked_platform_id"])
            if previous and any(previous.get(k) != config[k] for k in ("tenant_id", "linked_platform_id")):
                raise ValueError("Create a new platform to change tenants")
        if request.platform_type == "aws" and previous:
            # Set by the first read; the form does not know them.
            config |= {k: previous.get(k, "") for k in ("account_id", "organization_id")}
            if "external_id" not in request.config.model_fields_set:
                config["external_id"] = previous.get("external_id", "")
        return config

    def create_platform(self, request: AnyPlatformRequest) -> AnyPlatform:
        """
        Create a new platform with auto-generated unique name and default tasks.

        When a platform is created:
        1. Generate unique name from display_name
        2. Create Platform record
        3. Auto-create default tasks from platform definition
        4. Assign the provided credential_id to all auto-created tasks

        Args:
            request: Platform creation request data

        Returns:
            Created AnyPlatform object

        Raises:
            ValueError: If platform type is invalid
        """
        # Validate platform type exists
        platform_def = self.registry.get_platform(request.platform_type)
        if not platform_def:
            raise ValueError(f"Unknown platform type: {request.platform_type}")

        # Generate a unique name from the display name
        unique_name = self.generate_unique_name(request.display_name)

        try:
            # Convert config to dict for database storage
            config_dict = self._config(request)

            # Create platform database model
            db_platform = Platform(
                name=unique_name,
                display_name=request.display_name,
                platform_type=request.platform_type,
                config=config_dict,
                credential_assignment_mode=request.credential_assignment_mode,
                enabled=request.enabled,
            )

            self.db.add(db_platform)
            self.db.flush()  # Flush to get the platform ID without committing

            # Create default tasks from platform definition
            if platform_def.available_tasks:
                for task_def in platform_def.available_tasks:
                    task = Task(
                        platform_id=db_platform.id,
                        task_definition_name=task_def.task_type,
                        enabled=True,
                        schedule=None,
                        config={},  # Use empty dict instead of None
                        credential_id=request.credential_id,
                    )
                    self.db.add(task)
                    logger.debug(
                        f"Created task {task_def.task_type} for platform {db_platform.name} "
                        f"with credential_id {request.credential_id}"
                    )

            self.db.commit()
            self.db.refresh(db_platform)

            logger.info(f"Created platform: {db_platform.name} (ID: {db_platform.id})")
            return self.platform_from_db_platform(db_platform)

        except IntegrityError:
            self.db.rollback()
            logger.error(f"Platform with name '{unique_name}' already exists")
            raise ValueError(f"Platform with name '{unique_name}' already exists")

    def _collection_platforms(self):
        # AskAI reuses its existing storage but has no collection tasks.
        return self.db.query(Platform).filter(Platform.platform_type != "anthropic")

    def get_platform(self, platform_id: int) -> Optional[AnyPlatform]:
        """
        Get a specific platform by ID.

        Args:
            platform_id: Platform ID

        Returns:
            AnyPlatform object or None if not found
        """
        db_platform = self._collection_platforms().filter(Platform.id == platform_id).first()
        if not db_platform:
            return None
        return self.platform_from_db_platform(db_platform)

    def get_platform_by_name(self, name: str) -> Optional[Platform]:
        """
        Get a specific platform by name.

        Args:
            name: Platform name

        Returns:
            Platform object or None if not found
        """
        return self.db.query(Platform).filter(Platform.name == name).first()

    def list_platforms(
        self, skip: int = 0, limit: int = 50, platform_type: Optional[str] = None, enabled_only: bool = False
    ) -> Tuple[List[AnyPlatform], int]:
        """
        List platforms with pagination and optional filtering.

        System platforms are only visible if SHOW_SYSTEM_DATA is True.

        Args:
            skip: Number of records to skip
            limit: Number of records to return
            platform_type: Filter by platform type
            enabled_only: Only return enabled platforms

        Returns:
            Tuple of (platforms, total_count) where platforms are AnyPlatform objects
        """
        query = self._collection_platforms()

        # Filter out system platforms unless SHOW_SYSTEM_DATA is enabled
        if not settings.SHOW_SYSTEM_DATA:
            query = query.filter(Platform.is_system.is_(False))

        if platform_type:
            query = query.filter(Platform.platform_type == platform_type)

        if enabled_only:
            query = query.filter(Platform.enabled.is_(True))

        total = query.count()
        db_platforms = query.order_by(Platform.id).offset(skip).limit(limit).all()
        platforms = [self.platform_from_db_platform(p) for p in db_platforms]

        return platforms, total

    def update_platform(
        self, platform_id: int, request: AnyPlatformRequest
    ) -> Optional[AnyPlatform]:
        """
        Update an existing platform.

        System platforms cannot be edited if SHOW_SYSTEM_DATA is False.

        Args:
            platform_id: Platform ID
            request: Platform update request data

        Returns:
            Updated AnyPlatform object or None if not found

        Raises:
            ValueError: If trying to edit a system platform with SHOW_SYSTEM_DATA=False
        """
        db_platform = self._collection_platforms().filter(Platform.id == platform_id).first()
        if not db_platform:
            return None

        # Prevent editing system platforms unless SHOW_SYSTEM_DATA is enabled
        if db_platform.is_system and not settings.SHOW_SYSTEM_DATA:
            raise ValueError("Cannot edit system platforms when SHOW_SYSTEM_DATA is False")

        # Update fields from request
        if request.display_name is not None:
            db_platform.display_name = request.display_name

        # Fields the request leaves out keep their value instead of getting the default.
        sent = request.model_fields_set
        if "enabled" in sent:
            db_platform.enabled = request.enabled

        if request.platform_type != db_platform.platform_type:
            raise ValueError("Cannot change platform type")
        if "config" in sent:
            db_platform.config = self._config(request, db_platform.config)

        if "credential_assignment_mode" in sent:
            db_platform.credential_assignment_mode = request.credential_assignment_mode

        # In basic mode one credential serves every task. Null means unchanged (the CLI
        # sends it when none is given); remove a credential on the task itself.
        if request.credential_id is not None and db_platform.credential_assignment_mode == "basic":
            from app.services.task_service import TaskService

            for task in db_platform.tasks:
                task.credential_id = request.credential_id
                TaskService(self.db)._validate_schedule(task)

        # Note: updated_by is auto-set by the Auditable mixin via onupdate
        self.db.commit()
        self.db.refresh(db_platform)

        logger.info(f"Updated platform: {db_platform.name} (ID: {db_platform.id})")
        return self.platform_from_db_platform(db_platform)

    def delete_platform(self, platform_id: int) -> bool:
        """
        Delete a platform and all its tasks (cascade).

        System platforms cannot be deleted.

        Args:
            platform_id: Platform ID

        Returns:
            True if deleted, False if not found or is system platform

        Raises:
            ValueError: If trying to delete a system platform
        """
        db_platform = self._collection_platforms().filter(Platform.id == platform_id).first()
        if not db_platform:
            return False

        # Prevent deletion of system platforms
        if db_platform.is_system:
            raise ValueError("Cannot delete system platforms")

        if db_platform.platform_type == "entraid" and any(
            a.config.get("linked_platform_id") == platform_id
            for a in self.db.query(Platform).filter(Platform.platform_type.in_(["azure", "azure_devops"]))
        ):
            raise ValueError("Remove linked Azure and Azure DevOps platforms first")
        source_platform = db_platform.platform_type == "cyera"
        self.db.delete(db_platform)
        self.db.commit()
        if db_platform.platform_type == "azure_devops":
            from app.db.neo4j import get_neo4j

            get_neo4j().execute_write(
                "MATCH (n:ADOObject {source_platform_id:$p}) OPTIONAL MATCH (n)-[:HAS_FINDING]->(f:RiskFinding) DETACH DELETE n,f",
                {"p": platform_id},
            )
        if source_platform:
            from app.db.neo4j import get_neo4j
            from app.services.blast_radius import store
            from app.services.blast_radius.calculate import calculate
            from app.services.blast_radius.sources import all_sources

            store.clear_platform(get_neo4j(), all_sources().values(), platform_id)
            calculate(get_neo4j(), self.db)

        logger.info(f"Deleted platform: {db_platform.name} (ID: {db_platform.id})")
        return True
