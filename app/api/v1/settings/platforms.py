"""
Platform management endpoints.

Endpoints for managing platform instances (user-configured instances of platform catalog definitions).
Separate from platform-catalog which shows available platform definitions.
"""

import logging

from app.api.common import PaginatedResponse, PaginationParams
from app.api.schemas.platforms import AnyPlatform, AnyPlatformRequest, config_schema
from app.core.config import settings
from app.db.postgres import get_db
from app.integrations.registry import PlatformRegistry
from app.security.gate import require_capability
from app.services.platform_service import PlatformService
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/settings/platform-catalog", response_model=dict)
def get_platform_catalog():
    """
    List all available platform catalog definitions.

    **Returns:**
    - Dictionary of platform types with their definitions (e.g., entraid, aws, gcp, okta)
    - Excludes system platform (for internal use only)
    """
    try:
        registry = PlatformRegistry()
        definitions = {}
        for platform_type, definition in registry.iterate_platforms():
            # Skip system platform - it's for internal use only
            if platform_type == "system" and not settings.SHOW_SYSTEM_DATA:
                continue
            definitions[platform_type] = {
                **definition.to_dict(),
                "config_schema": config_schema(platform_type),
            }
        return definitions
    except Exception as e:
        msg = f"Error listing platform catalog: {e}"
        logger.exception(msg)
        raise HTTPException(status_code=500, detail=msg)


@router.get("/settings/platforms", response_model=PaginatedResponse[AnyPlatform])
def list_platforms(
    db: Session = Depends(get_db),
    pagination: PaginationParams = Depends(),
    platform_type: str = None,
    enabled_only: bool = False,
):
    """
    List all configured platform instances with pagination.

    **Parameters:**
    - `page`: Page number (starting from 1, default: 1)
    - `page_size`: Items per page (max 100, default: 50)
    - `platform_type`: Filter by platform type (e.g., 'entraid')
    - `enabled_only`: If true, return only enabled platforms

    **Returns:**
    Paginated list of platform instances with type-specific configurations.
    """
    try:
        service = PlatformService(db)
        platforms, total = service.list_platforms(
            skip=pagination.skip,
            limit=pagination.limit,
            platform_type=platform_type,
            enabled_only=enabled_only,
        )
        return PaginatedResponse.create(
            items=platforms, total=total, page=pagination.page, page_size=pagination.page_size
        )
    except Exception as e:
        logger.error(f"Failed to list platforms: {e}")
        raise HTTPException(status_code=500, detail="Failed to list platforms")


@router.post("/settings/platforms", status_code=201, response_model=AnyPlatform)
def create_platform(
    request: AnyPlatformRequest,
    http_request: Request,
    db: Session = Depends(get_db),
):
    """
    Create a new platform instance.

    **Behavior:**
    - Generates a unique name from display_name
    - Creates platform with 'basic' credential assignment mode
    - Auto-creates default tasks defined in platform definition
    - Assigns the provided credential to all auto-created tasks

    **Returns:** 201 Created with the created platform.
    """
    if request.platform_type == "anthropic":
        require_capability("credentials.manage")(http_request)
    try:
        service = PlatformService(db)
        platform = service.create_platform(request)
        return platform
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create platform: {e}")
        raise HTTPException(status_code=500, detail="Failed to create platform")


@router.get("/settings/platforms/{platform_id}", response_model=AnyPlatform)
def get_platform(
    platform_id: int,
    db: Session = Depends(get_db),
):
    """
    Get a specific platform by ID.

    **Returns:** Platform instance with type-specific configuration.
    """
    try:
        service = PlatformService(db)
        platform = service.get_platform(platform_id)

        if not platform:
            raise HTTPException(status_code=404, detail="Platform not found")

        return platform
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get platform {platform_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to get platform")


@router.put("/settings/platforms/{platform_id}", response_model=AnyPlatform)
def update_platform(
    platform_id: int,
    request: AnyPlatformRequest,
    http_request: Request,
    db: Session = Depends(get_db),
):
    """
    Update an existing platform.

    **Parameters:**
    - `display_name`: New display name (optional)
    - `enabled`: Enable/disable platform (optional)
    - `config`: Update platform-specific configuration (optional)

    **Note:** Cannot change platform type after creation.

    **Returns:** Updated platform.
    """
    try:
        service = PlatformService(db)

        # Verify platform exists
        existing = service.get_platform(platform_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Platform not found")

        if (
            request.platform_type == "anthropic"
            and existing.platform_type == "anthropic"
            and request.config != existing.config
        ):
            require_capability("credentials.manage")(http_request)

        # Update platform
        platform = service.update_platform(platform_id, request)

        if not platform:
            raise HTTPException(status_code=404, detail="Platform not found")

        return platform
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update platform {platform_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update platform")


@router.delete("/settings/platforms/{platform_id}", status_code=204)
def delete_platform(
    platform_id: int,
    db: Session = Depends(get_db),
):
    """Delete a platform and all its tasks."""
    try:
        service = PlatformService(db)
        success = service.delete_platform(platform_id)

        if not success:
            raise HTTPException(status_code=404, detail="Platform not found")
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete platform {platform_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete platform")
