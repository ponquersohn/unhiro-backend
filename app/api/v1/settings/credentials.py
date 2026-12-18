"""
API Routes for Global Credential Management

Endpoints for managing global, shared, multi-purpose credentials.
Separate from app credentials (client secrets/certificates in EntraID apps).


These are CRUD operations for reusable credentials used by integrations and tasks.
"""

import logging

from app.api.common import PaginatedResponse, PaginationParams
from app.api.schemas.credentials import AnyCredential, CredentialRequest
from app.db.postgres import get_db
from app.services.credential_service import CredentialManager
from fastapi import APIRouter, Depends, HTTPException

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/settings/credentials", response_model=PaginatedResponse[AnyCredential])
def list_credentials(
    db=Depends(get_db),
    pagination: PaginationParams = Depends(),
    enabled_only: bool = False,
):
    """
    List all global credentials with pagination.

    **Parameters:**
    - `page`: Page number (starting from 1, default: 1)
    - `page_size`: Items per page (max 100, default: 50)
    - `enabled_only`: If true, return only enabled credentials

    **Returns:**
    Paginated list of credentials with metadata (secrets excluded from response).
    """
    manager = CredentialManager(db)
    credentials, total = manager.list_credentials(
        enabled_only=enabled_only, skip=pagination.skip, limit=pagination.limit
    )
    # Remove secrets from all credentials
    safe_credentials = [cred.without_secrets() for cred in credentials]
    return PaginatedResponse.create(
        items=safe_credentials, total=total, page=pagination.page, page_size=pagination.page_size
    )


@router.post("/settings/credentials", status_code=201, response_model=AnyCredential)
def create_credential(
    request: CredentialRequest,
    db=Depends(get_db),
):
    """
    Create a new global credential.

    **Request Body:**
    - Discriminated union supporting:
      - `client_secret`: Client ID and secret (requires client_id, client_secret)
      - `msi`: Azure Managed Identity (no fields)
      - `username_password`: Username/Password (requires username, password)
      - `certificate`: Certificate-based (requires thumbprint, certificate_pem)
      - `token`: Pre-generated token (requires token)

    **Returns:** 201 Created with the saved credential (secrets excluded).
    """
    try:
        manager = CredentialManager(db)
        credential = manager.create_credential(request.credential)
        # Return the credential without secrets
        return credential.without_secrets()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to create credential: {e}")
        raise HTTPException(status_code=500, detail="Failed to create credential")


@router.get("/settings/credentials/{credential_id}", response_model=AnyCredential)
def get_credential(
    credential_id: int,
    db=Depends(get_db),
):
    """
    Get a specific credential by ID.

    **Note:** Secrets are excluded from the response for security.
    **Returns:** Full credential with all fields except secrets.
    """
    manager = CredentialManager(db)
    credential = manager.get_credential(credential_id)

    if not credential:
        raise HTTPException(status_code=404, detail="Credential not found")

    # Return credential without secrets using the schema's method
    return credential.without_secrets()


@router.put("/settings/credentials/{credential_id}", response_model=AnyCredential)
def update_credential(
    credential_id: int,
    request: CredentialRequest,
    db=Depends(get_db),
):
    """
    Update an existing credential.

    **Note:**
    - Credential type cannot be changed
    - MSI credentials cannot be edited
    - Secrets in response are excluded
    """
    try:
        manager = CredentialManager(db)

        # Verify credential exists
        existing = manager.get_credential(credential_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Credential not found")

        # Check if credential type is editable
        if not existing.is_editable:
            raise HTTPException(
                status_code=400,
                detail=f"Credential type '{existing.credential_type}' cannot be edited",
            )

        # Ensure credential type matches
        if request.credential.credential_type != existing.credential_type:
            raise HTTPException(
                status_code=400,
                detail="Cannot change credential type",
            )

        # Set ID for update
        request.credential.id = credential_id
        request.credential.updated_by = "api"

        credential = manager.update_credential(request.credential)

        # Return credential without secrets using the schema's method
        return credential.without_secrets()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to update credential {credential_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update credential")


@router.delete("/settings/credentials/{credential_id}", status_code=204)
def delete_credential(
    credential_id: int,
    db=Depends(get_db),
):
    """Delete a credential."""
    try:
        manager = CredentialManager(db)
        manager.delete_credential(credential_id, deleted_by="api")
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        logger.error(f"Failed to delete credential {credential_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete credential")
