"""
Neo4j base utilities for timestamp and platform property management.

This file contains generic utility functions that are platform-agnostic.
Platform-specific models should be in their respective platform directories.
"""

from datetime import datetime
from typing import Any, Dict, Optional

from neo4j.time import DateTime


def convert_ms_graph_datetime(dt_value: Optional[str]) -> Optional[DateTime]:
    """
    Convert Microsoft Graph API datetime string to Neo4j DateTime object.

    Args:
        dt_value: ISO format datetime string from Microsoft Graph (e.g., "2025-06-02T16:27:16+00:00")

    Returns:
        Neo4j DateTime object or None if input is None
    """
    if dt_value is None:
        return None

    # If it's already a DateTime object, return it
    if isinstance(dt_value, DateTime):
        return dt_value

    # If it's a string, convert it
    if isinstance(dt_value, str):
        try:
            dt = datetime.fromisoformat(dt_value.replace("Z", "+00:00"))
            return DateTime(
                dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.microsecond
            )
        except (ValueError, AttributeError):
            # If conversion fails, return None
            return None

    # For any other type, return None
    return None


def get_base_properties(existing_node: Dict[str, Any] = None) -> Dict[str, Any]:
    """
    Get base properties for all nodes/relationships with timestamps.

    Args:
        existing_node: Existing node data if updating

    Returns:
        Dictionary with timestamp properties
    """
    # Use Neo4j DateTime object for proper datetime storage
    now_dt = datetime.utcnow()
    now = DateTime(
        now_dt.year,
        now_dt.month,
        now_dt.day,
        now_dt.hour,
        now_dt.minute,
        now_dt.second,
        now_dt.microsecond,
    )

    if existing_node:
        # Updating existing node
        # Keep existing created_at if it exists, otherwise use now
        created_at = existing_node.get("created_at", now)

        # If created_at is a string (legacy data), convert it to DateTime
        if isinstance(created_at, str):
            try:
                dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                created_at = DateTime(
                    dt.year,
                    dt.month,
                    dt.day,
                    dt.hour,
                    dt.minute,
                    dt.second,
                    dt.microsecond,
                )
            except (ValueError, AttributeError):
                # If conversion fails, use current time
                created_at = now

        return {
            "created_at": created_at,
            "updated_at": now,
            "last_seen_at": now,
        }
    else:
        # Creating new node
        return {
            "created_at": now,
            "updated_at": now,
            "last_seen_at": now,
        }


def get_platform_properties(
    platform_id: Optional[int] = None,
    platform_name: Optional[str] = None,
    platform_type: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "source_platform_id": platform_id,
        "source_platform_name": platform_name or "Unknown",
        "source_platform_type": platform_type or "unknown",
        "source_tenant_id": tenant_id or "",
    }
