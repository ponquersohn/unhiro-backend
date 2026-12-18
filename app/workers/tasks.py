"""Celery task definitions.

This file contains all Celery task implementations for background processing.

LEGACY TASKS REMOVED:
- app_refresh, full_scan, consent_update were removed during Permission Model Redesign
- These tasks used the deprecated scan_service.py
- New platform-based tasks are in integrations/entraid/tasks.py
"""

import logging

from app.workers.base_task import BaseTask
from app.workers.worker_config import app

logger = logging.getLogger(__name__)

# Test tasks have been moved to app/integrations/system/tasks.py
# They are now implemented as PlatformTask instances (TestTask, TestFailingTask)
# to properly integrate with the task execution tracking system.
