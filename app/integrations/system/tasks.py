"""System platform tasks - built-in system operations."""

import logging
from typing import Any, Dict

from app.integrations.base import PlatformTask

logger = logging.getLogger(__name__)


class TestTask(PlatformTask):
    """Test task for verifying system functionality."""

    name = "app.integrations.system.tasks.TestTask"  # Celery task name
    label = "Test Task"
    description = "A simple test task to verify the system is working correctly. It progresses through multiple stages."
    estimated_duration_seconds = 5
    renderer_key = "system_test_task_status"
    requires_credential = False

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        """
        Run the test task.

        This task demonstrates multi-stage progress tracking.

        Args:
            platform_id: Database ID of the platform (system platform in this case)

        Returns:
            Dict with task results
        """
        import time

        task_id = self.request.id

        logger.info(f"[Task {task_id}] Starting system test task")
        self.update_progress(task_id, "starting", 0, "Task started")
        time.sleep(2)

        self.update_progress(task_id, "processing", 50, "Processing test data")
        time.sleep(2)

        self.update_progress(task_id, "completing", 100, "Task completed successfully")

        return {
            "status": "success",
            "message": "Test task completed",
            "task_id": task_id,
        }


class TestFailingTask(PlatformTask):
    """Test task that intentionally fails to test error handling."""

    name = "app.integrations.system.tasks.TestFailingTask"  # Celery task name
    label = "Test Failing Task"
    description = "A test task that intentionally fails after progress to verify error recording."
    estimated_duration_seconds = 8
    renderer_key = "system_test_task_fail_status"
    requires_credential = False

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        """
        Run the failing test task.

        This task demonstrates error handling and stack trace recording.

        Args:
            platform_id: Database ID of the platform (system platform in this case)

        Returns:
            Dict with task results (or raises exception)
        """
        import time

        task_id = self.request.id

        logger.info(f"[Task {task_id}] Starting failing test task")
        self.update_progress(task_id, "starting", 0, "Task started")
        time.sleep(2)

        self.update_progress(task_id, "processing", 30, "Processing test data")
        time.sleep(2)

        self.update_progress(task_id, "failing", 60, "About to fail intentionally...")
        time.sleep(2)

        # Intentionally raise an exception to test error tracking
        raise RuntimeError(
            "This is an intentional test failure to verify error handling and stack trace recording in TaskExecution"
        )


# Register available system tasks
available_tasks = [TestTask(), TestFailingTask()]
