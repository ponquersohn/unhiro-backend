"""System platform tasks - built-in system operations."""

import logging
from typing import Any, Dict

from app.integrations.base import PlatformTask
from app.services import linking
from app.workers.base_task import BaseTask
from app.workers.task_log import log_event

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


class LinkTask(PlatformTask):
    """Runs after every successful read; see app/services/linking.py."""

    name = linking.LINK_TASK
    label = "Link platforms"
    description = "Match accounts to people and connect objects of different platforms, then evaluate risk"
    estimated_duration_seconds = 600
    renderer_key = "system_link_status"
    requires_credential = False
    before_start = BaseTask.before_start

    def run(self, platform_id: int, *args, **kwargs) -> Dict[str, Any]:
        from app.db.neo4j import get_neo4j
        from app.db.postgres import SessionLocal

        job = self.request.id
        requests = linking.take_requests()
        try:
            with SessionLocal() as db:
                report = linking.link_all(db, get_neo4j(), lambda *step: self.update_progress(job, *step))
        except Exception:
            # Whoever runs next still owes them an evaluation.
            linking.restore(requests)
            raise
        try:
            for step, counts in report.items():
                log_event(logger, f"{step}: {linking.describe(counts)}")
        except Exception as e:
            # The links are written: a report line must not cost the evaluation.
            logger.warning(f"[{self.name}] could not log the link report: {e}")
        return {**report, "requests": sorted(requests)}

    def on_success(self, retval, task_id, args, kwargs):
        # Not PlatformTask.on_success: that one asks for this task.
        BaseTask.on_success(self, retval, task_id, args, kwargs)
        from app.db.postgres import SessionLocal
        from app.services.risk_service import enqueue_evaluation

        requests = set(retval["requests"])
        scope = linking.scope_of(requests)
        if scope == "azure" and retval.get("azure_devops", {}).get("connections"):
            # Azure grants can change findings on DevOps pipelines.
            scope = "full"
        try:
            with SessionLocal() as db:
                if linking.pending():
                    # Something was read meanwhile: link again and evaluate once, after that.
                    linking.request(db, scope)
                elif scope:
                    enqueue_evaluation(db, scope=scope, skip_if_active=True, again_if_active=True)
        except Exception as e:
            logger.error(f"[{self.name}] could not queue the next step: {e}")


# Register available system tasks
available_tasks = [LinkTask(), TestTask(), TestFailingTask()]
