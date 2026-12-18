-- Migration: Update task_definition_name to use full class paths
-- Date: 2025-11-29
-- Description: Updates all task_definition_name values to use full class paths instead of short identifiers

-- Update system test task
UPDATE tasks
SET task_definition_name = 'app.integrations.system.tasks.TestTask'
WHERE task_definition_name = 'system_test_task'
AND platform_id = (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1);

-- Update system failing test task
UPDATE tasks
SET task_definition_name = 'app.integrations.system.tasks.TestFailingTask'
WHERE task_definition_name = 'system_test_task_fail'
AND platform_id = (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1);

-- Update full EntraID poll task
UPDATE tasks
SET task_definition_name = 'app.integrations.entraid.tasks.full_poll.FullEntraPollTask'
WHERE task_definition_name = 'full_entraid_data_poll';

-- Verify updates
SELECT id, platform_id, task_definition_name, enabled FROM tasks ORDER BY created_at DESC;
