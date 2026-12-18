-- Migration: Add System Test Tasks
-- Date: 2025-11-28
-- Description: Creates the built-in system test task configurations

-- Insert the System test task (success case) if it doesn't exist
INSERT INTO tasks (platform_id, task_definition_name, enabled, schedule, credential_id, config, created_by, updated_by)
SELECT
    (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1),
    'app.integrations.system.tasks.TestTask',
    true,
    null,
    null,
    '{}',
    0,
    0
WHERE NOT EXISTS (
    SELECT 1 FROM tasks
    WHERE task_definition_name = 'app.integrations.system.tasks.TestTask'
    AND platform_id = (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1)
);

-- Insert the System failing test task if it doesn't exist
INSERT INTO tasks (platform_id, task_definition_name, enabled, schedule, credential_id, config, created_by, updated_by)
SELECT
    (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1),
    'app.integrations.system.tasks.TestFailingTask',
    true,
    null,
    null,
    '{}',
    0,
    0
WHERE NOT EXISTS (
    SELECT 1 FROM tasks
    WHERE task_definition_name = 'app.integrations.system.tasks.TestFailingTask'
    AND platform_id = (SELECT id FROM platforms WHERE platform_type = 'system' LIMIT 1)
);

-- Verify
SELECT id, platform_id, task_definition_name, enabled FROM tasks WHERE task_definition_name LIKE 'app.integrations.system.tasks%';
