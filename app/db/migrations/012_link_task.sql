-- The task that connects platforms with each other (app/services/linking.py).
INSERT INTO tasks (platform_id, task_definition_name, enabled, config, created_by, updated_by)
SELECT id, 'app.integrations.system.tasks.LinkTask', true, '{}', 0, 0 FROM platforms WHERE platform_type = 'system'
ON CONFLICT (platform_id, task_definition_name) DO NOTHING;
