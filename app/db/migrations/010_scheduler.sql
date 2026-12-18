ALTER TABLE tasks ADD COLUMN IF NOT EXISTS next_run_at timestamptz;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS desired_running boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ALTER COLUMN desired_running SET DEFAULT false;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_owner varchar(255);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz;
ALTER TABLE task_executions ADD COLUMN IF NOT EXISTS scheduled_for timestamptz;
ALTER TABLE task_executions ADD COLUMN IF NOT EXISTS dispatched_at timestamptz;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_active_execution ON task_executions (task_id) WHERE state IN ('QUEUED', 'STARTED');
INSERT INTO tasks (platform_id, task_definition_name, enabled, config, created_by, updated_by)
SELECT id, 'app.integrations.system.tasks.SchedulerTask', true, '{}', 0, 0 FROM platforms WHERE platform_type = 'system'
ON CONFLICT (platform_id, task_definition_name) DO NOTHING;
