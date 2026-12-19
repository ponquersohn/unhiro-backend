-- Runs record when a worker picked them up, and workers the node name runs refer to.
ALTER TABLE task_executions ADD COLUMN IF NOT EXISTS started_at timestamptz;
ALTER TABLE workers ADD COLUMN IF NOT EXISTS name varchar(255);
CREATE INDEX IF NOT EXISTS ix_workers_name ON workers (name);
-- Older runs only kept how long they waited in the queue.
UPDATE task_executions
SET started_at = created_at + CAST(details->'stage_seconds'->>'queue_and_startup' AS double precision) * interval '1 second'
WHERE started_at IS NULL AND worker_id IS NOT NULL AND details->'stage_seconds'->>'queue_and_startup' IS NOT NULL;
