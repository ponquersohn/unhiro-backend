-- Parallelism is kept per worker group, not per node name: a pod's name changes on every rollout.
ALTER TABLE workers ADD COLUMN IF NOT EXISTS worker_group varchar(255);
-- Settings stored for node names (celery@<host>) before 0.0.13. Group names never contain @.
DELETE FROM worker_settings WHERE name LIKE '%@%';
