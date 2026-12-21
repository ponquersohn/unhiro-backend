-- Busy slots and a parallelism that can be changed while the worker runs (app/workers/worker_monitor.py).
ALTER TABLE workers ADD COLUMN IF NOT EXISTS busy integer NOT NULL DEFAULT 0;
ALTER TABLE workers ADD COLUMN IF NOT EXISTS runs_scheduler boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS worker_settings (
    name varchar(255) PRIMARY KEY,
    concurrency integer NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
