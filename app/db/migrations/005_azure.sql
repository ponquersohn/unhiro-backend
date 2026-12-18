CREATE TABLE IF NOT EXISTS azure_coverage (
 platform_id INTEGER REFERENCES platforms(id) ON DELETE CASCADE,
 subscription TEXT, dataset TEXT, scan TEXT NOT NULL, state TEXT NOT NULL,
 last_success TIMESTAMPTZ, item_count INTEGER,
 PRIMARY KEY (platform_id, subscription, dataset)
);
