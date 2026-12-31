CREATE TABLE IF NOT EXISTS aws_coverage (
 platform_id INTEGER REFERENCES platforms(id) ON DELETE CASCADE,
 account_id TEXT, region TEXT, dataset TEXT,
 scan TEXT NOT NULL, state TEXT NOT NULL, missing TEXT, issues JSONB, item_count INTEGER,
 updated_at TIMESTAMPTZ, last_success TIMESTAMPTZ,
 PRIMARY KEY (platform_id, account_id, region, dataset)
);
