ALTER TABLE rule_definitions ADD COLUMN IF NOT EXISTS customized_fields jsonb NOT NULL DEFAULT '[]';
