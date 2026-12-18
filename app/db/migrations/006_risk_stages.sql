ALTER TABLE rule_definitions ADD COLUMN IF NOT EXISTS evaluation_stage varchar(20),
 ADD COLUMN IF NOT EXISTS risk_category varchar(20);
UPDATE rule_definitions SET evaluation_stage = CASE
 WHEN builtin AND entity_type='persona' THEN 'summary'
 WHEN builtin AND name IN ('azure_risky_application_secret_read','azure_risky_credentials_secret_read','azure_external_owner_privileged_application','azure_risky_service_principal_admin') THEN 'relationship'
 ELSE 'direct' END WHERE evaluation_stage IS NULL;
UPDATE rule_definitions SET risk_category = CASE
 WHEN tags_applied ? 'requested_permission' THEN 'security'
 WHEN tags_applied ? 'privilege' THEN 'privilege'
 WHEN entity_type IN ('app_registration','application') THEN 'hygiene'
 ELSE 'security' END WHERE risk_category IS NULL;
ALTER TABLE rule_definitions ALTER COLUMN evaluation_stage SET DEFAULT 'direct',
 ALTER COLUMN evaluation_stage SET NOT NULL, ALTER COLUMN risk_category SET DEFAULT 'security',
 ALTER COLUMN risk_category SET NOT NULL;
ALTER TABLE risk_evaluation_runs ADD COLUMN IF NOT EXISTS statistics jsonb NOT NULL DEFAULT '{}';
