-- The tenant belongs to the Entra platform, not to its credential.
-- Copies it once. A tenant already set on the platform is never changed.
UPDATE platforms p SET config = (COALESCE(p.config::jsonb, '{}'::jsonb) || jsonb_build_object('tenant_id', s.tenant))::json
FROM (
  SELECT t.platform_id, min(x.tenant) AS tenant
  FROM tasks t JOIN (
    -- Some credentials have empty details, which is not valid JSON.
    SELECT id, CASE WHEN public LIKE '{%' THEN public::json->>'tenant_id' END AS tenant FROM credentials
  ) x ON x.id = t.credential_id
  WHERE COALESCE(x.tenant, '') <> ''
  GROUP BY t.platform_id
  HAVING count(DISTINCT lower(x.tenant)) = 1
) s
WHERE s.platform_id = p.id AND p.platform_type = 'entraid' AND COALESCE(p.config->>'tenant_id', '') = '';
