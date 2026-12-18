-- Migration: Seed Initial Data
-- Date: 2025-11-27
-- Description: Seeds system-wide default credentials and data
--   - Creates the default MSI (Managed Identity) credential for Azure integrations

INSERT INTO credentials (name, description, credential_type, public, secret, enabled, created_by, updated_by)
SELECT
    'Managed Identity',
    'System-wide Managed Identity credential for Azure integrations',
    'msi',
    '',  -- Empty for MSI
    '',  -- Empty for MSI
    true,
    0,
    0
WHERE NOT EXISTS (
    SELECT 1 FROM credentials
    WHERE name = 'Managed Identity' AND credential_type = 'msi'
);

-- Verify
SELECT COUNT(*) as msi_credential_count FROM credentials
WHERE name = 'Managed Identity' AND credential_type = 'msi';
