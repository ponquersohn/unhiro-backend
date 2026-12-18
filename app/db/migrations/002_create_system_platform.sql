-- Migration: Create System Platform
-- Date: 2025-11-27
-- Description: Adds missing columns to platforms table and creates the default System platform

-- Add missing columns if they don't exist
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS display_name VARCHAR(200) NOT NULL DEFAULT '';
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS platform_type VARCHAR(50) NOT NULL DEFAULT 'unknown';
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS config JSON NOT NULL DEFAULT '{}';
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS credential_assignment_mode VARCHAR(20) NOT NULL DEFAULT 'basic';
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS connection_details JSON;
ALTER TABLE platforms ADD COLUMN IF NOT EXISTS is_system BOOLEAN NOT NULL DEFAULT FALSE;

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_platforms_platform_type ON platforms(platform_type);
CREATE INDEX IF NOT EXISTS idx_platforms_credential_assignment_mode ON platforms(credential_assignment_mode);
CREATE INDEX IF NOT EXISTS idx_platforms_is_system ON platforms(is_system);
CREATE INDEX IF NOT EXISTS ix_platforms_platform_enabled ON platforms(platform_type, enabled);

-- Insert the System platform if it doesn't exist
INSERT INTO platforms (name, display_name, platform_type, config, credential_assignment_mode, enabled, is_system, created_by, updated_by)
SELECT
    'system',
    'System',
    'system',
    '{}',
    'basic',
    true,
    true,
    0,
    0
WHERE NOT EXISTS (
    SELECT 1 FROM platforms
    WHERE is_system = true AND name = 'system'
);

-- Verify
SELECT id, name, display_name, platform_type, is_system FROM platforms WHERE is_system = true;
