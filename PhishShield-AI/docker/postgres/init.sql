-- PhishShield AI – PostgreSQL Initialization Script
-- Creates extensions and default roles

-- UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";  -- For fuzzy text search

-- Grant privileges
GRANT ALL PRIVILEGES ON DATABASE phishdb TO phishuser;

-- Create default roles
-- These will be managed by the ORM but we seed basic ones here
-- The app will create the actual records on startup
