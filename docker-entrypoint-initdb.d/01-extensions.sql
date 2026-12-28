-- Hanzo SQL: Enable core extensions on fresh cluster initialization.
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS tsm_system_rows;

-- pg_cron lives in cron.database_name and refuses any other database.
\connect postgres
CREATE EXTENSION IF NOT EXISTS pg_cron;
