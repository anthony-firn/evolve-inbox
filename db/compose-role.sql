-- Docker Compose only (compose.yml, service db-role), run with psql by the database owner after each migration.
-- The inbox server connects as inbox_app. It may read and change the inbox's two tables and draw revision numbers,
-- and nothing else: it is not a superuser, cannot change the schema and cannot run server programs.
-- Idempotent: it creates the role once, then resets its attributes and password from POSTGRES_APP_PASSWORD each start.
\set ON_ERROR_STOP on
\getenv app_password POSTGRES_APP_PASSWORD
\getenv owner_password PGPASSWORD
-- The inbox holds this password: if it were the owner's, the inbox could connect as the superuser. compose.yml puts it in
-- the inbox's database URL unencoded, so only URL-safe characters are accepted.
SELECT length(:'app_password') < 20 OR :'app_password' = :'owner_password' OR :'app_password' !~ '^[A-Za-z0-9._~-]+$' AS app_password_bad \gset
\if :app_password_bad
DO $$ BEGIN RAISE EXCEPTION 'POSTGRES_APP_PASSWORD must be at least 20 URL-safe characters (letters, digits, . _ ~ -) and differ from POSTGRES_PASSWORD'; END $$;
\endif
SELECT 'CREATE ROLE inbox_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'inbox_app') \gexec
ALTER ROLE inbox_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON evolve_inbox_messages, evolve_inbox_state TO inbox_app;
GRANT USAGE ON SEQUENCE evolve_inbox_revision TO inbox_app;
