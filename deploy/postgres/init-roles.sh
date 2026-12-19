#!/bin/sh
# Runs as the bootstrap superuser when the Postgres volume is first created, and is
# safe to run again (`make roles`) to add a role introduced by a later release.
# Creates the schema owner (migrations), the runtime role, the outbox relay role, the
# read-only audit role (stage 6c) and the retention role (stage 6d); none can bypass RLS.
# Existing roles and their passwords are left unchanged.
set -eu

: "${HAWKXDR_OWNER_PASSWORD:?HAWKXDR_OWNER_PASSWORD is required}"
: "${HAWKXDR_APP_PASSWORD:?HAWKXDR_APP_PASSWORD is required}"
: "${HAWKXDR_RELAY_PASSWORD:?HAWKXDR_RELAY_PASSWORD is required}"
: "${HAWKXDR_AUDIT_PASSWORD:?HAWKXDR_AUDIT_PASSWORD is required}"
: "${HAWKXDR_RETENTION_PASSWORD:?HAWKXDR_RETENTION_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "$POSTGRES_DB" <<'SQL'
\getenv owner_password HAWKXDR_OWNER_PASSWORD
\getenv app_password HAWKXDR_APP_PASSWORD
\getenv relay_password HAWKXDR_RELAY_PASSWORD
\getenv audit_password HAWKXDR_AUDIT_PASSWORD
\getenv retention_password HAWKXDR_RETENTION_PASSWORD
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
    wanted.name, wanted.password)
FROM (VALUES
    ('hawkxdr_owner', :'owner_password'),
    ('hawkxdr_app', :'app_password'),
    ('hawkxdr_relay', :'relay_password'),
    ('hawkxdr_audit', :'audit_password'),
    ('hawkxdr_retention', :'retention_password')
) AS wanted (name, password)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = wanted.name)
\gexec
ALTER SCHEMA public OWNER TO hawkxdr_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO hawkxdr_app, hawkxdr_relay, hawkxdr_audit, hawkxdr_retention;
SQL
