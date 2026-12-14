#!/bin/sh
# Runs once, as the bootstrap superuser, when the Postgres volume is first created.
# Creates the schema owner (migrations) and the runtime role; neither can bypass RLS.
set -eu

: "${HAWKXDR_OWNER_PASSWORD:?HAWKXDR_OWNER_PASSWORD is required}"
: "${HAWKXDR_APP_PASSWORD:?HAWKXDR_APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv owner_password HAWKXDR_OWNER_PASSWORD
\getenv app_password HAWKXDR_APP_PASSWORD
CREATE ROLE hawkxdr_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    PASSWORD :'owner_password';
CREATE ROLE hawkxdr_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    PASSWORD :'app_password';
ALTER SCHEMA public OWNER TO hawkxdr_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO hawkxdr_app;
SQL
