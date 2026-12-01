#!/bin/sh
# Runs once, on first initialisation of the PostgreSQL volume.
#   emprit_owner - owns the schema; used only by migrations
#   emprit_app   - runtime role; not the table owner, so Row-Level Security always applies
set -eu

psql -v ON_ERROR_STOP=1 \
     -v owner_pw="$EMPRIT_DB_OWNER_PASSWORD" \
     -v app_pw="$EMPRIT_DB_APP_PASSWORD" \
     --username "$POSTGRES_USER" --dbname postgres <<'EOSQL'
CREATE ROLE emprit_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_pw';
CREATE ROLE emprit_app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD :'app_pw';

CREATE DATABASE emprit OWNER emprit_owner;
CREATE DATABASE emprit_test OWNER emprit_owner;

REVOKE ALL ON DATABASE emprit FROM PUBLIC;
REVOKE ALL ON DATABASE emprit_test FROM PUBLIC;
GRANT CONNECT ON DATABASE emprit TO emprit_app;
GRANT CONNECT ON DATABASE emprit_test TO emprit_app;
EOSQL

for db in emprit emprit_test; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" <<'EOSQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
EOSQL
done
