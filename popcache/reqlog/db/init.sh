#!/bin/sh
# Postgres first-start init (/docker-entrypoint-initdb.d): create the request log
# database, its three roles and the schema. Passwords come from the container's
# environment (kscale env_files), never from this file:
#   REQLOG_WRITER_PASSWORD  popcache's insert-only role
#   REQLOG_READER_PASSWORD  read-only role for Grafana, agents and queries
#   REQLOG_CATALOG_PASSWORD nodewatch's edge pass: writes reqlog.targets only
# The schema (db/schema.sql) sits next to this script as reqlog-schema.psql: not
# *.sql, which the entrypoint would run itself against the default database.
set -eu
: "${REQLOG_WRITER_PASSWORD:?}" "${REQLOG_READER_PASSWORD:?}" "${REQLOG_CATALOG_PASSWORD:?}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    -v writer_pw="$REQLOG_WRITER_PASSWORD" -v reader_pw="$REQLOG_READER_PASSWORD" \
    -v catalog_pw="$REQLOG_CATALOG_PASSWORD" <<'SQL'
CREATE ROLE reqlog_writer LOGIN PASSWORD :'writer_pw';
CREATE ROLE reqlog_reader LOGIN PASSWORD :'reader_pw';
CREATE ROLE reqlog_catalog LOGIN PASSWORD :'catalog_pw';
CREATE DATABASE reqlog;
SQL
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname reqlog \
    -f "$(dirname "$0")/reqlog-schema.psql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname reqlog <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE reqlog FROM PUBLIC;
GRANT CONNECT ON DATABASE reqlog TO reqlog_writer, reqlog_reader, reqlog_catalog;
SQL
