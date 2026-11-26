#!/bin/sh
# Roda uma única vez, na criação do volume do Postgres
# (/docker-entrypoint-initdb.d). Cria o papel de runtime do app, sem
# superusuário e sem DDL. As permissões nas tabelas são dadas pela migração.
set -eu
APP_PW=$(cat /run/secrets/db_app_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_pw="$APP_PW" -v dbname="$POSTGRES_DB" <<'SQL'
CREATE ROLE app_rw LOGIN PASSWORD :'app_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    CONNECTION LIMIT 30;
REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO app_rw;
SQL
