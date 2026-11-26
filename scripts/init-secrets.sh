#!/bin/sh
# Gera segredos aleatórios locais. Nunca versionados (.secrets/ está no .gitignore).
#   db_owner_password     dono do schema (superusuário), usado só pelo migrate
#   db_app_password       papel app_rw, usado pelo app em runtime
#   migrate_database_url  URL do dono, montada só no serviço migrate
#   database_url          URL do app_rw, montada só no app
#   pepper                pepper do hash de senha
set -eu
cd "$(dirname "$0")/.."
if [ -d .secrets ]; then
  echo ".secrets/ já existe; nada a fazer. Para recriar: docker compose down -v && rm -rf .secrets" >&2
  exit 0
fi
umask 077
mkdir .secrets
OWNER_PW=$(openssl rand -hex 32)
APP_PW=$(openssl rand -hex 32)
printf '%s' "$OWNER_PW" > .secrets/db_owner_password
printf '%s' "$APP_PW" > .secrets/db_app_password
printf 'postgres://owner:%s@db:5432/app?sslmode=disable' "$OWNER_PW" > .secrets/migrate_database_url
printf 'postgres://app_rw:%s@db:5432/app?sslmode=disable' "$APP_PW" > .secrets/database_url
openssl rand -base64 48 | tr -d '\n' > .secrets/pepper
# legível pelo usuário não-root dos containers; o diretório continua 700
chmod 644 .secrets/*
echo "Segredos gerados em .secrets/"
