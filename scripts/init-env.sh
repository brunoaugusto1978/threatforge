#!/bin/sh
# Creates .env with a different random value for each secret. Never replaces an existing file.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
    echo ".env already exists. Nothing was changed." >&2
    exit 1
fi
umask 077
new() { od -An -v -N32 -tx1 /dev/urandom | tr -d ' \n'; }
sed -e "s|^API_KEY=.*|API_KEY=$(new)|" \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(new)|" \
    -e "s|^JWT_SECRET=.*|JWT_SECRET=$(new)|" \
    -e "s|^DATABASE_URL=|# DATABASE_URL=|" .env.example > .env.new
mv .env.new .env
echo ".env created. Next: docker compose up -d --build"
