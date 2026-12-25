#!/bin/sh
# Create a .env with random secrets. Refuses to overwrite an existing file.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists; not overwriting." >&2
  exit 1
fi
rand() { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-"$1"; }
ADMIN_PW="$(rand 20)"
sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" \
    -e "s|^NEXTRACE_SECRET_KEY=.*|NEXTRACE_SECRET_KEY=$(rand 48)|" \
    -e "s|^NEXTRACE_ADMIN_PASSWORD=.*|NEXTRACE_ADMIN_PASSWORD=${ADMIN_PW}1a|" \
    .env.example > .env
chmod 600 .env
echo "Wrote .env. Initial login: admin / ${ADMIN_PW}1a"
