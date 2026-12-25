#!/usr/bin/env bash
# Run a NexTrace instance (dev or prod) with its own env file, Compose project, volumes and secrets.
#
#   scripts/nextrace.sh dev|prod init           create .env.<env> from deploy/env/<env>.env.example with random secrets
#   scripts/nextrace.sh dev|prod up             build and start (migrations run automatically, additive only)
#   scripts/nextrace.sh dev|prod down           stop (volumes are kept)
#   scripts/nextrace.sh dev|prod ps|logs [svc]  status / follow logs
#   scripts/nextrace.sh dev|prod backup [DIR]   database dump + secret key + settings into DIR (default backups/)
#   scripts/nextrace.sh dev|prod restore FILE   restore a database dump (asks for confirmation; stops api/worker)
#   scripts/nextrace.sh dev|prod config         print the merged Compose configuration
#
# Production changes are never made silently: "up" and "restore" on prod print what will happen and ask first
# unless NEXTRACE_YES=1 is set.
set -euo pipefail
cd "$(dirname "$0")/.."
ENV="${1:-}"; CMD="${2:-}"; shift 2 || true
case "$ENV" in dev|prod) ;; *) sed -n '2,13p' "$0"; exit 2 ;; esac
ENVFILE=".env.$ENV"
PROJECT="nextrace-$ENV"
FILES=(-f docker-compose.yml)
[ "$ENV" = prod ] && FILES+=(-f docker-compose.prod.yml)
dc() { docker compose -p "$PROJECT" --env-file "$ENVFILE" "${FILES[@]}" "$@"; }
confirm() {
  [ "$ENV" = prod ] || return 0
  [ "${NEXTRACE_YES:-}" = 1 ] && return 0
  read -r -p "$1 [y/N] " a
  [ "$a" = y ] || [ "$a" = Y ] || { echo "aborted"; exit 1; }
}
need_env() { [ -f "$ENVFILE" ] || { echo "$ENVFILE missing: run scripts/nextrace.sh $ENV init" >&2; exit 1; }; }
rand() { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-"$1"; }

case "$CMD" in
  init)
    [ -e "$ENVFILE" ] && { echo "$ENVFILE exists; not overwriting" >&2; exit 1; }
    pw="$(rand 20)1a"
    sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" -e "s|^NEXTRACE_SECRET_KEY=.*|NEXTRACE_SECRET_KEY=$(rand 48)|" \
        -e "s|^NEXTRACE_ADMIN_PASSWORD=.*|NEXTRACE_ADMIN_PASSWORD=$pw|" "deploy/env/$ENV.env.example" > "$ENVFILE"
    chmod 600 "$ENVFILE"
    echo "wrote $ENVFILE (initial login admin / $pw). Back up NEXTRACE_SECRET_KEY: it decrypts stored credentials."
    [ "$ENV" = prod ] && echo "next: scripts/make-tls-cert.sh <production-ip-or-name>, then scripts/nextrace.sh prod up"
    ;;
  up)
    need_env
    if [ "$ENV" = prod ] && [ ! -s deploy/tls/fullchain.pem ] && grep -q '^NEXTRACE_TLS_DIR=./deploy/tls' "$ENVFILE"; then
      echo "warning: no TLS certificate in deploy/tls: endpoint agents cannot connect until you run scripts/make-tls-cert.sh" >&2
    fi
    confirm "Build and (re)start $PROJECT? Database migrations run automatically."
    dc up -d --build "$@"
    dc ps
    ;;
  down) need_env; confirm "Stop $PROJECT? (data volumes are kept)"; dc down "$@" ;;
  ps) need_env; dc ps ;;
  logs) need_env; dc logs -f --tail=200 "$@" ;;
  config) need_env; dc config ;;
  backup)
    need_env
    dir="${1:-backups}"; mkdir -p "$dir"; chmod 700 "$dir"
    ts="$(date +%Y%m%d-%H%M%S)"
    out="$dir/$PROJECT-$ts"
    dc exec -T db pg_dump -U nextrace -d nextrace -Fc > "$out.dump"
    # the secret key decrypts SNMP credentials and channel secrets; without it a restore loses them
    if grep -q '^NEXTRACE_SECRET_KEY=..*' "$ENVFILE"; then
      grep '^NEXTRACE_SECRET_KEY=' "$ENVFILE" > "$out.secret"
    else
      dc exec -T api cat /data/secret_key > "$out.secret" 2>/dev/null || true
    fi
    chmod 600 "$out.dump" "$out.secret"
    echo "backup: $out.dump ($(du -h "$out.dump" | cut -f1)) and $out.secret"
    echo "copy both off this host; keep the .secret file as safe as a password"
    ;;
  restore)
    need_env
    f="${1:?usage: restore FILE.dump}"
    [ -s "$f" ] || { echo "$f not found" >&2; exit 1; }
    confirm "Restore $f into $PROJECT? The current database is replaced."
    [ "$ENV" = prod ] || { read -r -p "Replace the $PROJECT database with $f? [y/N] " a; [ "$a" = y ]; }
    dc stop api worker web
    # recreate the database instead of --clean: dropping partition constraints one by one fails on partitioned tables
    dc exec -T db psql -U nextrace -d postgres -v ON_ERROR_STOP=1 -qc "DROP DATABASE IF EXISTS nextrace WITH (FORCE)" -c "CREATE DATABASE nextrace OWNER nextrace"
    dc exec -T db pg_restore -U nextrace -d nextrace --no-owner --exit-on-error < "$f"
    dc up -d
    echo "restored. If the dump came from another instance, use its NEXTRACE_SECRET_KEY (see the .secret file)."
    ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
