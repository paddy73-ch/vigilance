#!/usr/bin/env bash
# Prüft, ob sich eine Vigilance-Sicherung wirklich zurückspielen lässt: spielt sie in eine Wegwerf-Datenbank
# (restore_test) im Postgres-Container ein, vergleicht die Tabellenzahl mit der echten Datenbank und löscht
# die Wegwerf-Datenbank wieder. Die echte Datenbank wird nur gelesen.
#
#   ./scripts/backup-verify.sh [Dateiname]     Standard: die neueste Sicherung im Container
set -euo pipefail

DEPLOY_ENV="${VIGILANCE_DEPLOY_ENV:-$HOME/.config/vigilance/deploy.env}"
# shellcheck disable=SC1090
[ -f "$DEPLOY_ENV" ] && . "$DEPLOY_ENV"
PROXMOX_HOST="${PROXMOX_HOST:?PROXMOX_HOST fehlt: in $DEPLOY_ENV oder als Umgebungsvariable setzen}"
PROXMOX_USER="${PROXMOX_USER:-root}"
CONTAINER_ID="${CONTAINER_ID:-123}"
NAME="${1:-}"

ssh -o BatchMode=yes "${PROXMOX_USER}@${PROXMOX_HOST}" "pct exec ${CONTAINER_ID} -- bash -s -- '${NAME}'" <<'REMOTE_SCRIPT'
set -euo pipefail
name=${1:-}
if [ -z "$name" ]; then
  name=$(docker exec vigilance sh -c 'ls -1 /app/data/backups | grep "^vigilance-db-" | tail -1')
fi
case "$name" in vigilance-db-*.dump) ;; *) echo "Nur .dump-Dateien (PostgreSQL) lassen sich prüfen: $name" >&2; exit 1;; esac
tmp=$(mktemp)
trap 'rm -f "$tmp"; docker exec vigilance-postgres rm -f /tmp/restore-test.dump; docker exec vigilance-postgres psql -U vigilance -d postgres -qc "DROP DATABASE IF EXISTS restore_test" >/dev/null 2>&1 || true' EXIT
docker exec vigilance cat "/app/data/backups/$name" > "$tmp"
[ -s "$tmp" ] || { echo "Die Sicherung ist leer: $name" >&2; exit 1; }
docker cp "$tmp" vigilance-postgres:/tmp/restore-test.dump
psql_() { docker exec vigilance-postgres psql -U vigilance -d "$1" -Atc "$2"; }
psql_ postgres "DROP DATABASE IF EXISTS restore_test" >/dev/null
psql_ postgres "CREATE DATABASE restore_test" >/dev/null
docker exec vigilance-postgres pg_restore -U vigilance -d restore_test --no-owner /tmp/restore-test.dump
q="select count(*) from information_schema.tables where table_schema='public'"
live=$(psql_ vigilance "$q"); back=$(psql_ restore_test "$q")
echo "Sicherung: $name"
echo "Tabellen: Sicherung $back, laufende Datenbank $live"
[ "$back" = "$live" ] && echo "OK: Wiederherstellung funktioniert" || { echo "FEHLER: Tabellenzahl weicht ab" >&2; exit 1; }
REMOTE_SCRIPT
