#!/usr/bin/env bash
# Holt die Vigilance-Datenbanksicherungen vom Container auf einen anderen Rechner (z. B. den Mac oder ein NAS-Mount).
# Vigilance schreibt täglich nach /app/data/backups im Container; dieser Ordner liegt im selben Volume wie die
# Datenbank. Dieses Skript kopiert nur dazu, was lokal noch fehlt, und löscht nichts auf dem Container.
#
#   ./scripts/backup-pull.sh [Zielordner]       Standard: ~/vigilance-backups
#
# Ziel (PROXMOX_HOST, CONTAINER_ID) kommt wie bei deploy.sh aus ~/.config/vigilance/deploy.env.
# Lokal bleiben die letzten KEEP (Standard 30) Dateien.
set -euo pipefail
umask 077   # Dumps enthalten Zugangsdaten und Scan-Daten: nur für den eigenen Benutzer lesbar

DEPLOY_ENV="${VIGILANCE_DEPLOY_ENV:-$HOME/.config/vigilance/deploy.env}"
# shellcheck disable=SC1090
[ -f "$DEPLOY_ENV" ] && . "$DEPLOY_ENV"
PROXMOX_HOST="${PROXMOX_HOST:?PROXMOX_HOST fehlt: in $DEPLOY_ENV oder als Umgebungsvariable setzen}"
PROXMOX_USER="${PROXMOX_USER:-root}"
CONTAINER_ID="${CONTAINER_ID:-123}"
REMOTE="${PROXMOX_USER}@${PROXMOX_HOST}"
DEST="${1:-$HOME/vigilance-backups}"
KEEP="${KEEP:-30}"
mkdir -p "$DEST"
chmod 700 "$DEST"

pct() { ssh -o BatchMode=yes "$REMOTE" "pct exec ${CONTAINER_ID} -- $*"; }

names=$(pct "docker exec vigilance ls -1 /app/data/backups" | grep '^vigilance-db-' || true)
[ -n "$names" ] || { echo "Keine Sicherungen im Container gefunden" >&2; exit 1; }

copied=0
for n in $names; do
  # Der Name landet in einem Befehl auf dem Proxmox-Host: nur das Format zulassen, das Vigilance selbst schreibt
  [[ "$n" =~ ^vigilance-db-[0-9]{8}-[0-9]{6}\.[A-Za-z0-9]+$ ]] || { echo "Ungültiger Dateiname übersprungen: $n" >&2; continue; }
  [ -s "$DEST/$n" ] && continue
  tmp="$DEST/.$n.part"
  # Der Inhalt läuft als Datenstrom über ssh, im Container und auf dem Proxmox-Host entsteht keine Kopie.
  ssh -o BatchMode=yes "$REMOTE" "pct exec ${CONTAINER_ID} -- docker exec vigilance cat /app/data/backups/$n" > "$tmp"
  [ -s "$tmp" ] || { rm -f "$tmp"; echo "Leere Datei für $n" >&2; exit 1; }
  mv "$tmp" "$DEST/$n"
  echo "geholt: $n ($(wc -c < "$DEST/$n") Bytes)"
  copied=$((copied + 1))
done
echo "$copied neue Datei(en) in $DEST"

# nur lokal aufräumen
ls -1 "$DEST"/vigilance-db-* 2>/dev/null | sort | awk -v k="$KEEP" '{a[NR]=$0} END{for(i=1;i<=NR-k;i++)print a[i]}' | while read -r f; do rm -f "$f"; echo "lokal entfernt: $(basename "$f")"; done
