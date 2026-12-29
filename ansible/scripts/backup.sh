#!/usr/bin/env bash
# Sichert Einstellungen, Inventar, Zeitplan, Verlauf, Passwörter und SSH-Key der Ansible-VM.
#   backup.sh                 # Sicherung anlegen (die letzten 8 bleiben)
#   backup.sh --list          # vorhandene Sicherungen
#   backup.sh --restore DATEI # zurückspielen (nicht während eines Patch-Laufs)
# Die Sicherung enthält Passwörter und den privaten SSH-Key: Rechte 600, nicht weitergeben.
set -euo pipefail
A="${ANSIBLE_DIR:-/opt/ansible-patch}"
DIR=/var/backups/ansible-patch
KEEP=8
FILES=("$A/settings.json" "$A/schedule.json" "$A/hostopts.json" "$A/servers.json" "$A/external.json" "$A/rules.json" "$A/discover.conf"
       "$A/inventory/hosts.yml" "$A/inventory/external.yml"
       "$A/inventory/group_vars/all.yml" "$A/inventory/group_vars/windows.yml"
       "$A/status/history.jsonl" "$A/status/vulns-history.jsonl" "$A/status/weburls.json" /opt/ansible-ui/.env /root/.ssh/id_ed25519 /root/.ssh/id_ed25519.pub)

case "${1:-}" in
  --list) ls -lh "$DIR"/backup_*.tar.gz 2>/dev/null || echo "Keine Sicherungen in $DIR"; exit 0 ;;
  --restore)
    F="${2:?Dateiname fehlt (siehe --list)}"; [[ -f "$F" ]] || F="$DIR/$F"; [[ -f "$F" ]] || { echo "Nicht gefunden: $2" >&2; exit 1; }
    exec 9>/run/ansible-patch.lock; flock -n 9 || { echo "Es läuft ein Patch-Lauf." >&2; exit 1; }
    tar -tzf "$F" >/dev/null   # kaputtes Archiv erkennen, bevor etwas überschrieben wird
    tar -C / -xzf "$F"
    systemctl restart ansible-patch-web.service 2>/dev/null || true
    echo "Zurückgespielt: $F"; exit 0 ;;
  "") ;;
  *) sed -n '2,6p' "$0"; exit 2 ;;
esac

mkdir -p "$DIR"; chmod 700 "$DIR"
OUT="$DIR/backup_$(date +%Y%m%d_%H%M%S).tar.gz"
EXIST=(); for f in "${FILES[@]}"; do [[ -e "$f" ]] && EXIST+=("${f#/}"); done
[[ ${#EXIST[@]} -gt 0 ]] || { echo "Nichts zu sichern." >&2; exit 1; }
umask 077
tar -C / -czf "$OUT" "${EXIST[@]}"
ls -1t "$DIR"/backup_*.tar.gz | tail -n +$((KEEP + 1)) | xargs -r rm -f
echo "Sicherung: $OUT (${#EXIST[@]} Dateien)"
