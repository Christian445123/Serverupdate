#!/usr/bin/env bash
# Installiert alles vom eigenen PC (Linux, macOS, WSL, Git Bash) aus:
# baut den Installer, kopiert ihn auf den Proxmox-Host und startet ihn dort.
#
#   ./install-from-pc.sh <PROXMOX-IP> [Installer-Optionen]
#
# Beispiele:
#   ./install-from-pc.sh 192.168.1.10 --dry-run
#   ./install-from-pc.sh 192.168.1.10 --vmid 900 --enable-timer
#   ./install-from-pc.sh 192.168.1.10 --update 192.168.1.50
#
# Voraussetzung: SSH-Zugang als root auf den Proxmox-Host (Key oder Passwort).
set -euo pipefail
cd "$(dirname "$0")"

[[ $# -ge 1 && "$1" != -* ]] || { sed -n '2,12p' "$0"; exit 2; }
HOST="$1"; shift

for c in ssh scp tar base64; do
  command -v "$c" >/dev/null || { echo "Fehler: '$c' fehlt." >&2; exit 1; }
done

bash build-installer.sh
scp dist/install-ansible-proxmox.sh "root@${HOST}:/root/"
# -t: Rückfragen (VM ersetzen, Einrichtungs-Assistent) bleiben interaktiv
ssh -t "root@${HOST}" bash /root/install-ansible-proxmox.sh "$@"
