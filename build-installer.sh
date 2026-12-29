#!/usr/bin/env bash
# Baut dist/install-ansible-proxmox.sh: Kopf + eingebettetes tar.gz (base64)
set -euo pipefail
cd "$(dirname "$0")"
OUT=dist/install-ansible-proxmox.sh
mkdir -p dist
find ansible -name __pycache__ -type d -prune -exec rm -rf {} +
cp installer/install-header.sh "$OUT"
grep -q '^__PAYLOAD_BELOW__$' "$OUT" || { echo "Marker fehlt im Header" >&2; exit 1; }
tar --owner=0 --group=0 -czf - ansible create-ansible-vm.sh deploy-ansible.sh greenbone-zugang.sh | base64 -w 76 >> "$OUT"
chmod +x "$OUT"
bash -n "$OUT"
echo "Fertig: $OUT ($(du -h "$OUT" | cut -f1))"
