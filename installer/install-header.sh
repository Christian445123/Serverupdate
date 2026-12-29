#!/usr/bin/env bash
# =====================================================================
#  install-ansible-proxmox.sh  –  EIN Skript für alles
#
#  Auf dem Proxmox-Host als root ausführen:
#     bash install-ansible-proxmox.sh            # legt die Ansible-VM an (IP per DHCP),
#                                                # fragt ein Passwort für Benutzer "ansible" ab
#     bash install-ansible-proxmox.sh --dry-run  # zeigt nur, was passieren würde
#
#  Was passiert:
#   1. Lädt ein Debian-13-Cloud-Image und legt die VM "ansible01" (VMID 900) an
#   2. Startet die VM, ermittelt die per DHCP vergebene IP
#   3. Installiert in der VM: Docker, Ansible-Container, Web-Panel (Port 8089),
#      Status-API (8088), Push (ntfy, 2586), fail2ban, Playbooks (Wellen 1-4), Zeitplan
#   4. Trägt den SSH-Key der VM auf dem Proxmox ein (für Snapshots)
#   5. Räumt alle temporären Dateien auf dem Proxmox wieder weg
#
#  Existiert die Ansible-VM schon, wird sie nach Rückfrage ("JA") ERSETZT.
#  SSH-Key, Server-Einstellungen und Inventar werden in die neue VM
#  übernommen. Ohne Rückfrage: --yes
#
#  Bestehende Ansible-VM komplett aktualisieren (System, Container, Skripte):
#     bash install-ansible-proxmox.sh --update <IP-der-Ansible-VM>
#
#  Am Ende startet der Einrichtungs-Assistent (pro Server: Welle 1/2/3,
#  manuell oder nie, SSH-Benutzer; SSH-Key wird automatisch eingetragen).
#
#  Weitere Optionen werden durchgereicht, z.B.:
#     --storage local-zfs   --bridge vmbr0   --vmid 900   --enable-timer
#     --ip 192.168.1.50/24 --gw 192.168.1.1   (feste IP statt DHCP)
#  Alle Optionen:  bash install-ansible-proxmox.sh --help
# =====================================================================
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Bitte als root ausführen." >&2; exit 1; }
command -v qm >/dev/null || { echo "Dieses Skript muss auf dem Proxmox-Host laufen." >&2; exit 1; }

WORK="$(mktemp -d /tmp/proxmox-ansible.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# Eingebettetes Paket entpacken
sed -n '/^__PAYLOAD_BELOW__$/,$p' "$0" | tail -n +2 | base64 -d | tar -C "$WORK" -xzf -
find "$WORK" -type f \( -name '*.sh' -o -name '*.yml' -o -name '*.cfg' -o -name '*.service' -o -name '*.timer' \) \
  -exec sed -i 's/\r$//' {} +
chmod +x "$WORK"/*.sh "$WORK"/ansible/scripts/*.sh

if [[ "${1:-}" == "--greenbone" ]]; then   # SSH-Zugang zur Greenbone-VM einrichten
  shift; bash "$WORK/greenbone-zugang.sh" "$@"; exit $?
fi
bash "$WORK/create-ansible-vm.sh" "$@"
exit $?
__PAYLOAD_BELOW__
