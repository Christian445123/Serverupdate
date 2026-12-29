#!/usr/bin/env bash
# =====================================================================
#  greenbone-zugang.sh – SSH-Zugang zur Greenbone/OpenVAS-VM einrichten,
#  ohne Konsole und ohne bekanntes Passwort. Läuft auf dem PROXMOX-HOST,
#  auf dem die Greenbone-VM liegt (als root).
#
#  Was passiert in der Greenbone-VM:
#    * root-Passwort setzen und SSH-Login für root erlauben
#    * Benutzer "greenbone" (sudo ohne Passwort) mit gleichem Passwort anlegen
#    * SSH-Key der Ansible-VM für root und greenbone eintragen
#    * socat + qemu-guest-agent installieren (für den Greenbone-Abgleich im Panel)
#
#  Weg 1: QEMU-Guest-Agent läuft  -> direkt, ohne Neustart
#  Weg 2: kein Guest-Agent         -> VM wird kurz heruntergefahren, die Disk mit
#                                     virt-customize geändert, VM wieder gestartet
#
#  Aufruf:
#    bash greenbone-zugang.sh --ip 192.168.1.60
#    bash greenbone-zugang.sh --vmid 120 --password 'GeheimesPW' --ansible-ip 192.168.1.50
#    (im Installer: bash install-ansible-proxmox.sh --greenbone --ip 192.168.1.60)
#
#  Optionen:
#    --ip IP            IP der Greenbone-VM (VMID wird darüber gesucht)
#    --vmid ID          VMID direkt angeben
#    --password PW      Passwort für root und greenbone (Standard: zufällig, wird am Ende angezeigt)
#    --user NAME        zusätzlicher Benutzer (Standard: greenbone, "-" = keiner)
#    --ansible-ip IP    Ansible-VM, deren SSH-Key eingetragen wird (Standard: aus DHCP/ARP "ansible01")
#    --yes              ohne Rückfrage herunterfahren (nur Weg 2)
# =====================================================================
set -euo pipefail

IP=""; VMID=""; PW=""; NEWUSER="greenbone"; ANSIBLE_IP=""; YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip) IP="$2"; shift 2 ;;
    --vmid) VMID="$2"; shift 2 ;;
    --password) PW="$2"; shift 2 ;;
    --user) NEWUSER="$2"; shift 2 ;;
    --ansible-ip) ANSIBLE_IP="$2"; shift 2 ;;
    --yes|-y) YES=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

log()  { echo -e "\e[1;36m[greenbone]\e[0m $*"; }
warn() { echo -e "\e[1;33m[greenbone]\e[0m $*"; }
die()  { echo -e "\e[1;31m[greenbone] FEHLER:\e[0m $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Bitte als root auf dem Proxmox-Host ausführen."
command -v qm >/dev/null || die "qm nicht gefunden – das Skript muss auf dem Proxmox-Host laufen."
[[ -n "$IP$VMID" ]] || die "Bitte --ip oder --vmid angeben."
[[ "$NEWUSER" == "-" || "$NEWUSER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "Benutzername ungültig."
PW_SHOW="wie angegeben"
[[ -n "$PW" ]] || { PW="$(openssl rand -hex 10)"; PW_SHOW="$PW"; }
[[ "$PW" != *"'"* && "$PW" != *$'\n'* ]] || die "Passwort darf kein ' enthalten."

# --- 1) VMID finden ---------------------------------------------------
vm_macs() { qm config "$1" | grep -E '^net[0-9]+:' | grep -oiE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | tr 'A-F' 'a-f'; }
if [[ -z "$VMID" ]]; then
  log "Suche die VM mit der IP $IP ..."
  ping -c1 -W1 "$IP" >/dev/null 2>&1 || true            # ARP-Eintrag erzeugen
  MAC="$(ip -4 neigh show "$IP" | grep -oiE '([0-9a-f]{2}:){5}[0-9a-f]{2}' | head -1 | tr 'A-F' 'a-f' || true)"
  for id in $(qm list | awk 'NR>1{print $1}'); do
    if qm agent "$id" ping >/dev/null 2>&1 && qm guest cmd "$id" network-get-interfaces 2>/dev/null | grep -q "\"$IP\""; then
      VMID="$id"; break
    fi
    if [[ -n "$MAC" ]] && vm_macs "$id" | grep -qx "$MAC"; then VMID="$id"; break; fi
  done
  [[ -n "$VMID" ]] || die "Keine VM mit $IP auf diesem Proxmox gefunden. Läuft sie auf dem anderen Host? Sonst --vmid angeben."
fi
qm status "$VMID" >/dev/null 2>&1 || die "VM $VMID gibt es auf diesem Proxmox nicht (pct? anderer Host?)."
NAME="$(qm config "$VMID" | sed -n 's/^name: //p')"
log "Greenbone-VM: $VMID ($NAME)"

# --- 2) SSH-Key der Ansible-VM holen ------------------------------------
if [[ -z "$ANSIBLE_IP" ]]; then
  AID="$(qm list | awk 'NR>1 && $2=="ansible01"{print $1}' | head -1)"
  if [[ -n "$AID" ]]; then
    ANSIBLE_IP="$(qm guest cmd "$AID" network-get-interfaces 2>/dev/null \
      | grep -oE '"ip-address" *: *"[0-9.]+"' | grep -oE '[0-9.]+"$' | tr -d '"' | grep -v '^127\.' | head -1 || true)"
  fi
fi
PUBKEY=""
if [[ -n "$ANSIBLE_IP" ]]; then
  PUBKEY="$(ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new "ansible@$ANSIBLE_IP" \
            'sudo cat /root/.ssh/id_ed25519.pub' 2>/dev/null || true)"
fi
if [[ "$PUBKEY" == ssh-* ]]; then
  log "SSH-Key der Ansible-VM ($ANSIBLE_IP) wird mit eingetragen."
else
  PUBKEY=""
  warn "SSH-Key der Ansible-VM nicht gefunden (--ansible-ip angeben). Danach in der Ansible-VM: ssh-copy-id root@<greenbone-ip>"
fi

# --- 3) Einrichtungs-Skript für die Greenbone-VM -------------------------
read -r -d '' SETUP <<EOF || true
set +e
echo 'root:${PW}' | chpasswd
if [ "${NEWUSER}" != "-" ]; then
  id ${NEWUSER} >/dev/null 2>&1 || useradd -m -s /bin/bash ${NEWUSER}
  echo '${NEWUSER}:${PW}' | chpasswd
  usermod -aG sudo ${NEWUSER} 2>/dev/null || usermod -aG wheel ${NEWUSER} 2>/dev/null
  getent group docker >/dev/null && usermod -aG docker ${NEWUSER}
  mkdir -p /etc/sudoers.d && echo '${NEWUSER} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-${NEWUSER} && chmod 440 /etc/sudoers.d/90-${NEWUSER}
fi
mkdir -p /etc/ssh/sshd_config.d
grep -qE '^Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
printf 'PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n' > /etc/ssh/sshd_config.d/00-greenbone-zugang.conf
KEY='${PUBKEY}'
if [ -n "\$KEY" ]; then
  for H in /root \$( [ "${NEWUSER}" != "-" ] && getent passwd ${NEWUSER} | cut -d: -f6 ); do
    mkdir -p \$H/.ssh && touch \$H/.ssh/authorized_keys
    grep -qF "\$KEY" \$H/.ssh/authorized_keys || echo "\$KEY" >> \$H/.ssh/authorized_keys
    chmod 700 \$H/.ssh; chmod 600 \$H/.ssh/authorized_keys
  done
  [ "${NEWUSER}" != "-" ] && chown -R ${NEWUSER}: \$(getent passwd ${NEWUSER} | cut -d: -f6)/.ssh
fi
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  command -v sshd >/dev/null || { apt-get update -qq; apt-get install -y -qq openssh-server; }
  timeout 300 apt-get install -y -qq socat qemu-guest-agent >/dev/null 2>&1 || { timeout 300 apt-get update -qq >/dev/null 2>&1; timeout 300 apt-get install -y -qq socat qemu-guest-agent >/dev/null 2>&1; }
fi
systemctl enable ssh 2>/dev/null || systemctl enable sshd 2>/dev/null
systemctl enable qemu-guest-agent 2>/dev/null
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null
ls -d /var/lib/docker/volumes/*gvmd_socket* 2>/dev/null
echo GREENBONE-ZUGANG-OK
EOF
B64="$(printf '%s\n' "$SETUP" | base64 -w0)"

# --- 4a) Weg 1: Guest-Agent ------------------------------------------------
if qm agent "$VMID" ping >/dev/null 2>&1; then
  log "Guest-Agent läuft – richte den Zugang direkt ein ..."
  OUT="$(qm guest exec "$VMID" --timeout 600 -- bash -c "echo $B64 | base64 -d | bash" 2>&1 || true)"
  echo "$OUT" | grep -q GREENBONE-ZUGANG-OK || die "Einrichtung über den Guest-Agent fehlgeschlagen:\n$OUT"
  echo "$OUT" | grep -o '/var/lib/docker/volumes/[^"\\]*' | head -1 | sed 's/^/[greenbone] gvmd-Socket-Volume: /' || true
else
# --- 4b) Weg 2: Disk offline ändern ---------------------------------------
  warn "Kein Guest-Agent in VM $VMID. Die VM wird dafür kurz heruntergefahren und danach wieder gestartet."
  if [[ $YES -eq 0 ]]; then
    [[ -t 0 ]] || die "Rückfrage nötig: mit --yes starten."
    read -rp "VM $VMID ($NAME) jetzt herunterfahren? 'JA' eingeben: " a
    [[ "$a" == "JA" ]] || die "Abgebrochen."
  fi
  command -v virt-customize >/dev/null || { log "Installiere libguestfs-tools auf dem Proxmox (einmalig) ..."; apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libguestfs-tools >/dev/null; }
  DISK="$(qm config "$VMID" | grep -E '^(scsi|virtio|sata|ide)[0-9]+:' | grep -v -E 'media=cdrom|cloudinit' | head -1 | sed -E 's/^[a-z]+[0-9]+: ([^,]+).*/\1/')"
  [[ -n "$DISK" ]] || die "Keine Disk in der VM-Konfiguration gefunden."
  DPATH="$(pvesm path "$DISK")"
  log "Disk: $DISK -> $DPATH"
  [[ "$DPATH" == /* ]] || die "Disk-Typ wird nicht unterstützt ($DPATH, z.B. Ceph). Bitte Guest-Agent nutzen."
  WAS_RUNNING=0; [[ "$(qm status "$VMID")" == *running* ]] && WAS_RUNNING=1
  if [[ $WAS_RUNNING -eq 1 ]]; then
    log "Fahre VM $VMID herunter ..."
    qm shutdown "$VMID" --timeout 180 >/dev/null 2>&1 || { warn "Herunterfahren dauert zu lange – schalte aus."; qm stop "$VMID"; }
  fi
  [[ -e "$DPATH" ]] || lvchange -ay "$DPATH" 2>/dev/null || true
  TMPS="$(mktemp)"; printf '%s\n' "$SETUP" > "$TMPS"
  log "Ändere die Disk (virt-customize, 1-3 Minuten) ..."
  RC=0; LIBGUESTFS_BACKEND=direct virt-customize -a "$DPATH" --network --run "$TMPS" 2>&1 | tail -n 15 || RC=$?
  if [[ $RC -ne 0 ]]; then
    warn "Mit Netzwerk fehlgeschlagen, versuche ohne (socat/Guest-Agent werden dann nicht installiert) ..."
    LIBGUESTFS_BACKEND=direct virt-customize -a "$DPATH" --run "$TMPS" 2>&1 | tail -n 15 \
      || { rm -f "$TMPS"; [[ $WAS_RUNNING -eq 1 ]] && qm start "$VMID"; die "virt-customize ist fehlgeschlagen. Findet es kein Linux, ist es die Greenbone-Appliance (GOS) – dann GMP über Port 9390 nutzen."; }
  fi
  rm -f "$TMPS"
  qm set "$VMID" --agent enabled=1 >/dev/null 2>&1 || true
  log "Starte VM $VMID ..."
  qm start "$VMID" >/dev/null 2>&1 || true
fi

# --- 5) Prüfen ---------------------------------------------------------------
if [[ -n "$IP" ]]; then
  log "Warte auf SSH auf $IP ..."
  for _ in $(seq 1 60); do timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && break; sleep 5; done
  timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && log "SSH auf $IP ist erreichbar." || warn "SSH auf $IP antwortet (noch) nicht."
fi
cat <<EOT

Fertig. Anmelden:  ssh root@${IP:-<ip>}   bzw.  ssh ${NEWUSER}@${IP:-<ip>}   (Passwort: ${PW_SHOW})

Im Panel (Einstellungen -> Greenbone):
  Verbindung : SSH zum Greenbone-Host + gvmd-Socket
  SSH-Ziel   : root@${IP:-<ip>}
  Befehl dort: socat - UNIX-CONNECT:/var/lib/docker/volumes/greenbone-community-edition_gvmd_socket_vol/_data/gvmd.sock
               (Volume-Name mit 'ls /var/lib/docker/volumes | grep gvmd' prüfen)

Sicherheit: Sobald alles läuft, das Passwort ändern (passwd) oder den Passwort-Login
abschalten: in /etc/ssh/sshd_config.d/00-greenbone-zugang.conf  PasswordAuthentication no
EOT
