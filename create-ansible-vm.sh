#!/usr/bin/env bash
# =====================================================================
#  create-ansible-vm.sh
#  Legt auf dem Proxmox-Host EINE Debian-VM "ansible01" an,
#  installiert darin Docker, Ansible als Container + das Patch-Management und richtet die
#  Timer ein. Auf dem Proxmox-Host selbst wird NICHTS installiert.
#
#  Einzige Änderung am Host neben der VM: der SSH-Key der Ansible-VM
#  wird in /root/.ssh/authorized_keys eingetragen, damit Ansible vor
#  Updates Snapshots (qm/pct snapshot) erstellen darf.
#
#  Ausführen AUF DEM PROXMOX-HOST als root (Shell in der Weboberfläche
#  oder ssh root@<proxmox-ip>), im Ordner des Repositorys:
#
#     ./create-ansible-vm.sh                  # IP per DHCP (Standard)
#     ./create-ansible-vm.sh --dry-run        # nur anzeigen
#     ./create-ansible-vm.sh --ip 192.168.1.50/24 --gw 192.168.1.1   # feste IP
#
#  Optionen (Standardwerte in Klammern):
#     --vmid N        VM-ID                         (900)
#     --name NAME     VM-Name                       (ansible01)
#     --ip CIDR       feste IP statt DHCP, z.B. 192.168.1.50/24  (DHCP)
#     --gw IP         Gateway, nur mit --ip         (-)
#     --dns IP        DNS-Server, nur mit --ip      (= Gateway)
#     --storage NAME  Storage für die VM-Disk       (local-lvm)
#     --bridge NAME   Netzwerk-Bridge               (vmbr0)
#     --vlan N        VLAN-Tag                      (keiner)
#     --debian N      Debian-Version 12 oder 13     (13)
#     --pve-hosts "IP IP"  weitere Proxmox-Hosts für die Server-Erkennung (dieser Host immer)
#     --extra-key "ssh-ed25519 AAAA..."  zusätzlicher SSH-Key (z.B. vom Windows-PC)
#     --password      Passwort für Benutzer "ansible" abfragen + SSH-Passwort-Login
#                     erlauben (Standard: wird abgefragt, wenn ein Terminal da ist)
#     --no-password   kein Passwort setzen, nur SSH-Keys
#     --update IP     KEINE neue VM: bestehende Ansible-VM (IP) auf den neuesten
#                     Stand bringen (Skripte, Container, Server-Erkennung)
#     --yes           vorhandene Ansible-VM ohne Rückfrage ersetzen
#     --enable-timer  Timer in der VM sofort aktivieren
#
#  Existiert die Ansible-VM (gleiche VMID + Name) schon, wird sie ERSETZT:
#  SSH-Key, Server-Einstellungen, Inventar werden gesichert und in die neue
#  VM übernommen – alle Server bleiben ohne Neueinrichtung erreichbar.
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VMID=900
NAME=ansible01
VM_IP=""
GW=""
DNS=""
STORAGE=local-lvm
BRIDGE=vmbr0
VLAN=""
DEBIAN=13
CORES=2
MEMORY=2048
DISK_SIZE=20G
VM_USER=ansible
ENABLE_TIMER=""
EXTRA_KEY=""
SET_PW=auto
UPDATE_IP=""
PVE_HOSTS_DEFAULT=""   # weitere Proxmox-Hosts (Leerzeichen-getrennt); dieser Host wird immer eingetragen
REPLACE=0
ASSUME_YES=0
DRY_RUN=0

usage() { sed -n '2,44p' "$0"; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid)    VMID="$2"; shift 2 ;;
    --name)    NAME="$2"; shift 2 ;;
    --ip)      VM_IP="$2"; shift 2 ;;
    --gw)      GW="$2"; shift 2 ;;
    --dns)     DNS="$2"; shift 2 ;;
    --storage) STORAGE="$2"; shift 2 ;;
    --bridge)  BRIDGE="$2"; shift 2 ;;
    --vlan)    VLAN="$2"; shift 2 ;;
    --debian)  DEBIAN="$2"; shift 2 ;;
    --enable-timer) ENABLE_TIMER="--enable-timer"; shift ;;
    --pve-hosts) PVE_HOSTS_DEFAULT="$2"; [[ "$PVE_HOSTS_DEFAULT" =~ ^[0-9a-zA-Z.:\ -]*$ ]] || die "--pve-hosts ungültig"; shift 2 ;;
    --extra-key) EXTRA_KEY="$2"; shift 2 ;;
    --password)    SET_PW=yes; shift ;;
    --no-password) SET_PW=no; shift ;;
    --update)      UPDATE_IP="$2"; shift 2 ;;
    --yes)         ASSUME_YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "Unbekannte Option: $1" >&2; usage 2 ;;
  esac
done

log()  { printf '\e[1;34m[vm]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[warn]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[fehler]\e[0m %s\n' "$*" >&2; exit 1; }
run()  { if [[ $DRY_RUN -eq 1 ]]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

# ---------------------------------------------------------------------
# Prüfungen
# ---------------------------------------------------------------------
[[ $EUID -eq 0 ]]                   || die "Bitte als root ausführen."
command -v qm >/dev/null            || die "qm nicht gefunden – das Skript muss auf dem Proxmox-Host laufen."
if [[ -n "$VM_IP" ]]; then
  [[ -n "$GW" ]]                    || die "Mit --ip bitte auch --gw angeben."
  [[ "$VM_IP" == */* ]]             || die "--ip bitte mit Netzmaske angeben, z.B. 192.168.1.50/24"
fi
[[ "$DEBIAN" == 12 || "$DEBIAN" == 13 ]] || die "--debian muss 12 oder 13 sein."
[[ -d "$SCRIPT_DIR/ansible" ]]      || die "Ordner ansible/ fehlt neben dem Skript."
DNS="${DNS:-$GW}"
IP_ONLY="${VM_IP%/*}"

if [[ -n "$UPDATE_IP" ]]; then
  IP_ONLY="$UPDATE_IP"
  [[ "$SET_PW" == auto ]] && SET_PW=no
elif pct status "$VMID" &>/dev/null; then
  die "VMID $VMID ist ein LXC-Container. Andere VMID mit --vmid wählen."
elif qm status "$VMID" &>/dev/null; then
  OLD_NAME="$(qm config "$VMID" | sed -n 's/^name: //p')"
  [[ "$OLD_NAME" == "$NAME" ]] \
    || die "VMID $VMID gehört zu '$OLD_NAME', nicht zur Ansible-VM '$NAME'. Andere VMID mit --vmid wählen."
  REPLACE=1
  warn "Ansible-VM '$NAME' (VMID $VMID) existiert bereits und wird ERSETZT."
  warn "SSH-Key, Server-Einstellungen und Inventar werden übernommen."
  if [[ $DRY_RUN -eq 0 && $ASSUME_YES -eq 0 ]]; then
    [[ -t 0 ]] || die "Ersetzen braucht eine Bestätigung: mit 'ssh -t' starten oder --yes angeben."
    read -rp "Alte VM löschen und neu erstellen? 'JA' eingeben: " ans
    [[ "$ans" == "JA" ]] || die "Abgebrochen."
  fi
fi
if [[ -z "$UPDATE_IP" && $REPLACE -eq 0 && -n "$IP_ONLY" ]] && ping -c1 -W1 "$IP_ONLY" &>/dev/null; then
  die "IP $IP_ONLY antwortet bereits – ist sie schon vergeben?"
fi
pvesm status --storage "$STORAGE" &>/dev/null || die "Storage '$STORAGE' existiert nicht (pvesm status)."

HOST_PUBKEY=""
for k in /root/.ssh/id_ed25519.pub /root/.ssh/id_rsa.pub; do
  [[ -f "$k" ]] && { HOST_PUBKEY="$k"; break; }
done
[[ -n "$HOST_PUBKEY" ]] || die "Kein SSH-Key des Proxmox-Hosts gefunden (/root/.ssh/id_rsa.pub)."

# Passwort für den VM-Benutzer gleich am Anfang abfragen (nie im Skript gespeichert)
VM_PW=""
if [[ "$SET_PW" == yes || ( "$SET_PW" == auto && -t 0 ) ]]; then
  [[ -t 0 ]] || die "--password braucht ein Terminal. Mit 'ssh -t' bzw. in der Proxmox-Shell starten."
  while true; do
    read -rsp "Passwort für Benutzer '${VM_USER}' in der Ansible-VM: " VM_PW; echo
    read -rsp "Passwort wiederholen: " PW2; echo
    [[ -n "$VM_PW" && "$VM_PW" == "$PW2" ]] && break
    warn "Leer oder nicht gleich – bitte nochmal."
  done
  unset PW2
fi

HOST_IP="$(hostname -I | awk '{print $1}')"
NODE_NAME="$(hostname)"

case "$DEBIAN" in
  13) IMG_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2" ;;
  12) IMG_URL="https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2" ;;
esac

log "Proxmox-Knoten: $NODE_NAME ($HOST_IP)"
log "Neue VM: $VMID '$NAME', $CORES vCPU, $MEMORY MB RAM, $DISK_SIZE auf $STORAGE, IP ${VM_IP:-DHCP}, Debian $DEBIAN"

TMP="$(mktemp -d /tmp/ansible-vm.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------------
# 0) Vorhandene Ansible-VM sichern und entfernen
# ---------------------------------------------------------------------
old_vm_ip() {
  local ip mac
  ip="$(qm guest cmd "$VMID" network-get-interfaces 2>/dev/null \
        | grep -o '"ip-address" *: *"[0-9.]*"' | grep -o '[0-9.]*' | grep -v '^127\.' | head -n1)"
  if [[ -z "$ip" ]]; then
    mac="$(qm config "$VMID" | sed -n 's/^net0: virtio=\([0-9A-Fa-f:]*\).*/\1/p' | tr 'A-F' 'a-f')"
    ip="$(ip neigh show | awk -v m="$mac" 'tolower($5)==m && $1 ~ /^[0-9.]+$/ {print $1; exit}')"
  fi
  echo "$ip"
}

if [[ $REPLACE -eq 1 && -z "$UPDATE_IP" ]]; then
  if [[ $DRY_RUN -eq 1 ]]; then
    printf '  [dry-run] Sicherung aus alter VM, dann: qm stop %s && qm destroy %s --purge 1\n' "$VMID" "$VMID"
  else
    OLD_IP="$(old_vm_ip)"
    if [[ -n "$OLD_IP" ]] && [[ "$(qm status "$VMID")" == *running* ]]; then
      log "Sichere SSH-Key und Einstellungen aus der alten VM ($OLD_IP) ..."
      ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no "${VM_USER}@${OLD_IP}" \
        "sudo tar -czf - -C / --ignore-failed-read \
           root/.ssh/id_ed25519 root/.ssh/id_ed25519.pub root/.ssh/known_hosts \
           opt/ansible-patch/servers.json opt/ansible-patch/external.json opt/ansible-patch/discover.conf opt/ansible-patch/PAUSE opt/ansible-patch/schedule.json opt/ansible-patch/settings.json opt/ansible-patch/rules.json opt/ansible-patch/hostopts.json \
           opt/ansible-patch/inventory opt/ansible-patch/status opt/ansible-ui home/ansible/meinkey \
           etc/ssh/sshd_config.d/01-password-login.conf 2>/dev/null" \
        > "$TMP/old-vm.tgz" || true
    fi
    if [[ -s "$TMP/old-vm.tgz" ]]; then
      log "Sicherung ok ($(du -h "$TMP/old-vm.tgz" | cut -f1))."
    else
      warn "Keine Sicherung möglich (alte VM aus oder nicht erreichbar) – neue VM bekommt einen neuen SSH-Key,"
      warn "Server müssen danach mit 'setup-servers --all' neu eingerichtet werden."
      rm -f "$TMP/old-vm.tgz"
      [[ $ASSUME_YES -eq 1 || ! -t 0 ]] || { read -rp "Trotzdem fortfahren? 'JA' eingeben: " ans; [[ "$ans" == "JA" ]] || die "Abgebrochen."; }
    fi
    log "Lösche alte VM $VMID ..."
    qm stop "$VMID" --timeout 60 &>/dev/null || true
    qm destroy "$VMID" --purge 1 --destroy-unreferenced-disks 1
  fi
fi

if [[ -z "$UPDATE_IP" ]]; then
# ---------------------------------------------------------------------
# 1) Cloud-Image laden (nur temporär)
# ---------------------------------------------------------------------
IMG="$TMP/debian.qcow2"
log "Lade Debian-Cloud-Image ..."
run wget -q --show-progress -O "$IMG" "$IMG_URL"

# ---------------------------------------------------------------------
# 2) VM anlegen
# ---------------------------------------------------------------------
NET="virtio,bridge=${BRIDGE}${VLAN:+,tag=$VLAN}"
log "Erstelle VM $VMID ..."
run qm create "$VMID" --name "$NAME" --description "Ansible Patch-Management (Update-Wochen 1-4)" \
  --tags ansible --ostype l26 --cores "$CORES" --cpu host --memory "$MEMORY" \
  --net0 "$NET" --scsihw virtio-scsi-single --serial0 socket --vga serial0 \
  --agent enabled=1 --onboot 1
run qm set "$VMID" --scsi0 "${STORAGE}:0,import-from=${IMG},discard=on,ssd=1"
run qm set "$VMID" --ide2 "${STORAGE}:cloudinit" --boot order=scsi0
run qm resize "$VMID" scsi0 "$DISK_SIZE"
KEYS_FILE="$TMP/keys.pub"
cat "$HOST_PUBKEY" > "$KEYS_FILE"
[[ -n "$EXTRA_KEY" ]] && echo "$EXTRA_KEY" >> "$KEYS_FILE"
run qm set "$VMID" --ciuser "$VM_USER" --sshkeys "$KEYS_FILE" \
  --ipconfig0 "$( [[ -n "$VM_IP" ]] && echo "ip=${VM_IP},gw=${GW}" || echo "ip=dhcp" )" \
  ${DNS:+--nameserver "$DNS"}
run qm start "$VMID"

if [[ $DRY_RUN -eq 1 ]]; then
  log "Dry-run beendet. Danach würde Ansible in der VM installiert und der SSH-Key eingetragen."
  exit 0
fi

# ---------------------------------------------------------------------
# 3) Bei DHCP: vergebene IP über die MAC-Adresse finden
# ---------------------------------------------------------------------
if [[ -z "$IP_ONLY" ]]; then
  MAC="$(qm config "$VMID" | sed -n 's/^net0: virtio=\([0-9A-Fa-f:]*\).*/\1/p' | tr 'A-F' 'a-f')"
  [[ -n "$MAC" ]] || die "MAC-Adresse der VM nicht gefunden."
  # Netz der Bridge bestimmen (für einen Ping-Durchlauf, der die ARP-Tabelle füllt)
  BR_NET="$(ip -4 -o addr show "$BRIDGE" | awk '{print $4}' | head -n1)"
  log "DHCP: suche IP der VM (MAC $MAC) im Netz $BR_NET ..."
  for i in $(seq 1 30); do
    IP_ONLY="$(ip neigh show | awk -v m="$MAC" 'tolower($5)==m && $1 ~ /^[0-9.]+$/ {print $1; exit}')"
    [[ -n "$IP_ONLY" ]] && break
    if [[ "$BR_NET" == */24 && $((i % 3)) -eq 0 ]]; then
      PREFIX="${BR_NET%.*}"
      for h in $(seq 1 254); do ping -c1 -W1 "${PREFIX}.${h}" &>/dev/null & done; wait
    fi
    sleep 10
  done
  [[ -n "$IP_ONLY" ]] || die "IP der VM nicht gefunden. Im DHCP-Server nach MAC $MAC suchen und erneut mit --ip arbeiten, oder: qm terminal $VMID"
  log "VM hat per DHCP die IP $IP_ONLY bekommen."
  warn "Tipp: im Router/DHCP-Server eine feste Zuweisung (Reservierung) für MAC $MAC anlegen."
fi

fi  # Ende: neue VM anlegen

# ---------------------------------------------------------------------
# 4) Warten bis SSH erreichbar ist
# ---------------------------------------------------------------------
# Neue VM = neue Host-Keys: alten Eintrag für diese IP vergessen
[[ -z "$UPDATE_IP" ]] && ssh-keygen -R "$IP_ONLY" &>/dev/null || true
SSH=(ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -o BatchMode=yes "${VM_USER}@${IP_ONLY}")
log "Warte auf SSH in der VM (erster Start dauert 1-3 Minuten) ..."
for i in $(seq 1 60); do
  if "${SSH[@]}" 'cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null; then break; fi
  [[ $i -eq 60 ]] && die "VM nach 5 Minuten nicht per SSH erreichbar. Konsole prüfen: qm terminal $VMID"
  sleep 5
done
log "VM erreichbar."

# ---------------------------------------------------------------------
# 5) Patch-Management in die VM kopieren und einrichten
# ---------------------------------------------------------------------
if [[ -s "$TMP/old-vm.tgz" ]]; then
  log "Übernehme SSH-Key und Einstellungen der alten VM ..."
  "${SSH[@]}" "sudo tar -xzf - -C /" < "$TMP/old-vm.tgz"
  "${SSH[@]}" "sudo chmod 600 /root/.ssh/id_ed25519; sudo ssh-keygen -R 127.0.0.1 >/dev/null 2>&1; true"
fi

# Zeitzone der VM = Zeitzone des Proxmox-Hosts (Wartungsfenster in Ortszeit)
HOST_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)"
"${SSH[@]}" "sudo timedatectl set-timezone '${HOST_TZ}'" 2>/dev/null && log "Zeitzone der VM: ${HOST_TZ}"

log "Kopiere Ansible-Dateien in die VM ..."
tar -C "$SCRIPT_DIR" -czf - ansible deploy-ansible.sh \
  | "${SSH[@]}" 'sudo mkdir -p /root/proxmox-ansible && sudo tar -C /root/proxmox-ansible -xzf -'

log "Installiere Docker + Ansible-Container in der VM ..."
"${SSH[@]}" "sudo apt-get update -qq && sudo apt-get install -y -qq qemu-guest-agent >/dev/null && sudo systemctl start qemu-guest-agent || true"
"${SSH[@]}" "sudo bash -c 'cd /root/proxmox-ansible && sed -i \"s/\r\$//\" deploy-ansible.sh ansible/scripts/*.sh && bash deploy-ansible.sh --local $ENABLE_TIMER'"

# Proxmox-Host im Inventar der VM eintragen
"${SSH[@]}" "sudo sed -i 's/ansible_host: PVE_HOST_IP/ansible_host: ${HOST_IP}/; s/pve_nodename: pve1 /pve_nodename: ${NODE_NAME} /' /opt/ansible-patch/inventory/hosts.yml"

# Passwort setzen + SSH-Passwort-Login erlauben
if [[ -n "$VM_PW" ]]; then
  log "Setze Passwort für '${VM_USER}' und erlaube SSH-Login per Passwort ..."
  printf '%s:%s\n' "$VM_USER" "$VM_PW" | "${SSH[@]}" 'sudo chpasswd'
  "${SSH[@]}" "echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/01-password-login.conf >/dev/null && sudo systemctl restart ssh"
  unset VM_PW
fi

# ---------------------------------------------------------------------
# 6) SSH-Vertrauen VM -> Proxmox-Host (für Snapshots / Woche 4)
# ---------------------------------------------------------------------
log "Trage SSH-Key der Ansible-VM auf dem Proxmox-Host ein ..."
VM_PUBKEY="$("${SSH[@]}" 'sudo cat /root/.ssh/id_ed25519.pub')"
[[ -n "$VM_PUBKEY" ]] || die "Konnte den SSH-Key der VM nicht lesen."
if ! grep -qF "$VM_PUBKEY" /root/.ssh/authorized_keys 2>/dev/null; then
  echo "$VM_PUBKEY" >> /root/.ssh/authorized_keys
fi
"${SSH[@]}" "sudo sh -c 'ssh-keyscan -H ${HOST_IP} >> /root/.ssh/known_hosts 2>/dev/null'"

log "Teste Verbindung VM -> Proxmox ..."
"${SSH[@]}" "sudo ssh -o BatchMode=yes root@${HOST_IP} pveversion" \
  || warn "Verbindung VM -> Proxmox fehlgeschlagen – bitte prüfen."

# ---------------------------------------------------------------------
# 7) Server automatisch erkennen, SSH-Key verteilen, Inventar erzeugen
# ---------------------------------------------------------------------
log "Erkenne Linux-Server auf dem Proxmox ..."
# Proxmox-Hosts eintragen (PVE_HOSTS_DEFAULT bzw. --pve-hosts, dieser Host immer dabei)
"${SSH[@]}" "sudo sh -c 'C=/opt/ansible-patch/discover.conf; grep -q ^PVE_HOSTS= \$C || echo PVE_HOSTS=\\\"${PVE_HOSTS_DEFAULT}\\\" >> \$C; grep -q \"^PVE_HOSTS=.*${HOST_IP}\" \$C || sed -i \"s/^PVE_HOSTS=\\\"/PVE_HOSTS=\\\"${HOST_IP} /\" \$C; grep ^PVE_HOSTS= \$C'"

if [[ -t 0 ]]; then
  log "Starte Einrichtungs-Assistent (pro Server: Update-Woche / manuell / nie, Benutzer, SSH-Key) ..."
  ssh -t -o StrictHostKeyChecking=accept-new "${VM_USER}@${IP_ONLY}" "sudo setup-servers" \
    || warn "Assistent abgebrochen – später in der VM erneut starten: sudo setup-servers"
else
  warn "Kein Terminal – Assistent übersprungen. In der VM starten: sudo setup-servers"
  "${SSH[@]}" "sudo python3 -I /opt/ansible-patch/scripts/discover-inventory.py --no-push-keys" || true
fi

UI_PW="$("${SSH[@]}" "sudo sed -n 's/^WEB_PASSWORD=//p' /opt/ansible-ui/.env" 2>/dev/null || true)"

cat <<EOF

=====================================================================
 Patch-Management (Web):  http://${IP_ONLY}:8089
     Benutzer: admin   Passwort: ${UI_PW:-siehe /opt/ansible-ui/.env}
     Patch-Plan bearbeiten, Updates starten, Live-Log, Verlauf
 Status-API fürs Dashboard (ohne Login): http://${IP_ONLY}:8088/status.json
 Apprise (Benachrichtigungen):           http://${IP_ONLY}:8000/cfg/patch
     Benutzer: admin   Passwort: APPRISE_PASSWORD in /opt/ansible-ui/.env
=====================================================================
 Ansible-VM ist fertig:  $NAME (VMID $VMID)  IP $IP_ONLY

 Anmelden:   ssh ${VM_USER}@${IP_ONLY}   (Passwort, falls gesetzt)   dann   sudo -i
 Vom Windows-PC (einmalig eigenen Key eintragen, in PowerShell):
   type \$env:USERPROFILE\.ssh\id_ed25519.pub | ssh root@${HOST_IP} "ssh ${VM_USER}@${IP_ONLY} 'cat >> ~/.ssh/authorized_keys'"

 In der VM weiter:
   cd /opt/ansible-patch
   setup-servers           Server einrichten (neue Server)
   setup-servers --all     alle Server neu einstellen
   patchweek --plan        Übersicht: was wird wann aktualisiert
   patchweek --manual web01   manuellen Server jetzt patchen
   ansible all -m ping
   patchweek --week 1 --check
   Zeitpläne: Di 22:00 Patchen, So 03:00 Snapshots aufräumen (systemctl list-timers)

 Auf dem Proxmox-Host ist nichts zurückgeblieben. Die Installations-
 datei kannst du löschen:  rm -f /root/install-ansible-proxmox.sh
=====================================================================
EOF

# Neustart der VM, falls Kernel-/Systemupdates das verlangen (Container starten automatisch wieder)
if "${SSH[@]}" "test -f /var/run/reboot-required" 2>/dev/null; then
  log "System-Updates der VM verlangen einen Neustart – starte die Ansible-VM jetzt neu ..."
  "${SSH[@]}" "sudo systemctl reboot" 2>/dev/null || true
fi
