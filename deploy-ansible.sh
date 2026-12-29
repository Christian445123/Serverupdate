#!/usr/bin/env bash
# =====================================================================
#  deploy-ansible.sh
#  Installiert Docker + Ansible-Container + Patch-Management in der
#  Ansible-VM (Debian)
#  und richtet es ein (Pakete, Verzeichnisse, SSH-Key, systemd-Timer).
#  Wird normalerweise automatisch von create-ansible-vm.sh aufgerufen.
#
#  Direkt in der Ansible-VM (als root, Ordner liegt dort):
#     ./deploy-ansible.sh --local [--enable-timer]
#
#  Oder von einem Linux/WSL-Rechner auf die VM übertragen:
#     ./deploy-ansible.sh --host <IP-der-Ansible-VM> [--dry-run]
#
#  NICHT auf dem Proxmox-Host selbst ausführen.
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/ansible"
TARGET_DIR="/opt/ansible-patch"
PVE_HOST=""
PVE_USER="root"
SSH_PORT="22"
ENABLE_TIMER=0
LOCAL=0
DRY_RUN=0

usage() { sed -n '2,15p' "$0"; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)         PVE_HOST="$2"; shift 2 ;;
    --user)         PVE_USER="$2"; shift 2 ;;
    --port)         SSH_PORT="$2"; shift 2 ;;
    --target-dir)   TARGET_DIR="$2"; shift 2 ;;
    --enable-timer) ENABLE_TIMER=1; shift ;;
    --local)        LOCAL=1; shift ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage 0 ;;
    *) echo "Unbekannte Option: $1" >&2; usage 2 ;;
  esac
done

log()  { printf '\e[1;34m[deploy]\e[0m %s\n' "$*"; }
warn() { printf '\e[1;33m[warn]\e[0m %s\n' "$*"; }
die()  { printf '\e[1;31m[fehler]\e[0m %s\n' "$*" >&2; exit 1; }

[[ -d "$SRC_DIR" ]] || die "Ordner $SRC_DIR nicht gefunden."
[[ $LOCAL -eq 1 || -n "$PVE_HOST" ]] || die "Bitte --host <pve-host> oder --local angeben."

# ---------------------------------------------------------------------
# Remote-Befehl ausführen (oder lokal / nur anzeigen)
# ---------------------------------------------------------------------
SSH_OPTS=(-p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=10)
run_remote() {
  if [[ $DRY_RUN -eq 1 ]]; then
    printf '  [dry-run] %s\n' "$1"; return 0
  fi
  if [[ $LOCAL -eq 1 ]]; then
    bash -c "$1"
  else
    ssh "${SSH_OPTS[@]}" "${PVE_USER}@${PVE_HOST}" "$1"
  fi
}

# ---------------------------------------------------------------------
# 1) Verbindung + Proxmox prüfen
# ---------------------------------------------------------------------
log "Prüfe Ziel ..."
if [[ $DRY_RUN -eq 0 ]]; then
  run_remote 'test -f /etc/debian_version' \
    || die "Ziel ist kein Debian-System oder SSH schlägt fehl."
  if run_remote 'command -v pveversion >/dev/null'; then
    die "Ziel ist ein Proxmox-Host. Ansible gehört in die eigene VM – bitte create-ansible-vm.sh nutzen."
  fi
  run_remote '. /etc/os-release; echo "System: $PRETTY_NAME"'
fi

# ---------------------------------------------------------------------
# 2) Dateien übertragen
# ---------------------------------------------------------------------
# Ansible-Image bauen; $1 = Ordner mit Dockerfile. Bei einem Fehler steht die Ursache im Protokoll.
# --network host: gleiche Netzwerk-/DNS-Einstellungen wie die VM selbst.
BUILD_IMAGE='build_image() {
  L="$(mktemp)"
  if BUILDKIT_PROGRESS=plain docker build --network host --pull -t ansible-patch:latest "$1" >"$L" 2>&1 \
     || { echo "  Erster Versuch fehlgeschlagen, neuer Versuch in 10 s ..."; sleep 10
          BUILDKIT_PROGRESS=plain docker build --network host -t ansible-patch:latest "$1" >"$L" 2>&1; }; then
    rm -f "$L"; return 0
  fi
  echo "  FEHLER beim Bauen des Ansible-Images. Letzte Zeilen:"; tail -n 40 "$L" | sed "s/^/    /"; rm -f "$L"; return 1
}'
# Bestehende VM: erst das neue Image bauen, dann Dateien ersetzen. Schlägt der Bau fehl,
# bleibt die VM komplett auf dem alten Stand.
PREBUILT=0
if [[ $LOCAL -eq 1 && $DRY_RUN -eq 0 && -f "$TARGET_DIR/VERSION" ]] && docker info >/dev/null 2>&1; then
  log "Baue zuerst das neue Ansible-Image ..."
  bash -c "$BUILD_IMAGE"$'\n''build_image "$1"' _ "$SRC_DIR/docker" \
    || die "Ansible-Image konnte nicht gebaut werden – es wurde nichts geändert."
  PREBUILT=1
fi

log "Übertrage Ansible-Dateien nach ${TARGET_DIR} ..."
run_remote "mkdir -p '${TARGET_DIR}' /var/log/ansible-patch"

# Vorhandenes Inventar auf dem Host NICHT überschreiben (dort gepflegt)
INV_EXCLUDE=()
if [[ $DRY_RUN -eq 0 ]] && run_remote "test -f '${TARGET_DIR}/inventory/hosts.yml'" 2>/dev/null; then
  warn "Inventar existiert bereits auf dem Ziel – wird nicht überschrieben."
  INV_EXCLUDE=(--exclude 'inventory/hosts.yml' --exclude 'inventory/group_vars/all.yml')
  run_remote "test -f '${TARGET_DIR}/inventory/group_vars/windows.yml'" 2>/dev/null && INV_EXCLUDE+=(--exclude 'inventory/group_vars/windows.yml')
fi

if [[ $DRY_RUN -eq 1 ]]; then
  printf '  [dry-run] rsync -a %s/ -> %s:%s/\n' "$SRC_DIR" "${PVE_HOST:-localhost}" "$TARGET_DIR"
elif [[ $LOCAL -eq 1 ]]; then
  if [[ "$(realpath "$SRC_DIR")" != "$(realpath -m "$TARGET_DIR")" ]]; then
    # Vorhandenes Inventar/Einstellungen sichern, alles andere aktualisieren
    KEEP="$(mktemp -d)"
    for f in inventory/hosts.yml inventory/group_vars/all.yml inventory/group_vars/windows.yml; do
      [[ -f "$TARGET_DIR/$f" ]] && { mkdir -p "$KEEP/$(dirname "$f")"; cp -p "$TARGET_DIR/$f" "$KEEP/$f"; }
    done
    # --remove-destination: neue Datei statt Überschreiben – das gerade laufende alte
    # selfupdate.sh liest sonst mitten im Lauf aus der neuen Datei weiter
    cp -r --remove-destination "$SRC_DIR"/. "$TARGET_DIR"/
    cp -rp "$KEEP"/. "$TARGET_DIR"/ 2>/dev/null || true
    rm -rf "$KEEP"
  fi
  # für Panel -> System aktualisieren / Sicherung wiederherstellen
  install -m 755 "$SCRIPT_DIR/deploy-ansible.sh" "$TARGET_DIR/deploy-ansible.sh" 2>/dev/null || true
elif command -v rsync >/dev/null && run_remote 'command -v rsync >/dev/null'; then
  rsync -a ${INV_EXCLUDE[@]+"${INV_EXCLUDE[@]}"} -e "ssh ${SSH_OPTS[*]}" \
    "$SRC_DIR"/ "${PVE_USER}@${PVE_HOST}:${TARGET_DIR}/"
else
  warn "rsync nicht verfügbar – nutze tar über ssh."
  tar -C "$SRC_DIR" ${INV_EXCLUDE[@]+"${INV_EXCLUDE[@]}"} -czf - . \
    | ssh "${SSH_OPTS[@]}" "${PVE_USER}@${PVE_HOST}" "tar -C '${TARGET_DIR}' -xzf -"
fi

# ---------------------------------------------------------------------
# 3) Pakete installieren + einrichten
# ---------------------------------------------------------------------
log "Richte Docker, Ansible-Container und Dienste ein ..."
run_remote "$(cat <<EOF
set -e
# Nie während eines laufenden Patch-Laufs aktualisieren (Docker-Neustart würde ihn abbrechen)
if [ -z "${SELFUPDATE_HOLDS_LOCK:-}" ] && [ -e /run/ansible-patch.lock ] && command -v flock >/dev/null && ! flock -n /run/ansible-patch.lock true; then
  echo ""
  echo "  ABBRUCH: In der Ansible-VM läuft gerade ein Patch-Lauf."
  echo "  Bitte warten, bis er fertig ist (Web-Panel -> Updates starten), dann erneut ausführen."
  exit 3
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
echo "  System-Updates der VM einspielen ..."
apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade >/dev/null
apt-get install -y -qq docker.io docker-compose sshpass python3 python3-yaml curl openssl >/dev/null 2>&1 \
  || apt-get install -y -qq docker.io sshpass python3 python3-yaml curl openssl >/dev/null
# Compose-Plugin (docker compose); Debian liefert es als docker-compose (v2) bzw. docker-compose-plugin
docker compose version >/dev/null 2>&1 || apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 || true

# live-restore: laufende Container überleben ein Docker-Update (wichtig,
# weil sich die VM in Woche 1 selbst patcht)
mkdir -p /etc/docker
if [ ! -f /etc/docker/daemon.json ]; then
  echo '{ "live-restore": true }' > /etc/docker/daemon.json
  systemctl enable --now docker >/dev/null
  systemctl restart docker
else
  systemctl enable --now docker >/dev/null
fi

chmod 755 '${TARGET_DIR}'   # Semaphore-Container (uid 1001) muss lesen können
mkdir -p '${TARGET_DIR}'/status/hosts && chmod 755 '${TARGET_DIR}'/status
chmod +x '${TARGET_DIR}'/scripts/*.sh '${TARGET_DIR}'/docker/*.sh

${BUILD_IMAGE}
[ '${PREBUILT}' = 1 ] || build_image '${TARGET_DIR}'/docker
for c in ansible ansible-playbook ansible-inventory ansible-galaxy; do
  ln -sf '${TARGET_DIR}'/docker/ansible-docker.sh /usr/local/bin/\$c
done
ansible --version | head -n1

# SSH-Key für Ansible (Zugriff auf VMs/LXCs/weitere Knoten)
if [ ! -f /root/.ssh/id_ed25519 ]; then
  ssh-keygen -t ed25519 -N '' -C 'ansible-patch@'\$(hostname) -f /root/.ssh/id_ed25519 -q
  echo 'Neuer SSH-Key erstellt.'
fi
# Die VM patcht sich selbst per SSH (der Container ist nicht die VM)
grep -qF "\$(cat /root/.ssh/id_ed25519.pub)" /root/.ssh/authorized_keys 2>/dev/null \
  || cat /root/.ssh/id_ed25519.pub >> /root/.ssh/authorized_keys
ssh-keyscan -H 127.0.0.1 >> /root/.ssh/known_hosts 2>/dev/null

# Zeitplan der Update-Wellen anlegen (übernimmt Wochentag/Uhrzeit des alten Timers)
[ -f '${TARGET_DIR}'/schedule.json ] || ANSIBLE_DIR='${TARGET_DIR}' python3 -I -c "import importlib.util as u; s=u.spec_from_file_location('p','${TARGET_DIR}/scripts/patchplan.py'); m=u.module_from_spec(s); s.loader.exec_module(m); m.save(m.load())"
# systemd-Units
install -m 644 '${TARGET_DIR}'/systemd/ansible-patch*.service /etc/systemd/system/
install -m 644 '${TARGET_DIR}'/systemd/ansible-patch*.timer   /etc/systemd/system/
sed -i "s|/opt/ansible-patch|${TARGET_DIR}|g" /etc/systemd/system/ansible-patch*.service
systemctl daemon-reload
systemctl enable --now ansible-patch-status.timer ansible-patch-vulns.timer ansible-patch-monthly.timer >/dev/null 2>&1 || true
systemctl enable ansible-patch-web.service >/dev/null 2>&1 && systemctl restart ansible-patch-web.service || true

# ---- Web-Passwort + Status-API für Dashboards ----
mkdir -p /opt/ansible-ui
if [ ! -f /opt/ansible-ui/.env ]; then
  umask 077
  echo "WEB_PASSWORD=\$(openssl rand -base64 18 | tr -d '/+=')" > /opt/ansible-ui/.env
  umask 022
fi
# frühere Semaphore-Variable übernehmen (gleiches Passwort bleibt gültig)
sed -i 's/^SEMAPHORE_ADMIN_PASSWORD=/WEB_PASSWORD=/; /^SEMAPHORE_ACCESS_KEY_ENCRYPTION=/d; /^TZ=/d' /opt/ansible-ui/.env
grep -q '^APPRISE_PASSWORD=' /opt/ansible-ui/.env \
  || echo "APPRISE_PASSWORD=\$(openssl rand -base64 18 | tr -d '/+=')" >> /opt/ansible-ui/.env
chmod 600 /opt/ansible-ui/.env
APPRISE_PW="\$(grep '^APPRISE_PASSWORD=' /opt/ansible-ui/.env | cut -d= -f2-)"
mkdir -p /opt/ansible-ui/apprise/config /opt/ansible-ui/apprise/attach
chown -R 1000:1000 /opt/ansible-ui/apprise
# Apprise-Login für Patch-Meldungen eintragen; ohne eigenes Ziel wird Apprise der Standard
SETTINGS_FILE='${TARGET_DIR}'/settings.json APPRISE_PW="\$APPRISE_PW" python3 -I - <<'PY'
import json, os
p = os.environ["SETTINGS_FILE"]
try:
    s = json.load(open(p))
except (OSError, ValueError):
    s = {}
s["apprise_password"] = os.environ["APPRISE_PW"]
if not s.get("notify_webhook_url"):
    s.update(notify_format="apprise", notify_webhook_url="http://127.0.0.1:8000/notify/patch")
    s.setdefault("notify_on", "error")
fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(s, f, indent=2)
os.replace(p + ".tmp", p)
PY
# Semaphore entfernen (falls von einer früheren Version installiert)
if docker inspect semaphore >/dev/null 2>&1; then
  docker rm -f semaphore >/dev/null 2>&1 || true
  docker image rm semaphoreui/semaphore:latest >/dev/null 2>&1 || true
  rm -rf /opt/ansible-ui/data /opt/ansible-ui/config /opt/ansible-ui/api-token
  echo '  Semaphore entfernt.'
fi
cd '${TARGET_DIR}'/docker
docker compose -p ansible-ui --env-file /opt/ansible-ui/.env pull -q
docker compose -p ansible-ui --env-file /opt/ansible-ui/.env up -d --remove-orphans

# ---- fail2ban: SSH + Panel-Login, Meldung über Apprise ----
apt-get install -y -qq fail2ban python3-systemd nftables >/dev/null
install -m 644 '${TARGET_DIR}'/fail2ban/jail.d/ansible-vm.local /etc/fail2ban/jail.d/
install -m 644 '${TARGET_DIR}'/fail2ban/filter.d/ansible-patch-web.conf /etc/fail2ban/filter.d/
install -m 600 '${TARGET_DIR}'/fail2ban/action.d/apprise-api.conf /etc/fail2ban/action.d/
sed -i "s|^apprise_pw  = .*|apprise_pw  = \$APPRISE_PW|" /etc/fail2ban/action.d/apprise-api.conf
if fail2ban-client -t >/dev/null 2>&1; then
  systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban
  sleep 2; echo "  fail2ban aktiv: \$(fail2ban-client status 2>/dev/null | grep 'Jail list' | cut -d: -f2)"
else
  echo "  WARNUNG: fail2ban-Konfiguration fehlerhaft:"; fail2ban-client -t 2>&1 | tail -5
fi
# Zeitpläne: Dienstag 22:00 Patchen, Sonntag 03:00 Snapshots aufräumen
systemctl enable --now ansible-patch.timer ansible-patch-cleanup.timer ansible-patch-backup.timer ansible-patch-services.timer >/dev/null 2>&1 || true
python3 -I '${TARGET_DIR}'/scripts/status.py || true
cd '${TARGET_DIR}'

# Kurzbefehle
chmod +x '${TARGET_DIR}'/scripts/*.py
ln -sf '${TARGET_DIR}'/scripts/run-patchweek.sh /usr/local/sbin/patchweek
printf '#!/bin/sh\nexec python3 -I %s/scripts/setup-servers.py "\$@"\n' '${TARGET_DIR}' > /usr/local/sbin/setup-servers
chmod +x /usr/local/sbin/setup-servers
# Anmeldemeldung: läuft gerade ein Patch? (Fortschritt + Restzeit)
cat > /etc/profile.d/zz-patch-status.sh <<'PROF'
[ -r /opt/ansible-patch/status/current.json ] && command -v python3 >/dev/null && \
  python3 -I /opt/ansible-patch/scripts/progress.py --short 2>/dev/null | sed 's/^/>>> /' && \
  [ -f /opt/ansible-patch/status/current.json ] && echo ">>> Live: sudo patchweek --progress -f"
true
PROF
chmod 644 /etc/profile.d/zz-patch-status.sh
[ -f '${TARGET_DIR}'/discover.conf ] || cp '${TARGET_DIR}'/discover.conf.example '${TARGET_DIR}'/discover.conf
sed -i 's/^WEB_SCHEDULE=weekly$/WEB_SCHEDULE=own/' '${TARGET_DIR}'/discover.conf
grep -q '^WEB_SCHEDULE=' '${TARGET_DIR}'/discover.conf || printf '\n# Webserver-Gruppe: own = eigene Termine im Zeitplan (weekly/night siehe discover.conf.example)\nWEB_SCHEDULE=own\nWEB_WEEK=2\n' >> '${TARGET_DIR}'/discover.conf
ANSIBLE_DIR='${TARGET_DIR}' python3 -I '${TARGET_DIR}'/scripts/migrate-webgroup.py || true
python3 -I '${TARGET_DIR}'/scripts/status.py || true

# Syntax-Prüfung
cd '${TARGET_DIR}'
for pb in playbooks/*.yml; do
  ANSIBLE_CONFIG='${TARGET_DIR}'/ansible.cfg ansible-playbook --syntax-check "\$pb" -e patch_week=1 -e target=localhost >/dev/null \
    && echo "  Syntax OK: \$pb" || echo "  Syntax FEHLER: \$pb"
done
ANSIBLE_CONFIG='${TARGET_DIR}'/ansible.cfg ansible-inventory --graph
EOF
)"

run_remote "systemctl list-timers 'ansible-patch*' --no-pager" || true

# ---------------------------------------------------------------------
# 4) Nächste Schritte
# ---------------------------------------------------------------------
cat <<EOF

=====================================================================
 Fertig. Nächste Schritte in der Ansible-VM:

 1. Inventar pflegen:     nano ${TARGET_DIR}/inventory/hosts.yml
 2. Einstellungen:        nano ${TARGET_DIR}/inventory/group_vars/all.yml
 3. SSH-Key verteilen:    ssh-copy-id -i /root/.ssh/id_ed25519.pub root@<gast-ip>
                          (LXC ohne SSH: pct exec <vmid> -- apt install openssh-server)
 4. Verbindung testen:    cd ${TARGET_DIR} && ansible all -m ping
 5. Report:               ansible-playbook playbooks/report.yml
 6. Testlauf Woche 1:     patchweek --week 1 --check
 7. Zeitpläne:           aktiv (Di 22:00 Patchen, So 03:00 Snapshots aufräumen)
 8. Weboberfläche:        http://<IP-der-VM>:8089  (admin / WEB_PASSWORD aus /opt/ansible-ui/.env)
 Change-Freeze:           touch ${TARGET_DIR}/PAUSE   (entfernen mit rm)
=====================================================================
EOF
