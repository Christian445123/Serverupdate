#!/usr/bin/env bash
# =====================================================================
#  run-patchweek.sh – ermittelt die aktuelle Update-Woche und startet
#  das passende Playbook. Wird vom systemd-Timer aufgerufen.
#
#  Woche im Monat (nach Kalendertag):
#     Tag  1– 7  -> Woche 1  (Pilot / Test)
#     Tag  8–14  -> Woche 2  (unkritisch)
#     Tag 15–21  -> Woche 3  (kritisch / Produktion)
#     Tag 22–28  -> Woche 4  (Proxmox-Hosts)
#     Tag 29–31  -> kein Patchen (Puffer / Nacharbeiten)
#
#  Nutzung:
#     run-patchweek.sh               # automatische Woche
#     run-patchweek.sh --week 2      # Woche erzwingen
#     run-patchweek.sh --check       # Testlauf (ansible --check)
#     run-patchweek.sh --cleanup     # nur alte Snapshots entfernen
#     run-patchweek.sh --web 2       # nur Webserver-Gruppe, Abschnitt 2
#     run-patchweek.sh --manual web01  # Server aus "nur manuell" patchen
#                                       # (ohne Namen: alle manuellen Server)
#     run-patchweek.sh --plan        # Übersicht: was wird wann aktualisiert
#     run-patchweek.sh --report      # nur anzeigen, welche Updates anstehen
#     run-patchweek.sh --vulns       # ausstehende Updates + CVEs/KEV/Greenbone bewerten (status/vulns.json)
#     run-patchweek.sh --vulns-only web01  # dasselbe nur für einen Server
#     run-patchweek.sh --vulns-reread  # nur Greenbone und CVE-Daten neu auswerten, ohne einen Server anzusprechen
#     run-patchweek.sh --greenbone-push  # Server-Liste als Ziel/Aufgabe in Greenbone anlegen
#     run-patchweek.sh --greenbone-scan  # dasselbe und Greenbone-Scan starten
#     run-patchweek.sh --discover    # Server aus Proxmox neu einlesen
#     run-patchweek.sh --status      # status.json für das Dashboard neu erzeugen
#     run-patchweek.sh --progress    # laufenden Patch mit Fortschritt/Restzeit anzeigen (-f = live)
#     run-patchweek.sh --server web01   # einen Server sofort patchen (egal welche Welle)
#     run-patchweek.sh --reboot web01   # einen Server neu starten
#     run-patchweek.sh --rollback web01 [preupd_…]  # Gast auf Snapshot zurücksetzen
#     run-patchweek.sh --snapshots   # Pre-Update-Snapshots einlesen (status/snapshots.json)
#     run-patchweek.sh --services-check web01  # läuft wieder alles wie vor dem letzten Update?
#     run-patchweek.sh --stop        # laufenden Patch sanft abbrechen (nach dem aktuellen Server)
#     run-patchweek.sh --kill        # laufenden Patch SOFORT abbrechen (auch mitten im Update)
#     run-patchweek.sh --doctor      # Vorab-Prüfung: Dienste, Speicher, Server erreichbar?
#     run-patchweek.sh --fix NAME [--skip IDs] [--scan]   # „Jetzt patchen“: nur die gefundenen Schwachstellen beheben
#     run-patchweek.sh --monthly     # Monatsbericht des Vormonats jetzt senden
#     run-patchweek.sh --backup      # Einstellungen sichern (--backup --list | --restore DATEI)
# =====================================================================
set -euo pipefail

ANSIBLE_DIR="${ANSIBLE_DIR:-/opt/ansible-patch}"
LOG_DIR="/var/log/ansible-patch"
LOCK_FILE="/run/ansible-patch.lock"
PAUSE_FILE="${ANSIBLE_DIR}/PAUSE"   # existiert diese Datei, wird nicht gepatcht (Change-Freeze)

WEEK=""
CHECK=""
CLEANUP_ONLY=0
LIMIT=""
ACTION=patch
FIX=0; FIX_SKIP=""; FIX_SCAN=0; REREAD=0
SNAP=""
HANG_HOSTS=""
STOP_FILE="${ANSIBLE_DIR}/STOP"     # existiert sie, endet der laufende Patch nach dem aktuellen Server
SETTINGS="${ANSIBLE_DIR}/settings.json"
name_ok() { [[ "$1" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "Ungültiger Servername: $1" >&2; exit 2; }; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --week)    WEEK="$2"; shift 2 ;;
    --web)     WEEK="web$2"; shift 2 ;;
    --check)   CHECK="--check --diff"; shift ;;
    --cleanup) CLEANUP_ONLY=1; shift ;;
    --manual)  WEEK=manual; if [[ -n "${2:-}" && "${2:0:1}" != "-" ]]; then LIMIT="$2"; shift; fi; shift ;;
    --plan)    exec python3 -I "${ANSIBLE_DIR}/scripts/setup-servers.py" --show ;;
    --status)  exec python3 -I "${ANSIBLE_DIR}/scripts/status.py" ;;
    --progress) shift; exec python3 -I "${ANSIBLE_DIR}/scripts/progress.py" "$@" ;;
    --report)  ACTION=report; shift ;;
    --vulns)   ACTION=vulns; shift ;;
    --vulns-only) ACTION=vulns; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2 ;;
    --vulns-reread) ACTION=vulns; REREAD=1; shift ;;
    --greenbone-push) ACTION=gbpush; shift ;;
    --greenbone-scan) ACTION=gbscan; shift ;;
    --fix)     WEEK=server; FIX=1; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2 ;;
    --skip)    FIX_SKIP="$2"; [[ "$FIX_SKIP" =~ ^[a-z0-9:,]*$ ]] || { echo "Ungültige Auswahl: $FIX_SKIP" >&2; exit 2; }; shift 2 ;;
    --scan)    FIX_SCAN=1; shift ;;
    --server)  WEEK=server; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2 ;;
    --reboot)  ACTION=reboot; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2 ;;
    --rollback) ACTION=rollback; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2
               if [[ -n "${1:-}" && "${1:0:1}" != "-" ]]; then SNAP="$1"; name_ok "$SNAP"; shift; fi ;;
    --services-check) ACTION=services; LIMIT="${2:?Servername fehlt}"; name_ok "$LIMIT"; shift 2 ;;
    --services-deferred) ACTION=services_deferred; shift ;;
    --snapshots) ACTION=snapshots; shift ;;
    --kill)    exec python3 -I "${ANSIBLE_DIR}/scripts/killrun.py" ;;
    --stop)    if [[ -f "${ANSIBLE_DIR}/status/current.json" ]]; then touch "$STOP_FILE"
                 echo "Abbruch angefordert: der Lauf endet nach dem aktuellen Server."; else echo "Es läuft kein Patch."; fi; exit 0 ;;
    --discover) ACTION=discover; shift ;;
    --doctor)  exec bash "${ANSIBLE_DIR}/scripts/doctor.sh" ;;
    --monthly) exec python3 -I "${ANSIBLE_DIR}/scripts/monthly.py" --send ;;
    --backup)  shift; exec bash "${ANSIBLE_DIR}/scripts/backup.sh" "$@" ;;
    -h|--help) sed -n '2,41p' "$0"; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

# Vergleich nach dem Neustart des Proxmox-Hosts der Ansible-VM: meist ist nichts offen
if [[ $ACTION == services_deferred ]]; then
  LIMIT="$(python3 -I "${ANSIBLE_DIR}/scripts/svccheck.py" deferred)"
  [[ -n "$LIMIT" ]] || exit 0
fi

# Nur eine Instanz gleichzeitig (vor dem Log, damit abgewiesene Starts keine Logdatei anlegen)
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  # Schwachstellen-Prüfung nach Zeitplan: während eines Patch-Laufs einfach auslassen
  [[ $ACTION == vulns ]] && { echo "Es läuft gerade ein Patch-Lauf – Prüfung ausgelassen."; exit 0; }
  [[ $ACTION == services_deferred ]] && { echo "Es läuft gerade ein Patch-Lauf – Vergleich folgt später."; exit 0; }
  echo "Es läuft bereits ein Patch-Lauf."; exit 1
fi
rm -f "$STOP_FILE"   # alte Abbruch-Anforderung verwerfen

mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/patch_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1

# Laufenden Patch für das Web-Panel anzeigen (status/current.json, wird am Ende entfernt)
CURRENT="${ANSIBLE_DIR}/status/current.json"
mkdir -p "${ANSIBLE_DIR}/status"
RUN_START="$(date -Iseconds)"
CUR_TOTAL=0
group_hosts() {  # $1 = Inventar-Gruppe -> Anzahl Hosts (hosts.yml + external.yml)
  python3 -I - "$1" "$ANSIBLE_DIR" <<'PY' 2>/dev/null || echo 0
import sys, yaml, os
grp, base = sys.argv[1], sys.argv[2]
hosts = set()
for f in ("hosts.yml", "external.yml"):
    try:
        d = yaml.safe_load(open(os.path.join(base, "inventory", f))) or {}
    except OSError:
        continue
    g = ((d.get("all") or {}).get("children") or {}).get(grp) or {}
    hosts.update((g.get("hosts") or {}).keys())
print(len(hosts))
PY
}
set_current() {  # $1 = Bezeichnung, $2 = Anzahl Server dieses Schritts
  CUR_TOTAL="${2:-0}"
  printf '{"label":"%s","start":"%s","step_start":"%s","log":"%s","pid":%s,"check":%s,"total":%s}\n' \
    "$1" "$RUN_START" "$(date -Iseconds)" "$LOG_FILE" "$$" "$([[ -n "$CHECK" ]] && echo true || echo false)" "$CUR_TOTAL" \
    > "${CURRENT}.tmp" && mv "${CURRENT}.tmp" "$CURRENT"
}
trap 'rm -f "$CURRENT" "$STOP_FILE"' EXIT
set_current "Vorbereitung"

cd "$ANSIBLE_DIR"
export ANSIBLE_CONFIG="${ANSIBLE_DIR}/ansible.cfg"

# Einstellungen aus dem Panel (Benachrichtigung, Snapshot-Aufbewahrung) an jedes Playbook übergeben
ansible-playbook() {
  if [[ -s "$SETTINGS" ]]; then command ansible-playbook -e "@${SETTINGS}" "$@"; else command ansible-playbook "$@"; fi
}
stopped() { [[ -f "$STOP_FILE" ]]; }
notify_run() {  # $1 = Bezeichnung, $2 = Exit-Code, $3 = Startzeit
  python3 -I "${ANSIBLE_DIR}/scripts/notify.py" --run "$1" --rc "$2" --start "$3" --log "$LOG_FILE" \
    ${HANG_HOSTS:+--hang "$HANG_HOSTS"} $([[ -n "$CHECK" ]] && echo --check) >/dev/null 2>&1 || true
  HANG_HOSTS=""
}
# Patch-Playbook mit Hänger-Behandlung: hängende Server werden übersprungen (status/retry-hosts.txt)
# und danach in einem zweiten Durchgang mit max. RETRY_TIMEOUT Sekunden je Schritt erneut versucht.
RETRY_FILE="${ANSIBLE_DIR}/status/retry-hosts.txt"
RETRY_TIMEOUT="${RETRY_TIMEOUT:-600}"
patch_play() {  # $@ = zusätzliche Parameter für patch-week.yml
  local rc=0 hosts
  rm -f "$RETRY_FILE"
  ansible-playbook playbooks/patch-week.yml "$@" $CHECK || rc=$?
  if [[ -s "$RETRY_FILE" ]] && ! stopped; then
    hosts="$(sort -u "$RETRY_FILE" | grep -E '^[A-Za-z0-9_.-]+$' | paste -sd, -)"
    echo ""
    echo "=== $(date '+%F %T') – Zweiter Versuch für hängende Server: ${hosts} (max. $((RETRY_TIMEOUT / 60)) Min. je Schritt) ==="
    HANG_HOSTS="${HANG_HOSTS:+$HANG_HOSTS,}${hosts}"
    local rrc=0
    ansible-playbook playbooks/patch-week.yml "$@" -e patch_retry=true -e "patch_retry_timeout=${RETRY_TIMEOUT}" \
      -e "patch_only=${hosts}" $CHECK || rrc=$?
    [[ $rrc -ne 0 ]] && echo ">>> Zweiter Versuch fehlgeschlagen für: ${hosts}" && rc=$rrc
  fi
  rm -f "$RETRY_FILE"
  return $rc
}
snap_refresh() { ansible-playbook playbooks/snapshot-list.yml >/dev/null 2>&1 || echo "Hinweis: Snapshot-Liste konnte nicht aktualisiert werden."; }

# Lauf protokollieren (für status.json / Dashboard)
mkdir -p "${ANSIBLE_DIR}/status"
START="$(date -Iseconds)"
record_run() {  # $1 = Lauf-Bezeichnung, $2 = Exit-Code (130 = abgebrochen)
  local res=error; [[ $2 -eq 0 ]] && res=ok; [[ $2 -eq 130 ]] && res=stopped
  printf '{"run":"%s","start":"%s","end":"%s","rc":%s,"result":"%s","check":%s,"log":"%s","hosts":%s}\n' \
    "$1" "$START" "$(date -Iseconds)" "$2" "$res" \
    "$([[ -n "$CHECK" ]] && echo true || echo false)" "$LOG_FILE" "${CUR_TOTAL:-0}" >> "${ANSIBLE_DIR}/status/runs.jsonl"
  tail -n 200 "${ANSIBLE_DIR}/status/runs.jsonl" > "${ANSIBLE_DIR}/status/.runs.tmp" \
    && mv "${ANSIBLE_DIR}/status/.runs.tmp" "${ANSIBLE_DIR}/status/runs.jsonl"
  python3 -I "${ANSIBLE_DIR}/scripts/status.py" || true
  notify_run "$1" "$2" "$START"
}

vuln_followup() {  # [$1 = nur dieser Server] Zertifikate prüfen, dann neue kritische Lücken/Warnungen melden (Fehler brechen nichts ab)
  python3 -I "${ANSIBLE_DIR}/scripts/certs.py" ${1:+--only "$1"} || echo "WARNUNG: Zertifikats-Prüfung fehlgeschlagen."
  python3 -I "${ANSIBLE_DIR}/scripts/alerts.py" || echo "WARNUNG: Sofort-Meldung konnte nicht gesendet werden – nächster Versuch bei der nächsten Prüfung."
}

if [[ $CLEANUP_ONLY -eq 1 ]]; then
  set_current "Snapshots aufräumen"
  RC=0; ansible-playbook playbooks/snapshot-cleanup.yml $CHECK || RC=$?
  snap_refresh
  record_run "Snapshots aufräumen" $RC; exit $RC
fi
if [[ $ACTION == snapshots ]]; then
  set_current "Snapshots einlesen"
  RC=0; ansible-playbook playbooks/snapshot-list.yml || RC=$?
  exit $RC
fi
if [[ $ACTION == reboot ]]; then
  set_current "Neustart ${LIMIT}" 1
  RC=0; ansible-playbook playbooks/reboot.yml -e "target=${LIMIT}" $CHECK || RC=$?
  record_run "Neustart (${LIMIT})" $RC; exit $RC
fi
if [[ $ACTION == services ]]; then
  set_current "Dienste vergleichen ${LIMIT}" 1
  RC=0; ansible-playbook playbooks/services-check.yml -e "target=${LIMIT}" || RC=$?
  python3 -I "${ANSIBLE_DIR}/scripts/status.py" || true
  exit $RC
fi
if [[ $ACTION == services_deferred ]]; then
  set_current "Dienste vergleichen nach Neustart ${LIMIT}" 1
  RC=0; ansible-playbook playbooks/services-check.yml -e "target=${LIMIT}" -e services_check_deferred=true || RC=$?
  OPEN="$(python3 -I "${ANSIBLE_DIR}/scripts/svccheck.py" deferred)"
  if [[ $RC -eq 0 && "$OPEN" == "$LIMIT" ]]; then exit 0; fi      # Neustart steht noch aus
  [[ $RC -ne 0 ]] && python3 -I "${ANSIBLE_DIR}/scripts/svccheck.py" undefer "$LIMIT"   # nicht alle 15 Min. neu melden
  record_run "Dienste-Vergleich nach Neustart (${LIMIT})" $RC; exit $RC
fi
if [[ $ACTION == rollback ]]; then
  set_current "Rollback ${LIMIT}" 1
  RC=0; ansible-playbook playbooks/rollback.yml -e "target=${LIMIT}" -e confirm=JA ${SNAP:+-e "snapshot=$SNAP"} || RC=$?
  snap_refresh
  record_run "Rollback (${LIMIT}${SNAP:+ → $SNAP})" $RC; exit $RC
fi
if [[ $ACTION == report ]]; then
  set_current "Report"
  RC=0; ansible-playbook playbooks/report.yml || RC=$?
  exit $RC
fi
if [[ $ACTION == vulns ]]; then
  set_current "Updates & Schwachstellen prüfen${LIMIT:+ ($LIMIT)}"
  mkdir -p "${ANSIBLE_DIR}/status/pending"
  RC=0; [[ $REREAD -eq 1 ]] || ansible-playbook playbooks/pending.yml ${LIMIT:+--limit "$LIMIT"} || RC=$?
  python3 -I "${ANSIBLE_DIR}/scripts/vulns.py" ${LIMIT:+--only "$LIMIT"} || RC=$?
  if [[ $REREAD -eq 1 ]]; then python3 -I "${ANSIBLE_DIR}/scripts/alerts.py" || true; else vuln_followup ${LIMIT:+"$LIMIT"}; fi
  exit $RC
fi
if [[ $ACTION == gbpush || $ACTION == gbscan ]]; then
  set_current "Greenbone abgleichen"
  RC=0; python3 -I "${ANSIBLE_DIR}/scripts/vulns.py" "--greenbone-$([[ $ACTION == gbscan ]] && echo scan || echo push)" || RC=$?
  exit $RC
fi
if [[ $ACTION == discover ]]; then
  set_current "Server-Erkennung"
  RC=0; python3 -I "${ANSIBLE_DIR}/scripts/discover-inventory.py" || RC=$?
  python3 -I "${ANSIBLE_DIR}/scripts/status.py" || true
  exit $RC
fi

if [[ -f "$PAUSE_FILE" && "$WEEK" != manual ]]; then
  echo "Change-Freeze aktiv ($PAUSE_FILE vorhanden) – kein Patch-Lauf."
  record_run "Pausiert (Change-Freeze)" 0
  exit 0
fi

# Inventar automatisch aus Proxmox aktualisieren (neue Server kommen von selbst dazu)
# (nicht bei reinen Webserver-Läufen: externe Server brauchen keine Verbindung zu Proxmox)
# (nicht bei einem einzelnen Server: dafür reicht das vorhandene Inventar, andere Server werden nicht angefasst)
if [[ "$WEEK" != web* ]] && [[ -z "$LIMIT" || ! -f "${ANSIBLE_DIR}/inventory/hosts.yml" ]] && [[ -f "${ANSIBLE_DIR}/discover.conf" ]] && grep -q '^AUTO_DISCOVER=1' "${ANSIBLE_DIR}/discover.conf"; then
  python3 -I "${ANSIBLE_DIR}/scripts/discover-inventory.py" \
    || echo "WARNUNG: Auto-Discovery fehlgeschlagen – nutze vorhandenes Inventar."
fi

if [[ -z "$WEEK" ]]; then
  DAY=$((10#$(date +%d)))
  WEEK=$(( (DAY - 1) / 7 + 1 ))
fi

WEB_SCHEDULE=own; WEB_WEEK=2   # own = Webserver-Abschnitte haben eigene Termine im Zeitplan
[[ -f "${ANSIBLE_DIR}/discover.conf" ]] && eval "$(grep -E '^WEB_(SCHEDULE|WEEK)=[A-Za-z0-9]*$' "${ANSIBLE_DIR}/discover.conf")"
WEB_PARTS=()   # Webserver-Abschnitte, die zu diesem Lauf gehören
case "$WEEK" in
  1|2|3) if [[ $WEB_SCHEDULE == night ]]; then [[ $WEEK == "$WEB_WEEK" ]] && WEB_PARTS=(1 2 3)
         elif [[ $WEB_SCHEDULE == weekly ]]; then WEB_PARTS=("$WEEK"); fi ;;
  web[123]) WEB_PARTS=("${WEEK:3}") ;;
esac

echo "=== $(date '+%F %T') – $([[ -n "$LIMIT" ]] && echo "Nur Server ${LIMIT}" || echo "Patch-Woche ${WEEK}") ${CHECK:+(TESTLAUF)} ==="
case "$WEEK" in
  1|2|3) set_current "Welle ${WEEK}" "$(group_hosts "patch_week_${WEEK}")" ;;
  4)     set_current "Welle 4 (Proxmox-Hosts)" "$(group_hosts pve_nodes)" ;;
  manual) set_current "Manuell${LIMIT:+ ($LIMIT)}" "$([[ -n "$LIMIT" ]] && echo 1 || group_hosts patch_manual)" ;;
  server) set_current "$([[ $FIX -eq 1 ]] && echo "Schwachstellen beheben" || echo Server) ${LIMIT}" 1 ;;
  5)     set_current "Snapshots aufräumen" ;;
esac

RC=0
case "$WEEK" in
  1|2|3) patch_play -e "patch_week=${WEEK}" || RC=$? ;;
  web[123]) : ;;   # nur Webserver, siehe unten
  manual) patch_play -e "patch_week=manual" ${LIMIT:+-e "patch_limit=$LIMIT"} || RC=$? ;;
  server) if [[ $FIX -eq 1 ]]; then
            python3 -I "${ANSIBLE_DIR}/scripts/vulnfix.py" plan "$LIMIT" --skip "$FIX_SKIP" || exit 1
            patch_play -e "patch_week=server" -e "patch_limit=$LIMIT" -e patch_fix=true || RC=$?
          else patch_play -e "patch_week=server" -e "patch_limit=$LIMIT" || RC=$?; fi ;;
  4)     ansible-playbook playbooks/pve-hosts.yml $CHECK || RC=$? ;;
  5)     echo "Tag 29–31: Pufferwoche, nur Snapshot-Aufräumen."
         ansible-playbook playbooks/snapshot-cleanup.yml $CHECK || RC=$? ;;
  *)     echo "Ungültige Woche: $WEEK" >&2; exit 2 ;;
esac

# Abbruch angefordert? -> als "abgebrochen" protokollieren
if stopped && [[ "$WEEK" != web* ]]; then echo ">>> Lauf wurde im Panel/Konsole abgebrochen."; RC=130; fi
[[ "$WEEK" =~ ^[123]$ && -z "$CHECK" ]] && snap_refresh

# Webserver-Gruppe (je Abschnitt ein Server nach dem anderen; Fehler stoppt weitere Abschnitte)
WEEK_RC=$RC
case "$WEEK" in
  web*)   : ;;   # wird je Abschnitt protokolliert
  manual) record_run "Manuell${LIMIT:+ ($LIMIT)}" $WEEK_RC ;;
  server) record_run "$([[ $FIX -eq 1 ]] && echo "Schwachstellen beheben:" || echo Server) ${LIMIT}" $WEEK_RC ;;
  5)      record_run "Puffer / Snapshots aufräumen" $WEEK_RC ;;
  *)      record_run "Woche ${WEEK}" $WEEK_RC ;;
esac
# Einzelner Server gepatcht -> seine Schwachstellen neu bewerten, damit die Liste im Panel stimmt
if [[ "$WEEK" == server && -z "$CHECK" && ( $RC -eq 0 || $FIX -eq 1 ) ]]; then
  set_current "Updates & Schwachstellen prüfen (${LIMIT})"
  mkdir -p "${ANSIBLE_DIR}/status/pending"
  { ansible-playbook playbooks/pending.yml --limit "$LIMIT" && python3 -I "${ANSIBLE_DIR}/scripts/vulns.py" --only "$LIMIT" && vuln_followup "$LIMIT"; } \
    || echo "WARNUNG: Schwachstellen konnten nicht neu bewertet werden."
  if [[ $FIX -eq 1 ]]; then
    python3 -I "${ANSIBLE_DIR}/scripts/vulnfix.py" result "$LIMIT" --rc $RC || true
    if [[ $FIX_SCAN -eq 1 && $RC -eq 0 ]]; then
      echo "Greenbone soll ${LIMIT} jetzt neu scannen, das Panel liest das Ergebnis danach selbst ein."
      python3 -I "${ANSIBLE_DIR}/scripts/vulns.py" --greenbone-recheck "$LIMIT" || echo "Hinweis: Nachprüfung in Greenbone konnte nicht gestartet werden."
    fi
  fi
fi
WEB_RC=0
for P in ${WEB_PARTS[@]+"${WEB_PARTS[@]}"}; do
  if stopped || [[ $RC -eq 130 ]]; then echo "Abgebrochen – Webserver Abschnitt ${P} wird nicht gestartet."; WEB_RC=130; break; fi
  if [[ $(group_hosts "patch_web_${P}") -eq 0 ]]; then
    echo "Webserver Abschnitt ${P}: keine Server zugeordnet – übersprungen."; continue
  fi
  echo "=== $(date '+%F %T') – Webserver Abschnitt ${P} ${CHECK:+(TESTLAUF)} ==="
  START="$(date -Iseconds)"; PRC=0; set_current "Webserver Abschnitt ${P}" "$(group_hosts "patch_web_${P}")"
  patch_play -e "patch_week=web${P}" || PRC=$?
  if stopped; then echo ">>> Lauf wurde im Panel/Konsole abgebrochen."; PRC=130; fi
  record_run "Webserver Abschnitt ${P}" $PRC
  if [[ $PRC -ne 0 ]]; then
    WEB_RC=$PRC; echo "Webserver Abschnitt ${P} fehlgeschlagen – weitere Abschnitte werden NICHT gestartet."; break
  fi
done
[[ $WEB_RC -ne 0 && $RC -eq 0 ]] && RC=$WEB_RC

# (Benachrichtigung je Lauf: notify_run in record_run, Einstellungen im Panel)

# Alte Logs (> 180 Tage) entfernen
find "$LOG_DIR" -name 'patch_*.log' -mtime +180 -delete
exit $RC
