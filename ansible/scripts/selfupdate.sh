#!/usr/bin/env bash
# =====================================================================
#  selfupdate.sh – Patch-Management in der Ansible-VM aktualisieren
#  (wird vom Panel unter Einstellungen -> System aktualisieren gestartet)
#
#    selfupdate.sh --github OWNER/REPO [--ref latest|main|v1.2.0]
#    selfupdate.sh --github OWNER/REPO --allow-downgrade   # auch eine ältere Version zulassen
#    selfupdate.sh --file /pfad/install-ansible-proxmox.sh | repo.tar.gz | repo.zip
#    selfupdate.sh --restore /var/backups/ansible-patch/code-JJJJMMTT-HHMMSS.tgz
#
#  Ablauf: herunterladen/entpacken -> prüfen -> aktuellen Code sichern ->
#  deploy-ansible.sh --local (System-Updates der VM, Container, Dienste).
#  Server-Einstellungen, Zeitplan, Inventar und Verlauf bleiben erhalten.
#  Läuft nie während eines Patch-Laufs.
#  Optional: GitHub-Token für private Repos in settings.json -> update_token
# =====================================================================
set -euo pipefail

BASE="${ANSIBLE_DIR:-/opt/ansible-patch}"
BACKUPS=/var/backups/ansible-patch
STATE="$BASE/status/selfupdate.json"
MODE="" REPO="" REF="latest" FILE="" DOWNGRADE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --github)  MODE=github; REPO="$2"; shift 2 ;;
    --ref)     REF="$2"; shift 2 ;;
    --file)    MODE=file; FILE="$2"; shift 2 ;;
    --allow-downgrade) DOWNGRADE=1; shift ;;
    --restore) MODE=restore; FILE="$2"; shift 2 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[update] %s\n' "$*"; }
OLD_VER="$(cat "$BASE/VERSION" 2>/dev/null || echo unbekannt)"
state() {  # $1 = ok|error|running  $2 = Text
  mkdir -p "$(dirname "$STATE")"
  python3 -I - "$STATE" "$1" "$2" "$OLD_VER" "$(cat "$BASE/VERSION" 2>/dev/null || echo "$OLD_VER")" "${MODE}:${REPO:-$FILE}" <<'PY'
import json, sys, datetime
p, res, msg, old, new, src = sys.argv[1:7]
json.dump({"result": res, "message": msg, "from": old, "to": new, "source": src,
           "time": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}, open(p, "w"), ensure_ascii=False)
PY
}
fail() { log "FEHLER: $*"; state error "$*"; exit 1; }

# Nie während eines Patch-Laufs – und während des Updates startet kein neuer Lauf (gleiche Sperre)
exec 9>/run/ansible-patch.lock
flock -n 9 || fail "Es läuft gerade ein Patch-Lauf. Bitte warten, bis er fertig ist."
export SELFUPDATE_HOLDS_LOCK=1

[[ -n "$MODE" ]] || fail "Keine Quelle angegeben."
WORK="$(mktemp -d /tmp/ansible-selfupdate.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
state running "läuft"
log "Installierte Version: $OLD_VER"

TOKEN="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("update_token",""))' "$BASE/settings.json" 2>/dev/null || true)"
gh() {  # $1 = URL, $2 = Ziel
  local auth=()
  [[ -n "$TOKEN" ]] && auth=(-H "Authorization: Bearer $TOKEN")
  curl -fsSL --retry 2 --max-time 300 ${auth[@]+"${auth[@]}"} -H "User-Agent: ansible-patch-selfupdate" -o "$2" "$1"
}

case "$MODE" in
  github)
    [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || fail "Ungültiges Repository (Format: besitzer/name)."
    [[ "$REF" =~ ^[A-Za-z0-9_./-]+$ ]] || fail "Ungültiger Branch/Tag."
    # Ohne Token über github.com/codeload statt api.github.com (dort nur 60 Abfragen je Stunde)
    if [[ "$REF" == latest ]]; then
      TAG=""
      if [[ -n "$TOKEN" ]]; then
        gh "https://api.github.com/repos/$REPO/releases/latest" "$WORK/rel.json" 2>/dev/null \
          && TAG="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag_name"])' "$WORK/rel.json")"
      else   # leitet auf /releases/tag/<tag> um, ohne Releases auf /releases
        TAG="$(curl -fsSL --retry 2 --max-time 60 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)"
        [[ "$TAG" == */releases/tag/* ]] && TAG="${TAG##*/releases/tag/}" || TAG=""
      fi
      if [[ -n "$TAG" ]]; then REF="$TAG"; log "Neueste Release: $REF"
      else REF=HEAD; log "Keine Release gefunden – nehme den Standard-Branch."; fi
    fi
    if [[ -n "$TOKEN" ]]; then URL="https://api.github.com/repos/$REPO/tarball/$REF"
    else URL="https://codeload.github.com/$REPO/tar.gz/$REF"; fi
    log "Lade $REPO ($REF) ..."
    gh "$URL" "$WORK/src.tgz" || fail "Download fehlgeschlagen. Repository/Branch prüfen, bei privatem Repository einen Token eintragen. Bei HTTP 403/429 ist das GitHub-Limit erreicht: später erneut versuchen."
    mkdir "$WORK/x" && tar -C "$WORK/x" -xzf "$WORK/src.tgz" || fail "Archiv defekt."
    ;;
  file)
    [[ -f "$FILE" ]] || fail "Datei nicht gefunden: $FILE"
    mkdir "$WORK/x"
    if grep -aq '^__PAYLOAD_BELOW__$' "$FILE"; then
      log "Installer erkannt – entpacke eingebettetes Paket ..."
      sed -n '/^__PAYLOAD_BELOW__$/,$p' "$FILE" | tail -n +2 | tr -d '\r' | base64 -d | tar -C "$WORK/x" -xzf - \
        || fail "Eingebettetes Paket defekt."
    elif python3 -I -c 'import zipfile,sys; sys.exit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)' "$FILE"; then
      log "ZIP erkannt ..."
      python3 -I -c 'import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$FILE" "$WORK/x" || fail "ZIP defekt."
    else
      tar -C "$WORK/x" -xzf "$FILE" 2>/dev/null || tar -C "$WORK/x" -xf "$FILE" || fail "Unbekanntes Dateiformat (erlaubt: install-ansible-proxmox.sh, .tar.gz, .zip)."
    fi
    ;;
  restore)
    [[ "$FILE" == "$BACKUPS"/code-*.tgz && -f "$FILE" ]] || fail "Sicherung nicht gefunden."
    mkdir -p "$WORK/x/ansible"
    tar -C "$WORK/x/ansible" -xzf "$FILE" || fail "Sicherung defekt."
    mv "$WORK/x/ansible/deploy-ansible.sh" "$WORK/x/" 2>/dev/null || fail "Sicherung enthält kein deploy-ansible.sh."
    log "Stelle Sicherung $(basename "$FILE") wieder her ..."
    ;;
esac

# Quellordner finden (GitHub-Archive haben einen Unterordner besitzer-repo-commit/)
SRC="$(find "$WORK/x" -maxdepth 3 -name deploy-ansible.sh -printf '%h\n' | head -1)"
[[ -n "$SRC" && -d "$SRC/ansible/scripts" && -d "$SRC/ansible/playbooks" ]] || fail "Im Paket fehlen deploy-ansible.sh oder ansible/."
NEW_VER="$(cat "$SRC/ansible/VERSION" 2>/dev/null || echo unbekannt)"
log "Neue Version: $NEW_VER"
# Nie versehentlich eine ältere Version einspielen (dabei gingen Funktionen verloren)
if [[ "$MODE" != restore && $DOWNGRADE -eq 0 && "$OLD_VER" =~ ^[0-9]+(\.[0-9]+)*$ && "$NEW_VER" != "$OLD_VER" ]]; then
  [[ "$NEW_VER" =~ ^[0-9]+(\.[0-9]+)*$ ]] || fail "Das Paket hat keine gültige Versionsnummer – nichts geändert."
  [[ "$(printf '%s\n%s\n' "$OLD_VER" "$NEW_VER" | sort -V | tail -1)" == "$NEW_VER" ]] \
    || fail "Version $NEW_VER ist älter als die installierte $OLD_VER – nichts geändert. Zurück geht es über „Wiederherstellen“ oder mit --allow-downgrade."
fi

log "Prüfe das Paket ..."
find "$SRC" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.yml' \) -exec sed -i 's/\r$//' {} +
shopt -s nullglob
bash -n "$SRC/deploy-ansible.sh" || fail "deploy-ansible.sh hat Syntaxfehler."
for f in "$SRC"/ansible/scripts/*.sh; do bash -n "$f" || fail "Syntaxfehler in $(basename "$f")."; done
for f in "$SRC"/ansible/scripts/*.py; do python3 -I -m py_compile "$f" 2>/dev/null || fail "Syntaxfehler in $(basename "$f")."; done
find "$SRC" -name __pycache__ -type d -prune -exec rm -rf {} +

if [[ "$MODE" != restore ]]; then
  log "Sichere den aktuellen Stand (nur Code, keine Einstellungen) ..."
  mkdir -p "$BACKUPS"
  B="$BACKUPS/code-$(date +%Y%m%d-%H%M%S).tgz"
  ( cd "$BASE" && tar -czf "$B" --ignore-failed-read --exclude=__pycache__ \
      $(ls -d VERSION ansible.cfg discover.conf.example rules.default.json deploy-ansible.sh scripts playbooks tasks docker systemd fail2ban 2>/dev/null) )
  ls -1t "$BACKUPS"/code-*.tgz 2>/dev/null | tail -n +6 | xargs -r rm -f   # die letzten 5 behalten
  log "Sicherung: $B"
fi

log "Spiele die neue Version ein (System-Updates der VM, Container, Dienste) ..."
log "Hinweis: Das Panel startet dabei kurz neu. Seite nach 1 Minute neu laden."
cd "$SRC"
bash deploy-ansible.sh --local || fail "deploy-ansible.sh ist fehlgeschlagen (Sicherung unter $BACKUPS)."
install -m 755 "$SRC/deploy-ansible.sh" "$BASE/deploy-ansible.sh"
[[ -f "$SRC/ansible/VERSION" ]] && install -m 644 "$SRC/ansible/VERSION" "$BASE/VERSION"

state ok "Version $NEW_VER eingespielt"
log "Fertig: $OLD_VER -> $NEW_VER"
if [[ -f /var/run/reboot-required ]]; then
  log "Die VM braucht wegen System-Updates einen Neustart (in der VM: reboot – nicht während eines Patch-Laufs)."
fi
