#!/usr/bin/env bash
# Vorab-Prüfung: ist alles bereit für den nächsten Patch-Lauf? (patchweek --doctor)
A="${ANSIBLE_DIR:-/opt/ansible-patch}"
BAD=0
ok()   { printf '  \e[32mOK\e[0m    %s\n' "$*"; }
warn() { printf '  \e[33mWARN\e[0m  %s\n' "$*"; }
bad()  { printf '  \e[31mFEHLER\e[0m %s\n' "$*"; BAD=1; }

systemctl is-active -q docker && ok "Docker läuft" || bad "Docker läuft nicht"
systemctl is-active -q ansible-patch-web.service && ok "Panel läuft" || bad "Panel (ansible-patch-web) läuft nicht"
systemctl is-enabled -q ansible-patch.timer 2>/dev/null && ok "Zeitplan aktiv" || warn "Zeitplan ist aus (systemctl enable --now ansible-patch.timer)"
[[ -f "$A/PAUSE" ]] && warn "Change-Freeze aktiv ($A/PAUSE)" || ok "Kein Change-Freeze"
USE=$(df --output=pcent / | tail -1 | tr -dc 0-9)
[[ $USE -lt 90 ]] && ok "Speicher: ${USE}% belegt" || bad "Speicher: ${USE}% belegt"
curl -fsS -m 5 -o /dev/null http://127.0.0.1:8000/status && ok "Apprise erreichbar" || warn "Apprise (Port 8000) antwortet nicht – keine Benachrichtigungen"
ls -1 /var/backups/ansible-patch/backup_*.tar.gz >/dev/null 2>&1 && ok "Sicherung vorhanden" || warn "Noch keine Sicherung (patchweek --backup)"

echo "Server (SSH):"
HOSTS="$(cd "$A" && ansible all -i inventory --list-hosts 2>/dev/null | tail -n +2 | tr -d ' ')"
[[ -n "$HOSTS" ]] || warn "Keine Server im Inventar (setup-servers)"
for h in $HOSTS; do
  (cd "$A" && ansible "$h" -i inventory -m ping -o -T 10 >/dev/null 2>&1) && ok "$h" || bad "$h nicht erreichbar"
done
exit $BAD
