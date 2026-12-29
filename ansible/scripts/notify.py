#!/usr/bin/env python3
"""
notify.py – Benachrichtigung über Apprise (Container in der VM) oder direkt per Webhook
(Discord, ntfy/Gotify, Slack/Mattermost).

Einstellungen kommen aus /opt/ansible-patch/settings.json (im Panel unter
„Einstellungen“):
    notify_webhook_url   leer = aus
    notify_format        apprise | discord | text | json
    apprise_password     wird vom Installer gesetzt (Login admin an der Apprise-API)
    notify_on            error | always | never
    notify_title_prefix  z. B. "[Proxmox-Patch]"
    alert_on, disk_warn_pct, cert_warn_days    Sofort-Meldungen (alerts.py)
    report_monthly, report_channel                            Monatsbericht (monthly.py)

Aufrufe:
    notify.py --run "Welle 3" --rc 0 --start 2026-12-15T22:00:00+01:00 --log /var/log/…   (Ende eines Laufs)
    notify.py --test                                                                       (Testnachricht)
    notify.py --subject "Titel" --body "Text"                                              (freie Nachricht)
    notify.py --unit ansible-patch-web.service      (systemd OnFailure: Dienst in der VM fehlgeschlagen)
"""
import argparse
import base64
import datetime
import json
import os
import re
import sys
import urllib.request

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
SETTINGS = os.path.join(BASE, "settings.json")
APPRISE_URL = "http://127.0.0.1:8000/notify/patch"
DEFAULTS = {"notify_webhook_url": "", "notify_format": "discord", "notify_on": "error",
            "notify_title_prefix": "[Proxmox-Patch]", "snapshot_retention_days": 7,
            "alert_on": "kritisch", "disk_warn_pct": 90, "cert_warn_days": 14, "cert_hosts": [],
            "report_monthly": True, "report_channel": "email"}


def load():
    s = dict(DEFAULTS)
    try:
        with open(SETTINGS) as f:
            s.update(json.load(f))
    except (OSError, ValueError):
        pass
    return s


def send(subject, body, s=None, typ=None):
    s = s or load()
    url = (s.get("notify_webhook_url") or "").strip()
    if not url:
        raise RuntimeError("Keine Webhook-URL eingetragen.")
    if not url.startswith(("https://", "http://")):
        raise RuntimeError("Webhook-URL muss mit https:// beginnen.")
    title = f"{s.get('notify_title_prefix', '')} {subject}".strip()
    fmt = s.get("notify_format", "discord")
    headers = {"User-Agent": "proxmox-patch-notify"}
    if fmt == "apprise":         # Apprise-API: POST /notify/<KEY>
        typ = typ or ("failure" if re.search(r"FEHLER|ABGEBROCHEN|ROLLBACK", subject) else "warning" if "hingen" in subject
                      else "success" if subject.endswith(": OK") else "info")
        data = json.dumps({"title": title, "body": body, "type": typ}).encode()
        headers["Content-Type"] = "application/json"
        if s.get("apprise_password"):
            tok = base64.b64encode(f"admin:{s['apprise_password']}".encode()).decode()
            headers["Authorization"] = "Basic " + tok
    elif fmt == "text":            # ntfy / Gotify (ntfy-kompatibel)
        data, headers["Title"] = body.encode(), title.encode("ascii", "replace").decode()
        headers["Content-Type"] = "text/plain; charset=utf-8"
    elif fmt == "json":          # Slack / Mattermost
        data = json.dumps({"text": f"**{title}**\n{body}"}).encode()
        headers["Content-Type"] = "application/json"
    else:                        # Discord
        data = json.dumps({"content": f"**{title}**\n{body}"[:1990]}).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        if r.status >= 300:
            raise RuntimeError(f"Webhook antwortet mit HTTP {r.status}")


def is_mail(url):
    return url.startswith(("mailto://", "mailtos://"))


def _apprise_post(path, payload, s):
    tok = base64.b64encode(f"admin:{s.get('apprise_password') or ''}".encode()).decode()
    req = urllib.request.Request(APPRISE_URL.split("/notify/")[0] + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"User-Agent": "proxmox-patch-notify", "Content-Type": "application/json",
                                          "Accept": "text/plain", "Authorization": "Basic " + tok})
    with urllib.request.urlopen(req, timeout=60) as r:
        return "" if r.status == 204 else r.read().decode(errors="replace")


def send_to(channel, subject, body, html=None, s=None, typ="info"):
    """Meldung nur per E-Mail ("email"), nur an die übrigen Ziele wie Push/Discord ("push") oder an alle ("all").
    Gibt es für den gewählten Weg kein Ziel, geht sie an alle vorhandenen, damit nichts verloren geht.
    Ohne Apprise gibt es nur ein Ziel: die Webhook-URL."""
    s = s or load()
    if not (s.get("notify_webhook_url") or "").strip():
        raise RuntimeError("Benachrichtigung ist nicht eingerichtet (Einstellungen → Benachrichtigung).")
    if s.get("notify_format") != "apprise":
        return send(subject, body[:1800], s, typ)
    txt = _apprise_post("/get/" + APPRISE_URL.rsplit("/", 1)[1], {}, s)
    urls = [x.strip() for x in re.split(r"[\s,]+", txt) if "://" in x and not x.lstrip().startswith("#")]
    if not urls:
        raise RuntimeError("In Apprise ist noch kein Ziel eingetragen (E-Mail oder Push).")
    picked = [u for u in urls if channel == "all" or is_mail(u) == (channel == "email")] or urls
    title = f"{s.get('notify_title_prefix', '')} {subject}".strip()
    errors, ok = [], 0
    for mail in (True, False):
        part = [u for u in picked if is_mail(u) == mail]
        if not part:
            continue
        rich = mail and html
        text = html if rich else body if mail or len(body) <= 1800 else body[:1780] + "\n… (gekürzt)"
        try:
            _apprise_post("/notify/", {"urls": " ".join(part), "title": title, "body": text, "type": typ,
                                       "format": "html" if rich else "text"}, s)
            ok += 1
        except OSError as e:
            errors.append(("E-Mail" if mail else "Push") + f": {e}")
    if errors and not ok:
        raise RuntimeError("; ".join(errors))
    for e in errors:
        print("Benachrichtigung teilweise fehlgeschlagen:", e, file=sys.stderr)


def failed_hosts(log, start):
    """Server mit failed/unreachable aus den PLAY RECAP-Zeilen dieses Laufs."""
    bad = set()
    try:
        with open(log, errors="replace") as f:
            txt = f.read()[-400000:]
    except OSError:
        return []
    for m in re.finditer(r"^(\S+)\s+: ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)", txt, re.M):
        if m.group(1) != "localhost" and (int(m.group(2)) or int(m.group(3))):
            bad.add(m.group(1))
    return sorted(bad)


def run_message(run, rc, start, log, check, hang=""):
    try:
        mins = round((datetime.datetime.now(datetime.timezone.utc)
                      - datetime.datetime.fromisoformat(start)).total_seconds() / 60)
    except ValueError:
        mins = None
    state = ("OK" if not hang else "OK, aber Server hingen") if rc == 0 else ("ABGEBROCHEN" if rc == 130 else f"FEHLER (rc={rc})")
    subject = f"{run}: {state}" + (" [Testlauf]" if check else "")
    lines = []
    if mins is not None:
        lines.append(f"Dauer: {mins} Min.")
    if hang:
        lines.append(f"Hängende Server (übersprungen, am Ende erneut versucht): {hang}"
                     + (" – zweiter Versuch erfolgreich." if rc == 0 else " – zweiter Versuch nach 10 Min. abgebrochen."))
    if rc not in (0, 130):
        bad = failed_hosts(log, start)
        if bad:
            lines.append("Probleme: " + ", ".join(bad))
        lines.append(f"Log: {log}")
    return subject, "\n".join(lines) or "–"


def unit_message(unit):
    """Meldung für einen fehlgeschlagenen systemd-Dienst. Ein fehlgeschlagener Patch-Lauf wurde
    schon von run-patchweek gemeldet -> dann nichts doppelt senden."""
    import subprocess
    try:
        with open(os.path.join(BASE, "status", "runs.jsonl")) as f:
            last = json.loads(f.readlines()[-1])
        end = datetime.datetime.fromisoformat(last["end"])
        if last.get("result") != "ok" and (datetime.datetime.now(datetime.timezone.utc) - end).total_seconds() < 300:
            return None
    except (OSError, IndexError, ValueError, KeyError, TypeError):
        pass
    try:
        log = subprocess.run(["journalctl", "-u", unit, "-n", "12", "--no-pager", "-o", "cat"],
                             capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        log = ""
    host = os.uname().nodename
    return (f"FEHLER: Dienst {unit} auf {host}",
            f"Der Dienst ist fehlgeschlagen. Letzte Zeilen:\n{log[-1200:] or '–'}\n\nPrüfen: systemctl status {unit}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run")
    ap.add_argument("--rc", type=int, default=0)
    ap.add_argument("--start", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--hang", default="")
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--subject")
    ap.add_argument("--unit")
    ap.add_argument("--body", default="")
    a = ap.parse_args()
    s = load()
    try:
        if a.test:
            send("Testnachricht", "Die Benachrichtigung vom Patch-Panel funktioniert. ✔", s)
        elif a.run:
            on = s.get("notify_on", "error")
            if not s.get("notify_webhook_url") or on == "never" or (on == "error" and a.rc == 0 and not a.hang):
                return 0
            send(*run_message(a.run, a.rc, a.start, a.log, a.check, a.hang), s)
        elif a.unit:
            msg = unit_message(a.unit)
            if msg and s.get("notify_webhook_url") and s.get("notify_on") != "never":
                send(*msg, s)
        elif a.subject:
            if s.get("notify_webhook_url"):
                send(a.subject, a.body, s)
        else:
            ap.print_help()
            return 2
    except Exception as e:  # noqa: BLE001
        print("Benachrichtigung fehlgeschlagen:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
