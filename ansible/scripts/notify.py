#!/usr/bin/env python3
"""
notify.py – Meldungen per Push (ntfy-Container in der VM) und per E-Mail (direkt über deinen Mailserver).

Einstellungen kommen aus /opt/ansible-patch/settings.json (im Panel unter „Einstellungen“):
    notify_mail   {account, user, password, to, smtp, port}
    notify_push   {enabled, topic, url, sound, confirmed}     url = Adresse, unter der das iPhone die VM erreicht
    notify_on     error | always | never
    notify_title_prefix  z. B. "[Proxmox-Patch]"
    alert_on, disk_warn_pct, cert_warn_days    Sofort-Meldungen (alerts.py)
    report_monthly, report_channel             Monatsbericht (monthly.py)

Aufrufe:
    notify.py --run "Welle 3" --rc 0 --start 2026-12-15T22:00:00+01:00 --log /var/log/…   (Ende eines Laufs)
    notify.py --test                                                                       (Testnachricht)
    notify.py --subject "Titel" --body "Text"                                              (freie Nachricht)
    notify.py --critical --subject "Titel" --body "Text"   (dringend: Push UND E-Mail, auch bei notify_on=never)
    notify.py --unit ansible-patch-web.service      (systemd OnFailure: Dienst in der VM fehlgeschlagen)
    notify.py --setup            Push-Dienst einrichten (server.yml), E-Mail-Konto aus einem früheren Apprise übernehmen
"""
import argparse
import datetime
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
SETTINGS = os.path.join(BASE, "settings.json")
UI = os.environ.get("ANSIBLE_UI_DIR", "/opt/ansible-ui")
NTFY_PORT = 2586
NTFY = os.environ.get("NTFY_URL", f"http://127.0.0.1:{NTFY_PORT}")
OLD_KEYS = ("notify_webhook_url", "notify_format", "apprise_password")      # bis 1.8: Apprise und Webhooks
DEFAULTS = {"notify_mail": {}, "notify_push": {}, "notify_on": "error",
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


def save(s):
    tmp = SETTINGS + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(s, f, indent=2, ensure_ascii=False)
    os.replace(tmp, SETTINGS)


def ways(s=None):
    """Eingerichtete Wege: ("push", "email")"""
    s = s or load()
    p, m = s.get("notify_push") or {}, s.get("notify_mail") or {}
    return tuple(w for w, on in (("push", p.get("enabled") and p.get("topic")), ("email", m.get("account") and m.get("smtp"))) if on)


# ---------------------------------------------------------------- E-Mail
def mail_error(e):
    """SMTP-Fehler -> verständlicher Satz"""
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return "Der Mailserver lehnt die Anmeldung ab. SMTP-Benutzer und Passwort prüfen."
    if isinstance(e, ssl.SSLCertVerificationError):
        return "Das Zertifikat des Mailservers passt nicht zu seinem Namen oder ist ungültig. SMTP-Server prüfen."
    if isinstance(e, smtplib.SMTPRecipientsRefused):
        return "Der Mailserver lehnt die Empfänger-Adresse ab."
    if isinstance(e, smtplib.SMTPSenderRefused):
        return "Der Mailserver lehnt die Absender-Adresse ab."
    if isinstance(e, smtplib.SMTPNotSupportedError):
        return "Der Mailserver bietet auf diesem Port keine Verschlüsselung an. Port 587 oder 465 verwenden."
    if isinstance(e, ssl.SSLError):
        return "Verschlüsselte Verbindung zum Mailserver nicht möglich. Port prüfen (587 oder 465)."
    if isinstance(e, socket.gaierror):
        return "Der Name des SMTP-Servers ist unbekannt."
    if isinstance(e, (OSError, smtplib.SMTPServerDisconnected)) and not isinstance(e, smtplib.SMTPResponseException):
        return "Der Mailserver antwortet nicht. SMTP-Server und Port prüfen."
    return f"Der Mailserver hat die Nachricht nicht angenommen ({str(e)[:200]})."


def send_mail(title, body, html=None, s=None):
    m = (s or load()).get("notify_mail") or {}
    if not m.get("account") or not m.get("smtp"):
        raise RuntimeError("Keine E-Mail eingerichtet.")
    msg = EmailMessage()
    user, domain = m["account"].split("@", 1)
    to = [x for x in re.split(r"[,;\s]+", m.get("to") or m["account"]) if x]
    msg["Subject"] = " ".join(title.split())
    msg["From"] = Address("Patch-Management", user, domain)
    msg["To"] = ", ".join(to)
    msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain=domain)
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    port, ctx = int(m.get("port") or 587), ssl.create_default_context()
    try:
        with (smtplib.SMTP_SSL(m["smtp"], port, timeout=30, context=ctx) if port == 465 else smtplib.SMTP(m["smtp"], port, timeout=30)) as c:
            if port != 465:
                c.starttls(context=ctx)          # nie unverschlüsselt anmelden
            c.login(m.get("user") or m["account"], m.get("password") or "")
            c.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        raise RuntimeError(mail_error(e)) from e


# ---------------------------------------------------------------- Push (ntfy in dieser VM)
def send_push(title, body, s=None, urgent=False):
    """Nachricht an den ntfy-Container. Priorität 2 = ohne Ton, 3/4 = mit Ton (Einstellung im Panel)."""
    p = (s or load()).get("notify_push") or {}
    if not p.get("enabled") or not p.get("topic"):
        raise RuntimeError("Push ist nicht eingerichtet.")
    raw = body.encode()
    if len(raw) > 3500:                          # ntfy macht aus längeren Texten einen Anhang
        body = raw[:3450].decode(errors="ignore") + "\n… (gekürzt)"
    data = {"topic": p["topic"], "title": title, "message": body, "priority": (4 if urgent else 3) if p.get("sound") else 2}
    req = urllib.request.Request(NTFY, data=json.dumps(data).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15):
            pass
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Der Push-Dienst lehnt die Nachricht ab (HTTP {e.code}).") from e
    except OSError as e:
        raise RuntimeError("Der Push-Dienst in der VM antwortet nicht (Container „ntfy“).") from e


# ---------------------------------------------------------------- Senden
def deliver(picked, subject, body, html=None, s=None, urgent=False):
    """Über die gewählten Wege senden, jeder für sich. -> ({"push": True|False|None, "email": …}, [Fehler])"""
    s = s or load()
    title = f"{s.get('notify_title_prefix', '')} {subject}".strip()
    res, errors = {"push": None, "email": None}, []
    for way in picked:
        try:
            if way == "push":
                send_push(title, body, s, urgent)
            else:
                send_mail(title, body, html, s)
            res[way] = True
        except Exception as e:  # noqa: BLE001 – ein Weg darf den anderen nicht verhindern
            res[way] = False
            errors.append(("Push" if way == "push" else "E-Mail") + f": {e}")
    return res, errors


def critical(subject, body, s=None):
    """Kritische Meldung: Push UND E-Mail, unabhängig von notify_on.
    -> {"push": True|False|None, "email": True|False|None, "errors": [...]}   (None = nicht eingerichtet)"""
    s = s or load()
    res, errors = deliver(ways(s), "KRITISCH: " + subject, body, s=s, urgent=True)
    if res["email"] is None:
        errors.append("Keine E-Mail eingerichtet (Panel -> Einstellungen -> E-Mail)")
    return dict(res, errors=errors)


def send_to(channel, subject, body, html=None, s=None, typ="info"):
    """Meldung per E-Mail ("email"), per Push ("push") oder über beide Wege ("all").
    Ist der gewählte Weg nicht eingerichtet, geht sie über den anderen, damit nichts verloren geht."""
    s = s or load()
    have = ways(s)
    if not have:
        raise RuntimeError("Weder Push noch E-Mail ist eingerichtet (Panel → Einstellungen).")
    picked = [w for w in have if channel in ("all", w)] or have
    res, errors = deliver(picked, subject, body, html, s)
    if not any(res.values()):
        raise RuntimeError("; ".join(errors))
    for e in errors:
        print("Benachrichtigung teilweise fehlgeschlagen:", e, file=sys.stderr)


def send(subject, body, s=None, typ=None):
    send_to("all", subject, body, s=s)


# ---------------------------------------------------------------- Einrichtung
def vm_ip():
    """Adresse der VM im Heimnetz (ohne Docker-Netze); es wird nichts gesendet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.connect(("192.0.2.1", 9))
            return c.getsockname()[0]
    except OSError:
        return ""


def push_config(s):
    """notify_push ergänzen und server.yml für ntfy schreiben -> True, wenn sich etwas geändert hat"""
    p = dict(s.get("notify_push") or {})
    p.setdefault("enabled", True)
    p.setdefault("sound", False)
    if not p.get("topic"):                       # der Name ist das Geheimnis: nur wer ihn kennt, kann mitlesen
        p.update(topic="patch-" + secrets.token_hex(8), confirmed=False)
    ip = vm_ip()
    url = f"http://{ip}:{NTFY_PORT}" if ip else p.get("url") or ""
    if url != p.get("url"):                      # neue Adresse -> das iPhone muss neu abonnieren
        p.update(url=url, confirmed=False)
    txt = f"""# Von notify.py --setup geschrieben, Änderungen gehen verloren.
base-url: "{p['url']}"
listen-http: ":{NTFY_PORT}"
cache-file: "/var/lib/ntfy/cache.db"
cache-duration: "168h"
auth-file: "/var/lib/ntfy/user.db"
auth-default-access: "deny-all"
auth-access:
  - "everyone:{p['topic']}:read-write"
web-root: "disable"
# Apple stellt Pushs nur über seinen eigenen Dienst zu. ntfy.sh bekommt dafür nur ein Wecksignal
# (Nummer der Nachricht und Prüfsumme der Adresse), nie den Text. Den holt das iPhone hier im Heimnetz ab.
upstream-base-url: "https://ntfy.sh"
"""
    path = os.path.join(UI, "ntfy", "server.yml")
    try:
        with open(path) as f:
            same = f.read() == txt
    except OSError:
        same = False
    if not same:
        os.makedirs(os.path.join(UI, "ntfy", "data"), exist_ok=True)
        for d in (os.path.join(UI, "ntfy"), os.path.join(UI, "ntfy", "data")):
            os.chown(d, 1000, 1000)
        with open(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(txt)
        os.chown(path + ".tmp", 1000, 1000)
        os.replace(path + ".tmp", path)
    changed = p != (s.get("notify_push") or {})
    s["notify_push"] = p
    return changed or not same


def push_restart():
    subprocess.run(["docker", "restart", "-t", "5", "ntfy"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90, check=False)


def apprise_mail(url):
    """E-Mail-Ziel, wie es Version 1.x in Apprise abgelegt hat, in seine Felder zerlegen, auch in der von Apprise
    umgeschriebenen Form (mailtos://name:pass@domain/empfänger?smtp=…&from=Patch-Management). Andere Ziele -> None."""
    if not url.startswith(("mailto://", "mailtos://")):
        return None
    u = urllib.parse.urlsplit(url)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not q.get("from", "").startswith("Patch-Management") or not q.get("smtp"):
        return None
    un = urllib.parse.unquote
    m = re.search(r"<([^>]+)>", q["from"])
    if u.username is None:
        user, pw, to = q.get("user", ""), q.get("pass", ""), q.get("to", "")
        acc = m.group(1) if m else user
    else:
        user, pw = un(u.username), un(u.password or "")
        acc = m.group(1) if m else f"{user}@{u.hostname}"
        if user == acc.split("@")[0]:
            user = acc                      # von Apprise gekürzten Benutzer wiederherstellen
        to = ",".join(un(x) for x in u.path.split("/") if x) or q.get("to", "") or acc
    return {"account": acc, "user": user, "password": pw, "to": to, "smtp": q["smtp"],
            "port": str(u.port or ("465" if q.get("mode") == "ssl" else ""))}


def migrate(s):
    """Konto aus Apprise übernehmen, alte Einstellungen entfernen.
    -> "ok" (Apprise kann weg) oder "keep" (es gibt ein E-Mail-Ziel, das sich nicht übernehmen ließ)"""
    d, state = os.path.join(UI, "apprise", "config"), "ok"
    if not (s.get("notify_mail") or {}).get("account"):
        urls = []
        for fn in ("patch.cfg", os.path.join("store", "patch.cfg")):
            try:
                with open(os.path.join(d, fn), errors="replace") as f:
                    urls += [x.strip() for x in re.split(r"\s+|,(?=\s*[a-z]+://)", f.read()) if x.strip().startswith(("mailto://", "mailtos://"))]
            except OSError:
                pass
        mail = next((m for m in map(apprise_mail, urls) if m), None)
        if mail:
            s["notify_mail"] = mail
        elif urls:
            state = "keep"
    for k in OLD_KEYS:
        s.pop(k, None)
    return state


def setup():
    s = load()
    had = bool((s.get("notify_mail") or {}).get("account"))
    state = migrate(s)
    changed = push_config(s)
    save(s)
    if not had and s["notify_mail"].get("account"):
        print("E-Mail-Konto aus Apprise übernommen.", file=sys.stderr)
    if state == "keep":
        print("HINWEIS: Das E-Mail-Ziel in Apprise ließ sich nicht übernehmen. Bitte im Panel unter Einstellungen → E-Mail neu eintragen.", file=sys.stderr)
    print(state + (" changed" if changed else ""))


def not_running(start):
    """Server aus diesem Lauf, auf denen nach dem Update etwas nicht mehr läuft -> {name: [..]}"""
    d, res = os.path.join(BASE, "status", ".services"), {}
    try:
        t0 = datetime.datetime.fromisoformat(start)
        for fn in sorted(os.listdir(d)):
            with open(os.path.join(d, fn)) as f:
                rec = json.load(f)
            if rec.get("missing") and datetime.datetime.fromisoformat(rec["time_after"]) >= t0:
                res[rec["host"]] = rec["missing"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return res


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
    down = not_running(start)
    if rc == 0 and down:
        state = "OK, aber nicht alles läuft wieder"
    subject = f"{run}: {state}" + (" [Testlauf]" if check else "")
    lines = []
    if mins is not None:
        lines.append(f"Dauer: {mins} Min.")
    if hang:
        lines.append(f"Hängende Server (übersprungen, am Ende erneut versucht): {hang}"
                     + (" – zweiter Versuch erfolgreich." if rc == 0 else " – zweiter Versuch nach 10 Min. abgebrochen."))
    for h, what in down.items():
        lines.append(f"Läuft nicht mehr auf {h}: " + ", ".join(what[:15]) + (" …" if len(what) > 15 else ""))
    if rc not in (0, 130):
        bad = failed_hosts(log, start)
        if bad:
            lines.append("Probleme: " + ", ".join(bad))
        lines.append(f"Log: {log}")
    return subject, "\n".join(lines) or "–"


def unit_message(unit):
    """Meldung für einen fehlgeschlagenen systemd-Dienst. Ein fehlgeschlagener Patch-Lauf wurde
    schon von run-patchweek gemeldet -> dann nichts doppelt senden."""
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
    ap.add_argument("--setup", action="store_true")
    ap.add_argument("--subject")
    ap.add_argument("--critical", action="store_true")
    ap.add_argument("--unit")
    ap.add_argument("--body", default="")
    a = ap.parse_args()
    s = load()
    try:
        if a.setup:
            setup()
        elif a.test:
            send("Testnachricht", "Die Benachrichtigung vom Patch-Panel funktioniert. ✔", s)
        elif a.critical:
            r = critical(a.subject or "Meldung", a.body, s)
            print(json.dumps(r, ensure_ascii=False))
            return 0 if r["push"] or r["email"] else 1
        elif a.run:
            # Server beim Update gescheitert oder danach nicht erreichbar -> immer kritisch melden
            if (a.rc not in (0, 130) and not a.check and re.match(r"Woche|Welle|Webserver|Server|Manuell|Neustart|Rollback|Dienste", a.run)
                    and failed_hosts(a.log, a.start)):
                critical(*run_message(a.run, a.rc, a.start, a.log, a.check, a.hang), s)
                return 0
            on = s.get("notify_on", "error")
            if not ways(s) or on == "never" or (on == "error" and a.rc == 0 and not a.hang):
                return 0
            send(*run_message(a.run, a.rc, a.start, a.log, a.check, a.hang), s)
        elif a.unit:
            msg = unit_message(a.unit)
            if msg and ways(s) and s.get("notify_on") != "never":
                send(*msg, s)
        elif a.subject:
            if ways(s):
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
