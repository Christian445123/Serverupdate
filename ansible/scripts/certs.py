#!/usr/bin/env python3
"""
certs.py – prüft, wann die Zertifikate der Websites ablaufen (nur lesen).

Geprüft werden alle https-Adressen aus „Live vom Server“ (status/weburls.json) und die
zusätzlichen Domains aus Einstellungen → Warnungen (settings.json: cert_hosts).
Ergebnis: status/certs.json (Panel → Übersicht); alerts.py warnt rechtzeitig vor dem Ablauf.
"""
import concurrent.futures
import datetime
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.parse

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
OUT = os.path.join(STATUS, "certs.json")
HOST_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def parse_target(text):
    """„www.example.org“, „example.org:8443“ oder https-URL -> (host, port); sonst ValueError."""
    t = str(text).strip()
    u = urllib.parse.urlsplit(t if "://" in t else "https://" + t)
    if u.scheme != "https" or not u.hostname or not HOST_RE.fullmatch(u.hostname):
        raise ValueError(f"Keine gültige Domain: {t[:80]}")
    return u.hostname, u.port or 443


def targets():
    out = {}
    for server, url in read_json(os.path.join(STATUS, "weburls.json"), {}).items():
        try:
            out.setdefault(parse_target(url), server)
        except ValueError:
            pass                                    # http-Adressen haben kein Zertifikat
    for t in read_json(os.path.join(BASE, "settings.json"), {}).get("cert_hosts") or []:
        try:
            out.setdefault(parse_target(t), None)
        except ValueError:
            pass
    return out


def _connect(host, port, ctx):
    with socket.create_connection((host, port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.getpeercert(binary_form=True)


def check(host, port, server):
    r = {"host": host, "port": port, "server": server}
    try:
        # ohne Prüfung verbinden, damit auch abgelaufene/selbst signierte Zertifikate lesbar sind
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        der = _connect(host, port, ctx)
        p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-enddate", "-issuer", "-nameopt", "RFC2253"],
                           input=der, capture_output=True, timeout=10, check=True)
        txt = p.stdout.decode(errors="replace")
        end = ssl.cert_time_to_seconds(re.search(r"notAfter=(.+)", txt).group(1).strip())
        r["not_after"] = datetime.datetime.fromtimestamp(end).isoformat(timespec="minutes")
        r["days"] = int((end - datetime.datetime.now().timestamp()) // 86400)
        m = re.search(r"\bO=((?:\\.|[^,\\\n])+)", txt) or re.search(r"\bCN=((?:\\.|[^,\\\n])+)", txt)
        r["issuer"] = re.sub(r"\\(.)", r"\1", m.group(1)) if m else ""
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as e:
        r["error"] = str(e)[:200] or type(e).__name__
        return r
    try:
        _connect(host, port, ssl.create_default_context())
    except ssl.SSLCertVerificationError as e:
        r["invalid"] = e.verify_message[:200]
    except OSError:
        pass
    return r


def main():
    """Mit „--only NAME“ nur die Zertifikate dieses Servers prüfen, alle anderen behalten ihren Stand."""
    only = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--only" else None
    tg, old = targets(), read_json(OUT, {})
    keep = []
    if only and old.get("certs"):
        keep = [c for c in old["certs"] if c.get("server") != only and (c.get("host"), c.get("port")) in tg]
        tg = {k: s for k, s in tg.items() if s == only}
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda t: check(t[0][0], t[0][1], t[1]), tg.items()))
    checked, res = res, res + keep
    res.sort(key=lambda r: (r.get("days", 99999), r["host"]))
    os.makedirs(STATUS, exist_ok=True)
    tmp = f"{OUT}.{os.getpid()}.tmp"
    with open(tmp, "w") as f:
        json.dump({"generated": old["generated"] if keep and old.get("generated") else datetime.datetime.now().isoformat(timespec="seconds"), "certs": res}, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    for r in checked:
        print(f"[certs] {r['host']}:{r['port']} " + (f"Fehler: {r['error']}" if r.get("error") else f"noch {r['days']} Tage"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
