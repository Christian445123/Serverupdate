#!/usr/bin/env python3
"""
live.py – Live-Blick auf einen Server während des Patchens (für das Panel, Tab „Live“).

* Verbindet sich per SSH (gleicher Key wie Ansible: /root/.ssh/id_ed25519) und liest,
  was apt/dpkg gerade macht (/var/log/apt/term.log), laufende apt-/dpkg-Prozesse,
  Uptime und ob ein Neustart ansteht. Die SSH-Verbindung bleibt 2 Minuten offen
  (ControlMaster), damit das Abfragen alle paar Sekunden schnell ist.
* Prüft die Website des Servers (URL im Panel hinterlegt) und merkt sich, seit wann
  sie online/offline ist.

Kommandozeile:  live.py <server> [--url https://…]   (einmal abfragen, Ausgabe als JSON)
"""
import datetime
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import yaml

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
URLS_FILE = os.path.join(BASE, "status", "weburls.json")
KEY = os.environ.get("PATCH_SSH_KEY", "/root/.ssh/id_ed25519")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")
STATE = {}            # Website-Zustand je Server: {"ok": bool, "since": iso}
_LOCK = threading.Lock()

REMOTE = r"""
S=""; [ "$(id -u)" = 0 ] || S="sudo -n"
echo "@@UPTIME $(cut -d' ' -f1 /proc/uptime)"
echo "@@REBOOT $([ -f /var/run/reboot-required ] && echo ja || echo nein)"
echo "@@PROCS"
ps -eo pid,etimes,args --no-headers 2>/dev/null | grep -E '(apt-get|/usr/bin/apt|dpkg|unattended|docker (compose|pull)|needrestart)' | grep -v grep | cut -c1-160 | head -8
echo "@@LOG"
$S tail -n 40 /var/log/apt/term.log 2>/dev/null | grep -vE '^\s*$|^\(Reading database' | cut -c1-200 | tail -n 30
echo "@@HIST"
$S grep -E '^(Start-Date|Commandline|End-Date)' /var/log/apt/history.log 2>/dev/null | tail -n 3
"""

# Windows-Server (Gruppe "windows"): gleiche Abschnitte, per PowerShell ermittelt
REMOTE_WIN = r"""
$ErrorActionPreference = 'SilentlyContinue'
$up = [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds
"@@UPTIME $up"
$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
"@@REBOOT " + $(if ($rb) { 'ja' } else { 'nein' })
"@@PROCS"
Get-Process TiWorker,TrustedInstaller,wuauclt,MoUsoCoreWorker,UsoClient | Select-Object -First 8 | ForEach-Object { "{0} {1} {2}" -f $_.Id, [int]((Get-Date) - $_.StartTime).TotalSeconds, $_.ProcessName }
"@@LOG"
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'} -MaxEvents 15 | Sort-Object TimeCreated | ForEach-Object { $m = ($_.Message -replace '\s+', ' '); "{0:yyyy-MM-dd HH:mm} {1}" -f $_.TimeCreated, $m.Substring(0, [Math]::Min(180, $m.Length)) }
"@@HIST"
Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 3 | ForEach-Object { "{0} installiert {1:yyyy-MM-dd}" -f $_.HotFixID, $_.InstalledOn }
"""


def _win_cmd():
    import base64
    return ("powershell -NoProfile -NonInteractive -EncodedCommand "
            + base64.b64encode(REMOTE_WIN.encode("utf-16-le")).decode())


def _hosts():
    """Alle Hosts mit Variablen aus inventory/hosts.yml + external.yml (inkl. Untergruppen)."""
    out = {}

    def walk(group, gname=""):
        for name, hv in ((group or {}).get("hosts") or {}).items():
            out.setdefault(name, {}).update(hv or {})
            if gname == "windows":
                out[name]["_win"] = True
        for sname, sub in ((group or {}).get("children") or {}).items():
            walk(sub, sname)

    for f in ("hosts.yml", "external.yml"):
        try:
            with open(os.path.join(BASE, "inventory", f)) as fh:
                walk((yaml.safe_load(fh) or {}).get("all"))
        except (OSError, yaml.YAMLError):
            pass
    return out


def host_vars(name):
    if not NAME_RE.fullmatch(name or ""):
        raise ValueError("ungültiger Servername")
    hv = _hosts().get(name)
    if hv is None:
        raise ValueError(f"{name} ist nicht im Inventar (Modus „nie“?)")
    return hv


def ssh_cmd(hv):
    user = hv.get("ansible_user", "Administrator" if hv.get("_win") else "root")
    host = hv.get("ansible_host") or ""
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", str(host)) or not re.fullmatch(r"[A-Za-z0-9_.-]+", str(user)):
        raise ValueError("ungültige Adresse im Inventar")
    key = hv.get("ansible_ssh_private_key_file") or KEY
    return ["ssh", "-p", str(int(hv.get("ansible_port", 22))), "-i", str(key),
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "ControlMaster=auto", "-o", "ControlPath=/run/ansible-patch-live-%C", "-o", "ControlPersist=120",
            f"{user}@{host}"]


def server_state(name):
    hv = host_vars(name)
    t0 = time.time()
    try:
        if hv.get("_win"):
            r = subprocess.run(ssh_cmd(hv) + [_win_cmd()], capture_output=True, text=True, timeout=25)
        else:
            r = subprocess.run(ssh_cmd(hv) + ["sh -s"], input=REMOTE, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        return {"reachable": False, "error": "Zeitüberschreitung (Server startet neu oder ist nicht erreichbar)"}
    if r.returncode == 255:
        return {"reachable": False, "error": (r.stderr.strip().splitlines() or ["nicht erreichbar"])[-1][:200]}
    sec, data = None, {"procs": [], "log": [], "hist": []}
    for line in r.stdout.splitlines():
        if line.startswith("@@UPTIME "):
            try:
                data["uptime_s"] = int(float(line.split()[1]))
            except (IndexError, ValueError):
                pass
        elif line.startswith("@@REBOOT "):
            data["reboot_required"] = line.endswith("ja")
        elif line.startswith("@@"):
            sec = line[2:].lower()
        elif sec in data:
            data[sec].append(line)
    data.update(reachable=True, ms=int((time.time() - t0) * 1000), ip=hv.get("ansible_host"))
    data["busy"] = any(re.search(r"apt-get|/usr/bin/apt|dpkg|TiWorker|TrustedInstaller|MoUsoCoreWorker", p) for p in data["procs"])
    return data


# ------------------------------------------------------------------ Website-Prüfung
def load_urls():
    try:
        with open(URLS_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_url(name, url):
    if not NAME_RE.fullmatch(name or ""):
        raise ValueError("ungültiger Servername")
    url = (url or "").strip()
    if url and not re.fullmatch(r"https?://[^\s'\"<>]+", url):
        raise ValueError("URL muss mit http:// oder https:// beginnen")
    with _LOCK:
        d = load_urls()
        if url:
            d[name] = url
        else:
            d.pop(name, None)
        os.makedirs(os.path.dirname(URLS_FILE), exist_ok=True)
        with open(URLS_FILE + ".tmp", "w") as f:
            json.dump(d, f, indent=1)
        os.replace(URLS_FILE + ".tmp", URLS_FILE)


def check_web(name, url=None):
    url = url or load_urls().get(name)
    if not url:
        return None
    t0 = time.time()
    code, err = None, ""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "proxmox-patch-live/1.0"})
        with urllib.request.urlopen(req, timeout=8, context=ssl.create_default_context()) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except ssl.SSLError as e:
        err = f"SSL-Fehler: {e.reason or e}"
    except (urllib.error.URLError, OSError) as e:
        err = str(getattr(e, "reason", e))[:160]
    ok = code is not None and code < 500
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    with _LOCK:
        st = STATE.get(name)
        if not st or st["ok"] != ok or st.get("url") != url:
            st = STATE[name] = {"ok": ok, "since": now, "url": url}
    return {"url": url, "ok": ok, "code": code, "error": err, "ms": int((time.time() - t0) * 1000), "since": st["since"]}


def live(name, url=None):
    res = {}
    th = threading.Thread(target=lambda: res.update(web=check_web(name, url)))
    th.start()
    try:
        res["server"] = server_state(name)
    except ValueError as e:
        res["server"] = {"reachable": False, "error": str(e)}
    th.join(12)
    res["name"] = name
    res["time"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    return res


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    u = sys.argv[sys.argv.index("--url") + 1] if "--url" in sys.argv else None
    print(json.dumps(live(sys.argv[1], u), indent=2, ensure_ascii=False))
