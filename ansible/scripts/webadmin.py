#!/usr/bin/env python3
"""
webadmin.py – Weboberfläche zum Anpassen des Patch-Plans.

    http://<ansible-vm>:8089      Login: admin / WEB_PASSWORD aus /opt/ansible-ui/.env

Pro Server lässt sich der Update-Modus ändern (Woche 1/2/3, nur manuell, nie).
Beim Speichern werden servers.json / external.json geschrieben, das Inventar
neu erzeugt und status.json aktualisiert. SSH-Keys und neue externe Server
richtet weiterhin der Assistent ein (setup-servers), weil dafür Passwörter
bzw. Keys eingegeben werden müssen.
"""
import base64
import datetime
import hmac
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
ENV_FILE = os.environ.get("WEBADMIN_ENV", "/opt/ansible-ui/.env")
PORT = int(os.environ.get("WEBADMIN_PORT", "8089"))
LOCK = threading.Lock()
SLOCK = threading.Lock()   # Einstellungen/Passwort


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(BASE, "scripts", file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


setup = load("setup", "setup-servers.py")
plan = load("patchplan", "patchplan.py")


def admin_password():
    with open(ENV_FILE) as f:
        for line in f:
            if line.startswith(("WEB_PASSWORD=", "SEMAPHORE_ADMIN_PASSWORD=")):
                return line.split("=", 1)[1].strip()
    return None


CACHE = {"t": 0, "servers": None}
CACHE_SEC = 600


def servers(refresh=False):
    """Proxmox-Abfrage dauert je nach Anzahl Gäste bis zu ~1 Minute -> 10 Minuten zwischenspeichern."""
    if refresh or CACHE["servers"] is None or time.time() - CACHE["t"] > CACHE_SEC:
        r = subprocess.run([sys.executable, "-I", setup.DISCOVER, "--list-json"],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError("Server-Erkennung fehlgeschlagen: " + (r.stderr or r.stdout).strip()[-800:])
        CACHE.update(t=time.time(), servers=json.loads(r.stdout))
    return CACHE["servers"]


def warm():
    try:
        with LOCK:
            servers()
    except Exception as e:  # noqa: BLE001
        print("webadmin: Vorab-Erkennung fehlgeschlagen:", e, file=sys.stderr)


def collect(refresh=False):
    st = setup.load_settings()
    pins = setup.load_pins()
    rules = pins.load()
    rows = []
    for s in servers(refresh):
        sid = setup.sid_of(s)
        e = st.get(sid) or st.get(str(s["vmid"]), {})
        mode = s["week"] if s.get("fixed") else (e.get("mode") or s["week"])
        rows.append({"kind": "pve", "id": sid, "name": s["name"], "ip": s["ip"], "vmid": s["vmid"],
                     "fixed": "feste Regel" if s.get("fixed") else None,
                     "type": s["type"], "os": s.get("os", "linux"), "user": s["user"], "mode": "1" if s["self"] else mode,
                     "self": s["self"], "key_ok": True if s["self"] else e.get("key_ok", None),
                     "new": not e and not s["self"]})
    for n, e in setup.load_external().items():
        rows.append({"kind": "ext", "id": n, "name": n, "ip": f"{e['host']}" + (f":{e['port']}" if e.get("port", 22) != 22 else ""),
                     "type": "extern", "os": e.get("os", "linux"), "user": e.get("user", "root"), "mode": e.get("mode", "manual"),
                     "self": False, "key_ok": e.get("key_ok", False), "new": False})
    last = {x.get("name"): x.get("last") for x in read_status().get("servers", [])}
    opts = hostopts_load()
    for r in rows:
        fx = None if r["self"] else pins.fixed_for(rules, r["name"], r["ip"])
        if fx:
            r["mode"], r["fixed"] = fx[0], fx[1] or "feste Regel"
        r["last"] = last.get(r["name"])
        o = opts.get(r["name"], {})
        r["hold"], r["skip"], r["svc_ignore"] = o.get("hold", []), o.get("skip", []), o.get("svc_ignore", [])
        nxt = setup.mode_next(r["mode"]) if r["key_ok"] is not False else None
        r["next"] = nxt.strftime("%a %d.%m.%Y %H:%M").replace("Tue", "Di").replace("Mon", "Mo").replace(
            "Wed", "Mi").replace("Thu", "Do").replace("Fri", "Fr").replace("Sat", "Sa").replace("Sun", "So") if nxt else None
    order = {"1": 0, "2": 1, "3": 2, "web1": 3, "web2": 4, "web3": 5, "manual": 6, "never": 7}
    rows.sort(key=lambda r: (order.get(r["mode"], 9), r["kind"], r["name"]))
    nxt4 = setup.next_run(4)
    warnings = pins.conflicts(rules, [(r["name"], r["ip"], r["mode"]) for r in rows])
    return {"servers": rows, "rule_warnings": warnings, "web": setup.web_conf(), "proxmox_next": nxt4.strftime("%d.%m.%Y %H:%M") if nxt4 else None,
            "read_at": datetime.datetime.fromtimestamp(CACHE["t"]).strftime("%H:%M")}


def save(changes):
    valid = set(setup.MODES)
    st = setup.load_settings()
    ext = setup.load_external()
    pins = setup.load_pins()
    rules = pins.load()
    names = {}
    for s in servers():
        names[setup.sid_of(s)] = s
    for c in changes:
        mode = c.get("mode")
        if mode not in valid:
            raise ValueError(f"ungültiger Modus: {mode}")
        if c.get("kind") == "pve":
            vid = str(c.get("id"))
            if vid not in names or names[vid]["self"] or names[vid].get("fixed") \
                    or pins.fixed_for(rules, names[vid]["name"], names[vid]["ip"]):
                continue      # feste Welle (rules.json) – nicht änderbar
            e = st.get(vid) or dict(st.get(str(names[vid]["vmid"]), {})) or {"name": names[vid]["name"], "user": names[vid]["user"]}
            e["mode"] = mode
            st[vid] = e
        elif c.get("kind") == "ext" and c.get("id") in ext:
            if pins.fixed_for(rules, c["id"], ext[c["id"]].get("host")):
                continue
            ext[c["id"]]["mode"] = mode
    setup.save_settings(st)
    setup.save_external(ext)
    subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "discover-inventory.py"), "--no-push-keys"],
                   capture_output=True)
    subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "status.py")], capture_output=True)
    CACHE["t"] = 0


# ---------------------------------------------------------------- Läufe starten
LOG_DIR = os.environ.get("PATCH_LOG_DIR", "/var/log/ansible-patch")
RUNNER = os.path.join(BASE, "scripts", "run-patchweek.sh")
SELFUPD = os.path.join(BASE, "scripts", "selfupdate.sh")
UPLOAD_DIR = os.environ.get("WEBADMIN_UPLOADS", "/var/lib/ansible-patch/upload")
BACKUP_DIR = "/var/backups/ansible-patch"
HOSTOPTS = os.path.join(BASE, "hostopts.json")
JOB = {"proc": None, "unit": None, "label": None, "started": None, "rc": None, "file": None}
JOB_FILE = os.path.join(os.environ.get("WEBADMIN_STATE", "/run"), "ansible-patch-web-job.json")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def build_args(b):
    check = ["--check"] if b.get("check") else []
    a = b.get("action")
    if a == "auto":
        return [] + check, "Automatik (aktuelle Woche)"
    if a == "week" and str(b.get("week")) in ("1", "2", "3", "4"):
        return ["--week", str(b["week"])] + check, f"Woche {b['week']}"
    if a == "week" and str(b.get("week")) in ("web1", "web2", "web3"):
        return ["--web", str(b["week"])[-1]] + check, f"Webserver Abschnitt {str(b['week'])[-1]}"
    if a == "manual":
        srv = str(b.get("server") or "")
        if srv and not re.fullmatch(r"[A-Za-z0-9_.-]+", srv):
            raise ValueError("ungültiger Servername")
        return ["--manual"] + ([srv] if srv else []) + check, "Manuell" + (f" ({srv})" if srv else " (alle)")
    if a in ("server", "reboot", "rollback"):
        srv = str(b.get("server") or "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", srv):
            raise ValueError("ungültiger Servername")
        if a == "server":
            return ["--server", srv] + check, f"Server {srv}"
        if a == "reboot":
            return ["--reboot", srv] + check, f"Neustart {srv}"
        snap = str(b.get("snapshot") or "")
        if snap and not re.fullmatch(r"[A-Za-z0-9_.-]+", snap):
            raise ValueError("ungültiger Snapshot-Name")
        if b.get("confirm") != srv:
            raise ValueError("Zur Bestätigung den Servernamen eintippen.")
        return ["--rollback", srv] + ([snap] if snap else []), f"Rollback {srv}" + (f" → {snap}" if snap else "")
    if a == "fix":
        srv, skip = str(b.get("server") or ""), [str(x) for x in b.get("skip") or []]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", srv):
            raise ValueError("ungültiger Servername")
        if not all(re.fullmatch(r"[a-z]+:\d*", x) for x in skip):
            raise ValueError("ungültige Auswahl")
        return ["--fix", srv] + (["--skip", ",".join(skip)] if skip else []) + (["--scan"] if b.get("scan") else []), f"Schwachstellen beheben {srv}"
    if a == "services":
        srv = str(b.get("server") or "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", srv):
            raise ValueError("ungültiger Servername")
        return ["--services-check", srv], f"Dienste vergleichen {srv}"
    if a == "snapshots":
        return ["--snapshots"], "Snapshots einlesen"
    if a == "report":
        return ["--report"], "Report – anstehende Updates"
    if a == "discover":
        return ["--discover"], "Server-Erkennung"
    if a == "vulns":
        return ["--vulns"], "Updates & Schwachstellen prüfen"
    if a == "gbpush":
        return ["--greenbone-push"], "Greenbone: Server übergeben"
    if a == "gbscan":
        return ["--greenbone-scan"], "Greenbone: Scan starten"
    if a == "cleanup":
        return ["--cleanup"] + check, "Snapshots aufräumen"
    if a == "selfupdate":
        st = notifier.load()
        if b.get("file"):
            f = os.path.join(UPLOAD_DIR, os.path.basename(str(b["file"])))
            if not os.path.isfile(f):
                raise ValueError("Hochgeladene Datei nicht gefunden.")
            return ["--file", f], "System aktualisieren (Datei)"
        repo = st.get("update_repo") or ""
        if not repo:
            raise ValueError("Erst unter Einstellungen → System aktualisieren das GitHub-Repository eintragen.")
        return ["--github", repo, "--ref", st.get("update_ref") or "latest"], f"System aktualisieren ({repo})"
    if a == "restore":
        f = os.path.join(BACKUP_DIR, os.path.basename(str(b.get("backup") or "")))
        if not re.fullmatch(r"code-\d{8}-\d{6}\.tgz", os.path.basename(f)) or not os.path.isfile(f):
            raise ValueError("Sicherung nicht gefunden.")
        return ["--restore", f], "Vorherige Version wiederherstellen"
    raise ValueError("unbekannte Aktion")


def start_job(b):
    args, label = build_args(b)
    if job_state()["running"]:
        raise RuntimeError("Es läuft bereits ein Lauf aus dieser Seite.")
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, "web_last.log")
    rcf = path + ".rc"
    open(path, "w").close()
    if os.path.exists(rcf):
        os.remove(rcf)
    env = dict(os.environ, PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               ANSIBLE_FORCE_COLOR="0")
    # Exit-Code in eine Datei schreiben, damit das Ergebnis auch nach einem Neustart der Seite bekannt ist
    runner = SELFUPD if b.get("action") in ("selfupdate", "restore") else RUNNER
    cmd = ["bash", "-c", 'bash "$0" "$@" >>"$LOGF" 2>&1; echo $? >"$LOGF.rc"', runner] + args
    env["LOGF"] = path
    JOB.update(proc=None, unit=None, label=label + (" [Testlauf]" if "--check" in args else ""),
               started=datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S"), rc=None, file=path)
    if shutil.which("systemd-run"):
        # eigene systemd-Unit: der Lauf überlebt einen Neustart dieser Weboberfläche
        unit = "ansible-patch-web-run-" + datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        r = subprocess.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", f"--working-directory={BASE}",
                            "-E", f"PATH={env['PATH']}", "-E", "ANSIBLE_FORCE_COLOR=0", "-E", f"LOGF={path}"] + cmd,
                           capture_output=True, text=True)
        if r.returncode == 0:
            JOB["unit"] = unit
        else:
            sys.stderr.write("webadmin: systemd-run fehlgeschlagen, starte direkt: " + r.stderr.strip() + "\n")
    if not JOB["unit"]:
        JOB["proc"] = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, cwd=BASE, env=env, start_new_session=True)
    with open(JOB_FILE, "w") as f:
        json.dump({k: JOB[k] for k in ("unit", "label", "started", "file")}, f)


def job_state():
    if JOB["file"] is None and os.path.exists(JOB_FILE):
        try:   # nach einem Neustart der Seite den letzten Lauf wieder anzeigen
            with open(JOB_FILE) as f:
                JOB.update(json.load(f))
        except (OSError, ValueError):
            pass
    running = False
    if JOB["file"]:
        rcf = JOB["file"] + ".rc"
        if os.path.exists(rcf):
            try:
                JOB["rc"] = int(open(rcf).read().strip() or 1)
            except ValueError:
                JOB["rc"] = 1
        elif JOB["proc"] is not None:
            running = JOB["proc"].poll() is None
        elif JOB.get("unit"):
            r = subprocess.run(["systemctl", "is-active", JOB["unit"]], capture_output=True, text=True)
            running = r.stdout.strip() in ("active", "activating", "deactivating")
            if not running:
                JOB["rc"] = -1   # abgebrochen (z. B. VM-Neustart)
    st = {"running": running, "label": JOB["label"], "started": JOB["started"], "rc": JOB["rc"],
          "stopping": os.path.exists(os.path.join(BASE, "STOP")),
          "log": tail(JOB["file"]) if JOB["file"] else "", "source": "panel"}
    cur = current_run()
    if cur:   # läuft gerade ein Patch (Zeitplan, Konsole oder diese Seite)?
        st.update(running=True, label=cur["label"] + (" [Testlauf]" if cur.get("check") else ""),
                  started=cur["started"], since=cur["start"], step_since=cur.get("step_start"),
                  task=cur["task"], host=cur["host"], progress=cur["progress"])
        if not running:
            st.update(source="extern", log=tail(cur.get("log", ""))[-60000:], rc=None)
    return st


def current_run():
    path = os.path.join(BASE, "status", "current.json")
    try:
        with open(path) as f:
            cur = json.load(f)
        try:
            os.kill(int(cur["pid"]), 0)      # Prozess lebt noch?
        except PermissionError:
            pass                             # lebt (gehört root)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    cur["started"] = datetime.datetime.fromisoformat(cur["start"]).strftime("%d.%m.%Y %H:%M:%S")
    task, host = "", ""
    for line in reversed(tail(cur.get("log", ""), 300).splitlines()):
        if not task and line.startswith(("TASK [", "PLAY [")):
            task = line.split("[", 1)[1].rsplit("]", 1)[0]
        m = re.match(r"^(?:ok|changed|fatal|failed|skipping): \[([^\]]+)\]", line)
        if not host and m and m.group(1) != "localhost":
            host = m.group(1)
        if task and host:
            break
    cur["task"], cur["host"] = task, host
    cur["progress"] = run_progress(cur)
    return cur


def _step_log(cur):
    """Logteil des aktuellen Schritts (ab der letzten '=== … ===' Zeile)."""
    txt = tail(cur.get("log", ""), 20000)
    i = txt.rfind("\n=== ")
    return txt[i + 1:] if i >= 0 else txt


def avg_per_host(label):
    """Durchschnittliche Minuten pro Server aus früheren echten Läufen mit gleicher Bezeichnung."""
    vals = []
    base = re.sub(r" \[Testlauf\]$", "", label)
    for r in runs(200):
        try:
            if r.get("hosts") and not r.get("check") and r.get("run", "").split(" (")[0] == base.split(" (")[0]:
                m = (datetime.datetime.fromisoformat(r["end"]) - datetime.datetime.fromisoformat(r["start"])).total_seconds() / 60
                vals.append(m / r["hosts"])
        except (KeyError, ValueError, TypeError):
            pass
    vals = sorted(vals)[-10:]
    return vals[len(vals) // 2] if vals else (8.0 if "Proxmox" in label else 6.0)


def run_progress(cur):
    total = int(cur.get("total") or 0)
    seg = _step_log(cur)
    done, failed, in_task = set(), set(), False
    for line in seg.splitlines():
        if line.startswith("TASK ["):
            in_task = line.startswith("TASK [Ergebnis merken]")
            continue
        m = re.match(r"^(ok|changed|fatal|failed): \[([^\]]+)\]", line)
        if m:
            h = m.group(2).split(" -> ")[0]
            if m.group(1) in ("fatal", "failed"):
                failed.add(h)
            elif in_task:
                done.add(h)
        m = re.match(r"^(\S+)\s+: ok=\d+.*unreachable=([1-9])", line)
        if m:
            failed.add(m.group(1))
    finished = len(done | failed)
    try:
        elapsed = (datetime.datetime.now(datetime.timezone.utc)
                   - datetime.datetime.fromisoformat(cur.get("step_start") or cur["start"])).total_seconds() / 60
    except (ValueError, KeyError, TypeError):
        elapsed = 0
    if total and finished:
        eta = elapsed / finished * max(total - finished, 0)
    elif total:
        eta = max(avg_per_host(cur.get("label", "")) * total - elapsed, 1)
    else:
        eta = None
    return {"done": finished, "failed": len(failed), "total": total, "elapsed_min": round(elapsed),
            "eta_min": None if eta is None else max(round(eta), 0 if finished >= total else 1),
            "estimated": not finished}


def tail(path, n=400):
    try:
        with open(path, errors="replace") as f:
            lines = f.readlines()[-n:]
    except OSError:
        return ""
    return ANSI.sub("", "".join(lines))



def runs(limit=30):
    out = []
    try:
        with open(os.path.join(BASE, "status", "runs.jsonl")) as f:
            for line in f:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    out = out[-limit:][::-1]
    for i, r in enumerate(out):
        r["id"] = i
    return out


def run_log(i):
    rs = runs()
    if not 0 <= i < len(rs):
        raise ValueError("Lauf nicht gefunden")
    path = os.path.realpath(rs[i].get("log", ""))
    if not path.startswith(os.path.realpath(LOG_DIR) + os.sep):
        raise ValueError("Log nicht erlaubt")
    return tail(path, 2000)


PAGE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webadmin.html")
STATUS_JSON = os.path.join(BASE, "status", "status.json")
PAUSE_FILE = os.path.join(BASE, "PAUSE")


def page_id():
    """Kennung der Oberfläche: ändert sie sich (System aktualisiert), laden offene Browser-Tabs neu."""
    return str(int(os.path.getmtime(PAGE_FILE)))


def read_status(refresh=False):
    if refresh or not os.path.exists(STATUS_JSON):
        subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "status.py")], capture_output=True, timeout=120)
    try:
        with open(STATUS_JSON) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def overview(refresh=False):
    d = read_status(refresh)
    d.setdefault("summary", {})["paused"] = os.path.exists(PAUSE_FILE)
    counts = {}
    for srv in d.get("servers", []):
        counts[srv.get("mode")] = counts.get(srv.get("mode"), 0) + 1
    d["counts"] = counts
    d["window"] = "laut Zeitplan"
    d.update(alert_ways())
    j = job_state()
    j.pop("log", None)
    d["job"] = j
    return d


ALERT = {"t": 0.0, "d": {}}


def alert_ways():
    """Kommen kritische Meldungen an? email_ready/push_ready: True, False oder None (Apprise nicht erreichbar)."""
    if time.time() - ALERT["t"] > 60:
        s = notifier.load()
        try:
            urls = notifier.apprise_urls(s) if s.get("apprise_password") else []
            mail = [u for u in urls if u.startswith(("mailto://", "mailtos://"))]
            ALERT["d"] = {"email_ready": bool(mail),
                          "push_ready": len(urls) > len(mail)
                          or bool(s.get("notify_webhook_url") and s.get("notify_format") != "apprise")}
        except RuntimeError:
            ALERT["d"] = {"email_ready": None, "push_ready": None}
        ALERT["t"] = time.time()
    return ALERT["d"]


def services_get(host):
    """Stand vor und nach dem letzten Update (status/.services/<server>.json)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", host or "") or host.startswith("."):
        raise ValueError("ungültiger Servername")
    try:
        with open(os.path.join(BASE, "status", ".services", host + ".json")) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {"host": host, "saved": False}
    return dict(d, saved=True)


def schedule_get(start=None, n=3):
    first = datetime.datetime.strptime(start, "%Y-%m") if start else datetime.datetime.now().replace(day=1)
    p = plan.load()
    ov = overview()
    names = {}
    for srv in ov.get("servers", []):
        names.setdefault(srv.get("mode"), []).append(srv.get("name"))
    return {"plan": p, "events": plan.calendar_events(first, n, p), "web": setup.web_conf(),
            "counts": ov.get("counts", {}), "names": names}


def schedule_save(body):
    p = plan.load()
    if "waves" in body:
        p["waves"] = body["waves"]
    for ch in body.get("overrides", []):   # [{month, wave, value}]  value: "YYYY-MM-DDTHH:MM" | "skip" | null
        m, w, v = ch.get("month"), str(ch.get("wave")), ch.get("value")
        o = p["overrides"].setdefault(m, {})
        if v:
            o[w] = v
        else:
            o.pop(w, None)
    plan.save(p)
    subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "status.py")], capture_output=True)


STOP_FILE = os.path.join(BASE, "STOP")
SETTINGS_FILE = os.path.join(BASE, "settings.json")
notifier = load("notify", "notify.py")
livemod = load("live", "live.py")
certmod = load("certs", "certs.py")
vulnfix = load("vulnfix", "vulnfix.py")


def request_stop():
    if not current_run() and not job_state()["running"]:
        raise RuntimeError("Es läuft gerade kein Patch.")
    open(STOP_FILE, "a").close()


def kill_run():
    if not current_run() and not job_state()["running"]:
        raise RuntimeError("Es läuft gerade kein Patch.")
    r = subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "killrun.py")],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[-400:] or "Abbruch fehlgeschlagen")


def snapshots():
    try:
        with open(os.path.join(BASE, "status", "snapshots.json")) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {"generated": None, "guests": []}
    d["retention_days"] = int(notifier.load().get("snapshot_retention_days") or 7)
    return d


def mask(url):
    return url[:38] + "…" + url[-4:] if len(url) > 50 else url


def settings_get():
    s = notifier.load()
    url = s.get("notify_webhook_url") or ""
    return {"notify_url_set": bool(url), "notify_url_masked": mask(url), "notify_format": s.get("notify_format"),
            "apprise_url": notifier.APPRISE_URL, "apprise_ready": bool(s.get("apprise_password")),
            "notify_on": s.get("notify_on"), "snapshot_retention_days": int(s.get("snapshot_retention_days") or 7),
            "update_repo": s.get("update_repo") or "", "update_ref": s.get("update_ref") or "latest",
            "update_token_set": bool(s.get("update_token")),
            "warnings": {k: s.get(k) for k in ("alert_on", "disk_warn_pct", "cert_warn_days", "cert_hosts",
                                               "report_monthly", "report_channel")},
            "greenbone": {"enabled": bool(s.get("greenbone_enabled")), "mode": s.get("greenbone_mode") or "tls",
                          "host": s.get("greenbone_host") or "", "port": s.get("greenbone_port") or "",
                          "ssh": s.get("greenbone_ssh") or "", "ssh_cmd": s.get("greenbone_ssh_cmd") or "",
                          "socket": s.get("greenbone_socket") or "", "user": s.get("greenbone_user") or "",
                          "password_set": bool(s.get("greenbone_password"))}}


def greenbone_save(s, g):
    """Greenbone-Einstellungen prüfen und in settings übernehmen."""
    mode = g.get("mode") or "tls"
    if mode not in ("tls", "ssh", "socket"):
        raise ValueError("Greenbone: Verbindungsart ungültig")
    host, port = str(g.get("host") or "").strip(), str(g.get("port") or "").strip()
    ssh, cmd = str(g.get("ssh") or "").strip(), str(g.get("ssh_cmd") or "").strip()
    sock, user = str(g.get("socket") or "").strip(), str(g.get("user") or "").strip()
    if host and not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
        raise ValueError("Greenbone: Adresse ungültig")
    if port and not (port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("Greenbone: Port ungültig")
    if ssh and not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+", ssh):
        raise ValueError("Greenbone: SSH-Ziel im Format benutzer@host")
    if len(cmd) > 300 or "\n" in cmd:
        raise ValueError("Greenbone: Befehl zu lang")
    if sock and not re.fullmatch(r"/[A-Za-z0-9_./-]+", sock):
        raise ValueError("Greenbone: Socket-Pfad ungültig")
    if user and not re.fullmatch(r"[A-Za-z0-9_.@-]+", user):
        raise ValueError("Greenbone: Benutzername ungültig")
    if g.get("enabled") and mode == "tls" and not host:
        raise ValueError("Greenbone: Adresse fehlt")
    if g.get("enabled") and mode == "ssh" and not ssh:
        raise ValueError("Greenbone: SSH-Ziel fehlt")
    s.update(greenbone_enabled=bool(g.get("enabled")), greenbone_mode=mode, greenbone_host=host,
             greenbone_port=port, greenbone_ssh=ssh, greenbone_ssh_cmd=cmd, greenbone_socket=sock, greenbone_user=user)
    if g.get("password"):
        s["greenbone_password"] = str(g["password"])


def greenbone_test(b):
    r = subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "vulns.py"), "--greenbone-test"],
                       capture_output=True, text=True, timeout=90)
    if r.returncode == 0:
        return {"ok": True, "message": r.stdout.strip()[:300]}
    return {"ok": False, "message": ((r.stderr.strip().splitlines() or ["unbekannter Fehler"])[-1])[:300]}


GB = {"t": 0.0, "data": None}
GB_LOCK = threading.Lock()   # nur eine Abfrage gleichzeitig
GB_WAKE = threading.Event()
# merkt sich laufende Scans, damit ihr Ende auch nach einem Neustart erkannt wird
GB_FILE = os.environ.get("WEBADMIN_SCAN_STATE", "/var/lib/ansible-patch/greenbone-scan.json")


def scan_state(new=None):
    if new is None:
        try:
            with open(GB_FILE) as f:
                d = json.load(f)
            return {"active": list(d["active"]), "refresh": bool(d["refresh"])}
        except (OSError, ValueError, KeyError, TypeError):
            return {"active": [], "refresh": False}
    os.makedirs(os.path.dirname(GB_FILE), exist_ok=True)
    with open(GB_FILE + ".tmp", "w") as f:
        json.dump(new, f)
    os.replace(GB_FILE + ".tmp", GB_FILE)
    return new


def track_scans(running):
    """Ist ein vorher laufender Scan nicht mehr aktiv, sollen alle Server neu geprüft werden."""
    st, now = scan_state(), sorted(s["id"] for s in running)
    done = set(st["active"]) - set(now)
    if done or now != st["active"]:
        scan_state({"active": now, "refresh": st["refresh"] or bool(done)})
    if done:
        GB_WAKE.set()


def scan_watch():
    """Läuft im Hintergrund, auch ohne offenen Browser: nach dem Scan-Ende „Updates & Schwachstellen
    prüfen“ starten (Ergebnisse und ausstehende Updates neu einlesen, es wird nichts installiert)."""
    while True:
        wait = 300
        try:
            d = greenbone_scan()
            if d["running"]:
                wait = 60
            with GB_LOCK:
                due = scan_state()["refresh"]
            if due and d["enabled"]:
                wait = 60                       # läuft gerade etwas anderes: später noch einmal
                with LOCK:
                    if not job_state()["running"]:
                        start_job({"action": "vulns"})
                        with GB_LOCK:
                            scan_state(dict(scan_state(), refresh=False))
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"webadmin: Greenbone-Überwachung: {e}\n")
        GB_WAKE.wait(wait)
        GB_WAKE.clear()


def greenbone_scan(refresh=False):
    """Laufende Scans direkt aus Greenbone (kurz zwischengespeichert, da mehrere Browser fragen können).
    Ist Greenbone nicht erreichbar, bleibt der letzte bekannte Stand mit "error" erhalten."""
    asked = time.time()
    with GB_LOCK:
        if not notifier.load().get("greenbone_enabled"):
            GB.update(t=0.0, data=None)
            return {"enabled": False, "running": []}
        old = GB["data"]
        # während des Wartens frisch abgefragt -> auch bei refresh nicht noch einmal
        if old and (GB["t"] >= asked or (not refresh and time.time() - GB["t"] < (60 if old.get("error") else 15))):
            return old
        try:
            r = subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "vulns.py"), "--greenbone-status"],
                               capture_output=True, text=True, timeout=45)
            if r.returncode:
                raise RuntimeError((r.stderr.strip().splitlines() or ["unbekannter Fehler"])[-1])
            d = {"enabled": True, "running": json.loads(r.stdout),
                 "checked": datetime.datetime.now().isoformat(timespec="seconds")}
            track_scans(d["running"])
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            msg = "Greenbone antwortet nicht" if isinstance(e, subprocess.TimeoutExpired) else str(e)[:300]
            d = {"enabled": True, "running": (old or {}).get("running", []), "checked": (old or {}).get("checked"),
                 "error": msg}
        GB.update(t=time.time(), data=d)
        return d


def refuse_if_scanning():
    """Vor dem Start frisch nachsehen. Ist Greenbone nicht erreichbar, meldet der Lauf selbst den Fehler."""
    d = greenbone_scan(refresh=True)
    if d["running"] and not d.get("error"):
        s = d["running"][0]
        raise RuntimeError(f"In Greenbone läuft bereits ein Scan („{s['name']}“, {s['progress']} %).")


def status_file(name):
    try:
        with open(os.path.join(BASE, "status", name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def patch_info(st=None):
    """Je Server: darf er einzeln gepatcht werden, gibt es vorher einen Snapshot, und welche Server
    dürfen laut rules.json („separate“) nie gleichzeitig mit ihm aktualisiert werden?"""
    srv = (st or read_status()).get("servers", [])
    pins = setup.load_pins()
    rules = pins.load()
    out = {}
    for s in srv:
        n, ip = s.get("name"), s.get("ip")
        why = ("Proxmox-Hosts laufen über Welle 4" if s.get("mode") == "4" else
               "Die Ansible-VM läuft über Welle 1" if str(ip) in ("127.0.0.1", "localhost") else
               "SSH-Key fehlt" if s.get("key_ok") is False else None)
        partners = []
        for grp in rules["separate"]:
            if any(pins.matches(m, n, ip) for m in grp):
                partners += [{"name": o["name"], "status": (o.get("last") or {}).get("status"), "time": (o.get("last") or {}).get("time")}
                             for o in srv if o is not s and any(pins.matches(m, o.get("name"), o.get("ip")) for m in grp)]
        out[n] = {"ok": why is None, "why": why, "snapshot": s.get("type") in ("qemu", "lxc"), "partners": partners}
    return out


def vulns_get():
    d = status_file("vulns.json")
    info = patch_info() if d else {}
    for h in d.get("hosts", []):
        h["patch"] = info.get(h.get("name")) or {"ok": False, "why": "nicht im Update-Plan (Modus „nie“?)"}
        h["fixed"] = status_file(os.path.join("fixes", f"{h.get('name')}.json")) or None
        try:
            p = vulnfix.plan(h["name"], h)
            h["fixable"] = len(p["updates"]) + len(p["config"])
        except (SystemExit, KeyError, TypeError):
            h["fixable"] = 0
    return d


def fix_plan(name):
    """Was „Jetzt patchen“ bei diesem Server tun würde (für die Rückfrage im Panel)"""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise RuntimeError("ungültiger Servername")
    try:
        p = vulnfix.plan(name)
    except SystemExit as e:
        raise RuntimeError(str(e)) from e
    p["patch"] = patch_info().get(name) or {}
    p["paused"] = os.path.exists(PAUSE_FILE)
    p["greenbone"] = bool(notifier.load().get("greenbone_enabled"))
    return p


def vulns_history(days=90):
    since = (datetime.date.today() - datetime.timedelta(days=max(1, min(int(days), 800)))).isoformat()
    out = []
    try:
        with open(os.path.join(BASE, "status", "vulns-history.jsonl")) as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if e["date"] >= since:
                        out.append(e)
                except (ValueError, KeyError, TypeError):
                    pass
    except OSError:
        pass
    return out


def health():
    """Server-Zustand (aus der letzten Schwachstellen-Prüfung) und Zertifikate für die Übersicht."""
    v, c, s = status_file("vulns.json"), status_file("certs.json"), notifier.load()
    return {"generated": v.get("generated"), "disk_warn": int(s.get("disk_warn_pct") or 0) or 90,
            "cert_warn": int(s.get("cert_warn_days") or 0) or 14, "certs": c.get("certs", []), "certs_at": c.get("generated"),
            "servers": [{k: h.get(k) for k in ("name", "health", "reboot_required", "error", "time")} for h in v.get("hosts", [])]}


CHANNELS = ("all", "push", "email")


def warnings_save(s, w):
    """Einstellungen → Warnungen und Monatsbericht."""
    if w.get("alert_on") not in ("kritisch", "kev", "off"):
        raise ValueError("Auswahl für Lücken ungültig")
    if w.get("report_channel") not in CHANNELS:
        raise ValueError("Meldeweg ungültig")
    disk, cert = int(w.get("disk_warn_pct") or 0), int(w.get("cert_warn_days") or 0)
    if disk and not 50 <= disk <= 99:
        raise ValueError("Speicherplatz: 50 bis 99 Prozent (0 = aus)")
    if not 0 <= cert <= 60:
        raise ValueError("Zertifikate: 0 bis 60 Tage (0 = aus)")
    hosts = [x for x in re.split(r"[\s,;]+", str(w.get("cert_hosts") or "")) if x]
    if len(hosts) > 200:
        raise ValueError("Höchstens 200 Domains")
    for x in hosts:
        certmod.parse_target(x)
    s.update(alert_on=w["alert_on"], disk_warn_pct=disk, cert_warn_days=cert,
             cert_hosts=hosts, report_monthly=bool(w.get("report_monthly")), report_channel=w["report_channel"])


def cert_check():
    """Zertifikate im Hintergrund neu prüfen (dauert wenige Sekunden)."""
    subprocess.Popen([sys.executable, "-I", os.path.join(BASE, "scripts", "certs.py")], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def report_month(m):
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", str(m or "")):
        raise ValueError("Monat ungültig")
    return m


def report_send(b):
    r = subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "monthly.py"), "--send", "--month", report_month(b.get("month"))],
                       capture_output=True, text=True, timeout=150)
    if r.returncode:
        raise RuntimeError((r.stderr.strip().splitlines() or ["Senden fehlgeschlagen"])[-1][:300])


def settings_save(b):
    s = notifier.load()
    if "notify_webhook_url" in b:                      # leer = Benachrichtigung aus
        url = str(b["notify_webhook_url"] or "").strip()
        if url and not re.fullmatch(r"https?://[^\s'\"]+", url):
            raise ValueError("Webhook-URL ungültig (muss mit https:// beginnen).")
        s["notify_webhook_url"] = url
    if "notify_format" in b:
        if b["notify_format"] not in ("apprise", "discord", "text", "json"):
            raise ValueError("Format ungültig")
        s["notify_format"] = b["notify_format"]
    if "notify_on" in b:
        if b["notify_on"] not in ("error", "always", "never"):
            raise ValueError("Auswahl ungültig")
        s["notify_on"] = b["notify_on"]
    if "snapshot_retention_days" in b:
        d = int(b["snapshot_retention_days"])
        if not 1 <= d <= 90:
            raise ValueError("Aufbewahrung: 1 bis 90 Tage")
        s["snapshot_retention_days"] = d
    if "update_repo" in b:
        repo = str(b["update_repo"] or "").strip()
        repo = re.sub(r"^https?://github\.com/", "", repo).strip("/").removesuffix(".git")
        if repo and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("Repository im Format besitzer/name oder https://github.com/besitzer/name")
        s["update_repo"] = repo
    if "update_ref" in b:
        ref = str(b["update_ref"] or "latest").strip()
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", ref):
            raise ValueError("Branch/Tag ungültig")
        s["update_ref"] = ref
    if b.get("update_token") is not None and b.get("update_token") != "":
        s["update_token"] = "" if b["update_token"] == "-" else str(b["update_token"]).strip()
    if isinstance(b.get("warnings"), dict):
        warnings_save(s, b["warnings"])
    if isinstance(b.get("greenbone"), dict):
        greenbone_save(s, b["greenbone"])
        GB.update(t=0.0, data=None)                    # neue Zugangsdaten -> neu abfragen
    tmp = SETTINGS_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(s, f, indent=2, ensure_ascii=False)
    os.replace(tmp, SETTINGS_FILE)
    if isinstance(b.get("warnings"), dict):
        cert_check()


def notify_test(b):
    s = notifier.load()
    if b.get("notify_webhook_url"):                    # noch ungespeicherte URL testen
        s["notify_webhook_url"] = str(b["notify_webhook_url"]).strip()
    for k in ("notify_format",):
        if b.get(k):
            s[k] = b[k]
    notifier.send("Testnachricht", "Die Benachrichtigung vom Patch-Panel funktioniert. ✔", s)


APPRISE_KEY = notifier.APPRISE_URL.rsplit("/", 1)[1]


_apprise = notifier.apprise
_apprise_urls = notifier.apprise_urls


def apprise_targets():
    urls = _apprise_urls()
    mail = next((m for m in map(mail_parse, urls) if m), None)
    push = next((u for u in urls if u.startswith(PUSH)), "")
    pu = urllib.parse.urlsplit(push)

    def label(u):
        if u.startswith(MAIL):
            m = mail_parse(u)
            return "E-Mail an " + m["to"] if m else "E-Mail"
        return "Push (Bark)" if u.startswith(PUSH) else u.split("://")[0] + "://" + u.split("://", 1)[1][:6] + "…"
    return {"targets": [label(u) for u in urls], "ok": True,
            "push": {"server": ("https://" if pu.scheme == "barks" else "http://") + pu.netloc,
                     "key": pu.path.strip("/").split("/")[0]} if push else None,
            "email": {k: mail[k] for k in ("account", "user", "to", "smtp", "port")} if mail else None}


def apprise_targets_save(b):
    urls = [u.strip() for u in re.split(r"[\s,]+", str(b.get("urls") or "")) if u.strip()]
    try:   # E-Mail und Push (eigene Bereiche im Panel) beim Speichern der übrigen Ziele behalten
        old = _apprise_urls()
        for kind in (("mailto://", "mailtos://"), PUSH):
            if not any(x.startswith(kind) for x in urls):
                urls += [u for u in old if u.startswith(kind)]
    except RuntimeError:
        pass
    for u in urls:
        if not re.fullmatch(r"[a-z][a-z0-9+]*://\S+", u):
            raise ValueError(f"Keine gültige Apprise-URL: {u[:40]}")
    _apprise_store(urls)


def _apprise_store(urls):
    """Ziele wörtlich als Konfigurationstext ablegen. Über "urls" gespeichert schreibt Apprise die Adressen um
    und kürzt dabei den SMTP-Benutzer „name@domain“ auf „name“, dann lehnt der Mailserver die Anmeldung ab."""
    urls = [mail_url(m) if (m := mail_parse(u)) else u for u in urls]
    if urls:
        code, txt = _apprise(f"/add/{APPRISE_KEY}", {"config": "\n".join(urls), "format": "text"})
    else:
        code, txt = _apprise(f"/del/{APPRISE_KEY}")
    if code not in (200, 204) and (urls or code != 404):
        raise RuntimeError(f"Apprise hat die Ziele abgelehnt (HTTP {code}): {txt[:300]}")


def apprise_repair(tries=20, wait=15):
    """Einmal nach dem Start: ein von Apprise umgeschriebenes E-Mail-Ziel wieder mit vollem Benutzer ablegen."""
    for _ in range(tries):
        try:
            urls = _apprise_urls()
            if any(urllib.parse.urlsplit(u).username for u in urls if mail_parse(u)):
                _apprise_store(urls)
                print("E-Mail-Ziel in Apprise repariert (SMTP-Benutzer war gekürzt)", flush=True)
            return
        except Exception:   # Container startet evtl. noch
            time.sleep(wait)


MAIL = ("mailto://", "mailtos://")


def mail_parse(url):
    """E-Mail-Ziel aus dem Panel in seine Felder zerlegen, auch in der von Apprise umgeschriebenen Form
    (mailtos://name:pass@domain/empfänger?smtp=…&from=Patch-Management). Andere Ziele -> None."""
    if not url.startswith(MAIL):
        return None
    u = urllib.parse.urlsplit(url)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not q.get("from", "").startswith("Patch-Management"):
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
            user = acc                      # gekürzten Benutzer wiederherstellen
        to = ",".join(un(x) for x in u.path.split("/") if x) or q.get("to", "") or acc   # ohne Empfänger = an den Absender
    return {"account": acc, "user": user, "password": pw, "to": to, "smtp": q.get("smtp", ""),
            "port": str(u.port or ("465" if q.get("mode") == "ssl" else ""))}


def mail_url(m):
    q = urllib.parse.quote
    return (f"mailtos://{m['account'].split('@', 1)[1]}" + (f":{m['port']}" if m["port"] else "") + "/?"
            + f"user={q(m['user'], safe='')}&pass={q(m['password'], safe='')}&from={q('Patch-Management<' + m['account'] + '>', safe='')}"
            + f"&to={q(m['to'], safe='@')}&smtp={m['smtp']}" + ("&mode=ssl" if m["port"] == "465" else ""))


EMAIL_RE = r"[^@\s<>,;'\"]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"


def email_save(b):
    """E-Mail-Ziel (mailtos://…) in Apprise anlegen/ersetzen; leeres Konto = E-Mail entfernen."""
    acc = str(b.get("account") or "").strip()
    others = [u for u in _apprise_urls() if not u.startswith(("mailto://", "mailtos://"))]
    if not acc:
        urls = others
    else:
        if not re.fullmatch(EMAIL_RE, acc):
            raise ValueError("Absender muss eine E-Mail-Adresse sein.")
        user = str(b.get("user") or "").strip() or acc
        if re.search(r"\s", user):
            raise ValueError("Benutzername ungültig")
        to = [t.strip() for t in re.split(r"[,;\s]+", str(b.get("to") or acc)) if t.strip()]
        for t in to:
            if not re.fullmatch(EMAIL_RE, t):
                raise ValueError(f"Ungültige Empfänger-Adresse: {t}")
        pw = str(b.get("password") or "")
        if not pw and b.get("keep_password"):
            pw = next((m["password"] for m in map(mail_parse, _apprise_urls()) if m), "")
        if not pw:
            raise ValueError("SMTP-Passwort fehlt.")
        smtp = str(b.get("smtp") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z0-9-]+", smtp):
            raise ValueError("SMTP-Server fehlt oder ungültig (z. B. smtp.gmail.com)")
        port = str(b.get("port") or "").strip()
        if port and not port.isdigit():
            raise ValueError("Port ungültig")
        urls = others + [mail_url({"account": acc, "user": user, "password": pw, "to": ",".join(to), "smtp": smtp, "port": port})]
    _apprise_store(urls)


PUSH = ("bark://", "barks://")
# leise: Meldung erscheint auf dem Display, aber ohne Ton
PUSH_ARGS = "?sound=silence&level=active&group=Patch-Management"


def push_save(b):
    """Push aufs iPhone über die App Bark: Ziel in Apprise anlegen/ersetzen; leerer Schlüssel = entfernen.
    Als Schlüssel geht auch die ganze Adresse aus der App (https://api.day.app/SCHLÜSSEL/...)."""
    key, server = str(b.get("key") or "").strip(), str(b.get("server") or "").strip() or "https://api.day.app"
    m = re.match(r"(https?://[^/\s]+)/([^/\s?]+)", key)
    if m:
        server, key = m.groups()
    urls = [u for u in _apprise_urls() if not u.startswith(PUSH)]
    if key:
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", key):
            raise ValueError("Geräteschlüssel ungültig. In der App Bark steht er in der Adresse nach api.day.app/")
        m = re.fullmatch(r"(https?)://([A-Za-z0-9.-]+(?::\d{1,5})?)/?", server)
        if not m:
            raise ValueError("Server im Format https://api.day.app")
        urls.append(f"{'barks' if m.group(1) == 'https' else 'bark'}://{m.group(2)}/{key}/{PUSH_ARGS}")
    _apprise_store(urls)


def push_test(b):
    urls = [u for u in _apprise_urls() if u.startswith(PUSH)]
    if not urls:
        raise RuntimeError("Erst den Bark-Schlüssel speichern.")
    code, txt = _apprise("/notify/", {"urls": " ".join(urls), "title": "[Proxmox-Patch] Testnachricht", "body": "Push vom Patch-Panel funktioniert."})
    if code != 200:
        raise RuntimeError("Bark hat die Nachricht nicht angenommen. Schlüssel und Server prüfen.")


def change_password(b):
    new = str(b.get("new") or "")
    if len(new) < 10:
        raise ValueError("Das neue Passwort braucht mindestens 10 Zeichen.")
    if new != b.get("repeat"):
        raise ValueError("Die beiden Passwörter stimmen nicht überein.")
    if not re.fullmatch(r"[A-Za-z0-9!#%+,\-./:=?@^_~]+", new):
        raise ValueError("Erlaubt sind Buchstaben, Ziffern und !#%+,-./:=?@^_~")
    with open(ENV_FILE) as f:
        lines = [x for x in f.read().splitlines() if not x.startswith(("WEB_PASSWORD=", "SEMAPHORE_ADMIN_PASSWORD="))]
    lines.append("WEB_PASSWORD=" + new)
    tmp = ENV_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, ENV_FILE)


def set_pause(on):
    if on:
        open(PAUSE_FILE, "a").close()
    elif os.path.exists(PAUSE_FILE):
        os.remove(PAUSE_FILE)



# ---------------------------------------------------------------- Optionen je Server
PKG_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def hostopts_load():
    try:
        with open(HOSTOPTS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def hostopts_save(b):
    name = str(b.get("name") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("ungültiger Servername")
    hold = [x.strip().lower() for x in (b.get("hold") or []) if str(x).strip()]
    for x in hold:
        if not PKG_RE.fullmatch(x):
            raise ValueError(f"ungültiger Paketname: {x}")
    skip = []
    for x in (b.get("skip") or []):
        x = str(x).strip().replace(" ", "")
        if not x:
            continue
        parts = x.split("..")
        if len(parts) > 2 or not all(DATE_RE.fullmatch(p) for p in parts):
            raise ValueError(f"Datum ungültig: {x} (JJJJ-MM-TT oder JJJJ-MM-TT..JJJJ-MM-TT)")
        for p in parts:
            datetime.date.fromisoformat(p)
        if len(parts) == 2 and parts[0] > parts[1]:
            raise ValueError(f"Zeitraum verkehrt herum: {x}")
        skip.append(x)
    d = hostopts_load()
    ign = [str(x).strip() for x in (b["svc_ignore"] or []) if str(x).strip()] if "svc_ignore" in b \
        else d.get(name, {}).get("svc_ignore", [])
    for x in ign:
        if len(x) > 120 or not re.fullmatch(r"[\w .:@/()*?+-]+", x):
            raise ValueError(f"ungültiger Eintrag: {x[:40]}")
    if hold or skip or ign:
        d[name] = {"hold": sorted(set(hold)), "skip": sorted(set(skip)), "svc_ignore": sorted(set(ign))}
    else:
        d.pop(name, None)
    tmp = HOSTOPTS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)
    os.replace(tmp, HOSTOPTS)


# ---------------------------------------------------------------- Statistik
STEP_NAMES = {"apt_update": "Paketquellen", "snapshot": "Snapshot", "install": "Installation",
              "docker": "Docker", "reboot_check": "Neustart + Prüfung"}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def stats(months=6):
    months = max(1, min(int(months), 24))
    today = datetime.date.today()
    keys = []
    y, m = today.year, today.month
    for _ in range(months):
        keys.append(f"{y:04d}-{m:02d}")
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    keys.reverse()
    per_month = {k: {"month": k, "runs": 0, "runs_error": 0, "updates": 0, "errors": 0, "packages": 0,
                     "reboots": 0, "minutes": 0.0} for k in keys}
    hosts = {}
    hist = []
    try:
        with open(os.path.join(BASE, "status", "history.jsonl")) as f:
            for line in f:
                try:
                    hist.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    for h in hist:
        k = str(h.get("time", ""))[:7]
        if k not in per_month:
            continue
        pm = per_month[k]
        st = h.get("status")
        e = hosts.setdefault(h.get("host", "?"), {"host": h.get("host", "?"), "updates": 0, "errors": 0, "skipped": 0,
                                                  "packages": 0, "durations": [], "steps": {}, "last_error": None, "last": None})
        e["last"] = max(e["last"] or "", h.get("time") or "")
        if st == "skipped":
            e["skipped"] += 1
            continue
        if st == "error":
            pm["errors"] += 1
            e["errors"] += 1
            e["last_error"] = h.get("time")
            continue
        pm["updates"] += 1
        e["updates"] += 1
        pkg = int(_num(h.get("packages")) or 0)
        pm["packages"] += pkg
        e["packages"] += pkg
        if h.get("reboot") == "done":
            pm["reboots"] += 1
        d = _num(h.get("duration"))
        if d is not None:
            e["durations"].append(d)
        for sk, sv in (h.get("steps") or {}).items():
            v = _num(sv)
            if v is not None and sk in STEP_NAMES:
                e["steps"].setdefault(sk, []).append(v)
    for r in runs(200):
        k = str(r.get("start", ""))[:7]
        if k in per_month and not r.get("check"):
            per_month[k]["runs"] += 1
            if r.get("result") == "error":
                per_month[k]["runs_error"] += 1
            try:
                per_month[k]["minutes"] += (datetime.datetime.fromisoformat(r["end"])
                                            - datetime.datetime.fromisoformat(r["start"])).total_seconds() / 60
            except (KeyError, ValueError, TypeError):
                pass
    out_hosts = []
    for e in hosts.values():
        n = e["updates"] + e["errors"]
        ds = e.pop("durations")
        steps = {k: round(sum(v) / len(v)) for k, v in e.pop("steps").items() if v}
        e.update(error_rate=round(100 * e["errors"] / n) if n else 0,
                 avg_min=round(sum(ds) / len(ds) / 60, 1) if ds else None,
                 max_min=round(max(ds) / 60, 1) if ds else None, steps=steps,
                 slowest=STEP_NAMES[max(steps, key=steps.get)] if steps else None)
        out_hosts.append(e)
    out_hosts.sort(key=lambda x: (-(x["avg_min"] or 0), x["host"]))
    for pm in per_month.values():
        pm["minutes"] = round(pm["minutes"])
    tot = {k: sum(pm[k] for pm in per_month.values()) for k in ("runs", "runs_error", "updates", "errors", "packages", "reboots")}
    n = tot["updates"] + tot["errors"]
    tot["error_rate"] = round(100 * tot["errors"] / n) if n else 0
    return {"months": list(per_month.values()), "hosts": out_hosts, "total": tot, "step_names": STEP_NAMES,
            "has_history": bool(hist)}


# ---------------------------------------------------------------- System aktualisieren
GH_CACHE = {"t": 0, "key": None, "data": None}


def _gh_error(e):
    """Verständliche Meldung zu einem fehlgeschlagenen GitHub-Abruf."""
    code = getattr(e, "code", None)
    if code == 429 or (code == 403 and "rate limit" in str(e).lower()):
        return "GitHub-Abfragelimit erreicht. Bitte in etwa einer Stunde erneut versuchen oder einen Token eintragen."
    if code == 404:
        return "Repository, Branch oder ansible/VERSION nicht gefunden. Schreibweise prüfen, bei privatem Repository einen Token eintragen."
    if code in (401, 403):
        return f"GitHub verweigert den Zugriff (HTTP {code}). Token prüfen."
    return f"GitHub nicht erreichbar: {e}"


def _gh_latest(repo, ref, token, fresh=False):
    """Neueste Version auf GitHub (Release-Tag bzw. ansible/VERSION im Branch).
    1 Stunde zwischengespeichert (Fehler 5 Min.); fresh = neu fragen, höchstens alle 15 Sekunden.
    Ohne Token über github.com/raw.githubusercontent.com, weil api.github.com nur 60 Abfragen je Stunde erlaubt."""
    key = (repo, ref, bool(token))
    old = GH_CACHE["data"]
    keep = 15 if fresh else 3600 if (old or {}).get("ok") else 300
    if GH_CACHE["key"] == key and time.time() - GH_CACHE["t"] < keep:
        return old
    import urllib.request

    def get(url, **hdr):
        h = {"User-Agent": "ansible-patch-selfupdate", "Cache-Control": "no-cache", **hdr}
        if token:
            h["Authorization"] = "Bearer " + token
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=10) as r:
            return r.geturl(), r.read().decode()
    data = {"ok": False}
    try:
        if ref == "latest":
            if token:
                try:
                    j = json.loads(get(f"https://api.github.com/repos/{repo}/releases/latest")[1])
                    data = {"ok": True, "version": j.get("tag_name", "").lstrip("v"), "tag": j.get("tag_name"),
                            "notes": (j.get("body") or "")[:3000], "url": j.get("html_url"), "date": j.get("published_at")}
                except urllib.error.HTTPError as e:
                    if e.code != 404:
                        raise
            else:   # leitet auf /releases/tag/<tag> um, ohne Releases auf /releases
                url = get(f"https://github.com/{repo}/releases/latest")[0]
                if "/releases/tag/" in url:
                    tag = urllib.parse.unquote(url.split("/releases/tag/", 1)[1])
                    data = {"ok": True, "version": tag.lstrip("v"), "tag": tag, "notes": "", "url": url}
            ref = ""
        if not data["ok"]:
            if token:
                v = get(f"https://api.github.com/repos/{repo}/contents/ansible/VERSION" + (f"?ref={ref}" if ref else ""),
                        Accept="application/vnd.github.raw")[1]
            else:
                v = get(f"https://raw.githubusercontent.com/{repo}/{ref or 'HEAD'}/ansible/VERSION")[1]
            data = {"ok": True, "version": v.strip(), "tag": ref or "Standard-Branch", "notes": "", "url": f"https://github.com/{repo}"}
    except Exception as e:  # noqa: BLE001
        data = {"ok": False, "error": _gh_error(e)}
    data["checked"] = datetime.datetime.now().strftime("%H:%M")
    GH_CACHE.update(t=time.time(), key=key, data=data)
    return data


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def selfupdate_info(check=False):
    s = notifier.load()
    try:
        cur = open(os.path.join(BASE, "VERSION")).read().strip()
    except OSError:
        cur = "unbekannt"
    try:
        last = json.load(open(os.path.join(BASE, "status", "selfupdate.json")))
    except (OSError, ValueError):
        last = None
    backups = []
    try:
        for f in sorted(os.listdir(BACKUP_DIR), reverse=True):
            if re.fullmatch(r"code-\d{8}-\d{6}\.tgz", f):
                st = os.stat(os.path.join(BACKUP_DIR, f))
                backups.append({"file": f, "size": st.st_size,
                                "time": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="minutes")})
    except OSError:
        pass
    d = {"version": cur, "repo": s.get("update_repo") or "", "ref": s.get("update_ref") or "latest",
         "last": last, "backups": backups[:5], "latest": None}
    if d["repo"]:
        lt = _gh_latest(d["repo"], d["ref"], s.get("update_token") or "", fresh=check)
        if lt.get("ok"):
            lt["newer"] = _vtuple(lt.get("version")) > _vtuple(cur)
            lt["older"] = _vtuple(lt.get("version")) < _vtuple(cur)
        d["latest"] = lt
    return d


MAX_UPLOAD = 50 * 1024 * 1024


def save_upload(name, rfile, length):
    name = os.path.basename(name or "")
    if not re.fullmatch(r"[A-Za-z0-9_. ()-]+\.(sh|tgz|tar\.gz|zip)", name):
        raise ValueError("Erlaubt: install-ansible-proxmox.sh, .tar.gz oder .zip")
    if not 0 < length <= MAX_UPLOAD:
        raise ValueError("Datei zu groß (max. 50 MB) oder leer.")
    os.makedirs(UPLOAD_DIR, mode=0o700, exist_ok=True)
    for old in os.listdir(UPLOAD_DIR):          # nur die letzte Datei behalten
        os.remove(os.path.join(UPLOAD_DIR, old))
    name = name.replace(" ", "_")
    path = os.path.join(UPLOAD_DIR, name)
    left = length
    with open(path, "wb") as f:
        while left:
            chunk = rfile.read(min(65536, left))
            if not chunk:
                raise ValueError("Upload abgebrochen")
            f.write(chunk)
            left -= len(chunk)
    return name


# ---------------------------------------------------------------- Nur-Lesen-Zugang
def viewer_password():
    try:
        with open(ENV_FILE) as f:
            for line in f:
                if line.startswith("VIEW_PASSWORD="):
                    return line.split("=", 1)[1].strip() or None
    except OSError:
        pass
    return None


def set_viewer(b):
    new = str(b.get("password") or "")
    if not b.get("remove"):
        if len(new) < 8:
            raise ValueError("Das Passwort braucht mindestens 8 Zeichen.")
        if not re.fullmatch(r"[A-Za-z0-9!#%+,\-./:=?@^_~]+", new):
            raise ValueError("Erlaubt sind Buchstaben, Ziffern und !#%+,-./:=?@^_~")
        if new == admin_password():
            raise ValueError("Bitte ein anderes Passwort als das Admin-Passwort wählen.")
    with open(ENV_FILE) as f:
        lines = [x for x in f.read().splitlines() if not x.startswith("VIEW_PASSWORD=")]
    if not b.get("remove"):
        lines.append("VIEW_PASSWORD=" + new)
    tmp = ENV_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, ENV_FILE)


# nur für Admin (Nur-Lesen-Benutzer "ansicht" bekommt 403)
ADMIN_ONLY_GET = ("/api/settings", "/api/apprise", "/api/selfupdate")


class H(BaseHTTPRequestHandler):
    role = None

    def auth(self, admin=False):
        pw, vpw = admin_password(), viewer_password()
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Basic "):
            try:
                u, p = base64.b64decode(hdr[6:]).decode().split(":", 1)
                if pw and u == "admin" and hmac.compare_digest(p, pw):
                    self.role = "admin"
                    return True
                if vpw and u == "ansicht" and hmac.compare_digest(p, vpw):
                    self.role = "viewer"
                    if admin:
                        self.send(403, json.dumps({"error": "Nur-Lesen-Zugang: keine Änderungen erlaubt."}, ensure_ascii=False))
                        return False
                    return True
            except Exception:  # noqa: BLE001
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Patch-Plan"')
        self.end_headers()
        return False

    def send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        path, refresh = url.path, "refresh=1" in url.query
        if not self.auth(admin=path in ADMIN_ONLY_GET):
            return
        try:
            if path in ("/", "/index.html"):
                with open(PAGE_FILE, encoding="utf-8") as f:
                    return self.send(200, f.read().replace("__PAGE_ID__", page_id()), "text/html")
            if path == "/api/servers":
                with LOCK:
                    return self.send(200, json.dumps(collect(refresh), ensure_ascii=False))
            if path == "/api/overview":
                return self.send(200, json.dumps(overview(refresh), ensure_ascii=False))
            if path == "/api/schedule":
                q = urllib.parse.parse_qs(url.query)
                return self.send(200, json.dumps(schedule_get(q.get("from", [None])[0], int(q.get("n", ["3"])[0])),
                                                 ensure_ascii=False))
            if path == "/api/job":
                return self.send(200, json.dumps(dict(job_state(), page=page_id()), ensure_ascii=False))
            if path == "/api/snapshots":
                return self.send(200, json.dumps(snapshots(), ensure_ascii=False))
            if path == "/api/settings":
                return self.send(200, json.dumps(settings_get(), ensure_ascii=False))
            if path == "/api/apprise":
                try:
                    return self.send(200, json.dumps(apprise_targets(), ensure_ascii=False))
                except RuntimeError as e:
                    return self.send(200, json.dumps({"ok": False, "error": str(e), "targets": []}, ensure_ascii=False))
            if path == "/api/live":
                q = urllib.parse.parse_qs(url.query)
                h = q.get("host", [""])[0]
                if not h:
                    cur = current_run() or {}
                    return self.send(200, json.dumps({"name": cur.get("host") or "", "server": None, "web": None,
                                                      "urls": livemod.load_urls()}, ensure_ascii=False))
                d = livemod.live(h)
                d["urls"] = livemod.load_urls()
                return self.send(200, json.dumps(d, ensure_ascii=False))
            if path == "/api/whoami":
                return self.send(200, json.dumps({"role": self.role, "viewer_set": bool(viewer_password())}))
            if path == "/api/services":
                q = urllib.parse.parse_qs(url.query)
                return self.send(200, json.dumps(services_get(q.get("host", [""])[0]), ensure_ascii=False))
            if path == "/api/vulns":
                return self.send(200, json.dumps(vulns_get(), ensure_ascii=False))
            if path == "/api/vulns-history":
                q = urllib.parse.parse_qs(url.query)
                return self.send(200, json.dumps(vulns_history(q.get("days", ["90"])[0])))
            if path == "/api/health":
                return self.send(200, json.dumps(health(), ensure_ascii=False))
            if path == "/api/patch-info":
                q = urllib.parse.parse_qs(url.query)
                return self.send(200, json.dumps(patch_info().get(q.get("server", [""])[0]) or {}, ensure_ascii=False))
            if path == "/api/fix-plan":
                q = urllib.parse.parse_qs(url.query)
                try:
                    return self.send(200, json.dumps(fix_plan(q.get("server", [""])[0]), ensure_ascii=False))
                except RuntimeError as e:
                    return self.send(409, json.dumps({"error": str(e)}, ensure_ascii=False))
            if path == "/api/report":
                q = urllib.parse.parse_qs(url.query)
                r = subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "monthly.py"), "--html", "--month",
                                    report_month(q.get("month", [""])[0])], capture_output=True, text=True, timeout=60, check=True)
                return self.send(200, "<!DOCTYPE html><meta charset=utf-8><title>Monatsbericht</title>" + r.stdout, "text/html")
            if path == "/api/greenbone-scan":
                return self.send(200, json.dumps(greenbone_scan(refresh), ensure_ascii=False))
            if path == "/api/stats":
                q = urllib.parse.parse_qs(url.query)
                return self.send(200, json.dumps(stats(q.get("months", ["6"])[0]), ensure_ascii=False))
            if path == "/api/selfupdate":
                return self.send(200, json.dumps(selfupdate_info("check=1" in url.query), ensure_ascii=False))
            if path == "/api/runs":
                return self.send(200, json.dumps(runs(), ensure_ascii=False))
            if path.startswith("/api/runlog/"):
                try:
                    return self.send(200, run_log(int(path.rsplit("/", 1)[1])), "text/plain")
                except ValueError as e:
                    return self.send(404, json.dumps({"error": str(e)}, ensure_ascii=False))
            self.send(404, '{"error":"not found"}')
        except (BrokenPipeError, ConnectionResetError):
            pass
        except BaseException as e:  # noqa: BLE001  (auch sys.exit aus setup-servers)
            try:
                self.send(500, json.dumps({"error": str(e) or type(e).__name__}, ensure_ascii=False))
            except OSError:
                pass

    def do_POST(self):
        if not self.auth(admin=True):
            return
        if self.path.startswith("/api/upload"):
            try:
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                name = save_upload(q.get("name", [""])[0], self.rfile, int(self.headers.get("Content-Length", 0)))
                return self.send(200, json.dumps({"ok": True, "file": name}))
            except (ValueError, OSError) as e:
                self.close_connection = True
                return self.send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
        if self.path == "/api/schedule":
            try:
                n = int(self.headers.get("Content-Length", 0))
                with LOCK:
                    schedule_save(json.loads(self.rfile.read(n) or b"{}"))
                return self.send(200, '{"ok":true}')
            except (ValueError, KeyError, TypeError) as e:
                return self.send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
        posts = {"/api/stop": lambda b: request_stop(), "/api/kill": lambda b: kill_run(), "/api/settings": settings_save,
                 "/api/notify-test": notify_test, "/api/password": change_password, "/api/apprise": apprise_targets_save, "/api/email": email_save,
                 "/api/push": push_save, "/api/push-test": push_test, "/api/report-send": report_send,
                 "/api/weburl": lambda b: livemod.save_url(b.get("host"), b.get("url")),
                 "/api/hostopts": hostopts_save, "/api/viewer": set_viewer}
        if self.path in posts:
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
                if self.path in ("/api/settings", "/api/password", "/api/viewer"):
                    with SLOCK:
                        posts[self.path](body)
                else:
                    posts[self.path](body)
                ALERT["t"] = 0.0                       # Meldewege könnten sich geändert haben
                return self.send(200, '{"ok":true}')
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as e:  # noqa: BLE001
                return self.send(400, json.dumps({"error": str(e) or type(e).__name__}, ensure_ascii=False))
        if self.path == "/api/greenbone-test":
            try:
                return self.send(200, json.dumps(greenbone_test({}), ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                return self.send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
        if self.path == "/api/pause":
            try:
                n = int(self.headers.get("Content-Length", 0))
                set_pause(bool(json.loads(self.rfile.read(n) or b"{}").get("on")))
                return self.send(200, '{"ok":true}')
            except (OSError, ValueError) as e:
                return self.send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
        if self.path == "/api/run":
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
                if body.get("action") == "gbscan":
                    refuse_if_scanning()
                with LOCK:
                    start_job(body)
                return self.send(200, '{"ok":true}')
            except (ValueError, RuntimeError) as e:
                return self.send(409, json.dumps({"error": str(e)}, ensure_ascii=False))
        if self.path != "/api/servers":
            return self.send(404, '{"error":"not found"}')
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            with LOCK:
                save(body.get("changes", []))
            self.send(200, '{"ok":true}')
        except (BrokenPipeError, ConnectionResetError):
            pass
        except BaseException as e:  # noqa: BLE001
            try:
                self.send(400, json.dumps({"error": str(e) or type(e).__name__}, ensure_ascii=False))
            except OSError:
                pass

    def log_message(self, fmt, *args):  # Format wird von fail2ban (Filter ansible-patch-web) ausgewertet
        sys.stderr.write(f"webadmin: {self.client_address[0]} " + (fmt % args) + "\n")


if __name__ == "__main__":
    print(f"Patch-Plan Weboberfläche auf Port {PORT}")
    threading.Thread(target=warm, daemon=True).start()
    threading.Thread(target=scan_watch, daemon=True).start()
    threading.Thread(target=apprise_repair, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
