#!/usr/bin/env python3
"""
vulns.py – bewertet die ausstehenden Updates aller Server und führt sie mit
Schwachstellen-Daten zusammen. Läuft in der Ansible-VM (nach playbooks/pending.yml).

Quellen (werden heruntergeladen und zwischengespeichert in /var/lib/ansible-patch/cve):
  * OSV.dev            – CVEs zu Debian-/Ubuntu-Paketen (welche CVEs schließt das Update?)
  * dnf updateinfo     – CVEs und Schweregrad bei RHEL/Rocky/Alma (kommt direkt vom Server)
  * Microsoft MSRC     – CVRF-Dokumente der letzten Monate: KB-Nummer -> CVEs, Schweregrad, ausgenutzt?
  * CISA KEV           – Liste aktiv ausgenutzter Schwachstellen (Known Exploited Vulnerabilities)
  * Greenbone/OpenVAS  – Ergebnisse der letzten Scans je IP (GMP), optional

Ergebnis: status/vulns.json (Panel-Reiter „Schwachstellen“, status.json für Dashboards)
          status/vulns-history.jsonl (ein Eintrag je Tag für das Verlaufs-Diagramm)

Aufruf:
  vulns.py                 bewerten (Standard)
  vulns.py --offline       nur Zwischenspeicher verwenden, nichts herunterladen
  vulns.py --greenbone-push   Server-Liste als Ziel (+ Aufgabe) in Greenbone anlegen/aktualisieren
  vulns.py --greenbone-scan   zusätzlich den Scan in Greenbone starten
  vulns.py --greenbone-recheck NAME  nur diesen einen Server neu scannen (nach „Jetzt patchen“)
  vulns.py --greenbone-status laufende Greenbone-Scans als JSON ausgeben (für das Panel)
  vulns.py --greenbone-test   nur die Verbindung zu Greenbone prüfen
"""
import argparse
import datetime
import glob
import importlib.util
import json
import math
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
PENDING = os.path.join(STATUS, "pending")
OUT = os.path.join(STATUS, "vulns.json")
HISTORY = os.path.join(STATUS, "vulns-history.jsonl")
SETTINGS = os.path.join(BASE, "settings.json")
CACHE = os.environ.get("CVE_CACHE", "/var/lib/ansible-patch/cve")
UA = "proxmox-patch-management/vulns (+https://github.com)"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MSRC_LIST = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

_spec = importlib.util.spec_from_file_location("erklaerung", os.path.join(os.path.dirname(os.path.abspath(__file__)), "erklaerung.py"))
de = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(de)

LEVELS = ["kritisch", "hoch", "mittel", "niedrig", "unbekannt"]
OFFLINE = False
NOTES = []


def log(msg):
    print(f"[vulns] {msg}", flush=True)


# --------------------------------------------------------------------------
#  Download mit Zwischenspeicher
# --------------------------------------------------------------------------
def _cache_path(key):
    return os.path.join(CACHE, re.sub(r"[^A-Za-z0-9_.-]", "_", key))


def fetch_json(url, key, ttl_h, data=None, headers=None):
    """JSON holen; liegt eine Kopie vor, die jünger als ttl_h Stunden ist, wird sie genommen.
    Bei Fehlern wird – wenn vorhanden – die alte Kopie verwendet."""
    path = _cache_path(key)
    if os.path.exists(path) and (OFFLINE or time.time() - os.path.getmtime(path) < ttl_h * 3600):
        try:
            with open(path) as f:
                return json.load(f)
        except ValueError:
            pass
    if OFFLINE:
        return None
    try:
        req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                     headers={"User-Agent": UA, "Accept": "application/json",
                                              **({"Content-Type": "application/json"} if data is not None else {}),
                                              **(headers or {})})
        with urllib.request.urlopen(req, timeout=60) as r:
            body = json.load(r)
        os.makedirs(CACHE, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(body, f)
        os.replace(tmp, path)
        return body
    except (urllib.error.URLError, OSError, ValueError) as e:
        if os.path.exists(path):
            NOTES.append(f"{key}: Download fehlgeschlagen ({e}), ältere Kopie verwendet")
            with open(path) as f:
                return json.load(f)
        NOTES.append(f"{key}: Download fehlgeschlagen ({e})")
        return None


def post_json(url, data):
    if OFFLINE:
        return None
    req = urllib.request.Request(url, data=json.dumps(data).encode(),
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return json.load(r)
    except (urllib.error.URLError, OSError, ValueError) as e:
        NOTES.append(f"OSV: Abfrage fehlgeschlagen ({e})")
        return None


# --------------------------------------------------------------------------
#  CVSS 3.x Basiswert aus dem Vektor (für OSV-Einträge, die nur den Vektor haben)
# --------------------------------------------------------------------------
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
      "A": {"H": 0.56, "L": 0.22, "N": 0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector):
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


def level_from_score(s):
    if s is None:
        return "unbekannt"
    return "kritisch" if s >= 9 else "hoch" if s >= 7 else "mittel" if s >= 4 else "niedrig" if s > 0 else "unbekannt"


def level_from_text(t):
    t = (t or "").lower()
    if t in ("critical", "kritisch"):
        return "kritisch"
    if t in ("high", "important", "hoch"):
        return "hoch"
    if t in ("medium", "moderate", "mittel"):
        return "mittel"
    if t in ("low", "negligible", "unimportant", "niedrig"):
        return "niedrig"
    return "unbekannt"


def worst(*levels):
    lv = [l for l in levels if l]
    return min(lv, key=LEVELS.index) if lv else "unbekannt"


# --------------------------------------------------------------------------
#  CISA KEV
# --------------------------------------------------------------------------
def load_kev():
    d = fetch_json(KEV_URL, "cisa-kev.json", 12) or {}
    kev = {v.get("cveID"): {"added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                            "name": v.get("vulnerabilityName")} for v in d.get("vulnerabilities", [])}
    return kev, d.get("dateReleased") or d.get("catalogVersion")


# --------------------------------------------------------------------------
#  Microsoft MSRC (CVRF): KB -> CVEs
# --------------------------------------------------------------------------
def load_msrc(months=4):
    lst = fetch_json(MSRC_LIST, "msrc-updates.json", 12) or {}
    docs = [v for v in lst.get("value", []) if re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", v.get("ID", ""))]
    docs.sort(key=lambda v: v.get("InitialReleaseDate") or "", reverse=True)
    kb = {}
    used = []
    for v in docs[:months]:
        d = fetch_json(v["CvrfUrl"], f"msrc-{v['ID']}.json", 24 if v is docs[0] else 24 * 14)
        if not d:
            continue
        used.append(v["ID"])
        for vul in d.get("Vulnerability", []):
            cve = vul.get("CVE")
            sev, exploited, score, vector = "unbekannt", False, None, ""
            for t in vul.get("Threats", []):
                desc = (t.get("Description") or {}).get("Value") or ""
                if t.get("Type") == 3:
                    sev = worst(sev, level_from_text(desc))
                elif t.get("Type") == 1 and "Exploited:Yes" in desc:
                    exploited = True
            for s in vul.get("CVSSScoreSets", []):
                if isinstance(s.get("BaseScore"), (int, float)):
                    score = max(score or 0, float(s["BaseScore"]))
                    vector = vector or s.get("Vector") or ""
            title = (vul.get("Title") or {}).get("Value") or ""
            for r in vul.get("Remediations", []):
                val = str((r.get("Description") or {}).get("Value") or "")
                if r.get("Type") == 2 and re.fullmatch(r"\d{6,8}", val):
                    e = kb.setdefault(val, {})
                    e[cve] = {"level": sev, "exploited": exploited, "score": score, "title": title, "vector": vector}
    return kb, used


# --------------------------------------------------------------------------
#  OSV.dev: welche CVEs schließt ein Debian-/Ubuntu-Update?
# --------------------------------------------------------------------------
def osv_ecosystem(p):
    osid, ver = (p.get("os_id") or "").lower(), p.get("version_id") or ""
    if osid == "debian" and ver:
        return f"Debian:{ver.split('.')[0]}"
    if osid == "ubuntu" and ver:
        lts = ver.endswith(".04") and int(ver.split(".")[0]) % 2 == 0
        return f"Ubuntu:{ver}" + (":LTS" if lts else "")
    return None


def osv_ids_batch(queries):
    """queries: Liste (ecosystem, name, version) -> Liste von Sets mit OSV-IDs."""
    out = [set() for _ in queries]
    for i in range(0, len(queries), 500):
        chunk = queries[i:i + 500]
        res = post_json(OSV_BATCH, {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v}
                                                 for e, n, v in chunk]})
        if not res:
            return None
        for j, r in enumerate(res.get("results", [])):
            out[i + j] = {v["id"] for v in (r.get("vulns") or [])}
    return out


def osv_detail(vid, ttl_h=24 * 7):
    return fetch_json(OSV_VULN + vid, f"osv-{vid}.json", ttl_h)


def cves_of(rec, vid):
    ids = set()
    for x in [vid] + (rec or {}).get("aliases", []) + (rec or {}).get("upstream", []):
        m = re.search(r"CVE-\d{4}-\d{4,}", x or "")
        if m:
            ids.add(m.group(0))
    return ids


def severity_of(rec):
    """(score, level) aus einem OSV-Eintrag."""
    score, lvl = None, "unbekannt"
    for s in (rec or {}).get("severity", []):
        t, v = s.get("type", ""), str(s.get("score", ""))
        if t.startswith("CVSS_V3"):
            sc = cvss3_score(v)
            if sc is not None:
                score = max(score or 0, sc)
        elif t in ("Ubuntu", "Debian"):
            lvl = worst(lvl, level_from_text(v))
    for a in (rec or {}).get("affected", []):
        for k in ("ecosystem_specific", "database_specific"):
            d = a.get(k) or {}
            for key in ("severity", "urgency", "priority"):
                if isinstance(d.get(key), str):
                    lvl = worst(lvl, level_from_text(d[key]))
    if score is not None:
        lvl = worst(lvl, level_from_score(score)) if lvl != "unbekannt" else level_from_score(score)
    return score, lvl


def explain_item(rec, cves=(), kev=(), level="unbekannt"):
    """OSV-Eintrag -> Eingabe für erklaerung.points()"""
    vec, score = "", None
    for s in (rec or {}).get("severity", []):
        v = str(s.get("score", ""))
        if s.get("type", "").startswith("CVSS_V3") and (sc := cvss3_score(v)) is not None and sc > (score or -1):
            vec, score = v, sc
        elif s.get("type") == "CVSS_V4" and not vec:
            vec = v
    # ohne CVSS-Wert entscheidet die Einstufung des Herstellers über die Reihenfolge
    rank = score if score is not None else {"kritisch": 9, "hoch": 7, "mittel": 4, "niedrig": 1}.get(level, 0)
    return {"vector": vec, "score": rank, "text": (rec or {}).get("details") or (rec or {}).get("summary") or "",
            "kev": any(c in kev for c in cves)}


# --------------------------------------------------------------------------
#  Greenbone / OpenVAS über GMP (XML) – ohne zusätzliche Python-Pakete
# --------------------------------------------------------------------------
class Gmp:
    def __init__(self, cfg):
        self.cfg, self.proc, self.sock = cfg, None, None
        mode = cfg.get("greenbone_mode") or "tls"
        if mode == "ssh":
            target = cfg.get("greenbone_ssh") or ""
            if not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+", target):
                raise RuntimeError("Greenbone: SSH-Ziel im Format benutzer@host angeben")
            cmd = cfg.get("greenbone_ssh_cmd") or "socat - UNIX-CONNECT:/run/gvmd/gvmd.sock"
            self.proc = subprocess.Popen(["ssh", "-i", "/root/.ssh/id_ed25519", "-o", "BatchMode=yes",
                                          "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
                                          target, cmd], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE)
            self._w, self._r = self.proc.stdin.write, lambda: self.proc.stdout.read1(65536)
            self._flush = self.proc.stdin.flush
        elif mode == "socket":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(300)
            s.connect(cfg.get("greenbone_socket") or "/run/gvmd/gvmd.sock")
            self.sock = s
        else:
            host = cfg.get("greenbone_host") or ""
            if not host:
                raise RuntimeError("Greenbone: Adresse fehlt (Einstellungen → Greenbone)")
            ctx = ssl.create_default_context()
            if not cfg.get("greenbone_verify_tls"):
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # Greenbone nutzt meist ein eigenes Zertifikat
            raw = socket.create_connection((host, int(cfg.get("greenbone_port") or 9390)), timeout=30)
            self.sock = ctx.wrap_socket(raw, server_hostname=host)
            self.sock.settimeout(300)
        if self.sock:
            self._w, self._r, self._flush = self.sock.sendall, lambda: self.sock.recv(65536), lambda: None

    def cmd(self, xml):
        self._w(xml.encode())
        self._flush()
        parser, depth, root = ET.XMLPullParser(events=("start", "end")), 0, None
        while True:
            chunk = self._r()
            if not chunk:
                err = self.proc.stderr.read().decode(errors="replace")[-300:] if self.proc else ""
                raise RuntimeError("Greenbone: Verbindung beendet " + err.strip())
            parser.feed(chunk)
            for ev, el in parser.read_events():
                if ev == "start":
                    depth += 1
                else:
                    depth -= 1
                    if depth == 0:
                        root = el
            if root is not None:
                st = root.get("status", "")
                if not st.startswith("2"):
                    raise RuntimeError(f"Greenbone: {root.tag} {st} {root.get('status_text', '')}")
                return root

    def login(self):
        u, p = self.cfg.get("greenbone_user") or "", self.cfg.get("greenbone_password") or ""
        if not u or not p:
            raise RuntimeError("Greenbone: Benutzer/Passwort fehlen (Einstellungen → Greenbone)")
        self.cmd(f"<authenticate><credentials><username>{escape(u)}</username>"
                 f"<password>{escape(p)}</password></credentials></authenticate>")

    def close(self):
        try:
            if self.proc:
                self.proc.stdin.close()
                self.proc.terminate()
            if self.sock:
                self.sock.close()
        except OSError:
            pass


def nvt_info(nvt):
    """(CVSS-Vektor, Zusammenfassung, Art der Lösung) aus einem Greenbone-Befund"""
    if nvt is None:
        return "", "", ""
    tags = dict(t.split("=", 1) for t in (nvt.findtext("tags") or "").split("|") if "=" in t)
    sol = nvt.find("solution")
    return (nvt.findtext("severities/severity/value") or tags.get("cvss_base_vector") or "", tags.get("summary", ""),
            (sol.get("type") if sol is not None else "") or tags.get("solution_type", ""))


def greenbone_results(cfg):
    """Letzter Bericht jeder Aufgabe -> Befunde je IP (nur Schweregrad > 0, QoD >= 70)."""
    g = Gmp(cfg)
    try:
        g.login()
        tasks = g.cmd('<get_tasks filter="rows=-1" usage_type="scan"/>')
        reports = []
        for t in tasks.findall("task"):
            rid = t.find("last_report/report")
            if rid is not None and rid.get("id"):
                ts = (t.findtext("last_report/report/scan_end") or t.findtext("last_report/report/timestamp") or "")
                reports.append((ts, rid.get("id"), t.findtext("name") or ""))
        hosts = {}
        for ts, rid, tname in sorted(reports):          # ältere zuerst, neuere überschreiben
            r = g.cmd(f'<get_reports report_id="{rid}" details="1" ignore_pagination="1" '
                      'filter="apply_overrides=1 min_qod=70 levels=chml rows=-1 first=1 sort-reverse=severity"/>')
            seen_hosts = set()
            for hs in r.iter("host"):               # geprüfte Server ohne (verbliebene) Befunde sollen „sauber“ sein
                ip = (hs.findtext("ip") or "").strip()
                if ip and (hs.findtext("end") or "").strip():
                    hosts[ip] = {"report": rid, "task": tname, "time": ts, "findings": []}
                    seen_hosts.add(ip)
            for res in r.iter("result"):
                ip = (res.findtext("host") or "").strip()
                if not ip:
                    continue
                try:
                    sev = float(res.findtext("severity") or 0)
                except ValueError:
                    sev = 0.0
                if ip not in seen_hosts:            # neuer Bericht für diesen Host ersetzt den alten
                    hosts[ip] = {"report": rid, "task": tname, "time": ts, "findings": []}
                    seen_hosts.add(ip)
                nvt = res.find("nvt")
                cves = sorted({ref.get("id") for ref in (nvt.iter("ref") if nvt is not None else [])
                               if ref.get("type", "").lower() == "cve"})
                hosts[ip]["findings"].append({
                    "name": res.findtext("name") or "", "severity": sev, "level": level_from_score(sev),
                    "port": res.findtext("port") or "", "cves": cves[:30],
                    "de": de.greenbone(res.findtext("name") or "", *nvt_info(nvt)),
                    "solution": ((nvt.findtext("solution") if nvt is not None else "") or "")[:400],
                    "oid": nvt.get("oid") if nvt is not None else ""})
        return hosts
    finally:
        g.close()


# Zustände, in denen Greenbone gerade mit einer Aufgabe beschäftigt ist
SCAN_ACTIVE = {"Requested": "angefordert", "Queued": "in Warteschlange", "Running": "läuft",
               "Processing": "Ergebnisse werden verarbeitet", "Stop Requested": "wird gestoppt"}


def active_scans(tasks):
    """Laufende Aufgaben aus einer get_tasks-Antwort – egal ob vom Panel oder direkt in Greenbone gestartet."""
    out = []
    for t in tasks.findall("task"):
        st = (t.findtext("status") or "").strip()
        if st not in SCAN_ACTIVE:
            continue
        try:
            pct = min(max(int(float((t.findtext("progress") or "0").strip() or 0)), 0), 100)
        except ValueError:
            pct = 0
        rep = "current_report/report/"
        out.append({"id": t.get("id"), "name": t.findtext("name") or "", "status": st, "status_text": SCAN_ACTIVE[st],
                    "progress": pct, "start": t.findtext(rep + "scan_start") or t.findtext(rep + "timestamp") or ""})
    return out


def greenbone_status(cfg):
    g = Gmp(cfg)
    try:
        g.login()
        return active_scans(g.cmd('<get_tasks filter="rows=-1"/>'))
    finally:
        g.close()


def greenbone_push(cfg, ips, scan=False, only=None):
    """Ziel „Patch-Management (automatisch)“ mit allen Server-IPs anlegen/aktualisieren,
    dazu eine Aufgabe „Patch-Management Scan“ (Full and fast). Optional Scan starten.
    only = Servername: eigenes Ziel und eigene Aufgabe nur für die Nachprüfung dieses Servers."""
    name_t, name_k = "Patch-Management (automatisch)", "Patch-Management Scan"
    if only:
        name_t = name_k = f"Patch-Management Nachprüfung {only}"
    hosts = ",".join(sorted(set(ips)))
    g = Gmp(cfg)
    try:
        g.login()
        if scan:
            busy = active_scans(g.cmd('<get_tasks filter="rows=-1"/>'))
            if busy:
                raise RuntimeError("Greenbone: Es läuft bereits ein Scan („" + busy[0]["name"]
                                   + f"“, {busy[0]['progress']} %) – kein neuer Scan gestartet.")
        tid = None
        for t in g.cmd('<get_targets filter="rows=-1"/>').findall("target"):
            if t.findtext("name") == name_t:
                tid = t.get("id")
                if (t.findtext("hosts") or "").replace(" ", "") != hosts:
                    try:
                        g.cmd(f'<modify_target target_id="{tid}"><hosts>{escape(hosts)}</hosts></modify_target>')
                        log("Greenbone: Ziel aktualisiert")
                    except RuntimeError as e:
                        log(f"Greenbone: Ziel konnte nicht geändert werden ({e}) – bitte in Greenbone anpassen")
        if not tid:
            port_list = cfg.get("greenbone_port_list") or "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"  # All IANA assigned TCP
            r = g.cmd(f"<create_target><name>{escape(name_t)}</name><hosts>{escape(hosts)}</hosts>"
                      f'<port_list id="{port_list}"/><comment>Von proxmox-patch-management angelegt</comment></create_target>')
            tid = r.get("id")
            log("Greenbone: Ziel angelegt")
        kid = None
        for k in g.cmd('<get_tasks filter="rows=-1"/>').findall("task"):
            if k.findtext("name") == name_k:
                kid = k.get("id")
        if not kid:
            config = cfg.get("greenbone_config") or "daba56c8-73ec-11df-a475-002264764cea"           # Full and fast
            scanner = cfg.get("greenbone_scanner") or "08b69003-5fc2-4037-a479-93b440211c73"         # OpenVAS Default
            r = g.cmd(f"<create_task><name>{escape(name_k)}</name><config id=\"{config}\"/>"
                      f'<target id="{tid}"/><scanner id="{scanner}"/></create_task>')
            kid = r.get("id")
            log("Greenbone: Aufgabe angelegt")
        if scan:
            g.cmd(f'<start_task task_id="{kid}"/>')
            log("Greenbone: Scan gestartet – nach dem Scan liest das Panel die Ergebnisse automatisch ein")
    finally:
        g.close()


# --------------------------------------------------------------------------
#  Hauptteil
# --------------------------------------------------------------------------
def load_settings():
    try:
        with open(SETTINGS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def source_errors(lines):
    """Paketquellen, die der Server nicht lesen konnte -> verständliche Sätze"""
    out = {}
    for x in lines or []:
        m = re.search(r"https?://([^/\s]+)(\S*)", x)
        if not m or (m.group(1) in out and not re.search(r"\b(401|403|404)\b", x)):
            continue
        host = m.group(1)
        if host == "enterprise.proxmox.com" and re.search(r"\b401\b", x):
            out[host] = "Die Proxmox-Enterprise-Quelle verlangt ein Abo. Ohne Abo auf die Quelle „no-subscription“ umstellen, sonst fehlen die Proxmox-Updates."
        else:
            code = re.search(r"\b(401|403|404)\b", x)
            why = {"401": "verlangt eine Anmeldung", "403": "verweigert den Zugriff", "404": "gibt es dort nicht mehr"}.get(code.group(1) if code else "", "ist gerade nicht lesbar")
            out[host] = f"Die Paketquelle {host} {why}. Updates von dort fehlen in dieser Liste."
    return list(out.values())


def error_de(e):
    """Technische Fehlermeldung (meist von SSH) -> verständlicher Satz"""
    if not e:
        return e
    for rx, t in ((r"permission denied|authentication fail", "Der Server lehnt die SSH-Anmeldung ab. SSH-Key prüfen."),
                  (r"identification has changed", "Der SSH-Schlüssel des Servers hat sich geändert."),
                  (r"host key verification", "Der SSH-Schlüssel des Servers ist unbekannt oder hat sich geändert."),
                  (r"refused", "Der Server nimmt keine SSH-Verbindung an."), (r"timed? ?out|timeout|expected time frame", "Der Server antwortet nicht."),
                  (r"no route|unreachable!|network is unreachable|nicht erreichbar", "Der Server ist nicht erreichbar."),
                  (r"could not resolve|name or service", "Der Servername lässt sich nicht auflösen."),
                  (r"closed|reset by peer|broken pipe", "Die SSH-Verbindung wurde während der Prüfung getrennt."),
                  (r"python", "Auf dem Server fehlt Python 3.")):
        if re.search(rx, e, re.I):
            return t
    return "Die Prüfung ist fehlgeschlagen."


def write_history(summary, hosts, gb_info, keep=800):
    """Tageswerte für das Verlaufs-Diagramm; mehrere Prüfungen am selben Tag ersetzen sich."""
    today = datetime.date.today().isoformat()
    e = {"date": today, **{k: summary[k] for k in LEVELS + ["servers", "pending", "security", "kev", "unreachable"]}}
    if gb_info.get("ok"):
        for l in ("kritisch", "hoch"):
            e["gb_" + l] = sum(((h.get("greenbone") or {}).get("counts") or {}).get(l, 0) for h in hosts)
    rows = []
    try:
        with open(HISTORY) as f:
            for line in f:
                try:
                    r = json.loads(line)
                    if r["date"] != today:
                        rows.append(r)
                except (ValueError, KeyError, TypeError):
                    pass
    except OSError:
        pass
    rows = (rows + [e])[-keep:]
    with open(HISTORY + ".tmp", "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    os.chmod(HISTORY + ".tmp", 0o644)
    os.replace(HISTORY + ".tmp", HISTORY)


def previous(only):
    """Letztes Ergebnis, wenn nur ein Server neu bewertet wird; ohne brauchbares Ergebnis {} (dann alle)."""
    if not only:
        return {}
    try:
        with open(OUT) as f:
            d = json.load(f)
        return d if d.get("generated") and isinstance(d.get("hosts"), list) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def merge_previous(data, old, only):
    """Nur ein Server wurde neu bewertet: Stand und Daten aller anderen bleiben, wie sie waren. Quellen gelten nur als
    vollständig, wenn sie es in beiden Prüfungen waren, sonst hielte alerts.py fehlende Funde für behoben."""
    src, was = data["sources"], old.get("sources") or {}
    osv, kev = was.get("osv") or {}, was.get("kev") or {}
    data["generated"] = old["generated"]
    data["notes"] = list(dict.fromkeys((old.get("notes") or []) + data["notes"]))[:20]
    src["osv"] = dict(osv, ok=bool(osv.get("ok") and src["osv"]["ok"]))
    if not kev.get("count"):
        src["kev"] = kev
    src["msrc"] = was.get("msrc") or src["msrc"]
    src["greenbone"] = was.get("greenbone") or src["greenbone"]
    prev = next((h for h in old["hosts"] if h.get("name") == only), {})
    for h in data["hosts"]:
        if prev.get("greenbone") and prev.get("ip") == h.get("ip"):       # Greenbone hat noch nicht neu gescannt
            h["greenbone"] = prev["greenbone"]
    data["hosts"] += [h for h in old["hosts"] if h.get("name") != only]


def summarize(hosts):
    s = {l: sum((h.get("counts") or {}).get(l, 0) for h in hosts) for l in LEVELS}
    return dict(s, servers=len(hosts), pending=sum(h.get("pending", 0) for h in hosts), security=sum(h.get("security", 0) for h in hosts),
                kev=sum(len(h.get("kev") or []) for h in hosts), unreachable=sum(1 for h in hosts if h.get("error")))


def evaluate(args):
    old = previous(args.only)
    only = args.only if old else None
    kev, kev_date = load_kev()
    log(f"CISA KEV: {len(kev)} aktiv ausgenutzte CVEs (Stand {kev_date})")
    pend = []
    for f in sorted(glob.glob(os.path.join(PENDING, "*.json"))):
        try:
            with open(f) as fh:
                pend.append(json.load(fh))
        except (OSError, ValueError):
            pass
    if only:
        pend = [p for p in pend if p.get("host") == only]
        if not pend:
            raise RuntimeError(f"Für {only} gibt es keine Update-Liste, der bisherige Stand bleibt.")
    msrc_kb, msrc_docs = ({}, [])
    if any(p.get("os") == "windows" for p in pend):
        msrc_kb, msrc_docs = load_msrc()
        log(f"Microsoft: {len(msrc_kb)} KB-Nummern aus {', '.join(msrc_docs) or '-'}")

    # ---- OSV-Abfragen für alle Debian/Ubuntu-Pakete auf einmal ----------------
    queries, qidx = [], {}
    for p in pend:
        eco = osv_ecosystem(p)
        if not eco or p.get("manager") != "apt":
            continue
        for pk in p.get("packages", []):
            src, cur, new = pk.get("source") or pk["name"], pk.get("source_version") or pk.get("current"), pk.get("candidate")
            for v in (cur, new):
                k = (eco, src, v)
                if v and k not in qidx:
                    qidx[k] = len(queries)
                    queries.append(k)
    ids = osv_ids_batch(queries) if queries else []
    osv_ok = ids is not None
    if not osv_ok:
        ids = [set() for _ in queries]
    details, lookups = {}, 0

    def detail(vid):
        nonlocal lookups
        if vid not in details:
            rec = None
            if lookups < args.max_lookups:
                lookups += 1
                rec = osv_detail(vid)
            details[vid] = rec
        return details[vid]

    hosts = []
    gb_cfg = load_settings()
    gb, gb_info = {}, {"enabled": bool(gb_cfg.get("greenbone_enabled"))}
    if gb_info["enabled"] and not args.no_greenbone and not only:
        try:
            gb = greenbone_results(gb_cfg)
            gb_info.update(ok=True, hosts=len(gb))
            log(f"Greenbone: Ergebnisse für {len(gb)} Hosts")
        except Exception as e:  # noqa: BLE001
            gb_info.update(ok=False, error=str(e)[:300])
            log(f"Greenbone: {e}")

    for p in pend:
        h = {"name": p.get("host"), "ip": p.get("ip"), "os": p.get("os"), "pretty": p.get("pretty") or "",
             "proxmox": bool(p.get("proxmox")), "time": p.get("time"), "reboot_required": p.get("reboot_required"),
             "error": error_de(p.get("error")), "error_raw": p.get("error"), "last_ok": p.get("last_ok"), "sources": source_errors(p.get("source_errors")), "health": p.get("health"), "updates": []}
        eco = osv_ecosystem(p)
        if p.get("manager") == "apt":
            for pk in p.get("packages", []):
                src = pk.get("source") or pk["name"]
                cur = pk.get("source_version") or pk.get("current")
                a, b = qidx.get((eco, src, cur)), qidx.get((eco, src, pk.get("candidate")))
                fixed = (ids[a] - ids[b]) if a is not None and b is not None else set()
                cves, score, lvl, items = set(), None, "unbekannt", []
                for vid in sorted(fixed):
                    rec = detail(vid)
                    own = cves_of(rec, vid)
                    cves |= own
                    s, l = severity_of(rec)
                    items.append(explain_item(rec, own, kev, l))
                    if s is not None:
                        score = max(score or 0, s)
                    lvl = worst(lvl, l)
                prev = next((u for u in h["updates"] if u.get("source") == src), None)
                if prev:            # Binärpakete aus demselben Quellpaket zusammenfassen
                    prev["packages"].append(pk["name"])
                    prev["security"] = prev["security"] or bool(pk.get("security") or fixed)
                    continue
                h["updates"].append({"name": src, "source": src, "packages": [pk["name"]], "current": pk.get("current"),
                                     "candidate": pk.get("candidate"), "security": bool(pk.get("security") or fixed),
                                     "cves": sorted(cves), "score": score, "level": lvl, "points": de.points(items, src)})
        elif p.get("manager") == "dnf":
            adv = {}
            for a in p.get("advisories", []):
                name = re.sub(r"-[^-]+-[^-]+$", "", a["package"])
                e = adv.setdefault(name, {"cves": set(), "level": "unbekannt", "by": {}})
                e["cves"].add(a["cve"])
                e["by"][a["cve"]] = level_from_text(a["severity"])
                e["level"] = worst(e["level"], level_from_text(a["severity"]))
            for pk in p.get("packages", []):
                e = adv.get(pk["name"], {"cves": set(), "level": "unbekannt", "by": {}})
                top = sorted(e["by"].items(), key=lambda x: (x[0] not in kev, LEVELS.index(x[1]), x[0]))[:8]
                items = [explain_item(detail(c), [c], kev, l) for c, l in top]
                h["updates"].append({"name": pk["name"], "current": pk.get("current"), "candidate": pk.get("candidate"),
                                     "security": bool(pk.get("security")), "cves": sorted(e["cves"]),
                                     "score": None, "level": e["level"], "points": de.points(items, pk["name"])})
        elif p.get("manager") == "windows":
            for u in p.get("updates", []):
                kbs = [str(k).upper().removeprefix("KB") for k in (u.get("kb") or [])]
                cats = u.get("categories") or []
                cves, score, lvl, exploited, items = set(), None, "unbekannt", False, []
                for k in kbs:
                    for cve, info in (msrc_kb.get(k) or {}).items():
                        cves.add(cve)
                        area = re.split(r"\s+(?:Remote|Elevation|Information|Denial|Spoofing|Security Feature|Tampering)\b", info["title"])[0]
                        items.append({"vector": info.get("vector"), "score": info["score"], "text": info["title"],
                                      "kev": info["exploited"] or cve in kev, "area": area if area != info["title"] else ""})
                        lvl = worst(lvl, info["level"])
                        exploited = exploited or info["exploited"]
                        if info["score"] is not None:
                            score = max(score or 0, info["score"])
                sec = any("Security" in c or "Critical" in c for c in cats)
                if lvl == "unbekannt" and "Critical Updates" in cats:
                    lvl = "hoch"
                if lvl == "unbekannt" and any("Definition" in c for c in cats):
                    lvl = "niedrig"
                h["updates"].append({"name": u.get("title") or "", "kb": ["KB" + k for k in kbs], "categories": cats,
                                     "security": sec or bool(cves), "cves": sorted(cves), "score": score,
                                     "level": lvl, "exploited_ms": exploited, "points": de.points(items, "windows")})
        # KEV-Abgleich und Einstufung
        for u in h["updates"]:
            u["kev"] = sorted(c for c in u["cves"] if c in kev)
            if u["kev"] or u.get("exploited_ms"):
                u["level"] = "kritisch"
                u["exploited"] = True
            u["purpose"] = de.purpose(u["name"]) if h["os"] != "windows" else ""
            u["fix"] = ("Update installieren, danach meist Neustart nötig." if h["os"] == "windows"
                        else de.fix_text(u["name"], u.get("candidate")))
            if len(u["cves"]) > 40:
                u["cves_total"] = len(u["cves"])
                u["cves"] = u["cves"][:40]
        h["updates"].sort(key=lambda u: (LEVELS.index(u["level"]), not u["security"], u["name"]))
        # gezählt werden Updates (Quellpakete bzw. KB); „unbekannt“ = Sicherheitsupdate ohne bekannte Einstufung
        cnt = {l: sum(1 for u in h["updates"] if u["level"] == l and (u["security"] or l != "unbekannt")) for l in LEVELS}
        h["counts"] = cnt
        h["pending"] = sum(len(u.get("packages") or [1]) for u in h["updates"])
        h["security"] = sum(len(u.get("packages") or [1]) for u in h["updates"] if u["security"])
        h["kev"] = sorted({c for u in h["updates"] for c in u["kev"]})
        h["cve_count"] = len({c for u in h["updates"] for c in u["cves"]})
        h["worst"] = next((l for l in LEVELS[:4] if cnt[l]), "keine" if not h["updates"] else "unbekannt")
        g = gb.get(h["ip"] or "")
        if g:
            fs = g["findings"]
            for fnd in fs:
                fnd["kev"] = sorted(c for c in fnd["cves"] if c in kev)
            h["greenbone"] = {"time": g["time"], "task": g["task"], "max": max((x["severity"] for x in fs), default=0),
                              "counts": {l: sum(1 for x in fs if x["level"] == l) for l in LEVELS[:4]},
                              "findings": fs[:200]}
        hosts.append(h)

    data = {"generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "sources": {"kev": {"count": len(kev), "date": kev_date}, "msrc": msrc_docs,
                        "osv": {"ok": osv_ok, "queries": len(queries), "lookups": lookups}, "greenbone": gb_info},
            "notes": NOTES[:20], "hosts": hosts}
    if only:
        merge_previous(data, old, only)
        gb_info = data["sources"]["greenbone"]
    hosts.sort(key=lambda h: (LEVELS.index(h["worst"]) if h["worst"] in LEVELS else 9, -h["pending"], h["name"] or ""))
    data["summary"] = summary = summarize(hosts)
    os.makedirs(STATUS, exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    if data["sources"]["osv"]["ok"] and summary["servers"] > summary["unreachable"]:      # ohne CVE-Daten sähe es fälschlich besser aus
        write_history(summary, hosts, gb_info)
    log((f"{only} neu bewertet. Insgesamt: " if only else "") + f"{summary['servers']} Server, {summary['pending']} Updates, davon {summary['security']} Sicherheit; "
        f"kritisch {summary['kritisch']}, hoch {summary['hoch']}, aktiv ausgenutzt (KEV) {summary['kev']}")
    for n in NOTES:
        log("Hinweis: " + n)


def main():
    global OFFLINE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--no-greenbone", action="store_true")
    ap.add_argument("--only", metavar="NAME", help="nur diesen Server neu bewerten, alle anderen behalten ihren Stand")
    ap.add_argument("--max-lookups", type=int, default=3000, help="max. OSV-Detailabfragen pro Lauf")
    ap.add_argument("--greenbone-push", action="store_true")
    ap.add_argument("--greenbone-scan", action="store_true")
    ap.add_argument("--greenbone-recheck", metavar="NAME")
    ap.add_argument("--greenbone-status", action="store_true")
    ap.add_argument("--greenbone-test", action="store_true")
    args = ap.parse_args()
    OFFLINE = args.offline
    try:
        run(args)
    except (RuntimeError, OSError) as e:
        sys.exit(str(e))


def run(args):
    if args.greenbone_test:
        g = Gmp(load_settings())
        try:
            g.login()
            v = g.cmd("<get_version/>").findtext("version")
            print(f"Greenbone erreichbar, GMP {v}")
        finally:
            g.close()
        return
    if args.greenbone_status:
        print(json.dumps(greenbone_status(load_settings()), ensure_ascii=False))
        return
    if args.greenbone_recheck:
        cfg = load_settings()
        if not cfg.get("greenbone_enabled"):
            return
        with open(os.path.join(PENDING, os.path.basename(args.greenbone_recheck) + ".json")) as f:
            greenbone_push(cfg, [json.load(f)["ip"]], scan=True, only=args.greenbone_recheck)
        return
    if args.greenbone_push or args.greenbone_scan:
        ips = []
        for f in glob.glob(os.path.join(PENDING, "*.json")):
            try:
                d = json.load(open(f))
                if d.get("ip") and d["ip"] not in ("127.0.0.1", "localhost"):
                    ips.append(d["ip"])
            except (OSError, ValueError):
                pass
        if not ips:
            sys.exit("Keine Server bekannt – zuerst „Updates & Schwachstellen prüfen“ ausführen.")
        greenbone_push(load_settings(), ips, scan=args.greenbone_scan)
        return
    evaluate(args)


if __name__ == "__main__":
    main()
