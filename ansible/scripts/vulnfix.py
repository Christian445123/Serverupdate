#!/usr/bin/env python3
"""
vulnfix.py – „Jetzt patchen“: Welche der gefundenen Schwachstellen eines Servers lassen sich beheben,
und was ist danach aus jeder einzelnen geworden?

  vulnfix.py plan   NAME [--skip ID,ID]   Plan aus status/vulns.json -> status/.fix/NAME.json
  vulnfix.py show   NAME                  Plan nur anzeigen (JSON, für das Panel)
  vulnfix.py note   NAME                  Zwischenergebnis vom Server merken (JSON auf stdin)
  vulnfix.py result NAME --rc N           nach der Nachprüfung: Ergebnis je Schwachstelle -> status/fixes/NAME.json
"""
import argparse
import datetime
import json
import os
import re
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
WORK, DONE = os.path.join(STATUS, ".fix"), os.path.join(STATUS, "fixes")

# Greenbone-Befunde, die sich durch eine Einstellung beheben lassen (nur Linux)
CONFIG = [
    ("cert", r"certificate.*expired|expired.*certificate|certificate.*(about to|will) expire|certificate.*soon",
     "Zertifikat auf Port {port} erneuern",
     "Hat der Server es selbst ausgestellt, wird es mit demselben Schlüssel für 825 Tage neu ausgestellt. Ist es von Let's Encrypt (certbot), "
     "wird die Verlängerung angestoßen. Der Dienst wird kurz neu geladen. Andere Zertifikate bleiben unverändert."),
    ("ssh", r"weak.*\bssh\b|\bssh\b.*weak|weak.*\(ssh\)", "Schwache SSH-Verfahren abschalten (Port {port})",
     "Legt /etc/ssh/sshd_config.d/00-patch-management.conf an. Danach wird eine neue SSH-Verbindung geprüft. Klappt sie nicht, nimmt der Server "
     "die Änderung nach 3 Minuten selbst zurück. Sehr alte SSH-Programme können sich danach nicht mehr verbinden."),
    ("tcp", r"tcp timestamps", "TCP-Zeitstempel abschalten",
     "Setzt net.ipv4.tcp_timestamps = 0 in /etc/sysctl.d/zz-patch-management.conf. Wirkt sofort, ohne Neustart."),
]
ADVISORY = re.compile(r"(debian|ubuntu|red ?hat|centos|rocky|alma|fedora|suse|dla|dsa|usn).*(advisory|dsa-\d|dla-\d|usn-\d|update for)", re.I)
UPDATE_FIX = ("Das betroffene Programm aktualisieren.", "Ausstehende Updates auf dem Server installieren.")


def read(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def write(path, d):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(d, f, indent=1, ensure_ascii=False)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)


def when(t):
    try:
        d = datetime.datetime.fromisoformat(str(t).replace("Z", "+00:00"))
        return d if d.tzinfo else d.astimezone()
    except ValueError:
        return None


def host(name):
    return next((h for h in read(os.path.join(STATUS, "vulns.json")).get("hosts", []) if h.get("name") == name), None)


def newer_result(name, h):
    """Ergebnis der letzten Behebung, falls es neuer ist als der Greenbone-Bericht: {(oid, port): state}"""
    last = read(os.path.join(DONE, name + ".json"))
    a, b = when(last.get("time")), when((h.get("greenbone") or {}).get("time"))
    return {(i.get("oid"), i.get("port")): i for i in last.get("items", []) if i.get("oid")} if a and b and a > b else {}


def is_vuln(u):
    return bool(u.get("security") or u.get("cves") or u.get("level") not in (None, "unbekannt"))


def plan(name, h=None):
    h = h or host(name)
    if not h:
        raise SystemExit(f"{name}: noch keine Schwachstellen-Prüfung vorhanden, zuerst „Jetzt prüfen“.")
    win, old = h.get("os") == "windows", newer_result(name, h)
    p = {"host": name, "os": h.get("os"), "checked": h.get("time"), "error": h.get("error"), "updates": [], "config": [], "updatable": [], "manual": [],
         "other_updates": sum(1 for u in h.get("updates", []) if not is_vuln(u))}
    for u in h.get("updates", []):
        if is_vuln(u):
            p["updates"].append({"id": "upd:" + u["name"], "name": u["name"], "title": u["name"] + (f" ({u['purpose']})" if u.get("purpose") else ""),
                                 "packages": u.get("packages") or ([] if win else [u["name"]]), "kb": u.get("kb") or [], "level": u.get("level"),
                                 "exploited": bool(u.get("exploited"))})
    conf = {}
    for f in (h.get("greenbone") or {}).get("findings", []):
        fname, port = f.get("name") or "", f.get("port") or ""
        num = port.split("/")[0]
        de = f.get("de") or {}
        ref = {"oid": f.get("oid"), "port": port, "level": f.get("level"), "title": de.get("title") or fname}
        if (old.get((ref["oid"], port)) or {}).get("state") == "fixed":
            continue                                     # schon behoben, steht nur noch im alten Scan
        hit = None if ADVISORY.search(fname) else next((c for c in CONFIG if re.search(c[1], fname.lower())), None)
        if hit and not win:
            kind, _, what, how = hit
            i = f"{kind}:{num if num.isdigit() else ''}"
            c = conf.setdefault(i, {"id": i, "kind": kind, "port": num if num.isdigit() else "", "what": what.format(port=num), "how": how, "findings": []})
            c["findings"].append(ref)
            if kind == "cert":
                c["expired"] = c.get("expired", True) and "expired" in fname.lower()
        elif ADVISORY.search(fname) or de.get("fix") in UPDATE_FIX:
            p["updatable"].append(ref)
        else:
            p["manual"].append(dict(ref, why=de.get("fix") or "In Greenbone stehen die Details zur Behebung."))
    p["config"] = list(conf.values())
    return p


def cmd_plan(name, skip):
    p = plan(name)
    p["skipped"] = [c for c in p["config"] if c["id"] in skip]
    p["config"] = [c for c in p["config"] if c["id"] not in skip]
    p["groups"] = [{"name": u["name"], "packages": u["packages"]} for u in p["updates"] if u["packages"]]
    p["kbs"] = sorted({k for u in p["updates"] for k in u["kb"]})
    p["start"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    write(os.path.join(WORK, name + ".json"), p)
    print(f"Plan für {name}: {len(p['updates'])} Updates mit Schwachstellen, {len(p['config'])} Einstellungen, "
          f"{len(p['updatable'])} weitere Greenbone-Befunde, {len(p['manual'])} nur von Hand lösbar.")


def cmd_note(name):
    path = os.path.join(WORK, name + ".json")
    p = read(path)
    for k, v in json.load(sys.stdin).items():
        if isinstance(v, dict) and isinstance(p.get(k), dict):
            p[k].update(v)
        else:
            p[k] = v
    write(path, p)


def settle(first, after):
    """Zustand direkt nach der Änderung + Nachprüfung am Ende des Laufs"""
    if not first or first["state"] not in ("fixed", "confirm"):
        return first
    if after and after["state"] == "fixed":
        return dict(after, msg=first["msg"] if first["state"] == "fixed" else "Schwache SSH-Verfahren sind abgeschaltet, neue Verbindung geprüft.")
    if first["state"] == "confirm":
        return {"state": "failed", "msg": "Die neue SSH-Verbindung hat nicht geklappt, darum gilt wieder die alte Einstellung." if after else "Die SSH-Änderung ließ sich nicht nachprüfen."}
    return {"state": "failed", "msg": "Die Änderung wirkt nach dem Lauf nicht mehr. " + after["msg"]} if after else first


FAILED_RUN = "Der Lauf ist vorher abgebrochen, Einzelheiten stehen im Protokoll."


def outcome(p, h, rc):
    """Ergebnis je Schwachstelle. p = Plan mit Zwischenergebnissen, h = Server nach der Nachprüfung."""
    items, inst = [], p.get("install") or {}
    checked = bool(h) and not h.get("error") and (when(h.get("time")) or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)) >= when(p["start"])
    left = {u["name"]: u for u in (h or {}).get("updates", [])}
    left_kb = {k for u in (h or {}).get("updates", []) for k in u.get("kb") or []}
    reboot = bool((h or {}).get("reboot_required")) or bool(p.get("stale"))
    for u in p["updates"]:
        r = inst.get(u["name"]) or {}
        e = {"title": u["title"], "level": u["level"], "kind": "update"}
        if r.get("state") == "held":
            e.update(state="manual", msg=r["msg"] + ". Die Sperre steht in den Optionen des Servers oder direkt auf dem Server (apt-mark).")
        elif r.get("state") == "failed":
            e.update(state="failed", msg=r["msg"])
        elif not checked:
            e.update(state="unknown", msg="Update installiert, die Nachprüfung hat aber nicht geklappt. Bitte „Jetzt prüfen“ klicken." if r.get("state") == "installed"
                     else FAILED_RUN if rc else "Die Nachprüfung hat nicht geklappt. Bitte „Jetzt prüfen“ klicken.")
        elif (set(u["kb"]) & left_kb) if u["kb"] else u["name"] in left:
            e.update(state="failed", msg=FAILED_RUN if rc else "Das Update steht noch aus. Es kam erst während des Laufs dazu oder wird zurückgehalten.")
        elif reboot:
            e.update(state="restart", msg="Update installiert, wirkt erst nach einem Neustart.")
        else:
            e.update(state="fixed", msg="Update installiert und nachgeprüft.")
        items.append(e)
    conf = p.get("fixes") or {}
    for c in p["config"]:
        r = settle(conf.get(c["id"]), (p.get("after") or {}).get(c["id"])) or {"state": "failed", "msg": FAILED_RUN if rc else "Keine Rückmeldung vom Server."}
        for f in c["findings"]:
            items.append(dict(f, kind="config", state="failed" if r["state"] in ("open", "confirm") else r["state"], msg=r["msg"]))
    for c in p.get("skipped", []):
        items += [dict(f, kind="config", state="manual", msg="Von dir abgewählt, nichts geändert.") for f in c["findings"]]
    done = any(r.get("state") == "installed" for r in inst.values()) or (p.get("os") == "windows" and p["updates"] and not rc)
    for f in p["updatable"]:
        items.append(dict(f, kind="scan", state="scan" if done else "manual",
                          msg="Die Updates sind installiert. Ob der Befund weg ist, zeigt der nächste Greenbone-Scan." if done else
                          "Dafür gibt es in den Paketquellen des Servers gerade kein Update. Debian und Ubuntu schließen Lücken oft ohne neue Versionsnummer, "
                          "dann ist es ein Fehlalarm. Sonst das Programm von Hand aktualisieren."))
    items += [dict(f, kind="manual", state="manual", msg="Geht nicht automatisch. " + f["why"]) for f in p["manual"]]
    if rc and (h or {}).get("sources"):               # häufigster Grund für einen abgebrochenen Lauf
        for e in items:
            if e["msg"] == FAILED_RUN:
                e["msg"] = " ".join(h["sources"])
    return items


LABEL = {"fixed": "BEHOBEN", "restart": "NEUSTART NÖTIG", "scan": "WARTET AUF SCAN", "manual": "VON HAND", "failed": "NICHT BEHOBEN", "unknown": "UNGEPRÜFT"}


def cmd_result(name, rc):
    p = read(os.path.join(WORK, name + ".json"))
    if not p:
        raise SystemExit("Kein Plan vorhanden.")
    items = outcome(p, host(name), rc)
    write(os.path.join(DONE, name + ".json"), {
        "host": name, "time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "rc": rc, "stale": p.get("stale") or [],
        "counts": {s: sum(1 for i in items if i["state"] == s) for s in LABEL}, "items": items})
    os.remove(os.path.join(WORK, name + ".json"))
    print(f"\n=== Ergebnis für {name} ===")
    for i in items:
        print(f"  {LABEL[i['state']]:<16} {i['title']}{' (' + i['port'] + ')' if i.get('port') else ''}: {i['msg']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "show", "note", "result"])
    ap.add_argument("name")
    ap.add_argument("--skip", default="")
    ap.add_argument("--rc", type=int, default=0)
    a = ap.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", a.name):
        sys.exit("ungültiger Servername")
    if a.cmd == "plan":
        cmd_plan(a.name, set(a.skip.split(",")))
    elif a.cmd == "show":
        print(json.dumps(plan(a.name), ensure_ascii=False))
    elif a.cmd == "note":
        cmd_note(a.name)
    else:
        cmd_result(a.name, a.rc)


if __name__ == "__main__":
    main()
