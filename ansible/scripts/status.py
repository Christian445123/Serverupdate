#!/usr/bin/env python3
"""
status.py – erzeugt status/status.json für Dashboards (Homepage, Homarr,
Grafana-JSON, eigenes Dashboard ...). Wird nach jedem Patch-Lauf, nach der
Server-Einrichtung und stündlich automatisch aufgerufen.

Abrufbar unter:  http://<ansible-vm>:8088/status.json

Inhalt:
  summary      Zähler: Server gesamt / ok / Fehler / Neustart ausstehend / ohne Lauf
  next_runs    nächste Termine je Update-Woche
  last_runs    letzte 20 Patch-Läufe (Woche, Start, Ende, Ergebnis)
  servers      je Server: Update-Modus, Benutzer, SSH-Key, nächster Termin, letztes Ergebnis
"""
import datetime
import importlib.util
import json
import os

import yaml

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
INV = os.path.join(BASE, "inventory", "hosts.yml")
SERVERS = os.path.join(BASE, "servers.json")
RUNS = os.path.join(STATUS, "runs.jsonl")


def load_setup():
    spec = importlib.util.spec_from_file_location("setup", os.path.join(BASE, "scripts", "setup-servers.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def main():
    setup = load_setup()
    groups = {}
    for path in (INV, os.path.join(BASE, "inventory", "external.yml")):
        try:
            with open(path) as f:
                inv = yaml.safe_load(f) or {}
        except OSError:
            continue
        for g, gv in ((inv.get("all") or {}).get("children") or {}).items():
            tgt = groups.setdefault(g, {"hosts": {}})
            tgt["hosts"].update((gv or {}).get("hosts") or {})
    external = read_json(os.path.join(BASE, "external.json"), {})
    settings = read_json(SERVERS, {})
    by_vmid = {str(v.get("vmid")): v for v in settings.values()} if settings else {}

    def iso(d):
        return d.isoformat(timespec="minutes") if d else None

    next_runs = {f"week_{w}": iso(setup.next_run(w)) for w in (1, 2, 3, 4)}
    next_runs.update({f"web_{n}": iso(setup.mode_next(f"web{n}")) for n in (1, 2, 3)})
    mode_names = {"patch_week_1": "1", "patch_week_2": "2", "patch_week_3": "3",
                  "patch_web_1": "web1", "patch_web_2": "web2", "patch_web_3": "web3",
                  "patch_manual": "manual", "pve_nodes": "4"}

    servers = []
    for grp, mode in mode_names.items():
        hosts = (groups.get(grp) or {}).get("hosts") or {}
        for name, hv in hosts.items():
            hv = hv or {}
            st = (settings.get(f"{hv.get('pve_node')}:{hv.get('vmid')}") or settings.get(str(hv.get("vmid")), {}))
            last = read_json(os.path.join(STATUS, "hosts", f"{name}.json"), None)
            servers.append({
                "name": name,
                "ip": hv.get("ansible_host"),
                "type": "proxmox" if grp == "pve_nodes" else ("extern" if hv.get("external_server") else hv.get("guest_type")),
                "os": "windows" if name in ((groups.get("windows") or {}).get("hosts") or {}) else "linux",
                "vmid": hv.get("vmid"),
                "node": hv.get("pve_node") or hv.get("pve_nodename"),
                "mode": mode,
                "user": hv.get("ansible_user", "root"),
                "key_ok": (external.get(name, {}).get("key_ok", False) if hv.get("external_server")
                           else st.get("key_ok", True) if grp != "pve_nodes" else True),
                "next_run": (next_runs.get(f"week_{mode}") if mode in ("1", "2", "3", "4")
                             else iso(setup.mode_next(mode)) if mode.startswith("web") else None),
                "last": last,
            })

    runs = []
    if os.path.exists(RUNS):
        with open(RUNS) as f:
            for line in f.readlines()[-20:]:
                try:
                    runs.append(json.loads(line))
                except ValueError:
                    pass
    runs.reverse()

    lasts = [s["last"] for s in servers if s["last"]]
    summary = {
        "servers": len(servers),
        "ok": sum(1 for l in lasts if l.get("status") == "ok"),
        "error": sum(1 for l in lasts if l.get("status") == "error"),
        "reboot_pending": sum(1 for l in lasts if l.get("reboot") == "pending"),
        "services_missing": sum(1 for l in lasts if (l.get("services") or {}).get("missing")),
        "never_patched": sum(1 for s in servers if not s["last"]),
        "manual": sum(1 for s in servers if s["mode"] == "manual"),
        "key_missing": sum(1 for s in servers if not s["key_ok"]),
        "paused": os.path.exists(os.path.join(BASE, "PAUSE")),
        "last_run": runs[0] if runs else None,
    }
    try:
        version = open(os.path.join(BASE, "VERSION")).read().strip()
    except OSError:
        version = None
    data = {"generated": datetime.datetime.now().isoformat(timespec="seconds"), "version": version,
            "summary": summary, "vulns": vulns_summary(), "next_runs": next_runs, "web": setup.web_conf(), "last_runs": runs, "servers": servers}
    os.makedirs(STATUS, exist_ok=True)
    tmp = os.path.join(STATUS, ".status.json.tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, os.path.join(STATUS, "status.json"))
    trim_history()


def vulns_summary():
    """Kurzfassung aus status/vulns.json (Schwachstellen-Prüfung) für Dashboards."""
    v = read_json(os.path.join(STATUS, "vulns.json"), {}) or {}
    if not v.get("generated"):
        return None
    out = dict(v.get("summary", {}), generated=v["generated"])
    out["hosts"] = {h.get("name"): {"pending": h.get("pending"), "security": h.get("security"), "worst": h.get("worst"),
                                    "kev": len(h.get("kev") or []),
                                    "greenbone_max": (h.get("greenbone") or {}).get("max")} for h in v.get("hosts", [])}
    return out


def trim_history(keep=5000):
    """status/history.jsonl (ein Eintrag je Server und Lauf, für Panel -> Statistik) begrenzen."""
    path = os.path.join(STATUS, "history.jsonl")
    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError:
        return
    if len(lines) > keep:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.writelines(lines[-keep:])
        os.replace(tmp, path)


if __name__ == "__main__":
    main()
