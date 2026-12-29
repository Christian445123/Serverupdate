#!/usr/bin/env python3
"""
svccheck.py – merkt sich je Server, was vor dem Update lief, und vergleicht nach dem Update.
Wird von tasks/services_before.yml und tasks/services_after.yml aufgerufen (Liste über stdin,
Ausgabe von scripts/remote/services-linux.py bzw. services-windows.ps1).

    svccheck.py before HOST [--ignore JSON]       Stand speichern, gibt die Vergleichsliste aus
    svccheck.py after HOST [--notify] [--ignore JSON]   vergleichen, speichern, ggf. kritisch melden
    svccheck.py baseline HOST [--ignore JSON]     gespeicherte Vergleichsliste ausgeben
    svccheck.py defer HOST                        Vergleich erst nach dem geplanten Neustart
    svccheck.py deferred                          Server mit offenem Vergleich (kommagetrennt)
    svccheck.py undefer HOST[,HOST]               offenen Vergleich verwerfen

Ablage: status/.services/<server>.json (Punkt-Verzeichnis: wird vom Status-Webserver
nicht ausgeliefert, die Listen sieht man nur im Panel nach der Anmeldung).
"""
import argparse
import datetime
import fnmatch
import importlib.util
import json
import os
import sys

BASE = os.environ.get("ANSIBLE_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIR = os.path.join(BASE, "status", ".services")
OPEN_HOURS = 24          # so lange gilt der Stand vor einem fehlgeschlagenen Update weiter


def now():
    return datetime.datetime.now().astimezone()


def read(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def rec_path(host):
    return os.path.join(DIR, host + ".json")


def ignored(item, patterns):
    """Muster aus Panel (Optionen) oder services_check_ignore: „nginx“, „Container test*“, „Port 8080/tcp“."""
    name = item.split(" ", 1)[1]
    return any(fnmatch.fnmatch(x.lower(), str(p).strip().lower()) for p in patterns for x in (item, name))


def fresh(rec):
    try:
        return now() - datetime.datetime.fromisoformat(rec["time_before"]) < datetime.timedelta(hours=OPEN_HOURS)
    except (KeyError, ValueError, TypeError):
        return False


def before(host, cur, ign):
    old = read(rec_path(host), {})
    run = set(cur["running"])
    if old.get("open") and fresh(old):     # letztes Update ist mittendrin gescheitert: dessen Stand gilt weiter,
        run |= set(old["before"])          # sonst würde ein kaputter Zustand zum neuen Normalzustand
    run = sorted(x for x in run if not ignored(x, ign))
    write(rec_path(host), {"host": host, "open": True, "time_before": now().isoformat(timespec="seconds"),
                           "boot_id": cur.get("boot_id", ""), "before": run})
    return run


def after(host, cur, ign, notify=False):
    rec = read(rec_path(host), None)
    if not rec:
        raise SystemExit(f"Kein gespeicherter Stand für {host}")
    base = [x for x in rec["before"] if not ignored(x, ign)]
    run = set(cur["running"])
    rec.update(open=False, deferred=False, time_after=now().isoformat(timespec="seconds"), after=sorted(run),
               missing=[x for x in base if x not in run],
               new=sorted(x for x in run - set(rec["before"]) if not ignored(x, ign)))
    write(rec_path(host), rec)
    res = {"checked": True, "count": len(base), "missing": rec["missing"], "new": rec["new"], "time": rec["time_after"]}
    sp = os.path.join(BASE, "status", "hosts", host + ".json")
    st = read(sp, None)
    if st is not None:                     # auch nach „Neu starten“ / „Erneut prüfen“ aktuell halten
        st["services"] = res
        write(sp, st)
    if notify and rec["missing"]:
        os.environ["ANSIBLE_DIR"] = BASE
        spec = importlib.util.spec_from_file_location("notify", os.path.join(BASE, "scripts", "notify.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        res["alert"] = mod.critical(f"{host}: nach dem Update läuft nicht alles wieder",
                                    f"Vor dem Update lief es, jetzt nicht mehr ({len(rec['missing'])} von {len(base)}):\n"
                                    + "\n".join("• " + x for x in rec["missing"][:40])
                                    + ("\n…" if len(rec["missing"]) > 40 else "")
                                    + "\n\nBitte prüfen. Danach im Panel beim Server „Dienste vergleichen“ → „Erneut prüfen“.")
    return res


def deferred():
    res = []
    for fn in sorted(os.listdir(DIR)) if os.path.isdir(DIR) else []:
        rec = read(os.path.join(DIR, fn), {}) if fn.endswith(".json") else {}
        if rec.get("deferred") and fresh(rec):
            res.append(rec["host"])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["before", "after", "baseline", "defer", "deferred", "undefer"])
    ap.add_argument("host", nargs="?", default="")
    ap.add_argument("--ignore", default="[]")
    ap.add_argument("--notify", action="store_true")
    a = ap.parse_args()
    if a.action == "deferred":
        print(",".join(deferred()))
        return
    if a.action in ("defer", "undefer"):
        for h in a.host.split(","):
            rec = read(rec_path(h), None)
            if rec:
                rec["deferred"] = a.action == "defer"
                write(rec_path(h), rec)
        return
    opts = read(os.path.join(BASE, "hostopts.json"), {}).get(a.host, {})
    ign = list(json.loads(a.ignore) or []) + list(opts.get("svc_ignore") or [])
    if a.action == "baseline":
        rec = read(rec_path(a.host), {})
        out = {"before": [x for x in rec.get("before", []) if not ignored(x, ign)], "boot_id": rec.get("boot_id", "")}
    elif a.action == "before":
        out = {"before": before(a.host, json.load(sys.stdin), ign)}
    else:
        out = after(a.host, json.load(sys.stdin), ign, a.notify)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
