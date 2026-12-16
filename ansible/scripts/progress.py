#!/usr/bin/env python3
"""
progress.py – zeigt den laufenden Patch mit Fortschritt und geschätzter Restzeit.
    patchweek --progress        einmal anzeigen
    patchweek --progress -f     live (alle 5 Sekunden, Ende mit Strg+C)
    patchweek --progress --short   eine Zeile (für die Anmeldemeldung)
"""
import datetime
import importlib.util
import os
import sys
import time

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
spec = importlib.util.spec_from_file_location("webadmin", os.path.join(BASE, "scripts", "webadmin.py"))
wa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wa)


def bar(done, total, width=30):
    if not total:
        return ""
    n = int(width * min(done, total) / total)
    return "[" + "#" * n + "-" * (width - n) + f"] {done}/{total} Server"


def describe(short=False):
    cur = wa.current_run()
    if not cur:
        return None if short else "Kein Patch-Lauf aktiv."
    p = cur["progress"]
    eta = p.get("eta_min")
    if eta is None:
        rest = "Restzeit unbekannt"
    else:
        end = datetime.datetime.now() + datetime.timedelta(minutes=eta)
        rest = f"noch ca. {eta} Min. (fertig ~{end:%H:%M})" + (" – Schätzung" if p.get("estimated") else "")
    label = cur["label"] + (" [Testlauf]" if cur.get("check") else "")
    if short:
        return f"Patch läuft: {label} – {p['done']}/{p['total']} Server, {rest}"
    lines = [f"Patch läuft:   {label}",
             f"Gestartet:     {cur['started']}  (Schritt seit {p['elapsed_min']} Min.)",
             f"Fortschritt:   {bar(p['done'], p['total'])}" + (f"  ({p['failed']} mit Fehler)" if p["failed"] else ""),
             f"Restzeit:      {rest}"]
    if cur.get("host"):
        lines.append(f"Gerade:        {cur['host']}" + (f" – {cur['task']}" if cur.get("task") else ""))
    lines.append(f"Log:           {cur.get('log', '')}")
    return "\n".join(lines)


def main():
    args = sys.argv[1:]
    if "--short" in args:
        d = describe(short=True)
        if d:
            print(d)
        return
    if "-f" in args or "--follow" in args:
        try:
            while True:
                sys.stdout.write("\033[2J\033[H" + describe() + "\n\n(aktualisiert alle 5 s – Strg+C beendet nur die Anzeige)\n")
                sys.stdout.flush()
                time.sleep(5)
        except KeyboardInterrupt:
            print()
        return
    print(describe())


if __name__ == "__main__":
    main()
