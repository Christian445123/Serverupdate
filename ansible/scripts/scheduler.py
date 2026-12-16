#!/usr/bin/env python3
"""
scheduler.py – wird vom Timer ansible-patch.timer alle 5 Minuten gestartet.
Startet eine Update-Welle, wenn ihr Termin laut schedule.json (Web-Panel → Zeitplan)
erreicht ist. Jeder Termin läuft genau einmal (Merker in status/schedule-done.json).
Ist die VM zum Termin aus oder läuft gerade ein anderer Patch, wird bis zu 60 Minuten
(bzw. bis der andere Lauf fertig ist) später nachgeholt.
"""
import datetime
import fcntl
import importlib.util
import json
import os
import subprocess
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
DONE = os.path.join(BASE, "status", "schedule-done.json")
spec = importlib.util.spec_from_file_location("patchplan", os.path.join(BASE, "scripts", "patchplan.py"))
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)


def busy():
    try:
        fd = os.open("/run/ansible-patch.lock", os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


def main():
    try:
        with open(DONE) as f:
            done = json.load(f)
    except (OSError, ValueError):
        done = {}
    t0 = datetime.datetime.now()
    rc = 0
    while True:
        # Während ein Lauf dieses Planers aktiv war, fällig gewordene Termine danach nachholen
        now = datetime.datetime.now()
        window = 60 + int((now - t0).total_seconds() // 60)
        todo = [(w, dt) for w, dt in plan.due(now, window) if f"{dt:%Y-%m-%dT%H:%M}/{w}" not in done]
        if not todo:
            break
        wave, dt = todo[0]
        if busy():   # anderer Lauf aktiv (z. B. aus dem Panel) -> beim nächsten Takt erneut versuchen
            print("Ein anderer Patch-Lauf ist aktiv – Termin wird nachgeholt, sobald er fertig ist.", flush=True)
            break
        key = f"{dt:%Y-%m-%dT%H:%M}/{wave}"
        done[key] = now.isoformat(timespec="seconds")
        os.makedirs(os.path.dirname(DONE), exist_ok=True)
        keep = sorted(done)[-100:]
        with open(DONE + ".tmp", "w") as f:
            json.dump({k: done[k] for k in keep}, f, indent=1)
        os.replace(DONE + ".tmp", DONE)
        print(f"Termin {dt:%d.%m.%Y %H:%M}: starte {'Webserver Abschnitt ' + wave[-1] if wave.startswith('web') else 'Welle ' + wave}", flush=True)
        arg = ["--web", wave[-1]] if wave.startswith("web") else ["--week", wave]
        r = subprocess.run(["bash", os.path.join(BASE, "scripts", "run-patchweek.sh")] + arg)
        rc = rc or r.returncode
    sys.exit(rc)


if __name__ == "__main__":
    main()
