#!/usr/bin/env python3
"""
killrun.py – laufenden Patch SOFORT abbrechen (patchweek --kill, Panel „Sofort abbrechen“).

1. Den Lauf beenden: läuft er in einer systemd-Unit (Zeitplan oder Panel), wird die Unit gestoppt,
   sonst die Prozessgruppe von run-patchweek.sh.
2. Die Ansible-Container (Name ansible-*) stoppen, die SSH-Verbindungen brechen dabei ab.
3. Den Lauf als „abgebrochen“ im Verlauf eintragen und melden.

Wurde mitten in apt abgebrochen, auf dem betroffenen Server:  dpkg --configure -a && apt -f install
"""
import datetime
import json
import os
import re
import signal
import subprocess
import sys
import time

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
CURRENT = os.path.join(BASE, "status", "current.json")


def unit_of(pid):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            m = re.search(r"/([^/]+\.service)$", f.read().strip().splitlines()[-1])
        return m.group(1) if m else None
    except OSError:
        return None


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def main():
    try:
        with open(CURRENT) as f:
            cur = json.load(f)
        pid = int(cur["pid"])
    except (OSError, ValueError, KeyError):
        print("Es läuft kein Patch.")
        return 0
    if not alive(pid):
        os.remove(CURRENT)
        print("Es läuft kein Patch (veralteter Eintrag entfernt).")
        return 0
    label = cur.get("label", "Patch")
    unit = unit_of(pid)
    print(f"Breche „{label}“ sofort ab" + (f" (Unit {unit})" if unit else f" (PID {pid})") + " …")
    open(os.path.join(BASE, "STOP"), "a").close()          # falls noch etwas nachläuft: nichts Neues starten
    if unit and not unit.startswith(("ansible-patch-web.service", "ssh", "session-")):
        subprocess.run(["systemctl", "stop", unit], timeout=60)
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)
    # Ansible-Container stoppen (der Status-Container heißt patch-status, Apprise apprise)
    try:
        r = subprocess.run(["docker", "ps", "-q", "--filter", "name=^ansible-"], capture_output=True, text=True)
        ids = r.stdout.split()
        if ids:
            subprocess.run(["docker", "stop", "-t", "5"] + ids, capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        print("Hinweis: Docker-Container konnten nicht gestoppt werden:", e)
    for _ in range(20):
        if not alive(pid):
            break
        time.sleep(0.5)
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for f in (CURRENT, os.path.join(BASE, "STOP")):
        try:
            os.remove(f)
        except OSError:
            pass
    # Verlauf + Meldung
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    rec = {"run": f"{label} (sofort abgebrochen)", "start": cur.get("step_start") or cur.get("start"), "end": now,
           "rc": 130, "result": "stopped", "check": bool(cur.get("check")), "log": cur.get("log", ""),
           "hosts": cur.get("total", 0)}
    with open(os.path.join(BASE, "status", "runs.jsonl"), "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if cur.get("log"):
        try:
            with open(cur["log"], "a") as f:
                f.write(f"\n=== {now} – SOFORT ABGEBROCHEN (patchweek --kill / Panel) ===\n"
                        "Falls gerade apt lief: auf dem Server 'dpkg --configure -a && apt -f install' ausführen.\n")
        except OSError:
            pass
    subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "status.py")], capture_output=True)
    subprocess.run([sys.executable, "-I", os.path.join(BASE, "scripts", "notify.py"), "--run", rec["run"], "--rc", "130",
                    "--start", rec["start"] or now, "--log", rec["log"]], capture_output=True)
    print("Abgebrochen. Falls gerade apt lief: auf dem betroffenen Server 'dpkg --configure -a' ausführen.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
