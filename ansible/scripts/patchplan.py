#!/usr/bin/env python3
"""
patchplan.py – Zeitplan der Update-Wellen (Welle 1–4) im Monat.

Datei: /opt/ansible-patch/schedule.json
    {
      "waves": {"1": {"nth": 1, "weekday": 1, "time": "22:00"}, ...},   # Regel: n-ter Wochentag im Monat
      "overrides": {"2027-01": {"3": "2027-01-22T21:00", "4": "skip"}}   # Ausnahmen je Monat
    }
weekday: 0 = Montag … 6 = Sonntag.  nth: 1–4 oder 5 = letzter im Monat.
Webserver-Abschnitte (web1–web3) haben eigene Termine (WEB_SCHEDULE=own in discover.conf).
"""
import calendar
import datetime
import json
import os
import re

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
FILE = os.path.join(BASE, "schedule.json")
TIMER_OLD = "/etc/systemd/system/ansible-patch.timer"
WAVES = ("1", "2", "3", "4", "web1", "web2", "web3")
WAVE_NAMES = {"1": "Pilot / Test", "2": "Unkritisch", "3": "Kritisch", "4": "Proxmox-Hosts",
              "web1": "Webserver Abschnitt 1", "web2": "Webserver Abschnitt 2", "web3": "Webserver Abschnitt 3"}


def _old_timer():
    """Wochentag/Uhrzeit aus einem alten Timer (OnCalendar=Tue … 22:00) übernehmen."""
    day, hh, mm = 1, 22, 0
    names = {"Mon": 0, "Tue": 1, "Wed": 2, "Thu": 3, "Fri": 4, "Sat": 5, "Sun": 6}
    try:
        m = re.search(r"^OnCalendar=(\w{3})\S*\s+\S+\s+(\d{1,2}):(\d{2})", open(TIMER_OLD).read(), re.M)
        if m:
            day, hh, mm = names.get(m.group(1), 1), int(m.group(2)), int(m.group(3))
    except OSError:
        pass
    return day, hh, mm


def default():
    day, hh, mm = _old_timer()
    # Webserver-Abschnitt N startet standardmäßig am Tag von Welle N, 30 Minuten später
    web_t = f"{(hh + (mm + 30) // 60) % 24:02d}:{(mm + 30) % 60:02d}"
    return {"waves": {w: {"nth": int(w[-1]), "weekday": day,
                          "time": web_t if w.startswith("web") else f"{hh:02d}:{mm:02d}"} for w in WAVES},
            "overrides": {}}


def load():
    d = default()
    try:
        with open(FILE) as f:
            got = json.load(f)
        d["waves"].update({w: v for w, v in (got.get("waves") or {}).items() if w in WAVES})
        d["overrides"] = got.get("overrides") or {}
    except (OSError, ValueError):
        pass
    return d


def validate(d):
    out = {"waves": {}, "overrides": {}}
    for w in WAVES:
        v = (d.get("waves") or {}).get(w) or default()["waves"][w]
        nth, wd, t = int(v.get("nth", w[-1])), int(v.get("weekday", 1)), str(v.get("time", "22:00"))
        if not 1 <= nth <= 5 or not 0 <= wd <= 6 or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
            raise ValueError(f"Welle {w}: ungültige Regel")
        out["waves"][w] = {"nth": nth, "weekday": wd, "time": t}
    for month, ov in (d.get("overrides") or {}).items():
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
            raise ValueError(f"ungültiger Monat: {month}")
        for w, val in (ov or {}).items():
            if w not in WAVES:
                raise ValueError(f"ungültige Welle: {w}")
            if val != "skip":
                dt = datetime.datetime.strptime(val, "%Y-%m-%dT%H:%M")
                if dt.strftime("%Y-%m") != month:
                    raise ValueError(f"Welle {w}: {val} liegt nicht im Monat {month}")
            out["overrides"].setdefault(month, {})[w] = val
    # alte Ausnahmen (> 2 Monate vorbei) aufräumen
    cut = (datetime.date.today().replace(day=1) - datetime.timedelta(days=62)).strftime("%Y-%m")
    out["overrides"] = {m: o for m, o in out["overrides"].items() if m >= cut and o}
    return out


def save(d):
    d = validate(d)
    tmp = FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2, sort_keys=True)
    os.replace(tmp, FILE)
    return d


def rule_dt(year, month, rule):
    hh, mm = map(int, rule["time"].split(":"))
    days = [d for d in range(1, calendar.monthrange(year, month)[1] + 1)
            if datetime.date(year, month, d).weekday() == rule["weekday"]]
    day = days[-1] if rule["nth"] >= 5 or rule["nth"] > len(days) else days[rule["nth"] - 1]
    return datetime.datetime(year, month, day, hh, mm)


def wave_dt(year, month, wave, plan=None):
    """Termin der Welle in diesem Monat (None = ausgesetzt) und ob es eine Ausnahme ist."""
    plan = plan or load()
    ov = (plan["overrides"].get(f"{year:04d}-{month:02d}") or {}).get(wave)
    if ov == "skip":
        return None, True
    if ov:
        return datetime.datetime.strptime(ov, "%Y-%m-%dT%H:%M"), True
    return rule_dt(year, month, plan["waves"][wave]), False


def months(start, n):
    y, m = start.year, start.month
    for _ in range(n):
        yield y, m
        m += 1
        if m > 12:
            y, m = y + 1, 1


def next_run(wave, now=None, plan=None):
    now = now or datetime.datetime.now()
    plan = plan or load()
    for y, m in months(now, 14):
        dt, _ = wave_dt(y, m, str(wave), plan)
        if dt and dt > now:
            return dt
    return None


def calendar_events(first_month, n=3, plan=None):
    plan = plan or load()
    ev = []
    for y, m in months(first_month, n):
        for w in WAVES:
            dt, ovr = wave_dt(y, m, w, plan)
            ev.append({"month": f"{y:04d}-{m:02d}", "wave": w, "name": WAVE_NAMES[w],
                       "dt": dt.strftime("%Y-%m-%dT%H:%M") if dt else None,
                       "rule": rule_dt(y, m, plan["waves"][w]).strftime("%Y-%m-%dT%H:%M"),
                       "override": ovr})
    return ev


def due(now=None, window_min=60, plan=None):
    """Wellen, deren Termin in den letzten window_min Minuten lag."""
    now = now or datetime.datetime.now()
    plan = plan or load()
    out = []
    prev = now.replace(day=1) - datetime.timedelta(days=1)
    for y, m in {(now.year, now.month), (prev.year, prev.month)}:
        for w in WAVES:
            dt, _ = wave_dt(y, m, w, plan)
            if dt and dt <= now < dt + datetime.timedelta(minutes=window_min):
                out.append((w, dt))
    return sorted(out, key=lambda x: (x[1], x[0]))
