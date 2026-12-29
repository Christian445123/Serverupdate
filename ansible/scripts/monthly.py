#!/usr/bin/env python3
"""
monthly.py – Monatsbericht: Updates, Fehler, offene Lücken, Zertifikate und volle Platten.

  monthly.py                       Text des Vormonats anzeigen
  monthly.py --month 2026-12       anderer Monat
  monthly.py --html                als HTML ausgeben (Vorschau im Panel)
  monthly.py --send                senden (E-Mail als HTML, andere Ziele als Text)
  monthly.py --scheduled           wie --send, aber nur wenn der Bericht eingeschaltet ist (Timer am 1. um 08:00)
"""
import argparse
import datetime
import html
import importlib.util
import json
import os
import re
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
MONTHS = ["Jänner", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"]

_spec = importlib.util.spec_from_file_location("notify", os.path.join(os.path.dirname(os.path.abspath(__file__)), "notify.py"))
notify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(notify)


def read_json(name, default):
    try:
        with open(os.path.join(STATUS, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def read_lines(name):
    out = []
    try:
        with open(os.path.join(STATUS, name)) as f:
            for line in f:
                try:
                    d = json.loads(line)
                    if isinstance(d, dict):
                        out.append(d)
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def previous_month(today=None):
    return ((today or datetime.date.today()).replace(day=1) - datetime.timedelta(days=1)).strftime("%Y-%m")


def day(t):
    return f"{t[8:10]}.{t[5:7]}." if len(t or "") >= 10 else "–"


def num(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def collect(month):
    hist = [h for h in read_lines("history.jsonl") if str(h.get("time", "")).startswith(month)]
    runs = [r for r in read_lines("runs.jsonl") if str(r.get("start", "")).startswith(month) and not r.get("check")]
    ok = [h for h in hist if h.get("status") == "ok"]
    err = [h for h in hist if h.get("status") == "error"]
    servers = {}
    for h in ok:
        e = servers.setdefault(h.get("host") or "?", {"updates": 0, "packages": 0})
        e["updates"] += 1
        e["packages"] += num(h.get("packages"))
    errors = [{"host": h.get("host") or "?", "time": h.get("time") or "", "run": h.get("run") or "",
               "fixed": any(o.get("host") == h.get("host") and (o.get("time") or "") > (h.get("time") or "") for o in ok)} for h in err]
    v = read_json("vulns.json", {})
    trend = [e for e in read_lines("vulns-history.jsonl") if str(e.get("date", "")).startswith(month)]
    limit = int(notify.load().get("disk_warn_pct") or 90)
    return {
        "month": month, "title": f"{MONTHS[int(month[5:]) - 1]} {month[:4]}",
        "runs": len(runs), "runs_error": sum(1 for r in runs if r.get("result") == "error"),
        "updates": len(ok), "packages": sum(e["packages"] for e in servers.values()),
        "reboots": sum(1 for h in ok if h.get("reboot") == "done"), "servers": sorted(servers.items()), "errors": errors,
        "vulns_at": v.get("generated"), "summary": v.get("summary") or {}, "trend": (trend[0], trend[-1]) if len(trend) > 1 else None,
        "open": [h for h in v.get("hosts", []) if (h.get("counts") or {}).get("kritisch") or (h.get("counts") or {}).get("hoch") or h.get("kev")
                 or (h.get("greenbone") or {}).get("max", 0) >= 7],
        "unreachable": [h.get("name") or "?" for h in v.get("hosts", []) if h.get("error")],
        "certs": [c for c in read_json("certs.json", {}).get("certs", []) if c.get("days", 999) <= 30],
        "disks": [(h["name"], d) for h in v.get("hosts", []) for d in (h.get("health") or {}).get("disks", []) if d["pct"] >= limit],
    }


def gap_text(h):
    c, g = h.get("counts") or {}, (h.get("greenbone") or {}).get("counts") or {}
    p = [f"{c[l]} {l}" for l in ("kritisch", "hoch") if c.get(l)]
    if h.get("kev"):
        p.append(f"{len(h['kev'])} aktiv ausgenutzt")
    p += [f"Greenbone {g[l]} {l}" for l in ("kritisch", "hoch") if g.get(l)]
    return ", ".join(p) or "Greenbone-Befund"


def sections(d):
    """[(Überschrift, [(links, rechts)], Text wenn leer)] – gemeinsame Grundlage für Text und HTML."""
    s = d["summary"]
    trend = ""
    if d["trend"]:
        a, b = d["trend"]
        trend = f" Im Monat: kritisch {a.get('kritisch', 0)} → {b.get('kritisch', 0)}, hoch {a.get('hoch', 0)} → {b.get('hoch', 0)}."
    gaps = f"{s.get('kritisch', 0)} kritische und {s.get('hoch', 0)} hohe Updates offen.{trend}" if d["vulns_at"] else "Noch keine Schwachstellen-Prüfung gelaufen."
    out = [
        ("Fehler", [(f"{e['host']}", f"{day(e['time'])} {e['run']}" + (" – inzwischen erfolgreich" if e["fixed"] else " – NOCH OFFEN")) for e in d["errors"]],
         "Keine fehlgeschlagenen Updates."),
        ("Offene Lücken" + (f" (Stand {day(d['vulns_at'])})" if d["vulns_at"] else ""), [("Gesamt", gaps)] + [(h.get("name") or "?", gap_text(h)) for h in d["open"]], ""),
        ("Aktualisierte Server", [(n, f"{e['updates']}× aktualisiert, {e['packages']} Pakete") for n, e in d["servers"]], "In diesem Monat wurde kein Server aktualisiert."),
        ("Zertifikate, die in 30 Tagen ablaufen", [(c["host"], "abgelaufen" if c["days"] < 0 else f"noch {c['days']} Tage ({day(c['not_after'])})") for c in d["certs"]], ""),
        ("Fast volle Platten", [(n, f"{x['mount']} {x['pct']} % voll, noch {str(x['free_gb']).replace('.', ',')} GB frei") for n, x in d["disks"]], ""),
        ("Zuletzt nicht erreichbar", [(n, "Prüfung nicht möglich") for n in d["unreachable"]], ""),
    ]
    return [x for x in out if x[1] or x[2]]


def facts(d):
    return [("Server-Updates", d["updates"]), ("Fehlgeschlagen", len(d["errors"])), ("Pakete", d["packages"]),
            ("Neustarts", d["reboots"]), ("Läufe", f"{d['runs']}" + (f" ({d['runs_error']} mit Fehler)" if d["runs_error"] else ""))]


def as_text(d):
    out = [f"Monatsbericht {d['title']}", "", " · ".join(f"{k}: {v}" for k, v in facts(d))]
    for title, rows, empty in sections(d):
        out += ["", title] + ([f"  • {a}: {b}" for a, b in rows] or [f"  {empty}"])
    return "\n".join(out)


def as_html(d):
    e = html.escape
    cell = 'style="padding:6px 10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top"'
    head = "".join(f'<td style="padding:10px 14px;background:#f1f5f9"><div style="font-size:12px;color:#475569">{e(k)}</div>'
                   f'<div style="font-size:20px;font-weight:bold">{e(str(v))}</div></td>' for k, v in facts(d))
    body = ""
    for title, rows, empty in sections(d):
        body += f'<h2 style="font-size:16px;margin:26px 0 8px">{e(title)}</h2>'
        body += ('<table style="border-collapse:collapse;width:100%;font-size:14px">' + "".join(
            f"<tr><td {cell}><b>{e(a)}</b></td><td {cell}>{e(b)}</td></tr>" for a, b in rows) + "</table>") if rows else f"<p>{e(empty)}</p>"
    return ('<div style="font-family:Segoe UI,Arial,sans-serif;color:#0f172a;background:#ffffff;max-width:720px;margin:0 auto;padding:20px">'
            f'<h1 style="font-size:22px;margin:0 0 14px">Monatsbericht {e(d["title"])}</h1>'
            f'<table style="border-collapse:separate;border-spacing:4px 0"><tr>{head}</tr></table>{body}'
            '<p style="font-size:12px;color:#64748b;margin-top:28px">Patch-Management. Abschalten: Panel → Einstellungen → Warnungen und Monatsbericht.</p></div>')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--month", default=previous_month())
    ap.add_argument("--html", action="store_true")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--scheduled", action="store_true")
    a = ap.parse_args()
    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", a.month):
        ap.error("Monat im Format JJJJ-MM")
    s = notify.load()
    if a.scheduled and (not s.get("report_monthly") or not (s.get("notify_webhook_url") or "").strip()):
        print("Monatsbericht ist ausgeschaltet oder es ist keine Benachrichtigung eingerichtet.")
        return 0
    d = collect(a.month)
    if a.send or a.scheduled:
        try:
            notify.send_to(s.get("report_channel") or "email", f"Monatsbericht {d['title']}", as_text(d), html=as_html(d), s=s)
        except (RuntimeError, OSError) as e:
            print(f"Monatsbericht konnte nicht gesendet werden: {e}", file=sys.stderr)
            return 1
        print(f"Monatsbericht {d['title']} gesendet.")
    else:
        print(as_html(d) if a.html else as_text(d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
