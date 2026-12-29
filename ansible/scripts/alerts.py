#!/usr/bin/env python3
"""
alerts.py – Sofort-Meldung bei neuen kritischen Lücken, fast vollen Platten und ablaufenden
Website-Zertifikaten. Läuft nach jeder Schwachstellen-Prüfung (patchweek --vulns).

Jeder Fund wird einmal gemeldet. Was schon gemeldet ist, steht in alerts.json (STATE). Ist ein
Fund behoben, wird er dort entfernt und bei erneutem Auftreten wieder gemeldet. Schlägt das
Senden fehl, bleibt der Fund offen und wird bei der nächsten Prüfung noch einmal versucht.

  alerts.py             neue Funde melden
  alerts.py --dry-run   nur anzeigen, was gemeldet würde
"""
import datetime
import importlib.util
import json
import os
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
STATUS = os.path.join(BASE, "status")
STATE = os.environ.get("ALERT_STATE", "/var/lib/ansible-patch/alerts.json")

_spec = importlib.util.spec_from_file_location("notify", os.path.join(os.path.dirname(os.path.abspath(__file__)), "notify.py"))
notify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(notify)


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def vuln_findings(v, only_kev):
    """{schlüssel: (server, text, aktiv ausgenutzt)}"""
    out = {}
    for h in v.get("hosts", []):
        n = h.get("name")
        for u in h.get("updates", []):
            exploited = bool(u.get("exploited"))
            if u.get("level") != "kritisch" or (only_kev and not exploited):
                continue
            text = u["name"] + (f" ({u['purpose']})" if u.get("purpose") else "") + (" – AKTIV AUSGENUTZT" if exploited else "")
            if u.get("points"):
                text += ": " + u["points"][0]["text"]
            # wird eine schon gemeldete Lücke später aktiv ausgenutzt, ist das eine neue Meldung
            for k in [f"upd|{n}|{u['name']}|{c}" for c in u.get("kev") or []] or [f"upd|{n}|{u['name']}" + ("|ms" if exploited else "")]:
                out[k] = (n, text, exploited)
        for x in (h.get("greenbone") or {}).get("findings", []):
            exploited = bool(x.get("kev"))
            if not exploited and (only_kev or x.get("severity", 0) < 9):
                continue
            out[f"gb|{n}|{x.get('oid')}|{x.get('port')}" + ("|kev" if exploited else "")] = (
                n, f"Greenbone: {(x.get('de') or {}).get('title') or x['name']} (Port {x.get('port') or '–'})" + (" – AKTIV AUSGENUTZT" if exploited else ""), exploited)
    return out


def disk_findings(v, limit, seen):
    out = {}
    for h in v.get("hosts", []) if limit else []:
        for d in (h.get("health") or {}).get("disks", []):
            k = f"disk|{h['name']}|{d['mount']}"
            # erst 5 % unter der Grenze gilt es als behoben, damit es nicht ständig hin und her meldet
            if d["pct"] >= (limit - 5 if k in seen else limit):
                out[k] = (h["name"], f"Speicherplatz {d['mount']} zu {d['pct']} % voll (noch {str(d['free_gb']).replace('.', ',')} GB frei)", False)
    return out


def cert_findings(c, warn):
    out = {}
    for x in c.get("certs", []) if warn else []:
        days = x.get("days")
        if days is None or days > warn:
            continue
        stage = "ab" if days < 0 else "3" if days <= 3 else "warn"      # höchstens drei Meldungen je Zertifikat
        text = "Zertifikat ist ABGELAUFEN" if days < 0 else "Zertifikat läuft heute ab" if days == 0 else f"Zertifikat läuft in {days} Tag{'en' if days != 1 else ''} ab"
        out[f"cert|{x['host']}:{x['port']}|{x['not_after']}|{stage}"] = (x["host"], text + f" ({x['not_after'][:10]})", False)
    return out


def still_unknown(key, v, certs):
    """Konnte die Quelle diesmal nicht vollständig gelesen werden? Dann gilt ein fehlender Fund nicht als behoben."""
    kind, name = key.split("|")[:2]
    host = next((h for h in v.get("hosts", []) if h.get("name") == name), None)
    if kind == "upd":
        src = v.get("sources") or {}
        return bool((host or {}).get("error") or v.get("notes") or not (src.get("osv") or {}).get("ok")
                    or not (src.get("kev") or {}).get("count"))
    if kind == "gb":
        gb = (v.get("sources") or {}).get("greenbone") or {}
        return bool(gb.get("enabled") and not gb.get("ok"))
    if kind == "disk":
        return bool(host and not (host.get("health") or {}).get("disks"))
    return any(f"{x['host']}:{x['port']}" == name and x.get("error") for x in certs.get("certs", []))


def message(items):
    """Je Server ein Block, aktiv ausgenutzte zuerst."""
    by = {}
    for host, text, exploited in items:
        if (text, exploited) not in by.setdefault(host, []):
            by[host].append((text, exploited))
    lines = []
    for host, l in sorted(by.items(), key=lambda kv: (not any(e for _, e in kv[1]), kv[0])):
        l.sort(key=lambda t: not t[1])
        lines += [f"{host}:"] + [f"  • {t}" for t, _ in l[:8]] + ([f"  … und {len(l) - 8} weitere"] if len(l) > 8 else []) + [""]
    return sum(len(l) for l in by.values()), len(by), "\n".join(lines).rstrip()


def run(dry=False):
    s = notify.load()
    v = read_json(os.path.join(STATUS, "vulns.json"), {})
    certs = read_json(os.path.join(STATUS, "certs.json"), {})
    seen = read_json(STATE, {})
    mails = seen.pop("_mail", [])       # kam als Push an, aber nicht per E-Mail: E-Mail nachholen
    on = s.get("alert_on") or "kritisch"
    vul = vuln_findings(v, on == "kev") if on != "off" else {}
    warn = {**disk_findings(v, int(s.get("disk_warn_pct") or 0), seen), **cert_findings(certs, int(s.get("cert_warn_days") or 0))}
    now = datetime.datetime.now().isoformat(timespec="seconds")
    state = {k: t for k, t in seen.items() if k in vul or k in warn or still_unknown(k, v, certs)}
    failed = False
    retry, mails = (mails, []) if not dry else ([], mails)
    for m in retry:
        try:
            notify.send_to("email", m["subject"], m["body"], s=s, typ="failure")
        except (RuntimeError, OSError) as e:
            failed = True
            mails.append(m)
            print(f"[alerts] E-Mail weiter nicht zustellbar: {e}", file=sys.stderr)
    for kind, found in (("vuln", vul), ("warn", warn)):
        new = {k: x for k, x in found.items() if k not in seen}
        if not new:
            continue
        n, hosts, body = message(new.values())
        srv = f"{hosts} Server{'n' if hosts != 1 else ''}"
        if kind == "vuln":
            kev = any(e for *_, e in new.values())
            subject = f"{n} neue kritische Lücke{'n' if n != 1 else ''} auf {srv}" + (" – aktiv ausgenutzt" if kev else "")
            body += "\n\nIm Panel unter „Schwachstellen“ kannst du die Server mit „Jetzt patchen“ aktualisieren."
        else:
            subject = f"{n} Warnung{'en' if n != 1 else ''}: Speicherplatz / Zertifikate"
        print(f"[alerts] {subject}\n{body}")
        if dry:
            continue
        try:
            if kind == "vuln":                # dringender Push und immer auch E-Mail
                r = notify.critical(subject, body, s=s)
                if not (r["push"] or r["email"]):
                    raise RuntimeError("; ".join(r["errors"]) or "kein Meldeweg eingerichtet (E-Mail oder Push)")
                if r["email"] is False:
                    failed = True
                    mails.append({"subject": "KRITISCH: " + subject, "body": f"(Meldung vom {now.replace('T', ' ')}, E-Mail ging zuerst nicht)\n\n{body}"})
                    print("[alerts] E-Mail nicht zugestellt, neuer Versuch bei der nächsten Prüfung:", "; ".join(r["errors"]), file=sys.stderr)
            else:
                notify.send_to("all", subject, body, s=s, typ="warning")
            state.update(dict.fromkeys(new, now))
        except (RuntimeError, OSError) as e:
            failed = True
            print(f"[alerts] Senden fehlgeschlagen: {e}", file=sys.stderr)
    if not dry:
        if mails:
            state["_mail"] = mails[-10:]
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(STATE + ".tmp", "w") as f:
            json.dump(state, f, indent=1, ensure_ascii=False)
        os.replace(STATE + ".tmp", STATE)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run("--dry-run" in sys.argv))
