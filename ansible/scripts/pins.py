#!/usr/bin/env python3
"""Feste Wellen-Regeln (rules.json im Ansible-Verzeichnis).

Ein Server mit fester Welle ("fixed") wird IMMER in diese Welle gelegt, egal was im
Panel, im Assistenten (setup-servers), per Proxmox-Tag oder in DEFAULT_WEEK steht.
"separate" listet Server, die nie in derselben Welle sein dürfen.
Ein Eintrag passt auf den Servernamen oder die IP-Adresse (ohne Port).

Beispiel rules.json:
{
  "fixed": [
    {"match": "192.168.1.11", "wave": "2", "label": "DNS 2 – vor DNS 1"},
    {"match": "192.168.1.10", "wave": "3", "label": "DNS 1 – nach DNS 2"}
  ],
  "separate": [["192.168.1.11", "192.168.1.10"]]
}
"""
import json
import os
import shutil

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
RULES = os.path.join(BASE, "rules.json")
DEFAULT = os.path.join(BASE, "rules.default.json")
WAVES = ("1", "2", "3", "web1", "web2", "web3", "manual", "never")


def load():
    """Regeln laden. Fehlt rules.json, wird es einmalig aus rules.default.json angelegt."""
    if not os.path.exists(RULES) and os.path.exists(DEFAULT):
        try:
            shutil.copyfile(DEFAULT, RULES)
        except OSError:
            pass
    try:
        with open(RULES) as f:
            r = json.load(f)
    except (OSError, ValueError):
        r = {}
    fixed = [x for x in r.get("fixed", []) if isinstance(x, dict) and x.get("match")
             and str(x.get("wave")) in WAVES]
    sep = [[str(m) for m in g] for g in r.get("separate", []) if isinstance(g, list) and len(g) > 1]
    return {"fixed": fixed, "separate": sep}


def _host(ip):
    return str(ip or "").split(":")[0].strip()


def matches(m, name, ip):
    m = str(m).strip().lower()
    return bool(m) and (m == str(name or "").lower() or m == _host(ip))


def fixed_for(rules, name, ip):
    """Feste Welle für diesen Server oder None -> (wave, label)."""
    for x in rules["fixed"]:
        if matches(x["match"], name, ip):
            return str(x["wave"]), x.get("label") or ""
    return None


def conflicts(rules, assigned):
    """assigned: Liste (name, ip, welle). Liefert Warnungen für 'separate'-Gruppen in gleicher Welle."""
    out = []
    for grp in rules["separate"]:
        hit = {}
        for name, ip, w in assigned:
            if w in ("manual", "never"):
                continue
            if any(matches(m, name, ip) for m in grp):
                hit.setdefault(w, []).append(name)
        for w, names in hit.items():
            if len(names) > 1:
                out.append(f"{' und '.join(names)} sind beide in Welle {w} – laut Regel nicht erlaubt")
    return out


