#!/usr/bin/env python3
"""Einmalig: Server mit "webserver" im Namen auf die Webserver-Gruppe verteilen
(Abschnitt 1/2/3 reihum, alphabetisch). Nur Server, die automatisch gepatcht werden
(Woche 1/2/3) – "nur manuell" und "nie" bleiben unverändert. Läuft nur einmal
(Merker .webgroup-migrated); danach im Web-Panel frei änderbar."""
import importlib.util
import os

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
MARK = os.path.join(BASE, ".webgroup-migrated")
spec = importlib.util.spec_from_file_location("setup", os.path.join(BASE, "scripts", "setup-servers.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

if os.path.exists(MARK):
    raise SystemExit(0)
ext, st = setup.load_external(), setup.load_settings()
cands = [("ext", n, n) for n, e in ext.items() if "webserver" in n.lower() and e.get("mode") in ("1", "2", "3")]
cands += [("pve", k, e.get("name", "")) for k, e in st.items()
          if "webserver" in str(e.get("name", "")).lower() and e.get("mode") in ("1", "2", "3")]
already = any(e.get("mode", "").startswith("web") for e in list(ext.values()) + list(st.values()))
if cands and not already:
    for i, (kind, k, name) in enumerate(sorted(cands, key=lambda c: c[2])):
        mode = f"web{i % 3 + 1}"
        (ext if kind == "ext" else st)[k]["mode"] = mode
        print(f"  {name:<30} -> Webserver Abschnitt {mode[-1]}")
    setup.save_external(ext)
    setup.save_settings(st)
open(MARK, "w").close()
