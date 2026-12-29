#!/usr/bin/env python3
"""
hostkeys.py – SSH-Schlüssel der Server (known_hosts) pflegen.

Ein gespeicherter Schlüssel wird erst ersetzt, wenn ein neuer gelesen wurde. Hat er sich geändert, wird er nur
übernommen, wenn der Gast ihn über seinen Proxmox-Host bestätigt oder der Admin ihn im Panel annimmt.

Aufruf:
    hostkeys.py --clean          known_hosts aufräumen (Kommentarzeilen, doppelte Einträge)
    hostkeys.py --refresh IP     Schlüssel dieser Adresse neu einlesen (für die VM selbst)
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import shlex
import subprocess
import sys

KNOWN = os.environ.get("KNOWN_HOSTS", "/root/.ssh/known_hosts")
SSH_KEY = os.environ.get("PATCH_SSH_KEY", "/root/.ssh/id_ed25519")
ADDR = re.compile(r"[A-Za-z0-9_.:-]+")


def label(ip, port=22):
    if not ADDR.fullmatch(str(ip)) or str(ip).startswith("-"):
        raise ValueError("ungültige Adresse")
    return str(ip) if int(port) == 22 else f"[{ip}]:{int(port)}"


def _lines():
    try:
        with open(KNOWN, errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def _is_for(line, name):
    """Gehört die Zeile zu dieser Adresse (auch gehasht)?"""
    f = line.split()
    if len(f) < 3 or f[0].startswith(("#", "@")):
        return False
    if f[0].startswith("|1|"):
        try:
            _, _, salt, digest = f[0].split("|")
            return hmac.compare_digest(hmac.new(base64.b64decode(salt), name.encode(), hashlib.sha1).digest(), base64.b64decode(digest))
        except ValueError:
            return False
    return name in f[0].split(",")


def _write(change):
    """known_hosts ändern und in einem Schritt austauschen; change(zeilen) -> neue Zeilen"""
    os.makedirs(os.path.dirname(KNOWN), mode=0o700, exist_ok=True)
    with open(KNOWN + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = _lines()
        new = change(old)
        if new == old:
            return
        tmp = KNOWN + ".new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.writelines(x + "\n" for x in new)
        os.replace(tmp, KNOWN)


def parse(text):
    """Zeilen aus ssh-keyscan bzw. ssh_host_*_key.pub -> {(typ, schlüssel)}"""
    return {(m.group(1), m.group(2)) for m in re.finditer(r"\b((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+) (AAAA[A-Za-z0-9+/=]+)", text)}


def known(ip, port=22):
    n = label(ip, port)
    return {tuple(x.split()[1:3]) for x in _lines() if _is_for(x, n)}


def scan(ip, port=22, tries=2):
    """Schlüssel, die der Server gerade zeigt; leer = keine Antwort"""
    label(ip, port)
    for t in range(tries):
        try:
            r = subprocess.run(["ssh-keyscan", "-T", str(5 * (t + 1)), "-p", str(int(port)), str(ip)], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            continue
        # Kommentarzeilen (ab OpenSSH 9.8 auf der normalen Ausgabe) übergeht parse()
        keys = parse("\n".join(x for x in r.stdout.splitlines() if not x.startswith("#")))
        if keys:
            return keys
    return set()


def store(ip, port, keys):
    n = label(ip, port)
    _write(lambda old: [x for x in old if not _is_for(x, n)] + [f"{n} {t} {k}" for t, k in sorted(keys)])


def compare(old, new):
    """ok | new (noch keiner gespeichert) | changed | silent (Server antwortet nicht)"""
    if not new:
        return "silent"
    if not old:
        return "new"
    o = dict(old)
    return "ok" if old & new and all(o.get(t, k) == k for t, k in new) else "changed"


def sync(ip, port=22, trusted=None):
    """Schlüssel abgleichen. trusted() liefert die Schlüssel, die der Gast über Proxmox nennt.
    -> ok | new | renewed | changed (nicht übernommen) | silent (alter Schlüssel bleibt)"""
    new = scan(ip, port)
    st = compare(known(ip, port), new)
    if st == "changed" and trusted and new <= (trusted() or set()):
        st = "renewed"
    if st in ("new", "renewed"):
        store(ip, port, new)
    return st


def guest_cmd(kind, vmid, windows=False):
    """Befehl für den Proxmox-Host, der die Schlüssel direkt im Gast liest"""
    if windows:
        return f"qm guest exec {int(vmid)} --timeout 30 -- powershell.exe -NoProfile -Command " + shlex.quote("Get-Content $env:ProgramData\\ssh\\ssh_host_*_key.pub")
    inner = "sh -c " + shlex.quote("cat /etc/ssh/ssh_host_*_key.pub")
    return f"pct exec {int(vmid)} -- {inner}" if kind == "lxc" else f"qm guest exec {int(vmid)} --timeout 30 -- {inner}"


def guest_keys(kind, vmid, run, windows=False):
    """run(befehl) -> Ausgabe des Proxmox-Hosts; leer, wenn der Gast nicht gefragt werden kann"""
    try:
        out = run(guest_cmd(kind, vmid, windows)) or ""
        if out.lstrip().startswith("{"):              # Antwort des Guest-Agents
            out = json.loads(out).get("out-data") or ""
        return parse(out)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return set()


def on_node(address):
    def run(cmd):
        label(address)
        return subprocess.run(["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new",
                               f"root@{address}", cmd], capture_output=True, text=True, timeout=45).stdout
    return run


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key)).digest()).decode().rstrip("=")


def _show(keys):
    return [{"type": t, "fp": fingerprint(k)} for t, k in sorted(keys)]


def info(hv, node=None):
    """Für das Panel. hv = Inventar-Variablen des Servers, node = Adresse seines Proxmox-Hosts.
    verified: True = der Gast bestätigt den Schlüssel, False = er gehört NICHT zu ihm, None = nicht prüfbar"""
    ip, port = hv.get("ansible_host") or "", int(hv.get("ansible_port", 22))
    old, new = known(ip, port), scan(ip, port)
    own = set()
    if new and node and hv.get("vmid") and not hv.get("external_server"):
        own = guest_keys(hv.get("guest_type"), hv["vmid"], on_node(node), bool(hv.get("_win")))
    return {"ip": ip, "state": compare(old, new), "old": _show(old), "new": _show(new), "verified": (new <= own) if own else None}


def accept(hv, fps, node=None):
    """Neuen Schlüssel übernehmen, aber nur genau den, der im Panel angezeigt wurde"""
    ip, port = hv.get("ansible_host") or "", int(hv.get("ansible_port", 22))
    new = scan(ip, port)
    if not new:
        raise ValueError("Der Server antwortet gerade nicht. Der alte Schlüssel bleibt gespeichert.")
    if {fingerprint(k) for _, k in new} != set(fps or []):
        raise ValueError("Der Server zeigt inzwischen einen anderen Schlüssel. Bitte noch einmal prüfen.")
    if node and hv.get("vmid") and not hv.get("external_server"):
        own = guest_keys(hv.get("guest_type"), hv["vmid"], on_node(node), bool(hv.get("_win")))
        if own and not new <= own:
            raise ValueError("Unter dieser Adresse antwortet ein anderes Gerät. Der Schlüssel wurde nicht übernommen.")
    store(ip, port, new)


def clean(lines):
    """Kommentare von ssh-keyscan und doppelte Zeilen entfernen, eigene Kommentare bleiben"""
    out, seen = [], set()
    for x in lines:
        if re.match(r"# \S+ SSH-\d", x) or not x.strip() or x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out


def main():
    a = sys.argv[1:]
    if a == ["--clean"]:
        before = len(_lines())
        _write(clean)
        n = before - len(_lines())
        if n:
            print(f"known_hosts aufgeräumt: {n} überflüssige Zeilen entfernt.")
    elif len(a) == 2 and a[0] == "--refresh":
        keys = scan(a[1])
        if keys:
            store(a[1], 22, keys)
        return 0 if keys else 1
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
