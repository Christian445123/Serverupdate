#!/usr/bin/env python3
"""Läuft auf dem Linux-Server bzw. Proxmox-Host (über ansible.builtin.script): ermittelt, was
gerade läuft, und gibt es als JSON aus. Ändert nichts.

    {"running": ["Dienst nginx", "Container web", "Port 443/tcp", "VM 101 (dc01)"], "boot_id": "…"}

  --stable N   zweimal im Abstand von N Sekunden messen, nur was beide Male läuft zählt
               (ein Dienst, der ständig abstürzt und neu startet, gilt so nicht als „läuft“)
  --all-nodes  Proxmox: laufende VMs/LXCs im ganzen Cluster statt nur auf diesem Knoten
               (nach dem Update darf ein Gast auch auf einem anderen Knoten laufen)
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

# Kommen und gehen von selbst (Sitzungen, Aufträge, Dienste, die sich bei Leerlauf beenden)
IGNORE = re.compile(r"^(user@|user-runtime-dir@|session-|run-|systemd-(hostnamed|timedated|localed|tmpfiles|fsck|udev-settle)"
                    r"|serial-getty@|packagekit|snapd\.|snap\.snapd|apt-|dnf-|unattended-upgrades-|fwupd|man-db|polkit|udisks2|upower)")
EPHEMERAL = 32768                 # ab hier vergibt Linux Ports zufällig …
FIXED_HIGH = {51820}              # … außer WireGuard


def sh(*cmd):
    """Ausgabe oder None (Programm fehlt, Fehler, hängt)."""
    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=60, env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def services():
    out = sh("systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--full")
    if out is None:
        raise SystemExit("systemctl liefert keine Dienstliste")
    names = [x.split()[0] for x in out.splitlines() if x.split()]
    names = [n for n in names if not IGNORE.match(n)]
    props = {}
    for block in (sh("systemctl", "show", "-p", "Id,Type,UnitFileState,TriggeredBy", *names) or "").split("\n\n") if names else []:
        d = dict(x.partition("=")[::2] for x in block.splitlines())
        props[d.get("Id")] = d
    res = set()
    for n in names:
        p = props.get(n, {})
        # Nicht aktivierte Dienste, die nur bei Bedarf starten (D-Bus, Timer, Socket): nach einem
        # Neustart ist es normal, dass sie nicht laufen.
        on_demand = p.get("Type") == "dbus" or re.search(r"\.(timer|path|socket)", p.get("TriggeredBy", ""))
        if on_demand and not p.get("UnitFileState", "").startswith(("enabled", "generated")) and not n.startswith("systemd-"):
            continue
        res.add("Dienst " + re.sub(r"\.service$", "", n))
    return res


def containers():
    res = set()
    for tool in ("docker", "podman"):
        for line in (sh(tool, "ps", "--format", "{{.Names}}\t{{.Status}}") or "").splitlines():
            name, _, status = line.partition("\t")
            if not status.startswith("Up") or "Paused" in status or re.match(r"^ansible-\d+$", name):
                continue
            res.add("Container " + name)
            if "(healthy)" in status:
                res.add("Container " + name + " (Healthcheck OK)")
    return res


def ports():
    res = set()
    for proto, flag in (("tcp", "-Hltn"), ("udp", "-Hlun")):
        for line in (sh("ss", flag) or "").splitlines():
            f = line.split()
            if len(f) < 4 or not f[3].rpartition(":")[2].isdigit():
                continue
            addr, _, port = f[3].rpartition(":")
            port, local = int(port), addr.startswith(("127.", "[::1]"))
            if (port >= EPHEMERAL and port not in FIXED_HIGH) or (local and 6010 <= port <= 6100):   # X11 über SSH
                continue
            if proto == "udp" and port in (68, 323, 546):     # DHCP-Client, chrony lokal
                continue
            res.add("Port %d/%s%s" % (port, proto, " (nur lokal)" if local else ""))
    # Port an allen Adressen UND lokal: ein Eintrag reicht
    return {x for x in res if not (x.endswith(" (nur lokal)") and x[:-len(" (nur lokal)")] in res)}


def guests(all_nodes):
    out = sh("pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json")
    if out is None:
        return set()
    me = os.uname().nodename.split(".")[0]
    return {"%s %s (%s)" % ("LXC" if g.get("type") == "lxc" else "VM", g.get("vmid"), g.get("name", "?"))
            for g in json.loads(out) if g.get("status") == "running" and (all_nodes or g.get("node") == me)}


def main():
    a = sys.argv[1:]
    stable = int(a[a.index("--stable") + 1]) if "--stable" in a else 0

    def snap():
        return services() | containers() | ports() | guests("--all-nodes" in a)
    run = snap()
    if stable:
        time.sleep(stable)
        run &= snap()
    try:
        boot = open("/proc/sys/kernel/random/boot_id").read().strip()
    except OSError:
        boot = ""
    print(json.dumps({"running": sorted(run), "boot_id": boot}))


if __name__ == "__main__":
    main()
