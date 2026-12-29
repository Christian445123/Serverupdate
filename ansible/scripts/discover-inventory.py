#!/usr/bin/env python3
"""
discover-inventory.py – liest alle Linux-VMs/-LXCs und Windows-VMs aus Proxmox aus
und erzeugt daraus automatisch das Ansible-Inventar (inventory/hosts.yml).

Windows-VMs (Proxmox-OS-Typ win*) kommen zusätzlich in die Gruppe "windows"
(Verbindung per OpenSSH + PowerShell, siehe inventory/group_vars/windows.yml).
Der SSH-Key wird über den QEMU-Guest-Agent eingetragen; dabei wird bei Bedarf
auch der OpenSSH-Server installiert und gestartet (Windows Server 2019+).

Läuft in der Ansible-VM als root. Verbindet sich per SSH als root mit dem
Proxmox-Host (Key wurde bei der Installation eingetragen).

Zuordnung zur Update-Woche über Proxmox-Tags (GUI: VM > Übersicht > Tags):
    patch-w1   -> Woche 1 (Pilot/Test)
    patch-w2   -> Woche 2 (unkritisch)
    patch-w3   -> Woche 3 (kritisch, einzeln)
    no-patch   -> wird nie automatisch gepatcht
    patch-manual -> nur manuell (patchweek --manual)
    (kein Tag) -> DEFAULT_WEEK aus discover.conf (Standard: manual)
    Vorrang haben die Einstellungen aus setup-servers (servers.json).
    Höchsten Vorrang haben feste Regeln aus rules.json (siehe scripts/pins.py).

Weitere Tags:
    no-reboot  -> reboot_allowed: false
    no-docker  -> Docker-Container auf diesem Server nicht aktualisieren
    snap-none / snap-vzdump -> andere Sicherungsmethode

Zusätzliche Einstellungen pro Host (Health-Checks usw.) gehören nach
inventory/host_vars/<name>.yml – die Datei wird hier nie überschrieben.

Aufruf:
    discover-inventory.py                 # Inventar erzeugen
    discover-inventory.py --push-keys     # + SSH-Key in alle Gäste verteilen
    discover-inventory.py --dry-run       # nur anzeigen
"""
import argparse
import base64
import datetime
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
CONF = os.path.join(BASE, "discover.conf")
SERVERS = os.path.join(BASE, "servers.json")   # Entscheidungen aus setup-servers.py
INV = os.path.join(BASE, "inventory", "hosts.yml")
PUBKEY = "/root/.ssh/id_ed25519.pub"


def load_pins():
    import importlib.util
    spec = importlib.util.spec_from_file_location("pins", os.path.join(os.path.dirname(os.path.abspath(__file__)), "pins.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_hostkeys():
    import importlib.util
    spec = importlib.util.spec_from_file_location("hostkeys", os.path.join(os.path.dirname(os.path.abspath(__file__)), "hostkeys.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sync_hostkey(hk, pve, g, ip):
    """SSH-Schlüssel des Gastes abgleichen; hat er sich geändert, muss der Gast ihn über Proxmox bestätigen"""
    return hk.sync(ip, trusted=lambda: hk.guest_keys(g["type"], g["vmid"], lambda c: pve.run(c, check=False, node=g["node"]).stdout,
                                                     g.get("os") == "windows"))


def settings_id(g, dup_vmids):
    """Schlüssel in servers.json. Gibt es dieselbe VMID auf mehreren Proxmox-Hosts
    (keine Cluster-Kopplung), wird "<knoten>:<vmid>" verwendet, sonst nur die VMID."""
    return f"{g['node']}:{g['vmid']}" if g["vmid"] in dup_vmids else str(g["vmid"])


SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"]


def log(msg):
    print(f"[discover] {msg}", file=sys.stderr, flush=True)


def warn(msg):
    print(f"[warn] {msg}", flush=True)


def read_conf():
    conf = {"PVE_HOST": "", "PVE_HOSTS": "", "DEFAULT_WEEK": "2", "SUBNET": "", "PUSH_KEYS": "1",
            "INSTALL_SSHD_LXC": "1", "ANSIBLE_VM_NAME": "ansible01"}
    if os.path.exists(CONF):
        with open(CONF) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    conf[k.strip()] = v.strip().strip('"').strip("'")
    return conf


class Pve:
    def __init__(self, host):
        self.host = host
        self.local_node = self.run("hostname").strip()

    def run(self, cmd, check=True, node=None, stdin=None):
        """Befehl auf dem Proxmox ausführen (bei Cluster ggf. auf anderem Knoten)."""
        if node and node != getattr(self, "local_node", node):
            cmd = f"ssh -o BatchMode=yes root@{shlex.quote(node)} {shlex.quote(cmd)}"
        r = subprocess.run(["ssh", *SSH_OPTS, f"root@{self.host}", cmd],
                           capture_output=True, text=True, input=stdin)
        if check and r.returncode != 0:
            raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
        return r.stdout if check else r

    def get(self, path, node=None):
        out = self.run(f"pvesh get {shlex.quote(path)} --output-format json", check=False, node=node)
        if out.returncode != 0:
            return None
        try:
            return json.loads(out.stdout)
        except json.JSONDecodeError:
            return None


def pve_hosts(conf, override=None):
    """Alle Proxmox-Hosts aus discover.conf (PVE_HOSTS, alt: PVE_HOST)."""
    if override:
        return override.split()
    hosts = []
    for h in (conf.get("PVE_HOSTS", "") + " " + conf.get("PVE_HOST", "")).replace(",", " ").split():
        if h not in hosts:
            hosts.append(h)
    return hosts


def pick_ipv4(addrs, subnet):
    for a in addrs:
        try:
            ip = ipaddress.ip_interface(a).ip
        except ValueError:
            continue
        if ip.version != 4 or ip.is_loopback or ip.is_link_local:
            continue
        if subnet and ip not in ipaddress.ip_network(subnet, strict=False):
            continue
        return str(ip)
    return None


def guest_ip(pve, g, subnet):
    node, vmid = g["node"], g["vmid"]
    if g["type"] == "lxc":
        data = pve.get(f"/nodes/{node}/lxc/{vmid}/interfaces") or []
        addrs = [i.get("inet") for i in data if i.get("name") != "lo" and i.get("inet")]
        return pick_ipv4(addrs, subnet)
    data = pve.get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")
    if not data:
        # Fallback ohne Guest-Agent: IP über die MAC-Adresse in der ARP-Tabelle des Knotens
        cfg = pve.get(f"/nodes/{node}/qemu/{vmid}/config") or {}
        macs = [m.lower() for k, v in cfg.items() if re.match(r"net\d+$", k)
                for m in re.findall(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", v)]
        neigh = pve.run("ip -4 neigh show", check=False, node=node)
        for line in (neigh.stdout if neigh.returncode == 0 else "").splitlines():
            parts = line.split()
            if "lladdr" in parts and parts[parts.index("lladdr") + 1].lower() in macs:
                ip = pick_ipv4([parts[0] + "/32"], subnet)
                if ip:
                    return ip
        return None
    addrs = []
    for iface in data.get("result", []):
        if iface.get("name") == "lo":
            continue
        for a in iface.get("ip-addresses", []):
            if a.get("ip-address-type") == "ipv4":
                addrs.append(f"{a['ip-address']}/{a.get('prefix', 32)}")
    return pick_ipv4(addrs, subnet)


def guest_os(pve, g):
    cfg = pve.get(f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/config") or {}
    return cfg.get("ostype", "")


def win_key_script(key, user="Administrator"):
    """PowerShell-Skript: OpenSSH-Server einrichten, PowerShell als Standard-Shell,
    Key der Ansible-VM eintragen (Administratoren: administrators_authorized_keys)."""
    k = key.replace("'", "''")
    u = re.sub(r"[^A-Za-z0-9_.$-]", "", user.split("\\")[-1]) or "Administrator"
    return f"""$ErrorActionPreference = 'Stop'
try {{
  if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {{
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
  }}
  Set-Service sshd -StartupType Automatic
  Start-Service sshd
  if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
  }}
  New-Item -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Force | Out-Null
  New-ItemProperty -Path 'HKLM:\\SOFTWARE\\OpenSSH' -Name DefaultShell -PropertyType String -Force `
    -Value "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" | Out-Null
  $k = '{k}'
  # Administratoren: Key gehört nach ProgramData (Vorgabe von Windows-OpenSSH)
  $f = "$env:ProgramData\\ssh\\administrators_authorized_keys"
  if (-not (Test-Path $f) -or -not (Select-String -Path $f -SimpleMatch $k -Quiet)) {{ Add-Content -Path $f -Value $k -Encoding ascii }}
  icacls $f /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
  # Zusätzlich im Benutzerprofil (falls der Benutzer kein Administrator ist)
  $d = "$env:SystemDrive\\Users\\{u}\\.ssh"
  if (Test-Path "$env:SystemDrive\\Users\\{u}") {{
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $g = "$d\\authorized_keys"
    if (-not (Test-Path $g) -or -not (Select-String -Path $g -SimpleMatch $k -Quiet)) {{ Add-Content -Path $g -Value $k -Encoding ascii }}
  }}
  exit 0
}} catch {{ Write-Output $_.Exception.Message; exit 1 }}
"""


def win_encoded(script):
    """Für powershell -EncodedCommand (UTF-16LE, Base64) – keine Probleme mit Anführungszeichen."""
    return base64.b64encode(script.encode("utf-16-le")).decode()


def push_key_windows(pve, g, key, user="Administrator"):
    """Key über den QEMU-Guest-Agent in eine Windows-VM eintragen (kein Passwort nötig)."""
    cmd = ("qm guest exec {} --timeout 600 -- powershell.exe -NoProfile -NonInteractive "
           "-ExecutionPolicy Bypass -EncodedCommand {}").format(g["vmid"], win_encoded(win_key_script(key, user)))
    r = pve.run(cmd, check=False, node=g["node"])
    if r.returncode != 0:
        return False
    try:
        return json.loads(r.stdout).get("exitcode", 1) == 0
    except json.JSONDecodeError:
        return False


def push_key(pve, g, key, install_sshd, user="root"):
    """SSH-Key der Ansible-VM in den Gast eintragen – über Proxmox (pct exec bzw.
    Guest-Agent), also ohne Passwort. Bei user != root zusätzlich sudo ohne Passwort."""
    if g.get("os") == "windows":
        return push_key_windows(pve, g, key, user)
    q = shlex.quote(key)
    u = shlex.quote(user)
    home = "/root" if user == "root" else f"$(getent passwd {u} | cut -d: -f6)"
    inner = (f"H={home}; [ -n \"$H\" ] || exit 3; mkdir -p $H/.ssh && chmod 700 $H/.ssh && touch $H/.ssh/authorized_keys && "
             f"(grep -qF {q} $H/.ssh/authorized_keys || echo {q} >> $H/.ssh/authorized_keys) && "
             f"chmod 600 $H/.ssh/authorized_keys && chown -R {u}: $H/.ssh")
    if user != "root":
        inner += (f" && echo {shlex.quote(user + ' ALL=(ALL) NOPASSWD:ALL')} > /etc/sudoers.d/ansible-patch"
                  " && chmod 440 /etc/sudoers.d/ansible-patch")
    if g["type"] == "lxc":
        if install_sshd:
            sshd = ("command -v sshd >/dev/null || { "
                    "if command -v apt-get >/dev/null; then export DEBIAN_FRONTEND=noninteractive; "
                    "apt-get update -qq && apt-get install -y -qq openssh-server >/dev/null && systemctl enable --now ssh; "
                    "elif command -v dnf >/dev/null; then dnf install -y -q openssh-server && systemctl enable --now sshd; fi; }")
            pve.run(f"pct exec {g['vmid']} -- sh -c {shlex.quote(sshd)}", check=False, node=g["node"])
        r = pve.run(f"pct exec {g['vmid']} -- sh -c {shlex.quote(inner)}", check=False, node=g["node"])
    else:
        r = pve.run(f"qm guest exec {g['vmid']} --timeout 30 -- sh -c {shlex.quote(inner)}",
                    check=False, node=g["node"])
        if r.returncode == 0:
            try:
                if json.loads(r.stdout).get("exitcode", 1) != 0:
                    return False
            except json.JSONDecodeError:
                pass
    return r.returncode == 0


def safe_name(name, vmid, used):
    n = re.sub(r"[^A-Za-z0-9_.-]", "-", name or f"vm{vmid}").strip("-").lower() or f"vm{vmid}"
    if n in used:
        n = f"{n}-{vmid}"
    used.add(n)
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pve-host", help="IP des Proxmox-Hosts (sonst aus discover.conf)")
    ap.add_argument("--push-keys", action="store_true", help="SSH-Key in Gäste verteilen")
    ap.add_argument("--no-push-keys", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--list-json", action="store_true", help="gefundene Linux-Server als JSON ausgeben (für setup-servers)")
    args = ap.parse_args()

    conf = read_conf()
    hosts = pve_hosts(conf, args.pve_host)
    if not hosts:
        sys.exit("PVE_HOSTS fehlt – in discover.conf eintragen oder --pve-host angeben.")
    push = (args.push_keys or conf["PUSH_KEYS"] == "1") and not args.no_push_keys
    subnet = conf["SUBNET"] or None
    default_week = conf["DEFAULT_WEEK"]
    key = open(PUBKEY).read().strip() if os.path.exists(PUBKEY) else ""

    # --- Proxmox-Hosts / Knoten (mehrere Einzel-Hosts oder Cluster) ----------
    nodes, pve_for, guests, seen = {}, {}, [], set()
    for host in hosts:
        log(f"Verbinde mit Proxmox {host} ...")
        try:
            pve = Pve(host)
        except Exception as e:  # noqa: BLE001
            warn(f"Proxmox {host} nicht erreichbar ({e}). SSH-Key fehlt? -> setup-servers"); continue
        pve_for.setdefault(pve.local_node, pve)
        for e in pve.get("/cluster/status") or []:
            if e.get("type") == "node":
                nodes.setdefault(e["name"], e.get("ip") or e["name"])
        nodes[pve.local_node] = host  # erreichbare Adresse verwenden
        for r in pve.get("/cluster/resources?type=vm") or pve.get("/cluster/resources") or []:
            if r.get("type") in ("qemu", "lxc") and not r.get("template") and (r["node"], r["vmid"]) not in seen:
                seen.add((r["node"], r["vmid"]))
                guests.append(r)
    if not pve_for:
        sys.exit("Kein Proxmox-Host erreichbar.")
    first = next(iter(pve_for.values()))

    # --- Gäste ---------------------------------------------------------------
    my_ips = set(subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split())
    log(f"{len(nodes)} Knoten, {len(guests)} Gäste gefunden.")

    weeks = {"1": [], "2": [], "3": [], "web1": [], "web2": [], "web3": [], "manual": [], "never": []}
    settings = {}
    if os.path.exists(SERVERS):
        with open(SERVERS) as f:
            settings = json.load(f)
    skipped, control_node, used = [], None, set()
    pins = load_pins()
    rules = pins.load()
    vm_count = {}
    for g in guests:
        vm_count[g["vmid"]] = vm_count.get(g["vmid"], 0) + 1
    dup_vmids = {v for v, c in vm_count.items() if c > 1}

    for g in sorted(guests, key=lambda x: x["vmid"]):
        pve = pve_for.get(g["node"], first)
        tags = set(filter(None, re.split(r"[;, ]", g.get("tags", "") or "")))
        label = f"{g.get('name')} ({g['type']} {g['vmid']})"
        sid = settings_id(g, dup_vmids)
        st = settings.get(sid) or (settings.get(str(g["vmid"]), {}) if sid != str(g["vmid"]) else {})
        if g.get("status") != "running":
            skipped.append(f"{label}: nicht gestartet"); continue
        ostype = guest_os(pve, g)
        # Linux-Server (VMs mit OS-Typ l26/l24, LXCs mit Debian/Ubuntu/RHEL-Familie) und Windows-VMs (win*)
        is_win = g["type"] == "qemu" and ostype.startswith("win")
        g["os"] = "windows" if is_win else "linux"
        if g["type"] == "qemu" and ostype and not ostype.startswith("l2") and not is_win:
            skipped.append(f"{label}: weder Linux noch Windows (OS-Typ {ostype})"); continue
        if g["type"] == "lxc" and ostype and ostype not in ("debian", "ubuntu", "devuan", "centos", "fedora"):
            skipped.append(f"{label}: {ostype} wird nicht unterstützt"); continue
        ip = guest_ip(pve, g, subnet)
        if not ip:
            why = "keine IP (Guest-Agent fehlt?)" if g["type"] == "qemu" else "keine IP"
            skipped.append(f"{label}: {why}"); continue

        is_self = ip in my_ips or g.get("name") == conf["ANSIBLE_VM_NAME"]
        if is_self:
            control_node = g["node"]
        name = safe_name(g.get("name"), g["vmid"], used)
        hv = {"ansible_host": "127.0.0.1" if is_self else ip, "vmid": g["vmid"],
              "guest_type": g["type"], "pve_node": g["node"]}
        if "no-docker" in tags or is_win:
            hv["docker_update"] = False
        if is_self:  # Status-Container nicht während eines Laufs neu erstellen
            hv["docker_compose_exclude"] = ["ansible-ui"]
        if is_self or "no-reboot" in tags:
            hv["reboot_allowed"] = False
        if "snap-none" in tags:
            hv["pre_update_method"] = "none"
        elif "snap-vzdump" in tags:
            hv["pre_update_method"] = "vzdump"

        if is_win:
            # Verbindung (OpenSSH/PowerShell) kommt aus group_vars/windows.yml
            hv["ansible_user"] = st.get("user", "Administrator")
            hv["_win"] = True
        else:
            user = st.get("user", "root")
            if user != "root" and not is_self:
                hv["ansible_user"] = user
                hv["guest_become"] = True
        # Reihenfolge: Assistent (servers.json) > Proxmox-Tag > DEFAULT_WEEK
        week = st.get("mode") or next((t[-1] for t in tags if t in ("patch-w1", "patch-w2", "patch-w3")),
                                      None) or ("manual" if "patch-manual" in tags else
                                                ("never" if "no-patch" in tags else default_week))
        if week not in weeks:
            week = "manual"
        if st.get("key_ok") is False and week in ("1", "2", "3", "web1", "web2", "web3"):
            skipped.append(f"{label}: SSH-Key fehlt -> vorerst nur manuell (setup-servers --all)")
            week = "manual"
        fx = None if is_self else (pins.fixed_for(rules, name, ip) or pins.fixed_for(rules, g.get("name"), ip))
        if fx:
            if st.get("key_ok") is False and fx[0] in ("1", "2", "3", "web1", "web2", "web3"):
                skipped.append(f"{label}: feste Welle {fx[0]}, aber SSH-Key fehlt (setup-servers --all)")
            week = fx[0]
            hv["_fixed"] = True
        if is_self:
            week = "1"
        hv["_sid"] = sid
        hv["_new"] = not st and not is_self
        weeks[week].append((name, hv, g, ip, is_self))

    if args.list_json:
        print(json.dumps([{"name": n, "vmid": g["vmid"], "type": g["type"], "node": g["node"], "ip": ip,
                           "week": w, "user": hv.get("ansible_user", "root"), "self": is_self, "os": g.get("os", "linux"),
                           "sid": hv["_sid"], "fixed": bool(hv.get("_fixed"))}
                          for w, lst in weeks.items() for n, hv, g, ip, is_self in lst]))
        return

    # --- SSH-Keys verteilen ----------------------------------------------------
    if push and key and not args.dry_run:
        log("Verteile SSH-Key an die Gäste ...")
        hk = load_hostkeys()
        for wk, w in weeks.items():
            for name, hv, g, ip, is_self in w:
                if is_self or wk == "never":
                    continue
                ok = push_key(pve_for.get(g["node"], first), g, key, conf["INSTALL_SSHD_LXC"] == "1", hv.get("ansible_user", "root"))
                print(f"   {'OK  ' if ok else 'FEHLT'} {name} ({ip})")
                st = sync_hostkey(hk, pve_for.get(g["node"], first), g, ip)
                if st == "changed":
                    warn(f"{name} ({ip}): Der SSH-Schlüssel hat sich geändert und ließ sich nicht bestätigen. Im Panel unter Schwachstellen prüfen.")
                elif st == "renewed":
                    print(f"   {name}: neuer SSH-Schlüssel, vom Gast bestätigt")
                elif st == "silent":
                    print(f"   {name}: SSH antwortet gerade nicht, der gespeicherte Schlüssel bleibt")

    # --- Inventar schreiben ----------------------------------------------------
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    out = [f"# AUTOMATISCH ERZEUGT von discover-inventory.py am {stamp}",
           "# Nicht von Hand ändern – wird vor jedem Patch-Lauf neu erzeugt.",
           "# Update-Woche per Proxmox-Tag steuern: patch-w1 / patch-w2 / patch-w3 / no-patch",
           "# Eigene Einstellungen pro Host: inventory/host_vars/<name>.yml",
           "all:", "  children:", "    pve_nodes:", "      hosts:"]
    order = sorted(nodes, key=lambda n: n == control_node)  # Knoten mit Ansible-VM zuletzt
    for n in order:
        out += [f"        {n}:", f"          ansible_host: {nodes[n]}", f"          pve_nodename: {n}"]
        if n == control_node or (control_node is None and n == first.local_node):
            out.append("          is_control_node: true")
    titles = {"1": "Pilot / Test", "2": "unkritisch", "3": "kritisch, einzeln",
              "web1": "Webserver Abschnitt 1", "web2": "Webserver Abschnitt 2", "web3": "Webserver Abschnitt 3",
              "manual": "NUR MANUELL: patchweek --manual [server]"}
    for w in ("1", "2", "3", "web1", "web2", "web3", "manual"):
        grp = "patch_manual" if w == "manual" else (f"patch_web_{w[-1]}" if w.startswith("web") else f"patch_week_{w}")
        out += [f"    {grp}:   # {titles[w]}"]
        if w == "3" or w.startswith("web"):
            out += ["      vars:", "        patch_serial: 1"]
        if not weeks[w]:
            out += ["      hosts: {}"]
            continue
        out += ["      hosts:"]
        for name, hv, *_ in weeks[w]:
            out.append(f"        {name}:")
            for k, v in hv.items():
                if k.startswith("_"):
                    continue
                out.append(f"          {k}: {str(v).lower() if isinstance(v, bool) else v}")
    wins = [n for wk, w in weeks.items() if wk != "never" for n, hv, *_ in w if hv.get("_win")]
    out += ["    windows:   # Windows-Server (OpenSSH, group_vars/windows.yml)",
            "      hosts:" if wins else "      hosts: {}"] + [f"        {n}:" for n in wins]
    out += ["    patch_week_4:   # Proxmox-Hosts", "      children:", "        pve_nodes:",
            "    patch_web:   # Webserver-Gruppe (alle Abschnitte)", "      children:",
            "        patch_web_1:", "        patch_web_2:", "        patch_web_3:", ""]
    text = "\n".join(out)

    print()
    for w in ("1", "2", "3", "web1", "web2", "web3", "manual", "never"):
        if w.startswith("web") and not weeks[w]:
            continue
        print(f"{ {'manual': 'Manuell', 'never': 'Nie', 'web1': 'Webserver 1', 'web2': 'Webserver 2', 'web3': 'Webserver 3'}.get(w, 'Woche ' + w) }: " + (", ".join(f"{n} ({ip})" for n, _, _, ip, _ in weeks[w]) or "-"))
    print(f"Woche 4: {', '.join(order)}")
    try:
        with open(os.path.join(BASE, "external.json")) as f:
            ext = json.load(f)
    except (OSError, ValueError):
        ext = {}
    if ext:
        print("\nExterne Server (ohne Snapshot):")
        for w in ("1", "2", "3", "web1", "web2", "web3", "manual", "never"):
            names = [f"{n} ({e.get('host', '?')})" for n, e in sorted(ext.items()) if str(e.get("mode", "manual")) == w]
            if names:
                print(f"   { {'manual': 'Manuell', 'never': 'Nie', 'web1': 'Webserver 1', 'web2': 'Webserver 2', 'web3': 'Webserver 3'}.get(w, 'Woche ' + w) }: " + ", ".join(names))
    try:
        ext_rows = [(n, e.get("host"), str(e.get("mode", "manual"))) for n, e in ext.items()]
    except AttributeError:
        ext_rows = []
    for c in pins.conflicts(rules, [(n, ip, wk) for wk, w in weeks.items() for n, _, _, ip, _ in w] + ext_rows):
        warn(f"REGEL: {c}")
    fixed = [n for w in weeks.values() for n, hv, *_ in w if hv.get("_fixed")]
    if fixed:
        print("Feste Wellen (rules.json): " + ", ".join(fixed))
    new = [n for w in weeks.values() for n, hv, *_ in w if hv.get("_new")]
    if not weeks["never"]:
        weeks.pop("never")
    if new:
        print(f"\nNEU und noch nicht eingerichtet (-> {'manuell' if default_week == 'manual' else 'Woche ' + default_week}): "
              + ", ".join(new) + "\n   Einrichten mit: setup-servers")
    if skipped:
        print("\nNicht aufgenommen:")
        for s in skipped:
            print(f"   - {s}")

    if args.dry_run:
        print("\n--- dry-run, Inventar wird nicht geschrieben ---\n" + text)
        return
    if os.path.exists(INV):
        shutil.copy2(INV, INV + ".bak")
    os.makedirs(os.path.join(BASE, "inventory", "host_vars"), exist_ok=True)
    with open(INV, "w") as f:
        f.write(text)
    log(f"Inventar geschrieben: {INV} (vorherige Version: hosts.yml.bak)")


if __name__ == "__main__":
    main()
