#!/usr/bin/env python3
"""
setup-servers – Einrichtungs-Assistent für das Patch-Management.

Fragt für jeden gefundenen Linux- und Windows-Server EINMAL:
  * Wie soll er aktualisiert werden?  Woche 1 / 2 / 3, nur manuell oder nie
  * Mit welchem Benutzer meldet sich Ansible an?  (Standard: root)
und richtet danach den SSH-Key ein. Ab dann läuft alles nur noch per SSH-Key.

Key-Einrichtung je Server, in dieser Reihenfolge:
  1. Key funktioniert schon                          -> fertig
  2. Über Proxmox eintragen (LXC: pct exec, VM: Guest-Agent) -> kein Passwort nötig
  3. Einmalig das Passwort des Servers abfragen und Key eintragen
     (das Passwort wird NICHT gespeichert)
Bei Benutzer != root wird zusätzlich sudo ohne Passwort eingerichtet.

Windows-Server (Proxmox-OS-Typ win* oder extern mit "w"): Benutzer Standard
Administrator. Über den Guest-Agent bzw. einmalig per Passwort wird der
OpenSSH-Server eingerichtet (ab Windows Server 2019 eingebaut), PowerShell als
Standard-Shell gesetzt und der Key in administrators_authorized_keys eingetragen.

Aufruf (in der Ansible-VM als root):
  setup-servers            Assistent für NEUE Server (bereits eingerichtete werden übersprungen)
  setup-servers --all      alle Server neu abfragen
  setup-servers --show     Übersicht: welcher Server wird wann wie aktualisiert
  setup-servers --external Server AUSSERHALB von Proxmox hinzufügen/ändern (VPS usw.)
  setup-servers --remove-external NAME
"""
import argparse
import datetime
import getpass
import importlib.util
import json
import os
import re
import subprocess
import sys

BASE = os.environ.get("ANSIBLE_DIR", "/opt/ansible-patch")
SERVERS = os.path.join(BASE, "servers.json")
EXTERNAL = os.path.join(BASE, "external.json")          # Server außerhalb von Proxmox
EXTERNAL_INV = os.path.join(BASE, "inventory", "external.yml")
OVERVIEW = os.path.join(BASE, "UEBERSICHT.txt")
DISCOVER = os.path.join(BASE, "scripts", "discover-inventory.py")
KEY = "/root/.ssh/id_ed25519"
EXISTING_KEY = "/home/ansible/meinkey"   # gemeinsamer privater Key für externe Server (bleibt liegen)
TIMER = "/etc/systemd/system/ansible-patch.timer"

MODES = {"1": "Woche 1 (Pilot/Test)", "2": "Woche 2 (unkritisch)", "3": "Woche 3 (kritisch, einzeln)",
         "web1": "Webserver Abschnitt 1", "web2": "Webserver Abschnitt 2", "web3": "Webserver Abschnitt 3",
         "manual": "nur manuell", "never": "nie"}
AUTO_MODES = ("1", "2", "3", "web1", "web2", "web3")   # werden automatisch gepatcht
CONF = os.path.join(BASE, "discover.conf")


def web_conf():
    """Webserver-Gruppe: WEB_SCHEDULE=night (alle 3 Abschnitte in einer Nacht, Woche WEB_WEEK)
    oder weekly (Abschnitt 1/2/3 in Woche 1/2/3)."""
    c = {"WEB_SCHEDULE": "own", "WEB_WEEK": "2"}
    if os.path.exists(CONF):
        for line in open(CONF):
            m = re.match(r"^\s*(WEB_SCHEDULE|WEB_WEEK)=\"?([^\"#\s]*)", line)
            if m:
                c[m.group(1)] = m.group(2)
    if c["WEB_SCHEDULE"] not in ("night", "weekly", "own"):
        c["WEB_SCHEDULE"] = "own"
    if c["WEB_WEEK"] not in ("1", "2", "3"):
        c["WEB_WEEK"] = "2"
    return c


def mode_week(mode):
    """In welcher Update-Woche (1-3) wird dieser Modus gepatcht? None = nicht automatisch."""
    if mode in ("1", "2", "3"):
        return int(mode)
    if mode in ("web1", "web2", "web3"):
        c = web_conf()
        if c["WEB_SCHEDULE"] == "own":
            return None
        return int(mode[-1]) if c["WEB_SCHEDULE"] == "weekly" else int(c["WEB_WEEK"])
    return None


def mode_next(mode):
    if mode in ("web1", "web2", "web3") and web_conf()["WEB_SCHEDULE"] == "own":
        return next_run(mode)          # eigener Termin im Zeitplan
    w = mode_week(mode)
    return next_run(w) if w else None


WEB_HELP = "   w1/w2/w3 = Webserver-Gruppe, Abschnitt 1/2/3"


def load_pins():
    spec = importlib.util.spec_from_file_location("pins", os.path.join(os.path.dirname(os.path.abspath(__file__)), "pins.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sid_of(s):
    """Schlüssel in servers.json (VMID, bei doppelter VMID auf zwei Hosts "<knoten>:<vmid>")."""
    return s.get("sid") or str(s["vmid"])


def load_discover():
    spec = importlib.util.spec_from_file_location("discover", DISCOVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def list_servers():
    r = subprocess.run([sys.executable, "-I", DISCOVER, "--list-json"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"Server-Erkennung fehlgeschlagen:\n{r.stderr}")
    return json.loads(r.stdout)


def load_settings():
    if os.path.exists(SERVERS):
        with open(SERVERS) as f:
            return json.load(f)
    return {}


def save_settings(st):
    tmp = SERVERS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2, sort_keys=True)
    os.replace(tmp, SERVERS)


def ssh_ok(user, ip, sudo=False, port=22, win=False):
    cmd = "exit 0" if win else ("sudo -n true" if sudo and user != "root" else "true")
    r = subprocess.run(["ssh", "-i", KEY, "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                        "-o", "StrictHostKeyChecking=accept-new", f"{user}@{ip}", cmd],
                       capture_output=True, text=True)
    return r.returncode == 0


def win_remote_cmd():
    """Befehl, der auf einem Windows-Server (per SSH, cmd oder PowerShell) den Key einträgt."""
    disc = load_discover()
    pub = open(KEY + ".pub").read().strip()
    return "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + \
        disc.win_encoded(disc.win_key_script(pub))


def key_via_password(user, ip, port=22, win=False):
    pw = getpass.getpass(f"      Passwort für {user}@{ip} (wird nicht gespeichert, Enter = überspringen): ")
    if not pw:
        return False
    env = dict(os.environ, SSHPASS=pw)
    if win:
        # Windows: kein ssh-copy-id -> Key per PowerShell eintragen (OpenSSH-Server muss laufen)
        r = subprocess.run(["sshpass", "-e", "ssh", "-p", str(port), "-o", "StrictHostKeyChecking=accept-new",
                            "-o", "PubkeyAuthentication=no", f"{user}@{ip}", win_remote_cmd()],
                           env=env, capture_output=True, text=True)
        del pw, env
        if r.returncode != 0:
            print("      Anmeldung oder Einrichtung fehlgeschlagen: " + (r.stdout + r.stderr).strip()[:200])
            return False
        return True
    r = subprocess.run(["sshpass", "-e", "ssh-copy-id", "-i", KEY + ".pub", "-p", str(port),
                        "-o", "StrictHostKeyChecking=accept-new", f"{user}@{ip}"],
                       env=env, capture_output=True, text=True)
    if r.returncode != 0:
        print("      Anmeldung fehlgeschlagen." + (" (root-Login per Passwort ist oft gesperrt – "
              "anderen Benutzer wählen)" if user == "root" else ""))
        return False
    if user != "root":
        line = f"{user} ALL=(ALL) NOPASSWD:ALL"
        r = subprocess.run(["ssh", "-i", KEY, "-p", str(port), "-o", "BatchMode=yes", f"{user}@{ip}",
                            f"sudo -S -p '' sh -c \"echo '{line}' > /etc/sudoers.d/ansible-patch && "
                            "chmod 440 /etc/sudoers.d/ansible-patch\""],
                           input=pw + "\n", capture_output=True, text=True)
        if r.returncode != 0:
            print("      sudo konnte nicht eingerichtet werden (Benutzer ist kein sudo-Mitglied?).")
    del pw, env
    return True


def key_via_existing_key(user, ip, port=22, win=False):
    """Mit einem vorhandenen SSH-Key (z.B. vom Cloud-Anbieter, .pem) EINMAL anmelden
    und den Ansible-Key dazu eintragen. Danach wird der alte Key nicht mehr gebraucht."""
    default = EXISTING_KEY if os.path.isfile(EXISTING_KEY) else ""
    if not default:
        print(f"      Vorhandenen privaten Key vorher nach {EXISTING_KEY} kopieren, z.B. vom Windows-PC:")
        print("        scp <pfad-zum-key> ansible@<IP-der-VM>:meinkey")
    path = ask("      Pfad zum vorhandenen privaten Key (- = überspringen)", default or EXISTING_KEY)
    if path in ("-", ""):
        return False
    if not os.path.isfile(path):
        print(f"      Datei {path} nicht gefunden.")
        return False
    os.chmod(path, 0o600)
    pub = open(KEY + ".pub").read().strip()
    remote = ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
              f"(grep -qF '{pub}' ~/.ssh/authorized_keys || echo '{pub}' >> ~/.ssh/authorized_keys)")
    if win:
        remote = win_remote_cmd()
    # interaktiv: ggf. fragt ssh nach der Passphrase des Keys
    r = subprocess.run(["ssh", "-i", path, "-p", str(port), "-o", "IdentitiesOnly=yes",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
                        f"{user}@{ip}", remote])
    if r.returncode != 0:
        print("      Anmeldung mit diesem Key fehlgeschlagen.")
        return False
    if not win and user != "root" and not ssh_ok(user, ip, sudo=True, port=port):
        line = f"{user} ALL=(ALL) NOPASSWD:ALL"
        print("      sudo ohne Passwort fehlt – richte es ein (ggf. Passwort des Benutzers eingeben) ...")
        subprocess.run(["ssh", "-t", "-i", KEY, "-p", str(port), f"{user}@{ip}",
                        f"sudo sh -c \"echo '{line}' > /etc/sudoers.d/ansible-patch && chmod 440 /etc/sudoers.d/ansible-patch\""])
    # Der Key bleibt liegen (Vorgabe: ein gemeinsamer Key für alle externen Server)
    return True


def setup_access(user, ip, port=22, win=False):
    """Fragt, wie der Ansible-Key eingetragen werden soll (Passwort oder vorhandener Key)."""
    while True:
        how = ask("      Zugang einrichten: p = Passwort, k = vorhandener SSH-Key, s = überspringen",
                  "p" if win else "k", ["p", "k", "s"])
        if how == "s":
            return False
        ok = key_via_password(user, ip, port, win) if how == "p" else key_via_existing_key(user, ip, port, win)
        if ok and ssh_ok(user, ip, sudo=True, port=port, win=win):
            print("      SSH-Key der Ansible-VM eingetragen – ab jetzt läuft alles darüber.")
            return True
        print("      Hat nicht geklappt – anderen Weg versuchen oder s = überspringen.")


def ask(prompt, default, valid=None):
    while True:
        v = input(f"{prompt} [{default}]: ").strip() or default
        if not valid or v in valid:
            return v
        print(f"   Bitte eines von: {', '.join(valid)}")


def setup(args):
    disc = load_discover()
    conf = disc.read_conf()
    pubkey = open(KEY + ".pub").read().strip()

    # 1) Zugriff auf alle Proxmox-Hosts sicherstellen (einmalig root-Passwort, falls Key fehlt)
    pve_for = {}
    for host in disc.pve_hosts(conf):
        print(f"Proxmox {host}: ", end="", flush=True)
        if not ssh_ok("root", host):
            print("SSH-Key fehlt – einmalige Anmeldung nötig.")
            if not setup_access("root", host):
                print("   !! Proxmox nicht eingerichtet – dessen VMs/LXCs werden übersprungen.\n")
                continue
        p = disc.Pve(host)
        pve_for.setdefault(p.local_node, p)
        print(f"ok (Knoten {p.local_node})")
    if not pve_for:
        sys.exit("Kein Proxmox-Host erreichbar.")
    first = next(iter(pve_for.values()))
    st = load_settings()
    servers = [s for s in list_servers() if not s["self"]]
    todo = [s for s in servers if args.all or sid_of(s) not in st]
    if not todo:
        print("Alle Proxmox-Server sind bereits eingerichtet. (--all = alle neu abfragen)")
        if input("Externe Server (außerhalb Proxmox) hinzufügen? [j/N]: ").strip().lower() == "j":
            external_add()
        show()
        return
    print(f"\n{len(todo)} Server einzurichten. Bedeutung der Antworten:")
    print("   1/2/3  = automatisch in Update-Woche 1/2/3")
    print(WEB_HELP)
    print("   m      = nur manuell (patchweek --manual <server>)")
    print("   n      = nie (wird komplett ausgelassen)\n")

    for s in todo:
        cur = st.get(sid_of(s)) or st.get(str(s["vmid"]), {})
        win = s.get("os") == "windows"
        print(f"== {s['name']}  ({'WINDOWS-VM' if win else s['type'].upper()} {s['vmid']}, {s['ip']}, Knoten {s['node']})")
        if s.get("fixed"):
            mode = s["week"]
            print(f"   Update: feste Welle {mode} (Regel in rules.json, nicht änderbar)")
        else:
            mode = ask("   Update", {"manual": "m", "never": "n", "web1": "w1", "web2": "w2", "web3": "w3"}.get(cur.get("mode", "manual"), cur.get("mode", "m")),
                       ["1", "2", "3", "w1", "w2", "w3", "m", "n"])
            mode = {"m": "manual", "n": "never", "w1": "web1", "w2": "web2", "w3": "web3"}.get(mode, mode)
        entry = {"name": s["name"], "mode": mode, "user": cur.get("user", "Administrator" if win else "root")}
        if win:
            entry["os"] = "windows"
        if mode != "never":
            entry["user"] = ask("   SSH-Benutzer" + (" (Administrator oder Domänen-Admin)" if win else ""), entry["user"])
            user, ip = entry["user"], s["ip"]
            if ssh_ok(user, ip, sudo=True, win=win):
                print("      SSH-Key funktioniert bereits.")
            else:
                g = {"vmid": s["vmid"], "type": s["type"], "node": s["node"], "os": s.get("os", "linux")}
                if win:
                    print("      Richte OpenSSH über den Guest-Agent ein (kann beim ersten Mal einige Minuten dauern) ...")
                pushed = disc.push_key(pve_for.get(s["node"], first), g, pubkey, conf["INSTALL_SSHD_LXC"] == "1", user)
                if pushed and disc.sync_hostkey(disc.load_hostkeys(), pve_for.get(s["node"], first), g, ip) == "changed":
                    print("      !! Der SSH-Schlüssel des Servers hat sich geändert. Im Panel unter Schwachstellen prüfen.")
                if pushed and ssh_ok(user, ip, sudo=True, win=win):
                    print("      SSH-Key über Proxmox eingetragen.")
                elif setup_access(user, ip, win=win):
                    pass
                else:
                    print("      !! Key NICHT eingerichtet – Server wird trotzdem gespeichert, "
                          "später erneut: setup-servers --all")
            entry["key_ok"] = ssh_ok(user, ip, sudo=True, win=win)
        st[sid_of(s)] = entry
        save_settings(st)          # nach jedem Server speichern
        print()

    if input("Externe Server (außerhalb Proxmox) hinzufügen? [j/N]: ").strip().lower() == "j":
        external_add()
    print("Inventar wird neu erzeugt ...")
    subprocess.run([sys.executable, "-I", DISCOVER, "--no-push-keys"])
    show()


# ----------------------------------------------------------------------------
#  Externe Server (VPS, Root-Server, Server an anderen Standorten)
#  - kein Proxmox -> kein Snapshot vor dem Update (Provider-Snapshot nutzen!)
#  - Zugang nur per SSH-Key, Port frei wählbar
# ----------------------------------------------------------------------------
def load_external():
    if os.path.exists(EXTERNAL):
        with open(EXTERNAL) as f:
            return json.load(f)
    return {}


def save_external(ext):
    try:                       # feste Wellen aus rules.json haben Vorrang
        pins = load_pins()
        rules = pins.load()
        for n, e in ext.items():
            fx = pins.fixed_for(rules, n, e.get("host"))
            if fx:
                e["mode"] = fx[0]
                e["fixed"] = True
            else:
                e.pop("fixed", None)
    except Exception:  # noqa: BLE001
        pass
    tmp = EXTERNAL + ".tmp"
    with open(tmp, "w") as f:
        json.dump(ext, f, indent=2, sort_keys=True)
    os.replace(tmp, EXTERNAL)
    write_external_inventory(ext)


def write_external_inventory(ext):
    groups = {"1": "patch_week_1", "2": "patch_week_2", "3": "patch_week_3",
              "web1": "patch_web_1", "web2": "patch_web_2", "web3": "patch_web_3", "manual": "patch_manual"}
    out = ["# AUTOMATISCH ERZEUGT von setup-servers (externe Server) – nicht von Hand ändern.",
           "# Bearbeiten mit: setup-servers --external", "all:", "  children:"]
    for mode, grp in groups.items():
        hosts = {n: e for n, e in sorted(ext.items()) if e.get("mode") == mode}
        if mode in AUTO_MODES and hosts:
            # Server ohne funktionierenden Key nicht automatisch patchen
            bad = [n for n, e in hosts.items() if not e.get("key_ok") and not e.get("fixed")]
            hosts = {n: e for n, e in hosts.items() if n not in bad}
            for n in bad:
                ext[n]["_moved"] = True
        if mode == "manual":
            hosts.update({n: e for n, e in ext.items() if e.pop("_moved", False)})
        out += [f"    {grp}:", "      hosts:" if hosts else "      hosts: {}"]
        for n, e in hosts.items():
            out += [f"        {n}:",
                    f"          ansible_host: {e['host']}",
                    f"          ansible_port: {e.get('port', 22)}",
                    f"          ansible_user: {e.get('user', 'root')}",
                    "          pre_update_method: none      # kein Proxmox -> kein Snapshot",
                    "          external_server: true"]
            if e.get("os") != "windows" and e.get("user", "root") != "root":
                out.append("          guest_become: true")
    # Windows-Server (Verbindung aus group_vars/windows.yml)
    wins = [n for n, e in sorted(ext.items()) if e.get("os") == "windows" and e.get("mode") != "never"]
    out += ["    windows:", "      hosts:" if wins else "      hosts: {}"] + [f"        {n}:" for n in wins]
    os.makedirs(os.path.dirname(EXTERNAL_INV), exist_ok=True)
    with open(EXTERNAL_INV, "w") as f:
        f.write("\n".join(out) + "\n")


def external_add():
    ext = load_external()
    print("\nExternen Server hinzufügen/ändern (leerer Name = fertig).")
    print("Tipp: Server im Internet am besten über VPN (WireGuard/Tailscale) oder nur per SSH-Key erreichbar machen.\n")
    while True:
        name = input("Name (z.B. vps-web01): ").strip().lower().replace(" ", "-")
        if not name:
            break
        cur = ext.get(name, {})
        host = ask("   IP-Adresse oder DNS-Name", cur.get("host", ""))
        win = ask("   Betriebssystem (l = Linux, w = Windows)", "w" if cur.get("os") == "windows" else "l", ["l", "w"]) == "w"
        port = int(ask("   SSH-Port", str(cur.get("port", 22))))
        user = ask("   SSH-Benutzer", cur.get("user", "Administrator" if win else "root"))
        mode = ask("   Update (1/2/3, w1/w2/w3 = Webserver, m = manuell, n = nie)",
                   {"manual": "m", "never": "n", "web1": "w1", "web2": "w2", "web3": "w3"}.get(cur.get("mode", "manual"), cur.get("mode", "m")),
                   ["1", "2", "3", "w1", "w2", "w3", "m", "n"])
        mode = {"m": "manual", "n": "never", "w1": "web1", "w2": "web2", "w3": "web3"}.get(mode, mode)
        entry = {"host": host, "port": port, "user": user, "mode": mode}
        if win:
            entry["os"] = "windows"
            print("      Windows: OpenSSH-Server muss laufen (Server 2019+: Einstellungen > Optionale Features > OpenSSH-Server).")
        if mode != "never":
            if ssh_ok(user, host, sudo=True, port=port, win=win):
                print("      SSH-Key funktioniert bereits.")
            elif setup_access(user, host, port, win):
                pass
            else:
                print("      !! Key NICHT eingerichtet – Server bleibt vorerst 'nur manuell'.")
            entry["key_ok"] = ssh_ok(user, host, sudo=True, port=port, win=win)
        ext[name] = entry
        save_external(ext)
        print()
    write_external_inventory(ext)


def external_remove(name):
    ext = load_external()
    if ext.pop(name, None) is None:
        sys.exit(f"Externer Server '{name}' nicht gefunden.")
    save_external(ext)
    print(f"'{name}' entfernt.")


def timer_schedule():
    """Wochentag und Uhrzeit aus dem systemd-Timer lesen (Standard: Di 22:00)."""
    day, hh, mm = 1, 22, 0
    names = {"Mon": 0, "Tue": 1, "Wed": 2, "Thu": 3, "Fri": 4, "Sat": 5, "Sun": 6}
    if os.path.exists(TIMER):
        m = re.search(r"^OnCalendar=(\w{3})\S*\s+\S+\s+(\d{1,2}):(\d{2})", open(TIMER).read(), re.M)
        if m:
            day, hh, mm = names.get(m.group(1), 1), int(m.group(2)), int(m.group(3))
    return day, hh, mm


def _plan():
    spec = importlib.util.spec_from_file_location("patchplan", os.path.join(BASE, "scripts", "patchplan.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def next_run(week, now=None):
    """Nächster Termin der Update-Welle laut Zeitplan (schedule.json, Web-Panel → Zeitplan)."""
    return _plan().next_run(str(week), now)


def show():
    st = load_settings()
    servers = list_servers()
    wd = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
    lines = [f"Patch-Übersicht, Stand {datetime.datetime.now():%d.%m.%Y %H:%M}", ""]
    lines.append(f"{'Server':<28}{'IP':<22}{'Typ':<5}{'Benutzer':<11}{'Update':<30}{'SSH-Key':<9}Nächster Termin")
    lines.append("-" * 116)
    order = {"1": 0, "2": 1, "3": 2, "web1": 3, "web2": 4, "web3": 5, "manual": 6, "never": 7}
    for s in sorted(servers, key=lambda x: (order.get(x["week"], 9), x["name"])):
        e = st.get(sid_of(s)) or st.get(str(s["vmid"]), {})
        mode = s["week"]
        if s["self"]:
            label = "Woche 1 (Ansible-VM)"
        else:
            label = MODES.get(mode, mode) + ("" if e else " – NEU")
        nxt = mode_next(mode)
        when = f"{wd[nxt.weekday()]} {nxt:%d.%m.%Y %H:%M}" if nxt else ("auf Befehl" if mode == "manual" else "-")
        key = "-" if mode == "never" else ("ok" if e.get("key_ok", s["self"]) else "FEHLT")
        typ = "win" if s.get("os") == "windows" else s["type"]
        lines.append(f"{s['name']:<28}{s['ip']:<22}{typ:<5}{s['user']:<11}{label:<30}{key:<9}{when}")
    for n, e in sorted(load_external().items()):
        mode = e.get("mode", "manual")
        if mode in AUTO_MODES and not e.get("key_ok"):
            mode = "manual"
        nxt = mode_next(mode)
        when = f"{wd[nxt.weekday()]} {nxt:%d.%m.%Y %H:%M}" if nxt else ("auf Befehl" if mode == "manual" else "-")
        key = "-" if mode == "never" else ("ok" if e.get("key_ok") else "FEHLT")
        addr = f"{e['host']}" + (f":{e['port']}" if e.get("port", 22) != 22 else "")
        lines.append(f"{n:<28}{addr:<22}{'extW' if e.get('os') == 'windows' else 'ext':<5}{e.get('user', 'root'):<11}"
                     f"{MODES.get(mode, mode) + ' (o. Snapshot)':<30}{key:<9}{when}")
    nxt = next_run(4)
    lines += ["-" * 116,
              f"{'Proxmox-Hosts':<66}{'Woche 4':<30}{'':<9}"
              + (f"{wd[nxt.weekday()]} {nxt:%d.%m.%Y %H:%M}" if nxt else "-"),
              "",
              "Woche = Kalendertage: 1 = 1.–7., 2 = 8.–14., 3 = 15.–21., 4 = 22.–28. des Monats",
              "Manuell patchen:   patchweek --manual <server>      Ändern:  setup-servers --all",
              "Vorher Snapshot, danach Prüfung; Rollback: ansible-playbook playbooks/rollback.yml -e target=<server>"]
    text = "\n".join(lines)
    print("\n" + text)
    with open(OVERVIEW, "w") as f:
        f.write(text + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--all", action="store_true", help="alle Server neu abfragen")
    ap.add_argument("--show", action="store_true", help="nur Übersicht anzeigen")
    ap.add_argument("--external", action="store_true", help="externe Server hinzufügen/ändern")
    ap.add_argument("--remove-external", metavar="NAME", help="externen Server entfernen")
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("Bitte als root ausführen (sudo -i).")
    if args.show:
        show()
    elif args.remove_external:
        external_remove(args.remove_external)
    elif args.external:
        if not sys.stdin.isatty():
            sys.exit("Der Assistent braucht ein Terminal (ssh -t ...).")
        external_add()
        show()
    else:
        if not sys.stdin.isatty():
            sys.exit("Der Assistent braucht ein Terminal (ssh -t ...).")
        setup(args)


if __name__ == "__main__":
    main()
