#!/usr/bin/env python3
"""Läuft auf dem Linux-Server (über ansible.builtin.script), aufgerufen von „Jetzt patchen“.
Behebt genau die übergebenen Schwachstellen und prüft sie nach. Ausgabe ist immer eine JSON-Zeile.

  vulnfix-linux.py count   B64   {"groups": [...]}  welche der Pakete haben jetzt ein Update?
  vulnfix-linux.py install B64   {"groups": [{"name": "openssl", "packages": ["libssl3"]}], "hold": [...]}
  vulnfix-linux.py config  B64   {"fixes": [{"id": "cert:8443", "kind": "cert", "port": "8443"}]}
  vulnfix-linux.py check   B64   dasselbe, ändert aber nichts (dazu: Programme mit alten Bibliotheken)
  vulnfix-linux.py confirm B64   SSH-Änderung behalten (sonst wird sie nach 3 Minuten zurückgenommen)

B64 = JSON als Base64. Von jeder geänderten Datei liegt eine Kopie in /var/backups/patch-management.
"""
import base64
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

BACKUP = "/var/backups/patch-management/" + time.strftime("%Y%m%d-%H%M%S")
SYSCTL = "/etc/sysctl.d/zz-patch-management.conf"
SSH_CONF = "/etc/ssh/sshd_config.d/00-patch-management.conf"
SSH_UNDO = "patch-management-ssh-undo"
SSH_OLD = "/run/patch-management-ssh.old"
CONTAINER = re.compile(r"docker|containerd|libpod|kubepods|/lxc/|lxc\.payload")


def cgroup(pid):
    """cgroup eines Prozesses, vom Server aus gesehen: der Server selbst darf ein (LXC-)Container sein"""
    def lines(x):
        with open("/proc/%s/cgroup" % x) as f:
            return [l.split(":", 2) for l in f.read().splitlines() if l.count(":") >= 2]
    try:
        base = {a: re.sub(r"/init\.scope$", "", c).rstrip("/") for _, a, c in lines(1)}
    except OSError:
        base = {}
    return "\n".join(c[len(base.get(a, "")):] if c.startswith(base.get(a, "")) else c for _, a, c in lines(pid))


def sh(cmd, timeout=60, data=None):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout,
                           input=data if data is not None else "",
                           env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive",
                                    PATH=os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin"))
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return 127, "", str(e)


# ---------------------------------------------------------------- Pakete
def upgradable():
    if shutil.which("apt-get"):
        return {l.split("/")[0] for l in sh(["apt", "list", "--upgradable"], 300)[1].splitlines() if "/" in l and "upgradable" in l}
    out = sh(["dnf", "-q", "check-update"], 600)[1].split("\nObsoleting")[0]
    return {m.group(1) for m in re.finditer(r"^(\S+)\.\S+\s+\S+\s+\S+\s*$", out, re.M)}


def reason(out, err):
    t = out + "\n" + err
    if re.search(r"remove is disabled|need to be removed", t):
        return "Dafür müssten andere Pakete entfernt werden."
    if re.search(r"unmet dependencies|held broken packages|nothing provides|conflicting requests", t):
        return "Abhängigkeiten zu anderen Paketen passen nicht zusammen."
    if re.search(r"Could not get lock|Unable to acquire", t):
        return "Die Paketverwaltung war durch einen anderen Vorgang gesperrt."
    if re.search(r"Failed to fetch|Unable to fetch|Cannot download|Could not resolve", t):
        return "Das Paket konnte nicht heruntergeladen werden."
    if re.search(r"No space left|enough free space", t):
        return "Auf dem Server ist zu wenig Speicherplatz frei."
    last = [l for l in t.splitlines() if re.match(r"\s*(E:|Error|dpkg: error)", l)]
    return "Installation fehlgeschlagen" + (": " + last[-1].strip()[:200] if last else ".")


def split(d):
    """Je Gruppe: Pakete mit Update, davon gesperrte. (Quellpaket = Gruppe)"""
    up = upgradable()
    held = set(d.get("hold") or [])
    if shutil.which("apt-mark"):
        held |= {x.split(":")[0] for x in sh(["apt-mark", "showhold"])[1].split()}
    return {g["name"]: ([p for p in g["packages"] if p in up and p not in held], [p for p in g["packages"] if p in up and p in held])
            for g in d.get("groups", [])}


def install(d):
    todo, res = split(d), {}
    if shutil.which("apt-get"):
        if sh(["dpkg", "--audit"])[1].strip():
            sh(["dpkg", "--configure", "-a", "--force-confdef", "--force-confold"], 1500)
        base = ["apt-get", "-y", "-q", "--only-upgrade", "--no-remove", "-o", "Dpkg::Options::=--force-confdef",
                "-o", "Dpkg::Options::=--force-confold", "-o", "DPkg::Lock::Timeout=300", "install"]
    else:
        base = ["dnf", "-y", "upgrade"]
    every = sorted({p for ok, _ in todo.values() for p in ok})
    msgs = {}
    if every and sh(base + every, 5400)[0] != 0:        # eins klemmt -> einzeln, damit der Rest trotzdem behoben wird
        for name, (ok, _) in todo.items():
            if ok:
                rc, out, err = sh(base + ok, 5400)
                if rc:
                    msgs[name] = reason(out, err)
    left = upgradable() if every else set()
    for name, (ok, held) in todo.items():
        still = [p for p in ok if p in left]
        if still:
            res[name] = {"state": "failed", "msg": msgs.get(name) or "Die Paketverwaltung hält das Update zurück."}
        elif held:
            res[name] = {"state": "held", "msg": "Gesperrt: " + ", ".join(held)}
        else:
            res[name] = {"state": "installed" if ok else "none"}
    return {"groups": res, "installed": len([p for p in every if p not in left])}


def stale():
    """Dienste, die noch die alte, schon ersetzte Bibliothek oder Programmdatei benutzen."""
    out = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            cg = cgroup(pid)
            if CONTAINER.search(cg) or "user.slice" in cg or "session-" in cg:
                continue
            with open("/proc/%s/maps" % pid) as f:
                old = any(re.search(r" /(usr/)?(lib\w*|s?bin)/\S+ \(deleted\)$", l) for l in f)
            if old:
                m = re.findall(r"([^/\s]+)\.service", cg)
                with open("/proc/%s/comm" % pid) as f:
                    out.add(m[-1] if m else f.read().strip())
        except OSError:
            pass
    # neuerer Kernel installiert, als gerade läuft? (Debian legt dafür nicht immer /run/reboot-required an)
    run = os.uname().release

    def flavour(v):
        m = re.search(r"-((?:cloud-|rt-)?[a-z][a-z0-9_]*)$", v)
        return m.group(1) if m else ""

    def num(v):
        return [int(x) for x in re.findall(r"\d+", v)]
    vers = [os.path.basename(x)[8:] for x in glob.glob("/boot/vmlinuz-[0-9]*")]
    if run in vers and any(flavour(v) == flavour(run) and num(v) > num(run) for v in vers):
        out.add("Kernel")
    return sorted(out)


# ---------------------------------------------------------------- Hilfen für Einstellungen
def backup(path):
    dst = BACKUP + path
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    shutil.copy2(path, dst)


def listener(port):
    """(pid, Programmname, systemd-Dienst, läuft im Container?) zu einem TCP-Port"""
    for l in sh(["ss", "-Hltnp"])[1].splitlines():
        p = l.split()
        m = re.search(r'\("([^"]+)",pid=(\d+)', l)
        if len(p) > 3 and p[3].rsplit(":", 1)[-1] == str(port) and m:
            try:
                cg = cgroup(m.group(2))
            except OSError:
                cg = ""
            u = re.findall(r"([^/\s]+\.service)", cg)
            return int(m.group(2)), m.group(1), u[-1] if u else "", m.group(1) == "docker-proxy" or bool(CONTAINER.search(cg))
    return None, "", "", False


# ---------------------------------------------------------------- TCP-Zeitstempel
def tcp(fix, change):
    p = "/proc/sys/net/ipv4/tcp_timestamps"

    def off():
        with open(p) as f:
            return f.read().strip() == "0"
    if off():
        return "fixed", "TCP-Zeitstempel sind abgeschaltet."
    if not change:
        return "open", "TCP-Zeitstempel sind noch an."
    with open(SYSCTL, "w") as f:
        f.write("# Von „Jetzt patchen“ angelegt (Greenbone: TCP Timestamps Information Disclosure).\n"
                "# Rückgängig: Datei löschen, dann: sysctl -w net.ipv4.tcp_timestamps=1\nnet.ipv4.tcp_timestamps = 0\n")
    err = sh(["sysctl", "-w", "net.ipv4.tcp_timestamps=0"])[2]
    if off():
        return "fixed", "TCP-Zeitstempel sind abgeschaltet."
    os.remove(SYSCTL)
    return "manual", "Der Server lässt die Einstellung nicht zu (in manchen Containern gesperrt). " + err.strip()[:120]


# ---------------------------------------------------------------- Zertifikat
def served(port):
    """DER des Zertifikats, das der Dienst gerade ausliefert"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    for h in ["127.0.0.1", "::1"] + sh(["hostname", "-I"])[1].split():
        try:
            with socket.create_connection((h, int(port)), timeout=6) as s, ctx.wrap_socket(s) as t:
                return t.getpeercert(True)
        except (OSError, ValueError):
            continue
    return None


PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def x509(pem, *args):
    return sh(["openssl", "x509", "-noout"] + list(args), data=pem)


def cert_files(der):
    """Dateien, in denen genau dieses Zertifikat an erster Stelle steht"""
    want, hits, n = hashlib.sha256(der).digest(), {}, 0
    for root in ("/etc", "/home/clp", "/opt", "/usr/local", "/usr/share", "/var/lib", "/root", "/srv"):
        for d, sub, files in os.walk(root):
            sub[:] = [x for x in sub if x not in ("docker", "containerd", "node_modules", ".git", "ca-certificates", "lxcfs") and d.count("/") < 9]
            for f in files:
                p = os.path.join(d, f)
                if not f.endswith((".pem", ".crt", ".cer", ".cert")):
                    continue
                n += 1
                if n > 20000:
                    return hits
                try:
                    if os.path.getsize(p) > 200000:
                        continue
                    with open(p, errors="replace") as fh:
                        txt = fh.read()
                    m = PEM.search(txt)
                    if m and hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).digest() == want:
                        hits[os.path.realpath(p)] = txt
                except (OSError, ValueError):
                    pass
    return hits


def key_for(cert_path, pem):
    """Privater Schlüssel, der zum Zertifikat passt (gleicher Ordner und übliche Nachbarn)"""
    pub = x509(pem, "-pubkey")[1].strip()
    d = os.path.dirname(cert_path)
    cand = [cert_path] + sorted(glob.glob(d + "/*")) + sorted(glob.glob(os.path.dirname(d) + "/private/*")) \
        + sorted(glob.glob(os.path.dirname(d) + "/*.key")) + sorted(glob.glob("/etc/ssl/private/*"))
    for p in cand:
        try:
            with open(p, errors="replace") as f:
                if os.path.getsize(p) > 200000 or "PRIVATE KEY" not in f.read():
                    continue
        except OSError:
            continue
        rc, out, _ = sh(["openssl", "pkey", "-in", p, "-pubout", "-passin", "pass:"])
        if rc == 0 and pub and out.strip() == pub:
            return p
    return None


def until(pem):
    m = re.search(r"=(\w+)\s+(\d+) \S+ (\d+)", x509(pem, "-enddate")[1])
    mon = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    return "%02d.%02d.%s" % (int(m.group(2)), mon.index(m.group(1)) + 1, m.group(3)) if m else "?"


def apply_unit(unit, port, ok):
    """Dienst neu laden (notfalls neu starten), bis ok(ausgeliefertes Zertifikat) stimmt. Liefert dieses Zertifikat."""
    for cmd in ("reload", "restart"):
        if sh(["systemctl", cmd, unit], 120)[0] == 0:
            for _ in range(10):
                der = served(port)
                if der and ok(der):
                    return ssl.DER_cert_to_PEM_cert(der)
                time.sleep(1)
    return None


def cert(fix, change):
    port = re.sub(r"\D", "", str(fix.get("port") or ""))
    der = served(port) if port else None
    if not der:
        return "manual", "Auf Port %s war kein Zertifikat lesbar." % (port or "?")
    pem = ssl.DER_cert_to_PEM_cert(der)
    days = 0 if fix.get("expired") else 30              # „läuft bald ab“: mindestens 30 Tage müssen übrig sein
    if x509(pem, "-checkend", str(days * 86400))[0] == 0:
        return "fixed", "Das Zertifikat ist gültig bis %s." % until(pem)
    if not change:
        return "open", "Das Zertifikat ist abgelaufen bzw. läuft am %s ab." % until(pem)
    pid, prog, unit, inside = listener(port)
    if inside:
        return "manual", "Der Dienst auf Port %s läuft in einem Docker-Container. Das Zertifikat muss dort erneuert werden." % port
    subj, issuer = (re.sub(r"^\w+=\s*", "", x509(pem, a)[1].strip()) for a in ("-subject", "-issuer"))
    old = hashlib.sha256(der).digest()

    def new_one(d):
        return hashlib.sha256(d).digest() != old and x509(ssl.DER_cert_to_PEM_cert(d), "-checkend", "86400")[0] == 0
    files = cert_files(der)
    if subj != issuer:
        for p in files:
            m = re.match(r"/etc/letsencrypt/archive/([^/]+)/", p)
            if m and shutil.which("certbot"):
                rc, out, err = sh(["certbot", "renew", "--cert-name", m.group(1), "--non-interactive", "--no-random-sleep-on-renew"], 600)
                now = apply_unit(unit, port, new_one) if rc == 0 and unit else None
                if now:
                    return "fixed", "Let's Encrypt hat das Zertifikat verlängert (gültig bis %s)." % until(now)
                return "failed", "Let's Encrypt konnte nicht verlängern: " + ((err or out).strip().splitlines() or ["keine Meldung"])[-1][:200]
        org = re.search(r"O\s*=\s*([^,/]+)", issuer)
        return "manual", "Das Zertifikat wurde von „%s“ ausgestellt und muss dort bzw. in der Verwaltung des Webservers erneuert werden%s." % (
            (org.group(1) if org else issuer)[:60].strip(), " (Datei %s)" % sorted(files)[0] if files else "")
    if not files:
        return "manual", "Das Zertifikat ist selbst ausgestellt, seine Datei wurde aber nicht gefunden. Es gehört zum Programm „%s“ und muss dort erneuert werden." % (prog or "?")
    if not unit:
        return "manual", "Der Dienst auf Port %s wird nicht von systemd gestartet und kann nicht neu geladen werden." % port
    todo = {}
    for p, txt in files.items():
        key = key_for(p, pem)
        if not key or len(PEM.findall(txt)) != 1:
            continue
        rc, out, err = sh(["openssl", "x509", "-in", p, "-signkey", key, "-passin", "pass:", "-sha256", "-days", "825",
                           "-set_serial", "0x4" + os.urandom(15).hex()])
        m = PEM.search(out)
        if rc == 0 and m:
            todo[p] = (txt, PEM.sub(lambda _: m.group(0), txt, count=1))
    if not todo:
        return "manual", "Zum selbst ausgestellten Zertifikat (%s) wurde kein passender Schlüssel gefunden." % sorted(files)[0]

    def write(i):
        for p, v in todo.items():
            with open(p, "r+") as f:                    # Besitzer und Rechte bleiben
                f.write(v[i])
                f.truncate()
    for p in todo:
        backup(p)
    write(1)
    now = apply_unit(unit, port, new_one)
    if now:
        return "fixed", "Selbst ausgestelltes Zertifikat erneuert, gültig bis %s (%s)." % (until(now), sorted(todo)[0])
    write(0)
    sh(["systemctl", "restart", unit], 120)
    return "failed", "Der Dienst %s hat das neue Zertifikat nicht übernommen. Das alte ist wiederhergestellt." % unit


# ---------------------------------------------------------------- SSH
WEAK = {"macs": ("MACs", r"md5|-96|umac-64|^none", "*md5*,*-96*,umac-64*"),
        "ciphers": ("Ciphers", r"cbc|arcfour|blowfish|cast128|^none", "*cbc*,arcfour*"),
        "kexalgorithms": ("KexAlgorithms", r"group1-sha1|group-exchange-sha1|group14-sha1|rsa1024",
                          "diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1"),
        "hostkeyalgorithms": ("HostKeyAlgorithms", r"ssh-dss", "ssh-dss*")}


def ssh_weak():
    """{Einstellung: [schwache Verfahren]} nach der wirksamen Konfiguration, None = nicht lesbar"""
    rc, out, _ = sh(["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"])
    if rc:
        return None
    eff = dict(l.split(None, 1) for l in out.splitlines() if " " in l)
    res = {k: [a for a in eff.get(k, "").split(",") if re.search(rx, a.strip())] for k, (_, rx, _) in WEAK.items()}
    return {k: v for k, v in res.items() if v}


def ssh_reload():
    for u in ("ssh", "sshd"):
        if sh(["systemctl", "is-active", u + ".service"])[1].strip() == "active":
            return sh(["systemctl", "reload", u + ".service"])[0] == 0
    return sh(["systemctl", "is-active", "ssh.socket"])[1].strip() == "active"     # liest die Datei bei jeder Verbindung neu


def ssh_restore():
    if os.path.exists(SSH_OLD) and os.path.getsize(SSH_OLD):
        shutil.copy2(SSH_OLD, SSH_CONF)
    elif os.path.exists(SSH_CONF):
        os.remove(SSH_CONF)


def ssh(fix, change):
    port = re.sub(r"\D", "", str(fix.get("port") or "")) or "22"
    _, prog, _, inside = listener(port)
    if inside or (prog and prog not in ("sshd", "systemd")):
        return "manual", "SSH auf Port %s gehört zu „%s“, nicht zum SSH-Dienst des Servers." % (port, prog)
    weak = ssh_weak()
    if weak is None:
        return "manual", "Die SSH-Einstellungen konnten nicht gelesen werden."
    if not weak:
        return "fixed", "SSH bietet keine schwachen Verfahren mehr an."
    names = ", ".join(a for v in weak.values() for a in v)
    if not change:
        return "open", "SSH bietet noch an: " + names
    try:
        with open("/etc/ssh/sshd_config") as f:
            inc = re.search(r"^\s*Include\s+\S*sshd_config\.d/", f.read(), re.M | re.I)
    except OSError:
        inc = None
    if not inc or not os.path.isdir(os.path.dirname(SSH_CONF)):
        return "manual", "Dieses System lädt keine Zusatzdateien für SSH. Schwache Verfahren in /etc/ssh/sshd_config abschalten: " + names
    prev = ""
    if os.path.exists(SSH_CONF):
        with open(SSH_CONF) as f:
            prev = f.read()
    with open(SSH_OLD, "w") as f:
        f.write(prev)
    keep = [l for l in prev.splitlines() if l and not l.startswith("#") and l.split()[0].lower() not in weak]
    with open(SSH_CONF, "w") as f:
        f.write("# Von „Jetzt patchen“ angelegt: schwache SSH-Verfahren abgeschaltet.\n# Rückgängig: Datei löschen, dann: systemctl reload ssh\n"
                + "\n".join(keep + ["%s -%s" % (WEAK[k][0], WEAK[k][2]) for k in weak]) + "\n")
    if sh(["sshd", "-t"])[0] or ssh_weak() != {}:
        ssh_restore()
        return "manual", "SSH ist hier abweichend eingestellt. Schwache Verfahren in /etc/ssh/sshd_config abschalten: " + names
    # Rettungsleine: ohne Bestätigung über eine NEUE Verbindung wird nach 3 Minuten alles zurückgenommen
    undo = ('if [ -s {o} ]; then cp {o} {c}; else rm -f {c}; fi; systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service'
            .format(o=SSH_OLD, c=SSH_CONF))
    sh(["systemctl", "stop", SSH_UNDO + ".timer"])
    if sh(["systemd-run", "--quiet", "--collect", "--unit=" + SSH_UNDO, "--on-active=180", "--timer-property=AccuracySec=1s", "/bin/sh", "-c", undo])[0]:
        ssh_restore()
        return "manual", "Die Änderung ließ sich nicht absichern und wurde darum nicht gemacht. Betroffen: " + names
    if not ssh_reload():
        ssh_restore()
        ssh_reload()
        sh(["systemctl", "stop", SSH_UNDO + ".timer"])
        return "failed", "Der SSH-Dienst ließ sich nicht neu laden. Die alte Einstellung ist wiederhergestellt."
    return "confirm", "Abgeschaltet: " + names


def confirm():
    sh(["systemctl", "stop", SSH_UNDO + ".timer"])
    ok = os.path.exists(SSH_CONF) and ssh_weak() == {}
    if os.path.exists(SSH_OLD):
        os.remove(SSH_OLD)
    return {"ok": ok}


KINDS = {"tcp": tcp, "cert": cert, "ssh": ssh}


def config(d, change):
    res = {}
    for f in d.get("fixes", []):
        try:
            state, msg = KINDS[f["kind"]](f, change)
        except Exception as e:  # noqa: BLE001 – ein Fehler darf die übrigen Punkte nicht verhindern
            state, msg = "failed", "Unerwarteter Fehler: %s" % str(e)[:200]
        res[f["id"]] = {"state": state, "msg": msg}
    return res


def main():
    mode = sys.argv[1]
    d = json.loads(base64.b64decode(sys.argv[2]).decode()) if len(sys.argv) > 2 else {}
    if mode == "count":
        out = {"packages": sorted({p for ok, _ in split(d).values() for p in ok})}
    elif mode == "install":
        out = install(d)
    elif mode == "confirm":
        out = confirm()
    elif mode == "stale":
        out = {"stale": stale()}
    else:
        out = {"fixes": config(d, mode == "config"), "stale": stale()}
    print(json.dumps(out))


if __name__ == "__main__":
    main()
