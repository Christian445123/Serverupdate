#!/usr/bin/env python3
"""Läuft auf dem Linux-Server (über ansible.builtin.script): ermittelt die ausstehenden
Updates und gibt sie als JSON aus. Ändert nichts außer der apt/dnf-Paketliste."""
import json
import os
import re
import shutil
import signal
import subprocess


SOURCE_ERRORS = []


def sh(cmd, timeout=600):
    # eigene Prozessgruppe: hängt apt, werden auch seine Unterprozesse beendet (sonst wartet die Prüfung stundenlang)
    p = subprocess.Popen(cmd, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         universal_newlines=True, start_new_session=True,
                         env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive"))
    try:
        out = p.communicate(timeout=timeout)[0]
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return 124, ""


def os_release():
    d = {}
    try:
        for line in open("/etc/os-release"):
            k, _, v = line.strip().partition("=")
            d[k] = v.strip('"')
    except OSError:
        pass
    return d


def apt():
    rc, out = sh("apt-get update -qq 2>&1", timeout=300)
    del SOURCE_ERRORS[:]
    if rc == 124:
        SOURCE_ERRORS.append("Zeitüberschreitung")
    SOURCE_ERRORS.extend(x.strip()[:300] for x in out.splitlines() if re.match(r"[EW]: ?(Failed to fetch|The repository)", x))
    _, out = sh("apt list --upgradable 2>/dev/null")
    pkgs = []
    for line in out.splitlines():
        # name/suite1,suite2 newver arch [upgradable from: oldver]
        m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]", line)
        if m:
            pkgs.append({"name": m.group(1), "suite": m.group(2), "candidate": m.group(3),
                         "current": m.group(4), "security": "security" in m.group(2)})
    if pkgs:
        names = " ".join(p["name"] for p in pkgs)
        _, out = sh(f"dpkg-query -W -f='${{Package}}\\t${{source:Package}}\\t${{source:Version}}\\n' {names} 2>/dev/null")
        src = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                src[parts[0]] = (parts[1], parts[2])
        for p in pkgs:
            p["source"], p["source_version"] = src.get(p["name"], (p["name"], p["current"]))
    return pkgs, []


def dnf():
    rc, out = sh("dnf -q check-update 2>/dev/null")
    pkgs = []
    for line in out.splitlines():
        m = re.match(r"^(\S+)\.(\S+)\s+(\S+)\s+(\S+)\s*$", line)
        if m and not line.startswith(("Obsoleting", "Security:")):
            pkgs.append({"name": m.group(1), "candidate": m.group(3), "current": "", "suite": m.group(4),
                         "security": False, "source": m.group(1)})
    adv = []
    _, out = sh("dnf -q updateinfo list --available --with-cve 2>/dev/null")
    for line in out.splitlines():
        # CVE-2024-1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64
        parts = line.split()
        if len(parts) >= 3 and parts[0].startswith("CVE-"):
            adv.append({"cve": parts[0], "severity": parts[1].split("/")[0], "package": parts[2]})
    secpk = {re.sub(r"-[^-]+-[^-]+$", "", a["package"]).split(":")[-1] for a in adv}
    for p in pkgs:
        p["security"] = p["name"] in secpk
    return pkgs, adv


# Dateisysteme ohne eigenen Plattenplatz (oder bewusst immer voll, wie squashfs)
NO_DISK = {"tmpfs", "devtmpfs", "overlay", "squashfs", "efivarfs", "iso9660", "udf", "fuse", "fuse.lxcfs", "ramfs",
           "nfs", "nfs4", "cifs", "smb3", "fuse.sshfs"}


def health():
    """Speicherplatz, RAM und Laufzeit. Fehler hier dürfen die Update-Prüfung nicht stören."""
    h = {"disks": []}
    try:
        h["uptime_s"] = int(float(open("/proc/uptime").read().split()[0]))
        mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if len(l.split()) > 1}
        if mem.get("MemTotal"):
            h["mem_total_mb"] = mem["MemTotal"] // 1024
            h["mem_pct"] = round(100 * (1 - mem.get("MemAvailable", mem.get("MemFree", 0)) / mem["MemTotal"]))
        # nur lesbar eingehängte Medien sind immer voll und kein Problem
        ro = {l.split()[1] for l in open("/proc/mounts") if "ro" in l.split()[3].split(",")}
        seen = set()
        for line in sh("df -PTk 2>/dev/null", timeout=20)[1].splitlines()[1:]:
            p = line.split(None, 6)
            if len(p) < 7 or p[1] in NO_DISK or not p[5].endswith("%") or p[0] in seen or p[6] in ro or int(p[2]) < 100 * 1024:
                continue
            seen.add(p[0])       # dasselbe Gerät mehrfach eingehängt (bind mounts)
            h["disks"].append({"mount": p[6], "pct": int(p[5][:-1]), "size_gb": round(int(p[2]) / 1048576, 1),
                               "free_gb": round(int(p[4]) / 1048576, 1)})
        h["disks"].sort(key=lambda d: -d["pct"])
        h["disks"] = h["disks"][:12]
    except Exception:  # noqa: BLE001
        pass
    return h


def main():
    osr = os_release()
    if shutil.which("apt-get"):
        pkgs, adv = apt()
        mgr = "apt"
    elif shutil.which("dnf"):
        pkgs, adv = dnf()
        mgr = "dnf"
    else:
        pkgs, adv, mgr = [], [], "unknown"
    reboot = os.path.exists("/var/run/reboot-required")
    print(json.dumps({"os_id": osr.get("ID", ""), "version_id": osr.get("VERSION_ID", ""),
                      "codename": osr.get("VERSION_CODENAME", ""), "pretty": osr.get("PRETTY_NAME", ""),
                      "manager": mgr, "packages": pkgs, "advisories": adv, "reboot_required": reboot, "source_errors": SOURCE_ERRORS[:20], "health": health()}))


if __name__ == "__main__":
    main()
