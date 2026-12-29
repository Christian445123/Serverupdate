"""
erklaerung.py – beschreibt Schwachstellen in verständlichem Deutsch: was kann ein Angreifer tun,
unter welcher Voraussetzung, und was behebt es?

Arbeitet nur mit Daten, die schon da sind (CVSS-Vektor, Beschreibung aus OSV/Microsoft, Felder aus
Greenbone). Es wird nichts an einen Übersetzungsdienst geschickt. Wird von vulns.py verwendet.
"""
import re

# ---------------------------------------------------------------- wofür ist das Paket da?
PURPOSE = [
    (r"linux(-signed.*|-image.*|-hwe.*|-meta.*)?|kernel.*|(proxmox|pve)-kernel.*", "Kern des Betriebssystems"),
    (r"openssl|gnutls.*|nss", "Verschlüsselung (HTTPS, VPN, Mail)"), (r"openssh.*", "Fernzugriff per SSH"),
    (r"sudo", "Ausführen von Befehlen mit Administratorrechten"), (r"policykit.*|polkit.*", "Rechteverwaltung"),
    (r"php.*", "PHP für Websites"), (r"nginx.*|apache2|httpd|caddy|haproxy", "Webserver"),
    (r"mariadb.*|mysql.*|postgresql.*|redis.*|valkey.*|sqlite3|mongodb.*", "Datenbank"),
    (r"docker.*|containerd.*|runc|moby.*|podman", "Docker-Container"), (r"qemu.*|libvirt.*|pve-qemu.*", "Virtualisierung"),
    (r"glibc|eglibc", "Grundbibliothek fast aller Programme"), (r"systemd", "Start und Verwaltung der Dienste"),
    (r"curl|wget.*", "Downloads und Web-Abfragen"), (r"bind9|unbound|dnsmasq|pihole.*|pdns.*", "Namensauflösung (DNS)"),
    (r"samba", "Windows-Freigaben"), (r"exim4|postfix|dovecot.*", "E-Mail-Server"), (r"python.*", "Python"), (r"perl", "Perl"),
    (r"nodejs.*|node-.*", "Node.js"), (r"openjdk.*", "Java"), (r"git", "Git"), (r"vim|nano", "Texteditor"),
    (r"bash|dash|zsh", "Kommandozeile"), (r"tar|gzip|xz-utils|zlib|bzip2|unzip|p7zip|libarchive|zstd", "Entpacken von Archiven"),
    (r"libxml2|expat|libxslt", "Lesen von XML-Dateien"), (r"tiff|libpng.*|libwebp|imagemagick|libjpeg.*|libheif", "Bildverarbeitung"),
    (r"ghostscript|poppler|cups.*", "Drucken und PDF"), (r"rsync", "Datei-Abgleich"), (r"apt|dpkg|dnf|rpm", "Paketverwaltung"),
    (r"grub.*|shim.*", "Startvorgang des Servers"), (r"krb5|openldap|sssd|pam", "Anmeldung"), (r"clamav", "Virenscanner"),
]


def purpose(name):
    n = (name or "").lower()
    return next((t for rx, t in PURPOSE if re.fullmatch(rx, n)), "")


def is_kernel(name):
    return purpose(name) == PURPOSE[0][1]


# ---------------------------------------------------------------- betroffener Teil des Linux-Kernels
AREAS = [
    (r"netfilter|nf_tables|nft_|ipset|iptables|conntrack", "Firewall"), (r"wifi|mac80211|cfg80211|ath\d+k?|iwlwifi|brcm", "WLAN"),
    (r"bluetooth", "Bluetooth"), (r"ksmbd|smb|cifs|nfsd?|sunrpc|ceph", "Netzwerkfreigaben"), (r"kvm|vhost|virtio|hyperv|xen|vfio", "Virtualisierung"),
    (r"ext4|xfs|btrfs|f2fs|fs|vfs|overlayfs|ovl|fuse|erofs|ntfs3|jfs|hfs\w*|udf|gfs2|ocfs2|squashfs|nilfs2", "Dateisystem"),
    (r"usb|hid|input|media|alsa|asoc|sound|drm|amdgpu|i915|fbdev|video", "Geräte-Treiber"),
    (r"scsi|nvme|nvmet|md|dm|block|blk|ata|loop|raid|rbd|target", "Festplatten"), (r"bpf|perf|tracing|ftrace", "Diagnose-Schnittstellen"),
    (r"crypto|tls|keys|af_alg|xfrm|esp|ipsec", "Verschlüsselung"), (r"mm|slab|hugetlb|io_uring|sched|futex|x86|arm64|cgroup", "Speicher und Prozesse"),
    (r"net|tcp|udp|ipv4|ipv6|sctp|mptcp|vsock|bridge|bonding|team|vlan|vxlan|af_packet|packet|tipc|rxrpc|sch_\w+|act_\w+|tun|geneve|openvswitch", "Netzwerk"),
]


def kernel_area(text):
    m = re.search(r"has been (?:resolved|fixed):\s*(.{3,160})", text or "", re.S)
    if not m:
        return ""
    line = m.group(1).split("\n")[0].lower()
    for part in line.split(":")[:-1]:                 # „netfilter: nf_tables: fix …“ – vorne steht der Bereich
        for tok in re.split(r"[/\s,]+", part.strip()):
            for rx, t in AREAS:
                if re.fullmatch(rx, tok):
                    return t
    return ""


# ---------------------------------------------------------------- was kann ein Angreifer tun?
def _vec(vector):
    try:
        m = dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p)
    except ValueError:
        return {}
    if "VC" in m:                                     # CVSS 4: andere Namen für die Auswirkungen
        m.update(C=m.get("VC"), I=m.get("VI"), A=m.get("VA"))
        m["UI"] = "N" if m.get("UI") == "N" else "R"
    elif "Au" in m:                                   # CVSS 2 (alte Greenbone-Prüfungen)
        lv = {"C": "H", "P": "L", "N": "N"}
        m.update({k: lv.get(m.get(k), "N") for k in "CIA"}, PR="N" if m["Au"] == "N" else "L", UI="N")
    return m if all(m.get(k) for k in ("AV", "C", "I", "A")) else {}


KEYWORDS = [
    ("sql", r"sql injection"), ("xss", r"cross[- ]site scripting|\bxss\b"), ("auth", r"(authentication|authorization|login) bypass|bypass(es|ing)? (the )?authentication"),
    ("cmd", r"(command|code|shell) injection"), ("rce", r"remote code execution|execut\w* (of )?(arbitrary|malicious|attacker[- ]\w+)? ?(code|commands?)|code execution"),
    ("priv", r"privilege escalation|elevation of privilege|escalat\w+ (their |its |of )?privileges?|gain(ing)? (root|elevated|additional)|obtain root"),
    ("path", r"(path|directory) traversal"), ("spoof", r"spoofing"), ("bypass", r"security feature bypass"),
    ("dos", r"denial[- ]of[- ]service|\bcrash|\bpanic\b|null pointer|null-ptr|infinite loop|deadlock|\bhang\b|resource exhaustion|memory exhaustion"),
    ("leak", r"information (disclosure|leak|exposure)|sensitive (information|data)|disclos\w+|out[- ]of[- ]bounds read"),
]


def _keywords(text):
    t = (text or "").lower()
    return {k for k, rx in KEYWORDS if re.search(rx, t)}


def _what(m, kw, kernel):
    """Die Folge. Stichwörter aus dem Text zählen nur, wenn sie zur gemeldeten Auswirkung (C/I/A) passen."""
    obj = "den Server" if kernel else "den Dienst"
    if m:
        c, i, a = m["C"], m["I"], m["A"]
        both = c == "H" and i == "H"
        if "sql" in kw and (c != "N" or i != "N"):
            return "eigene Datenbank-Befehle einschleusen"
        if "auth" in kw and (c != "N" or i != "N"):
            return "die Anmeldung umgehen"
        if both and m["AV"] in "LP" and (kernel or "priv" in kw):
            return "sich volle Administratorrechte verschaffen"
        if both and kw & {"rce", "cmd"}:
            return "eigenen Schadcode ausführen"
        if both and a == "H":
            return "den Server vollständig übernehmen" if kernel else "das Programm vollständig übernehmen"
        if both:
            return "vertrauliche Daten lesen und verändern"
        if "xss" in kw and i != "N":
            return "fremden Code im Browser der Besucher ausführen"
        parts = ([{"H": "vertrauliche Daten auslesen", "L": "einzelne Daten auslesen"}.get(c)] if c != "N" else []) \
            + ([{"H": "Daten verändern", "L": "einzelne Daten verändern"}.get(i)] if i != "N" else []) \
            + ([{"H": f"{obj} zum Absturz bringen", "L": f"{obj} ausbremsen"}.get(a)] if a != "N" else [])
        parts = [p for p in parts if p]
        return ", ".join(parts[:-1]) + " und " + parts[-1] if len(parts) > 1 else parts[0] if parts else ""
    for k, t in (("rce", "eigenen Schadcode ausführen"), ("cmd", "eigene Befehle einschleusen"), ("priv", "sich höhere Rechte verschaffen"),
                 ("auth", "die Anmeldung umgehen"), ("sql", "eigene Datenbank-Befehle einschleusen"), ("path", "auf fremde Dateien zugreifen"),
                 ("xss", "fremden Code im Browser der Besucher ausführen"), ("bypass", "eine Schutzfunktion umgehen"),
                 ("spoof", "sich als jemand anderes ausgeben"), ("dos", f"{obj} zum Absturz bringen"), ("leak", "vertrauliche Daten auslesen")):
        if k in kw:
            return t
    return ""


def _who(m):
    if not m:
        return "Angreifer können"
    ui, pr = m.get("UI") == "R", m.get("PR") or "N"
    if m["AV"] in "NA":
        w = "über das Netzwerk" if m["AV"] == "N" else "aus demselben Netz"
        w += {"N": " ohne Anmeldung", "L": " mit einem normalen Benutzerkonto", "H": " mit Administrator-Zugang"}.get(pr, "")
        return f"Angreifer können {w}" + (", sobald ein Benutzer mitwirkt (z. B. einen Link öffnet)," if ui else "")
    if m["AV"] == "P":
        return "Wer direkt am Gerät steht, kann"
    if ui:
        return "Öffnet jemand auf dem Server eine präparierte Datei, können Angreifer"
    return "Wer Administrator-Zugang zum Server hat, kann" if pr == "H" else "Wer schon Zugang zum Server hat, kann"


def sentence(vector, text="", kernel=False):
    m = _vec(vector)
    what = _what(m, _keywords(text), kernel)
    if not what:
        return ""
    who = _who(m)
    if ", sobald ein Benutzer" in who:
        who, cond = who.split(", sobald", 1)
        return f"{who} {what}, sobald{cond.rstrip(',')}."
    return f"{who} {what}."


def points(items, name="", top=3):
    """items: [{score, vector, text, kev}] -> die schlimmsten Punkte, gleiche Aussagen zusammengefasst."""
    kernel, out = is_kernel(name), {}
    for x in sorted(items, key=lambda x: (not x.get("kev"), -(x.get("score") or 0))):
        t = sentence(x.get("vector"), x.get("text"), kernel)
        if not t:
            continue
        e = out.setdefault(t, {"text": t, "count": 0, "score": x.get("score"), "exploited": False, "areas": []})
        e["count"] += 1
        e["exploited"] = e["exploited"] or bool(x.get("kev"))
        area = x.get("area") or (kernel_area(x.get("text")) if kernel else "")
        if area and area not in e["areas"] and len(e["areas"]) < 4:
            e["areas"].append(area)
    return list(out.values())[:top]


def fix_text(name, candidate=None, kernel=None):
    if is_kernel(name) if kernel is None else kernel:
        return "Update installieren und den Server danach neu starten."
    return "Update installieren" + (f" (Version {candidate})." if candidate else ".")


# ---------------------------------------------------------------- Greenbone-Befunde
UPD = "Das betroffene Programm aktualisieren."
FINDINGS = [
    (r"certificate.*expired|expired.*certificate", "Zertifikat ist abgelaufen", "Browser und Programme zeigen Warnungen oder verweigern die Verbindung.", "Zertifikat erneuern und automatische Verlängerung prüfen."),
    (r"certificate.*(about to|will) expire|certificate.*soon", "Zertifikat läuft bald ab", "Danach zeigen Browser Warnungen.", "Zertifikat rechtzeitig erneuern."),
    (r"self[- ]signed|untrusted.*certificate|certificate.*(authority|ca).*(danger|untrust)", "Zertifikat ist nicht vertrauenswürdig", "Besucher können nicht erkennen, ob sie mit dem echten Server verbunden sind.", "Zertifikat einer anerkannten Stelle verwenden, z. B. Let's Encrypt. Für rein interne Dienste oft vertretbar."),
    (r"certificate.*(weak|signature|small|rsa key)|weak signature algorithm", "Zertifikat ist schwach verschlüsselt", "Es könnte gefälscht werden.", "Neues Zertifikat mit SHA-256 und mindestens 2048 Bit ausstellen."),
    (r"deprecated (ssl|tls)|sslv[23]|tlsv1\.[01]", "Veraltete Verschlüsselung (TLS 1.0/1.1 oder SSL) ist erlaubt", "Verbindungen könnten mitgelesen werden.", "Im Dienst nur TLS 1.2 und 1.3 erlauben."),
    (r"(ssl|tls).*(renegotiation)", "Verschlüsselung lässt sich zur Überlastung ausnutzen", "Angreifer können den Dienst ausbremsen.", "Dienst bzw. OpenSSL aktualisieren und Neuverhandlung abschalten."),
    (r"(ssl|tls).*(weak cipher|vulnerable cipher|cipher suites)|sweet32|\brc4\b", "Schwache Verschlüsselungsverfahren sind erlaubt", "Verbindungen könnten mitgelesen werden.", "Schwache Verfahren (z. B. 3DES, RC4) im Dienst abschalten."),
    (r"diffie[- ]hellman|logjam", "Schlüsselaustausch ist zu schwach", "Verbindungen könnten mitgelesen werden.", "Mindestens 2048 Bit oder nur moderne Verfahren (ECDHE) verwenden."),
    (r"terrapin", "SSH-Verbindung lässt sich abschwächen (Terrapin)", "Ein Angreifer in der Leitung kann Schutzfunktionen aushebeln.", "OpenSSH auf Server und Client aktualisieren."),
    (r"weak.*\bssh\b|\bssh\b.*weak|\(ssh\)", "SSH erlaubt schwache Verfahren", "Verbindungen sind schlechter geschützt als nötig.", "Schwache Verfahren in /etc/ssh/sshd_config abschalten."),
    (r"tcp timestamps", "Server verrät seine Laufzeit (TCP-Zeitstempel)", "Angreifer können abschätzen, wann er zuletzt neu gestartet wurde. Geringes Risiko.", "Kann so bleiben. Abschalten geht mit net.ipv4.tcp_timestamps = 0 in /etc/sysctl.conf."),
    (r"icmp timestamp", "Server verrät seine Uhrzeit (ICMP-Zeitstempel)", "Geringes Risiko.", "Kann so bleiben oder ICMP-Zeitanfragen in der Firewall sperren."),
    (r"default (credentials|password|login|account)|(default|weak|empty|blank).*(password|credentials)", "Standard- oder schwaches Passwort", "Angreifer können sich einfach anmelden.", "Sofort ein eigenes, starkes Passwort setzen."),
    (r"cleartext|unencrypted", "Daten werden unverschlüsselt übertragen", "Passwörter könnten im Netz mitgelesen werden.", "Verschlüsselte Verbindung (HTTPS, SSH) erzwingen."),
    (r"end[- ]of[- ]life|\beol\b|end of support", "Software bekommt keine Updates mehr", "Neue Sicherheitslücken werden nicht mehr geschlossen.", "Auf eine unterstützte Version umsteigen."),
    (r"phpinfo", "Technische Details öffentlich sichtbar (phpinfo)", "Angreifer sehen Versionen und Einstellungen.", "Die Datei mit phpinfo() löschen."),
    (r"httponly|secure'? cookie|cookie.*attribute", "Cookies der Website sind schlecht geschützt", "Anmeldungen könnten leichter gestohlen werden.", "Cookies mit „Secure“ und „HttpOnly“ setzen."),
    (r"directory listing|browsable", "Ordner-Inhalt ist öffentlich sichtbar", "Besucher sehen Dateien, die nicht verlinkt sind.", "Verzeichnis-Anzeige im Webserver abschalten."),
    (r"clickjacking|x-frame-options|missing.*header", "Schutz-Einstellung der Website fehlt", "Geringes Risiko.", "Fehlende HTTP-Header im Webserver ergänzen."),
    (r"jquery", "Website nutzt eine alte jQuery-Version", "Fremder Code könnte im Browser der Besucher laufen.", "jQuery bzw. die Website-Software aktualisieren."),
    (r"smb.*sign", "Windows-Freigaben ohne Signaturpflicht", "Ein Angreifer im Netz könnte Verbindungen manipulieren.", "SMB-Signierung verpflichtend einschalten."),
    (r"smbv?1|ms17-010", "Veraltete Windows-Freigabe (SMB 1)", "Bekanntes Einfallstor für Schadsoftware.", "SMB 1 abschalten und Windows-Updates einspielen."),
    (r"dce.?rpc|msrpc", "Windows-Dienste sind im Netz sichtbar", "Angreifer sehen, welche Dienste laufen.", "Port 135 in der Firewall auf bekannte Geräte beschränken."),
    (r"snmp.*(default|community|public)", "SNMP mit Standard-Kennwort", "Angreifer können Gerätedaten auslesen.", "Eigenes Kennwort setzen oder SNMPv3 verwenden."),
    (r"anonymous.*ftp|ftp.*anonymous", "FTP ohne Anmeldung möglich", "Jeder kann Dateien abrufen.", "Anonymen Zugriff abschalten."),
    (r"dns.*(recursion|amplification)", "DNS-Server antwortet jedem", "Er kann für Angriffe auf andere missbraucht werden.", "Rekursion nur für das eigene Netz erlauben."),
    (r"dns.*cache snooping", "DNS-Server verrät besuchte Adressen", "Geringes Risiko im Heimnetz.", "Zugriff auf das eigene Netz beschränken."),
    (r"(nfs|rpc).*(export|mount)", "Netzwerkfreigabe ist für andere lesbar", "Fremde Geräte im Netz könnten Dateien lesen.", "Freigabe auf bestimmte IP-Adressen beschränken."),
    (r"\bvnc\b|\btelnet\b|rlogin|\brsh\b", "Unsicherer Fernzugriff ist offen", "Zugangsdaten könnten mitgelesen werden.", "Dienst abschalten und SSH verwenden."),
]
ADVISORY = re.compile(r"(debian|ubuntu|red ?hat|centos|rocky|alma|fedora|suse|dla|dsa|usn).*(advisory|dsa-\d|dla-\d|usn-\d|update for)", re.I)
FIX_TYPE = {"VendorFix": UPD, "Mitigation": "Einstellung am Dienst ändern, um das Risiko zu senken.", "Workaround": "Einstellung am Dienst ändern, um die Lücke zu umgehen.",
            "WillNotFix": "Es gibt kein Update mehr. Dienst ersetzen oder nur im eigenen Netz erreichbar machen.",
            "NoneAvailable": "Noch kein Update verfügbar. Dienst nur im eigenen Netz erreichbar machen."}


def greenbone(name, vector="", summary="", solution_type=""):
    """Greenbone-Befund (englisch) -> {title, text, fix} auf Deutsch."""
    low = (name or "").lower()
    if not ADVISORY.search(name or ""):
        for rx, title, text, fix in FINDINGS:
            if re.search(rx, low):
                return {"title": title, "text": text, "fix": fix}
    text = sentence(vector, f"{name} {summary}")
    fix = FIX_TYPE.get(solution_type, UPD if ADVISORY.search(name or "") else "In Greenbone stehen die Details zur Behebung.")
    if ADVISORY.search(name or ""):
        m = re.search(r"\b((?:DSA|DLA|USN|RHSA|ELSA)[-:]\d[\d:-]*)", name)
        pk = re.search(r"['\"(]([a-z0-9][a-z0-9.+-]+)['\")]", name)
        return {"title": "Sicherheitsupdate fehlt" + (f": {pk.group(1)}" if pk else f" ({m.group(1)})" if m else ""), "text": text, "fix": "Ausstehende Updates auf dem Server installieren."}
    # „Produkt < 1.2.3 Multiple Vulnerabilities“ -> „Produkt: mehrere Sicherheitslücken“
    prod = re.split(r"\s+(?:[<>]=?\s*[\d.]|multiple\b|\d+\.\d|remote code|rce\b|dos\b|denial|xss\b|sql\b|information|privilege|authentication|arbitrary|buffer|vulnerab)", name or "", maxsplit=1, flags=re.I)
    if len(prod) > 1 and prod[0].strip():
        many = re.search(r"multiple|vulnerabilities", low)
        return {"title": f"{prod[0].strip(' -:')}: {'mehrere Sicherheitslücken' if many else 'Sicherheitslücke'}", "text": text, "fix": fix}
    return {"title": name or "Befund", "text": text, "fix": fix}
