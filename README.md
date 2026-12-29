# Proxmox Patch-Management mit Ansible

Automatische, geplante Updates für deine Proxmox-Umgebung: Linux-VMs, LXC-Container, Windows-Server, Docker-Compose-Projekte, externe Server (VPS) und die Proxmox-Hosts selbst. Mit Snapshot vor jedem Update, Rollback per Klick, Web-Panel, Kalender, Live-Ansicht und Benachrichtigung per E-Mail, Discord, Telegram und mehr.

Ein einziges Skript auf dem Proxmox-Host legt eine eigene **Ansible-VM** an und richtet alles automatisch ein. Auf dem Proxmox-Host selbst wird **nichts installiert**.

![Panel: Server & Plan](docs/screenshots/server.png)

## Funktionen

- **Eine VM, ein Skript:** `install-ansible-proxmox.sh` lädt ein Debian-Cloud-Image, erstellt die VM `ansible01`, installiert Docker, Ansible (als Container), Panel, Push-Dienst und fail2ban.
- **Automatische Server-Erkennung:** Alle laufenden Linux-VMs, -LXCs und Windows-VMs werden aus Proxmox gelesen (auch mehrere Hosts). Vorlagen und gestoppte Systeme werden ausgelassen.
- **Updates & Schwachstellen:** pro Server die ausstehenden Updates mit Einstufung und den schlimmsten Punkten auf Deutsch; aktiv ausgenutzte Lücken (CISA KEV, Microsoft) werden als kritisch markiert. Dreimal täglich neu, mit Verlauf. „Jetzt patchen“ behebt genau diese Schwachstellen und fasst nur diesen Server an, auch Zertifikate, schwache SSH-Verfahren und TCP-Zeitstempel aus Greenbone, und zeigt danach das Ergebnis je Punkt.
- **Warnungen:** neue kritische Lücken, fast volle Platten und ablaufende Zertifikate sofort per Push und E-Mail.
- **Monatsbericht** per E-Mail und **Server-Zustand** (Platte, RAM, Laufzeit) in der Übersicht.
- **Greenbone/OpenVAS:** Scan-Ergebnisse je Server im Panel, Server-Liste als Ziel an Greenbone übergeben, Scan starten.
- **Windows-Server** (2019/2022/2025): Windows-Updates über OpenSSH mit Key, vorher Snapshot, Neustart nur wenn nötig, Dienst-Prüfung. Gesperrte Updates per KB-Nummer.
- **Update-Wellen pro Monat:** Welle 1 Pilot, Welle 2 unkritisch, Welle 3 kritisch, Welle 4 Proxmox-Hosts. Dazu drei Webserver-Abschnitte, die nacheinander laufen.
- **Pro Server einstellbar:** Welle 1/2/3, Webserver-Abschnitt, nur manuell oder nie. SSH-Benutzer pro Server, Zugang nur per SSH-Key.
- **Vorher/Nachher-Vergleich:** speichert vor dem Update, was läuft (Dienste, Container, Ports, VMs), und meldet kritisch per Push und E-Mail, wenn danach etwas fehlt.
- **Snapshot vor dem Update** (nur Proxmox-Gäste, 7 Tage Aufbewahrung) und **Rollback** aus dem Panel.
- **Docker:** `docker compose pull && up -d` für alle Compose-Projekte, danach prüfen, ob alles läuft.
- **Externe Server** (Hetzner, VPS, andere Standorte): nur Updates, kein Snapshot.
- **Web-Panel (Port 8089):** Plan, Kalender mit Drag & Drop, Updates starten, Restzeit, Abbrechen (sanft/sofort), Live-Ansicht vom Server, Website-Check, Verlauf, Snapshots, Einstellungen.
- **Hängende Updates:** Ein hängender Server wird übersprungen, am Ende erneut versucht (max. 10 Min.) und sonst mit Fehler-Mail abgebrochen.
- **Benachrichtigung** per E-Mail (direkt über deinen Mailserver) und per Push aufs iPhone im Heimnetz (eigener ntfy-Dienst in der VM).
- **fail2ban** schützt SSH und das Panel der Ansible-VM.
- **Status-API** (`status.json`, Port 8088) für dein Dashboard (Homepage, Homarr, Grafana …).
- **Paket-Sperren und Ausnahme-Tage pro Server:** Pakete nie automatisch aktualisieren (`apt-mark hold`), Server an bestimmten Tagen auslassen.
- **Statistik:** Updates, Fehlerquote und Dauer pro Server und Monat, mit Aufteilung, wo die Zeit hingeht (Paketquellen, Snapshot, Installation, Docker, Neustart).
- **System aktualisieren im Panel:** neue Version direkt von GitHub oder per Datei-Upload einspielen, mit Sicherung und Wiederherstellen.
- **Nur-Lesen-Zugang** (Benutzer `ansicht`) für Kollegen oder ein Wanddisplay.

## Architektur

```
┌──────────────────────── Proxmox-Host(s) ────────────────────────┐
│                                                                  │
│  ┌──────────── VM ansible01 (Debian 13) ────────────┐            │
│  │  Docker: ansible-patch (ansible-core 2.18)        │            │
│  │          ntfy     (2586)   status-nginx (8088)    │   SSH      │
│  │  systemd: Zeitplan, Panel (8089), Aufräumen       │ ─────────► VMs / LXCs / Docker
│  │  fail2ban                                         │            │
│  └───────────────────────────────────────────────────┘ ─────────► externe Server (VPS)
│        │ SSH (nur qm/pct snapshot, pvesh)                         │
│        ▼                                                          │
│  Proxmox-Host: nur der SSH-Key der VM wird eingetragen            │
└──────────────────────────────────────────────────────────────────┘
```

Das ausführliche Konzept (Wellen, Ablauf, Rollback, Sonderfälle) steht in [docs/KONZEPT.md](docs/KONZEPT.md).

## Voraussetzungen

- Proxmox VE 8 oder 9, Zugriff als `root` auf einen Host
- Internetzugang für den Host (Debian-Cloud-Image, Pakete, Docker-Images)
- Ein Storage für die VM-Disk (Standard `local-lvm`) und eine Bridge (Standard `vmbr0`)
- Für Snapshots: ein Storage mit Snapshot-Unterstützung (ZFS, LVM-thin, Ceph, qcow2)
- Gäste: Debian/Ubuntu (apt) mit SSH-Server

## Anleitung Schritt für Schritt

1. **Repository holen** auf einen Linux-/macOS-Rechner oder unter Windows in WSL/Git Bash: `git clone <dein-repo> && cd <ordner>`.
2. **SSH-Zugang prüfen:** `ssh root@<PROXMOX-IP>` muss funktionieren.
3. **Testlauf:** `./install-from-pc.sh <PROXMOX-IP> --dry-run` zeigt nur, was passieren würde.
4. **Installieren:** `./install-from-pc.sh <PROXMOX-IP>`. Das Skript baut den Installer, kopiert ihn auf den Host und startet ihn. Weitere Optionen (z. B. `--vmid`, `--ip`, `--enable-timer`) hängst du einfach an, siehe Tabelle unten.
5. **Server einrichten:** Der Assistent `setup-servers` startet am Ende von selbst. Pro Server Welle und SSH-Benutzer wählen.
6. **Panel öffnen:** `http://<IP-der-VM>:8089`, Zugangsdaten stehen am Ende der Installation (und in `/opt/ansible-ui/.env`).
7. **Ersten Test machen:** In der VM `patchweek --doctor` (alles bereit?), dann `patchweek --check`, dann Welle 1 mit `patchweek --week 1`.
8. **Zeitplan scharf schalten:** Im Panel unter Zeitplan aktivieren (oder bei der Installation `--enable-timer`).
9. **Später aktualisieren:** `./install-from-pc.sh <PROXMOX-IP> --update <IP-der-VM>` oder im Panel unter Einstellungen → System aktualisieren.

## Schnellstart (manuell, ohne Hilfsskript)

```bash
# 1. Installer bauen (oder fertiges install-ansible-proxmox.sh aus den Releases nehmen)
bash build-installer.sh                  # erzeugt dist/install-ansible-proxmox.sh

# 2. Auf den Proxmox-Host kopieren
scp dist/install-ansible-proxmox.sh root@<PROXMOX-IP>:/root/

# 3. Auf dem Proxmox-Host als root ausführen
bash install-ansible-proxmox.sh --dry-run     # nur anzeigen, was passiert
bash install-ansible-proxmox.sh               # VM anlegen und alles einrichten
```

Das Skript

1. lädt das Debian-13-Cloud-Image und legt die VM `ansible01` (VMID 900, 2 vCPU, 2 GB RAM, 20 GB) an,
2. startet sie und ermittelt die per DHCP vergebene IP,
3. installiert Docker, den Ansible-Container, Panel, Status-API, Push-Dienst (ntfy) und fail2ban,
4. trägt den SSH-Key der VM auf dem Proxmox-Host ein (für Snapshots),
5. räumt alle temporären Dateien wieder weg,
6. startet den Einrichtungs-Assistenten `setup-servers`.

Am Ende werden die Adresse des Panels und das Passwort angezeigt.

### Wichtige Optionen

| Option | Bedeutung | Standard |
|---|---|---|
| `--vmid N` / `--name NAME` | VM-ID und Name | `900` / `ansible01` |
| `--storage NAME` / `--bridge NAME` / `--vlan N` | Storage, Bridge, VLAN | `local-lvm` / `vmbr0` / – |
| `--ip CIDR --gw IP [--dns IP]` | feste IP statt DHCP | DHCP |
| `--debian 12\|13` | Debian-Version | `13` |
| `--pve-hosts "IP IP"` | weitere Proxmox-Hosts für die Erkennung | nur dieser Host |
| `--extra-key "ssh-ed25519 …"` | zusätzlicher SSH-Key (z. B. vom PC) | – |
| `--enable-timer` | Zeitplan sofort aktivieren | aus |
| `--yes` | vorhandene VM ohne Rückfrage ersetzen | Rückfrage |
| `--update <IP-der-VM>` | **keine** neue VM, bestehende aktualisieren | – |

Existiert die VM schon, wird sie nach Rückfrage ersetzt. SSH-Key, Server-Einstellungen, Inventar und Einstellungen werden übernommen.

### Aktualisieren

**Im Panel (ab Version 1.1):** Einstellungen → **System aktualisieren**. Trage dein GitHub-Repository ein (`besitzer/name`, bei privaten Repos zusätzlich ein Token mit Leserecht) und klicke „Nach Updates suchen“ und „Jetzt aktualisieren“. Ohne GitHub kannst du dort auch `install-ansible-proxmox.sh`, ein ZIP des Repositorys oder ein `.tar.gz` hochladen. Vorher wird der Code gesichert (die letzten 5 Sicherungen, „Wiederherstellen“ per Klick). Einstellungen, Zeitplan, Inventar, feste Wellen und Verlauf bleiben erhalten. Eine ältere Version als die installierte wird nicht eingespielt (Zurück nur über „Wiederherstellen“).

**Auf dem Proxmox-Host:**

```bash
bash install-ansible-proxmox.sh --update <IP-der-Ansible-VM>
```

Beides läuft nie während eines Patch-Laufs und spielt auch die System-Updates der Ansible-VM ein.

## Server einrichten

In der Ansible-VM als `root`:

```bash
setup-servers              # neue Server: Welle, Benutzer, SSH-Key
setup-servers --all        # alle Server neu einstellen
setup-servers --external   # Server außerhalb von Proxmox hinzufügen
patchweek --plan           # Übersicht: wer wird wann wie aktualisiert
```

Der SSH-Key der Ansible-VM wird zuerst ohne Passwort über Proxmox eingetragen (LXC per `pct exec`, VMs per QEMU-Guest-Agent). Nur wenn das nicht geht, wird einmalig das Passwort des Servers abgefragt. Es wird nicht gespeichert.

### Windows-Server

Windows-VMs (OS-Typ „Windows“ in Proxmox) werden automatisch erkannt und in die Gruppe `windows` gelegt. Ansible verbindet sich per **OpenSSH** mit dem Key der Ansible-VM, Benutzer standardmäßig `Administrator`.

- Mit **QEMU-Guest-Agent** in der VM richtet `setup-servers` alles selbst ein: OpenSSH-Server installieren und starten, Firewall-Regel, PowerShell als Standard-Shell, Key in `C:\ProgramData\ssh\administrators_authorized_keys`.
- Ohne Guest-Agent: OpenSSH-Server in Windows einschalten (Einstellungen → Optionale Features → OpenSSH-Server, oder `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0`), dann fragt der Assistent einmalig das Passwort ab.
- Externe Windows-Server: `setup-servers --external`, bei „Betriebssystem“ `w` wählen.
- Welche Updates installiert werden, steht in `inventory/group_vars/windows.yml` (Standard: Sicherheits-, kritische und Defender-Updates sowie Update-Rollups). Windows Server 2016 hat kein eingebautes OpenSSH und wird nicht unterstützt.

Den Update-Modus kannst du auch per Proxmox-Tag setzen: `patch-w1`, `patch-w2`, `patch-w3`, `patch-manual`, `no-patch`, `no-reboot`, `no-docker`. Der Assistent hat Vorrang, feste Wellen aus `rules.json` haben den höchsten Vorrang.

### Feste Wellen

Für Server, die nie verschoben werden dürfen (z. B. zwei DNS-Server, die nicht gleichzeitig neu starten sollen), gibt es `/opt/ansible-patch/rules.json`. Sie wird beim ersten Lauf aus `rules.default.json` angelegt und bei Updates nicht überschrieben:

```json
{
  "fixed": [
    {"match": "192.168.1.11", "wave": "2", "label": "DNS 2 – vor DNS 1"},
    {"match": "dns1",         "wave": "3", "label": "DNS 1 – nach DNS 2"}
  ],
  "separate": [["192.168.1.11", "dns1"]]
}
```

`match` ist der Servername oder die IP. Eine feste Welle hat Vorrang vor Panel, Assistent, Proxmox-Tags und `DEFAULT_WEEK`. Im Panel erscheint sie mit Schloss und lässt sich dort nicht ändern. Landen Server aus `separate` doch in derselben Welle, warnen Panel und `discover-inventory`.

**Externe Server, die nur per Key erreichbar sind:** Lege den vorhandenen privaten Key in der VM ab (z. B. `/home/ansible/meinkey`, Rechte `600`) und gib den Pfad im Assistenten an. PuTTY-Keys (`.ppk`) vorher in PuTTYgen mit „Conversions → Export OpenSSH key“ umwandeln.

## Updates & Schwachstellen

Reiter **Schwachstellen** im Panel oder `patchweek --vulns`:

1. `playbooks/pending.yml` liest auf jedem Server die ausstehenden Updates (apt, dnf, Windows Update). Installiert wird dabei nichts.
2. `scripts/vulns.py` lädt die aktuellen Listen und ordnet sie zu:
   - **OSV.dev** für Debian, Ubuntu und Proxmox: welche CVEs schließt das Update?
   - **Microsoft Security Update Guide** (CVRF der letzten 4 Monate): KB-Nummer → CVEs, Schweregrad, „Exploited“.
   - **CISA KEV**: aktiv ausgenutzte Schwachstellen. Treffer sind immer „kritisch“.
   - RHEL/Rocky/Alma: CVEs und Schweregrad direkt aus `dnf updateinfo`.
3. Optional **Greenbone/OpenVAS** (Einstellungen → Greenbone): die Befunde des jeweils letzten Scans werden über die IP den Servern zugeordnet.

4. `scripts/erklaerung.py` macht daraus kurze deutsche Sätze (aus CVSS-Vektor, Paketname und Greenbone-Feldern, alles in der VM). `scripts/certs.py` prüft die Zertifikate der Websites, `scripts/alerts.py` meldet Neues.

Das läuft um 06:15, 12:15 und 18:15 (`ansible-patch-vulns.timer`). Der Verlauf liegt in `status/vulns-history.jsonl`.

Die Listen werden in `/var/lib/ansible-patch/cve` zwischengespeichert. Die VM braucht dafür Zugriff auf `api.osv.dev`, `api.msrc.microsoft.com` und `www.cisa.gov`.

**Greenbone anbinden:** GMP über TLS (Port 9390), oder per SSH zum Greenbone-Host und dort `socat` auf den gvmd-Socket (bei den Community-Containern liegt er im Volume `greenbone-community-edition_gvmd_socket_vol`). Benutzer und Passwort trägst du im Panel ein; das Passwort liegt nur in `settings.json` (Rechte 600).

**Laufender Scan:** Läuft in Greenbone ein Scan, zeigt das Panel oben auf jeder Seite Aufgabe, Fortschritt und Startzeit, auch wenn der Scan direkt in Greenbone gestartet wurde. Solange er läuft, lässt sich weder im Panel noch mit `patchweek --greenbone-scan` ein neuer starten. Ist der Scan fertig, startet das Panel von selbst „Updates & Schwachstellen prüfen“ für alle Server (auch ohne offenen Browser; läuft gerade ein Patch, danach). Installiert wird dabei nichts.

Kein Zugang zur Greenbone-VM (keine Konsole, Passwort unbekannt)? Auf dem Proxmox-Host, auf dem sie läuft:
`bash install-ansible-proxmox.sh --greenbone --ip <greenbone-ip> --password <neues-passwort>`
Das setzt das root-Passwort, erlaubt SSH für root, legt den Benutzer `greenbone` an, trägt den Key der Ansible-VM ein und installiert `socat`. Mit Guest-Agent ohne Neustart, sonst wird die VM kurz heruntergefahren und die Disk mit `virt-customize` geändert.

## Web-Panel

| Was | Adresse | Zugang |
|---|---|---|
| Patch-Panel | `http://<IP-der-VM>:8089` | `admin` / `WEB_PASSWORD` aus `/opt/ansible-ui/.env` |
| Status-API (nur lesen) | `http://<IP-der-VM>:8088/status.json` | frei im LAN |
| Push-Dienst (ntfy) | `http://<IP-der-VM>:2586` | nur mit dem Topic-Namen aus den Einstellungen |

Reiter im Panel: **Übersicht**, **Server & Plan**, **Zeitplan**, **Updates starten**, **Live vom Server**, **Verlauf**, **Statistik**, **Schwachstellen**, **Snapshots**, **Einstellungen**.

![Zeitplan](docs/screenshots/zeitplan.png)

- **Zeitplan:** Regel je Welle (n-ter Wochentag + Uhrzeit), im Kalender pro Monat verschieben oder aussetzen.
- **Jetzt updaten:** Button neben jedem Server, dazu im ⋯-Menü Testlauf, Live, Neustart, Snapshots.
- **Lauf abbrechen:** *Sanft* (der aktuelle Server wird fertig) oder *Sofort* (Container wird gestoppt).
- **Live vom Server:** apt-Fortschritt, Neustart-Erkennung, Website online/offline mit Uhrzeit.
- **Snapshots:** Pre-Update-Snapshots ansehen und Rollback starten.
- **Optionen pro Server** (⋯-Menü): Paket-Sperren und Ausnahme-Tage (einzelne Tage oder Zeiträume wie `2026-12-27..2027-01-02`). An Ausnahme-Tagen wird der Server bei automatischen Läufen ausgelassen, „Jetzt updaten“ geht trotzdem.
- **Statistik:** Updates pro Monat, Fehlerquote, Ø und längste Dauer je Server und der langsamste Schritt.
- **Nur-Lesen-Zugang:** Einstellungen → Nur-Lesen-Zugang. Der Benutzer `ansicht` sieht alles außer den Einstellungen, kann aber nichts starten oder ändern.

![Statistik](docs/screenshots/statistik.png)

## Benachrichtigungen

Es gibt zwei Wege, beide im Panel unter Einstellungen. Kritische Meldungen gehen immer über beide.

- **E-Mail per SMTP:** Panel → Einstellungen → E-Mail (Server, Port 587/465, Benutzer, Passwort, Absender, Empfänger).
- **Push aufs iPhone:** App [ntfy](https://ntfy.sh) installieren und Topic und Serveradresse aus Einstellungen → Push aufs iPhone eintragen. Meldungen kommen ohne Ton, umstellbar. Den Text holt das iPhone aus der VM, das geht nur im Heimnetz (oder per VPN). Unterwegs erscheint nur „New message“. Apple stellt Pushs nur über seinen eigenen Dienst zu, deshalb schickt die VM ein Wecksignal ohne Text und Titel über ntfy.sh.
- **Warnungen und Monatsbericht:** Einstellungen → Warnungen und Monatsbericht: was sofort gemeldet wird, Grenzwerte für Platte und Zertifikat, weitere Domains, Bericht an/aus.
- **Gemeldet wird:** fehlgeschlagene oder abgebrochene Läufe, hängende Server, Rollbacks, abgestürzte Dienste in der VM und fail2ban-Sperren. Optional jeder Lauf.

## Befehle (in der Ansible-VM als root)

| Befehl | Wirkung |
|---|---|
| `patchweek` | fällige Welle patchen (macht der Timer automatisch) |
| `patchweek --week 3` / `--web 2` | bestimmte Welle / Webserver-Abschnitt jetzt |
| `patchweek --server NAME` | einen Server jetzt patchen |
| `patchweek --vulns-only NAME` | Updates und Schwachstellen nur für diesen Server neu prüfen |
| `patchweek --fix NAME` | nur die gefundenen Schwachstellen dieses Servers beheben und nachprüfen („Jetzt patchen“) |
| `patchweek --manual NAME` | einen „nur manuell“-Server patchen |
| `patchweek --check` | Testlauf ohne Änderungen |
| `patchweek --progress -f` | laufenden Patch mit Restzeit verfolgen |
| `patchweek --stop` / `--kill` | sanft / sofort abbrechen |
| `patchweek --reboot NAME` | Server neu starten |
| `patchweek --services-check NAME` | läuft wieder alles wie vor dem letzten Update? |
| `patchweek --snapshots` | Snapshot-Liste aktualisieren |
| `patchweek --rollback NAME [preupd_…]` | Rollback auf (letzten) Snapshot |
| `patchweek --cleanup` | alte Pre-Update-Snapshots löschen |
| `patchweek --doctor` | Vorab-Prüfung: Dienste, Speicher, alle Server per SSH erreichbar? |
| `patchweek --backup` | Einstellungen sichern (`--backup --list`, `--backup --restore DATEI`). Läuft auch automatisch sonntags 02:00, die letzten 8 bleiben in `/var/backups/ansible-patch`. Enthält Passwörter und SSH-Key, nicht weitergeben. |
| `patchweek --vulns` | ausstehende Updates und Schwachstellen prüfen, danach Zertifikate prüfen und Neues melden |
| `patchweek --monthly` | Monatsbericht des Vormonats senden |
| `touch /opt/ansible-patch/PAUSE` | Change-Freeze an (`rm` = aus) |
| `systemctl list-timers 'ansible-patch*'` | nächste Termine |

Protokolle: `/var/log/ansible-patch/`.

## Projektstruktur

```
├── build-installer.sh        # baut dist/install-ansible-proxmox.sh
├── install-from-pc.sh        # vom eigenen PC: bauen, auf den Host kopieren, ausführen
├── greenbone-zugang.sh       # SSH-Zugang zur Greenbone-VM einrichten
├── installer/install-header.sh
├── create-ansible-vm.sh      # läuft auf dem Proxmox-Host: VM anlegen / --update
├── deploy-ansible.sh         # läuft in der VM: Docker, Container, Dienste, fail2ban
├── ansible/
│   ├── ansible.cfg, discover.conf.example
│   ├── inventory/            # hosts.yml (Beispiel), group_vars
│   ├── playbooks/            # patch-week (Linux + Windows), pve-hosts, pending, rollback, reboot, snapshot-*
│   ├── tasks/                # Snapshot, Docker-Update, Health-Check, Notify
│   ├── scripts/              # patchweek, Panel, Zeitplan, Erkennung, Assistent, vulns.py (CVE/Greenbone), alerts.py, certs.py, monthly.py
│   ├── docker/               # Ansible-Image, Compose (Push, Status)
│   ├── systemd/              # Timer und Dienste
│   └── fail2ban/
├── tests/                    # python3 -m unittest discover tests
└── docs/KONZEPT.md
```

## Sicherheit

- Zugriff auf alle Server nur per SSH-Key. Passwörter werden nie gespeichert.
- Das Panel nutzt Basic Auth ohne TLS. Betreibe es nur im LAN oder hinter einem Reverse-Proxy mit HTTPS bzw. per VPN.
- fail2ban sperrt nach 5 Fehlversuchen in 10 Minuten (SSH und Panel). Eigenes Netz ausnehmen: `/etc/fail2ban/jail.d/zz-eigene.local` mit `ignoreip = 127.0.0.1/8 ::1 192.168.1.0/24`.
- `.env` und `settings.json` enthalten Passwörter und Tokens (Rechte `600`). Nie committen.
- Externe Server: am besten per VPN (WireGuard, Tailscale) anbinden.

## Grenzen und Hinweise

- Linux mit apt (Debian, Ubuntu, Proxmox) oder dnf sowie Windows Server ab 2019 (OpenSSH). Kein WinRM.
- Proxmox-Major-Upgrades (z. B. 8 → 9) werden bewusst nicht automatisiert.
- Der Testlauf (`--check`) braucht auf den Gästen `python3-apt`.
- LXCs ohne SSH-Server: `pct exec <vmid> -- apt install -y openssh-server`.
- Pakete mit fester Version (apt-Pin) können Downgrade-Fehler auslösen. Dann `apt-mark hold <paket>`.
- Starte zuerst mit `patchweek --check` und Welle 1.

## Lizenz

[MIT](LICENSE)
