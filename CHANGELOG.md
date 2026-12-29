# Changelog

## 1.9.1 – 2026-12-29

- **Fix: Server nicht mehr prüfbar wegen SSH-Schlüssel:** Bisher wurde der gespeicherte Schlüssel gelöscht, bevor ein neuer gelesen war. Antwortete der Server kurz nicht, fehlte der Schlüssel danach. Jetzt bleibt der alte, bis ein neuer da ist, und fehlende Schlüssel werden von selbst eingetragen
- **Geänderter SSH-Schlüssel:** wird nur noch übernommen, wenn der Gast ihn über seinen Proxmox-Host bestätigt. Sonst zeigt das Panel unter Schwachstellen den alten und den neuen Fingerabdruck, und du entscheidest. Antwortet unter der Adresse ein anderes Gerät, warnt das Panel
- **Nur diesen Server neu prüfen:** eigener Knopf bei fehlgeschlagener Prüfung (`patchweek --vulns-only NAME`)
- **Gesperrte Paketquellen** stehen jetzt im Klartext beim Server. Fehlt nur das Abo für die Proxmox-Enterprise-Quelle, werden die übrigen Updates trotzdem installiert
- `known_hosts` wird beim Update aufgeräumt. Neuere SSH-Versionen hatten dort bei jedem Lauf Kommentarzeilen angehängt

## 1.9.0 – 2026-12-29

- **Meldungen nur noch per Push und E-Mail:** Apprise, Bark, Discord und andere Webhooks sind entfernt. Der Apprise-Container wird beim Update gelöscht, das eingerichtete E-Mail-Konto vorher übernommen
- **E-Mail direkt:** Die VM sendet selbst über deinen Mailserver (STARTTLS oder SSL), mit eigenem Test und verständlichen Fehlermeldungen
- **Push im Heimnetz:** eigener ntfy-Dienst in der VM (Port 2586), Einrichtung unter Einstellungen → Push aufs iPhone, wahlweise ohne oder mit Ton. Unterwegs zeigt das iPhone nur „New message“, der Text kommt dann per E-Mail
- **Ein Server gepatcht heißt nur dieser Server:** Bei „Jetzt patchen“ und „Jetzt updaten“ werden andere Server weder gesucht noch geprüft. Nur die Schwachstellen dieses Servers werden neu bewertet, alle anderen behalten ihren Stand
- Nach einem Greenbone-Scan liest das Panel nur noch die Scan-Ergebnisse neu ein und fragt nicht mehr alle Server ab (`patchweek --vulns-reread`)
- Fix: In den Einstellungen überlagerten sich am Handy Beschriftungen und Felder

## 1.8.0 – 2026-12-29

- **„Jetzt patchen“ behebt genau die gefundenen Schwachstellen:** installiert nur die Updates, die auf diesem Server Lücken schließen. Alle übrigen Updates bleiben für die nächste Welle
- **Greenbone-Befunde, die kein Update löst:** abgelaufene Zertifikate (selbst ausgestellt oder certbot), schwache SSH-Verfahren und TCP-Zeitstempel werden mit behoben. Das Panel zeigt vorher jede Änderung, einzeln abwählbar
- **Schutz gegen Aussperren:** Eine SSH-Änderung bleibt nur, wenn danach eine neue Verbindung klappt. Sonst nimmt der Server sie nach 3 Minuten selbst zurück. Schlägt ein neues Zertifikat fehl, kommt das alte zurück
- **Ergebnis je Schwachstelle:** behoben, Neustart nötig, wartet auf Scan, nicht behoben oder nur von Hand, immer mit Grund. Auf Wunsch scannt Greenbone danach nur diesen Server neu
- Neuer Befehl `patchweek --fix NAME`
- Fix: Riss die Verbindung während der Prüfung auf Updates ab, hing der Lauf bis zu zwei Stunden. Tote Verbindungen werden jetzt nach 2 Minuten erkannt, dann folgt ein zweiter Versuch mit neuer Verbindung
- Fix: Nach einer gescheiterten Prüfung stand „Keine ausstehenden Updates“ neben einem englischen Fehler. Jetzt steht dort auf Deutsch, was los ist und wann die letzte Prüfung geklappt hat
- Fix: Server ohne verbliebene Greenbone-Befunde behielten die alten Befunde
- Offene Panel-Seiten laden sich nach „System aktualisieren“ selbst neu

## 1.7.0 – 2026-12-29

- **Schwachstellen in verständlichem Deutsch:** Statt CVE-Listen stehen je Server die schlimmsten Punkte da: was ein Angreifer damit machen könnte, welcher Bereich betroffen ist und was hilft. Gilt auch für Greenbone-Befunde. Die Texte entstehen in der VM (`erklaerung.py`), es wird nichts an einen Übersetzungsdienst geschickt
- **Sofort-Warnung** bei neuen kritischen und aktiv ausgenutzten Lücken, per Push und E-Mail. Jede Lücke wird einmal gemeldet. Dazu Warnungen bei fast voller Platte und ablaufendem Zertifikat (`alerts.py`)
- **Push aufs iPhone mit Bark:** Einstellungen → Push aufs iPhone, mit Test. Meldungen kommen ohne Ton
- **„Jetzt patchen“** direkt im Reiter Schwachstellen, mit Snapshot vorher. Warnt, wenn kein Snapshot möglich ist oder ein Partner-Server (`separate`) gerade nicht in Ordnung ist. Danach wird dieser Server neu geprüft
- **Verlauf** der offenen kritischen und hohen Lücken als Diagramm (30 Tage, 90 Tage, 1 Jahr)
- **Übersicht:** Server-Zustand (Platte, RAM, Laufzeit, Neustart) und Ablauf der Website-Zertifikate
- **Monatsbericht** per E-Mail am 1. um 08:00 (`patchweek --monthly`), im Panel auch als Vorschau
- Prüfung der Schwachstellen jetzt dreimal täglich: 06:15, 12:15 und 18:15
- Panel am Handy: Seiten laufen nicht mehr über den rechten Rand hinaus
- Fix: Apprise kürzte beim Speichern den SMTP-Benutzer `name@domain` auf `name`, dadurch lehnten viele Mailserver die Anmeldung ab. Ein vorhandener Eintrag wird nach dem Update beim Start des Panels von selbst repariert

## 1.6.0 – 2026-12-29

- **Läuft nach dem Update wieder alles?** Vor jedem Update wird gespeichert, was auf dem Server läuft: Dienste, Docker-/Podman-Container (mit Healthcheck), offene Ports, auf Proxmox-Hosts auch VMs und LXCs. Danach wird verglichen; Dienste haben nach einem Neustart bis zu 5 Minuten Zeit (Proxmox-Hosts 10). Gilt für Linux, Windows, Proxmox-Hosts und „Neu starten“
- Läuft etwas nicht mehr: **kritische Meldung per Push und E-Mail**, auch wenn „Wann melden“ auf „nie“ steht. Ebenso, wenn ein Server beim Update scheitert oder nicht mehr erreichbar ist. Es wird nichts automatisch zurückgesetzt
- Proxmox-Host, auf dem die Ansible-VM selbst läuft: der Vergleich wird nach dem zeitversetzten Neustart nachgeholt (`ansible-patch-services.timer`)
- Scheitert ein Update mittendrin, gilt der Stand davor 24 Stunden weiter, damit ein kaputter Zustand nicht zum Normalzustand wird
- Panel: „Dienste vergleichen“ je Server (vorher/nachher, „Erneut prüfen“), Hinweis auf der Übersicht, Ausnahmen in den Optionen je Server
- Panel warnt auf der Übersicht, wenn für kritische Meldungen keine E-Mail oder kein Push eingerichtet ist
- `notify.py --critical` für dringende Meldungen (ntfy, Gotify und Pushover mit hoher Priorität, Bark bleibt wie eingestellt)
- Fix: Optionen eines Servers, von der Übersicht aus geöffnet, zeigten leere Felder und überschrieben beim Speichern die vorhandenen

## 1.5.0 – 2026-12-29

- **Laufender Greenbone-Scan im Panel:** Aufgabe, Fortschritt und Startzeit stehen oben auf jeder Seite, auch bei Scans, die direkt in Greenbone gestartet wurden
- Solange ein Scan läuft, kann kein neuer gestartet werden (Panel, `/api/run` und `patchweek --greenbone-scan`)
- **Nach dem Scan** werden Greenbone-Ergebnisse und ausstehende Updates aller Server automatisch neu eingelesen (es wird nichts installiert)
- „Jetzt prüfen“ und „Greenbone-Scan starten“ sind gesperrt, während ein anderer Lauf aktiv ist; nach einer Prüfung lädt die Liste von selbst neu

## 1.4.0 – 2026-12-29

Führt die beiden getrennten Entwicklungsstände 1.2.0 (GitHub) und 1.3.1 zusammen.

- Enthält alles aus beiden Ständen: `--doctor`, `--backup`, `install-from-pc.sh` sowie Windows-Server, Schwachstellen, Greenbone und feste Wellen
- **Schutz vor älteren Versionen:** „System aktualisieren“ spielt keine ältere Version als die installierte mehr ein; das Panel zeigt „GitHub ist älter“ (Ausnahme: `selfupdate.sh --allow-downgrade`)
- Sicherung (`--backup`) enthält jetzt auch Server-Einstellungen, externe Server, feste Wellen und `group_vars`
- `--doctor` prüft Windows-Server mit `win_ping` und testet Greenbone, falls eingeschaltet
- `inventory/group_vars/windows.yml` wird bei Updates nicht mehr überschrieben
- Fix: Update/Wiederherstellen brach beim Bauen des Docker-Images ab, wenn Ansible Galaxy nicht erreichbar ist. Die Collection `ansible.windows` kommt jetzt direkt von GitHub (Galaxy nur als Reserve)
- Das Image wird vor dem Austauschen der Dateien gebaut: schlägt der Bau fehl, bleibt die VM unverändert. Die Fehlermeldung steht im Protokoll
- Update-Suche und Download laufen bei öffentlichen Repositories ohne `api.github.com` (dort nur 60 Abfragen je Stunde); klare Meldung bei Abfragelimit, 404 und fehlendem Zugriff
- „Nach Updates suchen“ zeigt das Ergebnis und die Uhrzeit der Prüfung an
- Fix: Das laufende Update-Skript wurde während des Updates überschrieben
- `greenbone-zugang.sh`: ohne `--password` wird ein zufälliges Passwort gesetzt statt `root`

## 1.3.1 – 2026-12-16

- **Feste Wellen** (`rules.json`, Vorlage `rules.default.json`): Server per Name oder IP fest einer Welle zuordnen; Panel, Assistent, Proxmox-Tags und fehlender SSH-Key können sie nicht mehr verschieben. `separate` = Server, die nie in derselben Welle sein dürfen (Warnung in Panel und Inventar)
- Panel zeigt feste Wellen mit Schloss statt Auswahlliste
- Fix: Gleiche VMID auf zwei eigenständigen Proxmox-Hosts überschrieb gegenseitig die Einstellungen (Welle „sprang zurück“). Einstellungen werden dann als `<knoten>:<vmid>` gespeichert

## 1.3.0 – 2026-12-16

- Neuer Reiter **Schwachstellen**: ausstehende Updates aller Server (Linux, Proxmox-Hosts, Windows) mit Einstufung kritisch/hoch/mittel/niedrig, CVE-Nummern, CVSS und Kennzeichnung „aktiv ausgenutzt“
- CVE-Daten werden heruntergeladen und zwischengespeichert: OSV.dev (Debian/Ubuntu), Microsoft Security Update Guide (CVRF, KB → CVE), CISA KEV; RHEL-Familie über `dnf updateinfo`
- **Greenbone/OpenVAS-Abgleich** über GMP (TLS, SSH + gvmd-Socket oder lokaler Socket): Ergebnisse des letzten Scans je IP, Server-Liste als Ziel/Aufgabe übergeben, Scan starten
- Tägliche Prüfung 06:15 (`ansible-patch-vulns.timer`), `patchweek --vulns`, Kurzfassung in `status.json`

## 1.2.0 – 2026-12-16 (GitHub-Stand)

- `patchweek --doctor`: Vorab-Prüfung (Docker, Panel, Zeitplan, Speicher, Apprise, SSH-Erreichbarkeit aller Server)
- `patchweek --backup`: Einstellungen, Inventar, Zeitplan, Verlauf, Passwörter und SSH-Key sichern (`--list`, `--restore DATEI`); wöchentlich automatisch, die letzten 8 bleiben (`/var/backups/ansible-patch`)
- `install-from-pc.sh`: Installation vom eigenen PC aus

## 1.2.0 – 2026-12-16 (paralleler Stand)

- **Windows-Server** (2019/2022/2025): automatische Erkennung von Windows-VMs (Proxmox-OS-Typ `win*`), Gruppe `windows`, Updates über OpenSSH + PowerShell mit `ansible.windows.win_updates`, Snapshot vorher, Neustart bei Bedarf, Dienst- und HTTP-Prüfung, eigene Hänger-Grenze
- `setup-servers` richtet OpenSSH, PowerShell-Standard-Shell und Key per Guest-Agent oder einmaligem Passwort ein; externe Windows-Server mit `--external`
- Panel: Windows-Kennzeichen, Update-Sperren per KB-Nummer, Neustart und Live-Ansicht (Windows-Update-Ereignisse, Hotfixes) für Windows
- Docker-Image enthält die Collection `ansible.windows`
- Snapshot-Aufräumen berücksichtigt jetzt auch die Webserver-Gruppe

## 1.1.0 – 2026-12-16

- Neuer Reiter **Statistik**: Updates pro Monat, Fehlerquote, Ø/max. Dauer je Server, Aufteilung der Zeit auf Paketquellen, Snapshot, Installation, Docker und Neustart (`status/history.jsonl`)
- **Optionen pro Server**: Paket-Sperren (`apt-mark hold` bzw. dnf `exclude`) und Ausnahme-Tage (`hostopts.json`)
- **System aktualisieren** im Panel: von GitHub (Release, Branch oder Tag, optional Token) oder per Datei-Upload, mit Sicherung und Wiederherstellen (`scripts/selfupdate.sh`)
- **Nur-Lesen-Zugang** (Benutzer `ansicht`, `VIEW_PASSWORD` in `/opt/ansible-ui/.env`)
- Versionsnummer in `ansible/VERSION`, im Panel und in `status.json`

## 1.0.0 – 2026-12-16

Erste öffentliche Version.

- Installer legt die Ansible-VM auf Proxmox automatisch an (Debian-Cloud-Image, DHCP oder feste IP), `--update` aktualisiert eine bestehende VM
- Automatische Server-Erkennung über mehrere Proxmox-Hosts (`--pve-hosts`)
- Wellen 1–4 und Webserver-Abschnitte 1–3 mit Kalender im Panel
- Snapshot vor dem Update (nur Proxmox-Gäste), Rollback, 7 Tage Aufbewahrung
- Docker-Compose-Updates, externe Server ohne Snapshot
- Web-Panel: Plan, Zeitplan, Updates starten, Live vom Server, Verlauf, Snapshots, Einstellungen
- Sanfter und sofortiger Abbruch, Restzeit-Anzeige
- Hängende Server überspringen, am Ende erneut versuchen, sonst Fehlermeldung
- Benachrichtigung über Apprise (SMTP-E-Mail, Discord, Telegram …), fail2ban in der VM
