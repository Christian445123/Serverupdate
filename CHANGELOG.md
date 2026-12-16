# Changelog

## 1.2.0 – 2026-12-16

- `patchweek --doctor`: Vorab-Prüfung (Docker, Panel, Zeitplan, Speicher, Apprise, SSH-Erreichbarkeit aller Server)
- `patchweek --backup`: Einstellungen, Inventar, Zeitplan, Verlauf, Passwörter und SSH-Key sichern (`--list`, `--restore DATEI`); wöchentlich automatisch, die letzten 8 bleiben (`/var/backups/ansible-patch`)
- `install-from-pc.sh`: Installation vom eigenen PC aus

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
