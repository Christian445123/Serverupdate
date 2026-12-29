# Serverupdate-Konzept

Dieses Dokument beschreibt, **wie** und **wann** Linux-Server in einer Proxmox-Umgebung automatisch aktualisiert werden und was bei Fehlern passiert. Die Umsetzung liegt in diesem Repository (siehe [README](../README.md)).

## 1. Ziel

- Alle Linux-Systeme (VMs, LXCs, Docker-Compose-Projekte, externe Server, Proxmox-Hosts) werden regelmäßig und nachvollziehbar aktualisiert.
- Ein fehlerhaftes Update trifft zuerst unkritische Systeme und fällt auf, bevor kritische Systeme dran sind.
- Vor jedem Update eines Proxmox-Gastes gibt es einen Snapshot, damit ein Rollback in Minuten möglich ist.
- Niemand muss nachts aufstehen: Fehler werden gemeldet, hängende Server übersprungen.

## 2. Architektur

- **Ansible-VM** (`ansible01`, Debian 13) auf einem Proxmox-Host. Ansible läuft dort als Docker-Container (`ansible-patch`, ansible-core 2.18).
- Auf den Proxmox-Hosts wird **nichts installiert**. Nur der SSH-Key der VM wird eingetragen, damit sie Snapshots anlegen (`qm`/`pct snapshot`) und Gäste auslesen (`pvesh`) kann.
- Alle Gäste und externen Server werden per **SSH-Key** angesprochen.
- In der VM laufen zusätzlich: Web-Panel (8089), Status-API (8088), Push-Dienst ntfy (2586), fail2ban und systemd-Timer für den Zeitplan.

## 3. Wellenmodell

Jeder Monat hat vier Update-Wellen. Standard ist der 1. bis 4. Dienstag um 22:00. Die Termine sind im Panel pro Monat verschiebbar.

| Welle | Phase | Systeme (Inventargruppe) | Parallelität | Ziel |
|---|---|---|---|---|
| **1** | Pilot | Test- und Entwicklungssysteme (`patch_week_1`) | 25 % gleichzeitig | Probleme früh erkennen |
| **2** | Breite | unkritische Produktivsysteme, Infrastruktur (`patch_week_2`) | 25 % gleichzeitig | Großteil der Systeme |
| **3** | Kritisch | Datenbanken, Mail, Fachanwendungen (`patch_week_3`) | einzeln | nur, was in 1 + 2 sauber lief |
| **4** | Plattform | Proxmox-Hosts (`pve_nodes`) | einzeln, Host der Ansible-VM zuletzt | Hypervisor und Kernel |

**Warum die Hosts zuletzt?** Ein Fehler im Hypervisor trifft alle Gäste gleichzeitig. Bis Welle 4 sind Probleme neuer Pakete meist bekannt und behoben.

### Webserver-Abschnitte

Webserver bilden eine eigene Gruppe mit drei Abschnitten (`patch_web_1..3`). Innerhalb eines Abschnitts läuft ein Server nach dem anderen. Jeder Abschnitt hat einen eigenen Termin (Standard: Tag der Welle N, 22:30). So fällt ein Problem auf, bevor der nächste Abschnitt dran ist.

### Zuordnung

Ein System kommt in genau eine Gruppe:

- Gibt es ein Test-Pendant? Dann Test in Welle 1, Produktiv in Welle 2 oder 3.
- Führt ein Ausfall zu Datenverlust oder Unterbrechung? Dann Welle 3.
- Redundante Partner (z. B. `dns01`/`dns02`) nie in dieselbe Welle.
- Systeme, die nie automatisch aktualisiert werden dürfen: Modus **nur manuell** oder **nie**.

## 4. Einrichtung

1. **Erkennung:** Vor jedem Lauf liest die VM alle laufenden Linux-VMs, -LXCs und Windows-VMs aus den Proxmox-Hosts. Vorlagen und gestoppte Systeme werden ausgelassen. Windows-VMs kommen zusätzlich in die Gruppe `windows`.
2. **Assistent `setup-servers`:** pro neuem Server einmal Update-Modus (Welle 1/2/3, Webserver 1/2/3, manuell, nie) und SSH-Benutzer. Andere Benutzer als `root` bekommen `sudo` ohne Passwort.
3. **SSH-Key:** wird ohne Passwort über Proxmox eingetragen (LXC: `pct exec`, VM: QEMU-Guest-Agent). Nur wenn das nicht geht, einmalig per Passwort. Passwörter werden nie gespeichert.
4. **Neue Server** landen automatisch im Modus „nur manuell“, bis sie eingerichtet sind.
5. **Externe Server** (`setup-servers --external`) stehen in `inventory/external.yml`. Sie bekommen nur Updates, keinen Snapshot. Anbindung am besten per VPN.
6. **Proxmox-Tags** (`patch-w1`, `patch-w2`, `patch-w3`, `patch-manual`, `no-patch`, `no-reboot`, `no-docker`) setzen den Modus ebenfalls. Der Assistent hat Vorrang.

## 5. Ablauf eines Laufs

```
ansible-patch.timer (alle 5 Min.) → scheduler.py: ist eine Welle fällig?
  ├─ PAUSE-Datei vorhanden?      → nichts tun (Change-Freeze)
  ├─ Lauf aktiv (Lock)?          → nichts tun
  ├─ Welle 1–3 / Webserver 1–3   → playbooks/patch-week.yml
  └─ Welle 4                     → playbooks/pve-hosts.yml
```

War die VM zum Termin aus, wird bis zu 60 Minuten später nachgeholt. Jede Welle läuft pro Termin genau einmal.

### 5.0 Vorher/Nachher-Vergleich (alle Systeme)

Als erster Schritt wird gespeichert, was läuft (`status/.services/<server>.json`, nur im Panel sichtbar). Nach Update und Neustart muss alles davon wieder laufen, sonst geht eine kritische Meldung per Push und E-Mail raus. Der Lauf geht weiter, ein Rollback bleibt eine bewusste Entscheidung. Nicht verglichen werden Dinge, die von selbst kommen und gehen (Sitzungen, Timer-Aufträge, Dienste auf Abruf, zufällige Ports).

### 5.1 Gäste (Welle 1–3) – pro System

1. `apt update`, ausstehende Pakete zählen. Keine Updates: kein Snapshot, kein Neustart.
2. **Snapshot** `preupd_JJJJMMTT_HHMM` auf dem zuständigen Proxmox-Host (nur Proxmox-Gäste).
3. `apt dist-upgrade` und `autoremove`.
4. **Docker:** für jedes Compose-Projekt `pull`, `up -d`, prüfen, alte Images löschen. Container ohne Compose werden nur gemeldet.
5. Neustart, wenn `/var/run/reboot-required` existiert und der Neustart erlaubt ist.
6. **Funktionsprüfung:** Dienste laufen, HTTP-Checks antworten, keine fehlgeschlagenen systemd-Units.
7. Fehler: die Welle stoppt (`max_fail_percentage: 0`) und es wird gemeldet.

### 5.1a Windows-Server (Welle 1–3) – pro System

Läuft in derselben Welle direkt nach den Linux-Gästen (eigener Play in `patch-week.yml`).

1. Verbindung per OpenSSH (Key der Ansible-VM, PowerShell), Updates suchen (`win_updates`, Kategorien aus `group_vars/windows.yml`, gesperrte KB-Nummern auslassen).
2. **Snapshot** wie bei Linux (nur Proxmox-VMs, nur wenn Updates anstehen).
3. Updates installieren; Windows startet bei Bedarf neu und macht danach weiter (`reboot_allowed: false` → nur Meldung „Neustart ausstehend“).
4. Ausstehender Neustart von früher wird erkannt und nachgeholt.
5. **Funktionsprüfung:** Dienste aus `health_check_services` laufen, HTTP-Checks, Warnung bei gestoppten Auto-Diensten.
6. Hänger-Erkennung mit eigenem Limit (`win_hang_timeout`, 90 Min. pro Schritt), danach gleicher zweiter Versuch wie bei Linux.

### 5.2 Proxmox-Hosts (Welle 4) – strikt nacheinander

1. Prüfen: Quorum vorhanden, kein laufendes Backup.
2. Optional HA-Wartungsmodus, damit HA-Gäste migrieren.
3. `apt dist-upgrade` (nie nur `apt upgrade`). Alte Kernel bleiben als Fallback.
4. Neustart nur bei neuem Kernel.
5. Danach: PVE-Dienste und Quorum prüfen, Wartungsmodus aus.
6. Der Host der Ansible-VM kommt zuletzt und startet zeitversetzt neu, damit Protokoll und Meldung noch rausgehen.

## 6. Hängende Updates

- Dauert ein Schritt länger als `patch_hang_timeout` (Standard 30 Min.), wird der Server übersprungen und in `status/retry-hosts.txt` vermerkt. Die anderen Server laufen weiter.
- Am Ende des Laufs gibt es einen zweiten Versuch mit maximal 10 Minuten (`patch_retry_timeout`).
- Klappt auch das nicht: Abbruch und Fehlermeldung (z. B. E-Mail). Klappt es, kommt eine Warnung.

## 7. Abbrechen

- **Sanft** (`patchweek --stop` oder Panel): Der aktuelle Server wird fertig, danach endet der Lauf (Ergebnis „abgebrochen“).
- **Sofort** (`patchweek --kill` oder Panel): Der Ansible-Container wird gestoppt. Auf dem betroffenen Server ggf. `dpkg --configure -a` ausführen.

## 8. Sicherung und Rollback

| Methode | Wann | Vorteil | Nachteil |
|---|---|---|---|
| Snapshot (Standard) | Storage mit Snapshots (ZFS, LVM-thin, Ceph, qcow2) | Sekunden, Rollback in Minuten | gleicher Storage, kein Backup-Ersatz |
| vzdump | Storage ohne Snapshots, sehr kritische Systeme | vollwertiges Backup | dauert länger |
| keine | zustandslose Systeme, externe Server | – | kein Rollback |

- Snapshots `preupd_*` werden nach 7 Tagen gelöscht (Sonntag 03:00).
- Das reguläre Backup (vzdump, PBS) läuft unabhängig weiter.

**Rollback**, wenn eines davon zutrifft und nicht in 30 Minuten behoben ist: System bootet nicht, kritischer Dienst startet nicht, Funktionsfehler gemeldet.

```bash
patchweek --rollback app01                          # neuester preupd-Snapshot
patchweek --rollback app01 preupd_20260115_2200     # bestimmter Snapshot
```

Danach das schuldige Paket mit `apt-mark hold` sperren und die Ursache klären.

**Proxmox-Hosts:** kein Snapshot. Rollback heißt vorherigen Kernel wählen (`proxmox-boot-tool kernel pin <version>`) oder Paket-Downgrade.

## 9. Benachrichtigung und Überwachung

- Zwei Wege: **E-Mail** direkt über den eigenen Mailserver und **Push** über einen ntfy-Dienst in der VM. Der Push-Text ist nur im Heimnetz lesbar, kritische Meldungen gehen deshalb immer auch per E-Mail.
- Gemeldet werden: fehlgeschlagene oder abgebrochene Läufe, hängende Server, Rollbacks, abgestürzte Dienste in der VM (systemd `OnFailure`), fail2ban-Sperren. Optional jeder Lauf.
- **Status-API** `status.json` (Port 8088) für Dashboards: Modus, nächster Termin und letztes Ergebnis je Server.
- **Live-Ansicht** im Panel: apt-Fortschritt, Neustart, Website online/offline mit Uhrzeit.
- Protokolle: `/var/log/ansible-patch/`.

## 10. Server-Optionen und Statistik

- **Paket-Sperren** (Panel → Server → ⋯ → Optionen): Die Pakete werden vor dem Update mit `apt-mark hold` gesperrt (RHEL: dnf `exclude`). Wird ein Paket aus der Liste entfernt, hebt der nächste Lauf die Sperre wieder auf. Gespeichert in `hostopts.json`.
- **Ausnahme-Tage:** einzelne Tage oder Zeiträume. Fällt ein automatischer Lauf darauf, wird der Server ausgelassen (Ergebnis „ausgelassen“). Ein manuelles „Jetzt updaten“ läuft trotzdem.
- **Zeitmessung:** Jeder Lauf misst pro Server die Schritte Paketquellen, Snapshot, Installation, Docker sowie Neustart und Prüfung. Die Werte landen in `status/history.jsonl` und im Panel unter **Statistik**. So sieht man, warum ein Patch lange dauert (z. B. viele Pakete, langsamer Snapshot, große Docker-Images oder langer Neustart).

## 11. Aktualisierung des Systems selbst

- Im Panel unter Einstellungen → System aktualisieren: Quelle ist ein GitHub-Repository (neueste Release, Branch oder Tag) oder eine hochgeladene Datei (`install-ansible-proxmox.sh`, ZIP, `.tar.gz`).
- Ablauf: Paket prüfen (Syntax aller Skripte) → aktuellen Code sichern (`/var/backups/ansible-patch`, die letzten 5) → `deploy-ansible.sh --local` (System-Updates der VM, Container, Dienste).
- Die Aktualisierung hält dieselbe Sperre wie ein Patch-Lauf: Es läuft nie beides gleichzeitig.
- Einstellungen, Zeitplan, Inventar, Server-Optionen und Verlauf werden nicht angefasst. Eine Sicherung lässt sich per Klick wiederherstellen.

## 11a. Updates und Schwachstellen

Um 06:15, 12:15 und 18:15 (und auf Knopfdruck) werden die ausstehenden Updates aller Server gesammelt, ohne etwas zu installieren. Danach werden sie bewertet:

| Einstufung | Regel |
|---|---|
| kritisch | in CISA KEV oder von Microsoft als ausgenutzt gemeldet, CVSS ≥ 9, Microsoft „Critical“ |
| hoch | CVSS ≥ 7, Microsoft „Important“, Ubuntu/RHEL „high/important“ |
| mittel / niedrig | CVSS ≥ 4 bzw. darunter |
| Sicherheit | Sicherheitsupdate ohne bekannte Einstufung |

Greenbone-Befunde (letzter Bericht je Aufgabe, QoD ≥ 70) werden daneben angezeigt. Bei kritischen Funden ist der empfohlene Weg ein außerplanmäßiger Lauf für den betroffenen Server („Jetzt patchen“ im Reiter Schwachstellen) statt auf die nächste Welle zu warten. Er behebt nur die gefundenen Schwachstellen und prüft jede danach nach. Geänderte Einstellungen stehen vorher in der Rückfrage, SSH-Änderungen nimmt der Server ohne bestätigte neue Verbindung selbst zurück.

Neue kritische oder aktiv ausgenutzte Lücken werden einmal gemeldet, als Push und immer auch per E-Mail, weil ein Push nur aus dem eigenen Netz unterwegs nicht ankommen kann. Nach einem Scan oder einer Prüfung wird nie automatisch installiert. Am 1. des Monats fasst ein Bericht Updates, Fehler und offene Lücken zusammen.

## 12. Sonderfälle

| Fall | Vorgehen |
|---|---|
| Kritische Sicherheitslücke | außerplanmäßig: `patchweek --week 1`, nach 24 h `--week 2`, dann `--week 3` |
| Change-Freeze | `touch /opt/ansible-patch/PAUSE` (Timer läuft, patcht aber nicht) |
| System darf nie automatisch neu starten | `reboot_allowed: false` bzw. Tag `no-reboot`: Meldung „Neustart ausstehend“ |
| Fehlgeschlagener Lauf | Ursache beheben, Welle gezielt nachholen: `patchweek --week N` |
| apt-Pin erzwingt „Downgrade“ | betroffenes Paket mit `apt-mark hold` sperren |
| Proxmox-Major-Upgrade (z. B. 8 → 9) | **nicht** automatisiert, eigenes Vorhaben nach offizieller Anleitung |
| Windows-Server | Gruppe `windows`, OpenSSH ab Server 2019, siehe 5.1a. Server 2016 und WinRM nicht abgedeckt |

## 13. Sicherheit

- Zugang nur per SSH-Key, keine gespeicherten Passwörter.
- Panel nur nach Login. Optional ein Nur-Lesen-Benutzer `ansicht`, der nichts starten oder ändern darf. Servernamen werden streng geprüft (`[A-Za-z0-9_.-]`), es werden keine freien Befehle ausgeführt.
- Es läuft immer nur eine Aktion gleichzeitig (Lock-Datei `/run/ansible-patch.lock`).
- `settings.json` und `.env` haben Rechte `600`. Tokens werden im Panel gekürzt angezeigt.
- fail2ban sperrt Angreifer auf SSH und das Panel.
- Panel ohne TLS: nur im LAN, per VPN oder hinter einem Reverse-Proxy mit HTTPS betreiben.

## 14. Monatliche Checkliste

- [ ] Vor Welle 1: `ansible-playbook playbooks/report.yml` – was steht an? Release-Notes und Security-Advisories lesen.
- [ ] Nach Welle 1: Testsysteme kurz prüfen, auffällige Pakete für Welle 2/3 sperren.
- [ ] Vor Welle 3 und 4: Betroffene informieren, Backup-Status prüfen.
- [ ] Monatsende: Protokolle durchsehen, `patchweek --plan` prüfen, Snapshot-Stände prüfen, Statistik ansehen (welcher Server wird langsamer oder fällt öfter aus?).
- [ ] Einstellungen → System aktualisieren: nach neuer Version suchen.

## 15. Ideen für später

- Optionaler Snapshot bei Cloud-Anbietern per API
- HTTPS direkt im Panel (bis dahin: Reverse-Proxy)
- fail2ban per Ansible auf alle Server verteilen
- Parallele Webserver-Abschnitte
