"""Tests für Erklärungen, Sofort-Meldungen, Monatsbericht, Push, E-Mail und Einzelserver-Prüfung.  Aufruf: python -m unittest discover tests"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ansible", "scripts")


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Erklaerung(unittest.TestCase):
    de = load("erklaerung", "erklaerung.py")

    def test_saetze(self):
        s = self.de.sentence
        self.assertEqual(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"), "Angreifer können über das Netzwerk ohne Anmeldung den Dienst zum Absturz bringen.")
        self.assertEqual(s("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "", True), "Wer schon Zugang zum Server hat, kann sich volle Administratorrechte verschaffen.")
        self.assertEqual(s("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"), "Angreifer können über das Netzwerk ohne Anmeldung vertrauliche Daten auslesen, sobald ein Benutzer mitwirkt (z. B. einen Link öffnet).")
        self.assertEqual(s("", ""), "")

    def test_text_uebertreibt_nicht(self):   # Stichwort zählt nur, wenn die Auswirkung dazu passt
        self.assertNotIn("Schadcode", self.de.sentence("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "does not allow remote code execution"))

    def test_zusammenfassen(self):
        v = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        t = "In the Linux kernel, the following vulnerability has been resolved:\n\n%s: fix it"
        p = self.de.points([{"vector": v, "score": 7.8, "text": t % a} for a in ("netfilter: nf_tables", "wifi: ath11k", "netfilter")], "linux")
        self.assertEqual([(x["count"], x["areas"]) for x in p], [(3, ["Firewall", "WLAN"])])

    def test_greenbone(self):
        self.assertEqual(self.de.greenbone("SSL/TLS: Certificate Expired")["title"], "Zertifikat ist abgelaufen")
        self.assertEqual(self.de.greenbone("Foo Server < 2.4 Multiple Vulnerabilities")["title"], "Foo Server: mehrere Sicherheitslücken")


class Meldungen(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.al = load("alerts", "alerts.py")
        self.al.STATUS, self.al.STATE = self.dir.name, os.path.join(self.dir.name, "state", "alerts.json")
        self.al.notify.load = lambda: dict(self.al.notify.DEFAULTS, notify_webhook_url="x")
        self.sent, self.ok = [], True

        def critical(subject, body, s=None):
            self.sent.append(subject)
            return {"push": None, "email": self.ok, "errors": [] if self.ok else ["Mailserver weg"]}
        self.al.notify.critical = critical
        self.al.notify.send_to = lambda ch, subject, body, **k: self.sent.append(subject)

    def tearDown(self):
        self.dir.cleanup()

    def run_with(self, updates=(), pct=10, days=99, osv=True):
        v = {"sources": {"osv": {"ok": osv}, "kev": {"count": 1}}, "notes": [], "hosts": [
            {"name": "a", "updates": list(updates), "health": {"disks": [{"mount": "/", "pct": pct, "free_gb": 1}]}}]}
        c = {"certs": [{"host": "x.at", "port": 443, "days": days, "not_after": "2027-01-01T00:00"}]}
        for n, d in (("vulns.json", v), ("certs.json", c)):
            with open(os.path.join(self.dir.name, n), "w") as f:
                json.dump(d, f)
        self.sent.clear()
        with mock.patch("builtins.print"):
            self.al.run()
        return len(self.sent)

    CRIT = {"name": "openssl", "level": "kritisch", "score": 9.8, "cves": ["CVE-1"], "kev": []}

    def test_einmal_und_nach_behebung_wieder(self):
        self.assertEqual([self.run_with([self.CRIT]), self.run_with([self.CRIT]), self.run_with(), self.run_with([self.CRIT])], [1, 0, 0, 1])

    def test_ausfall_der_quelle_ist_keine_behebung(self):
        self.assertEqual([self.run_with([self.CRIT]), self.run_with(osv=False), self.run_with([self.CRIT])], [1, 0, 0])

    def test_fehlgeschlagen_wird_wiederholt(self):
        self.ok = False
        self.run_with([self.CRIT])
        self.ok = True
        self.assertEqual(self.run_with([self.CRIT]), 1)

    def test_push_ok_mail_wird_nachgeholt(self):
        res = {"push": True, "email": False, "errors": ["x"]}
        self.al.notify.critical = lambda *a, **k: self.sent.append("push") or res
        self.assertEqual([self.run_with([self.CRIT]), self.run_with([self.CRIT]), self.run_with([self.CRIT])], [1, 1, 0])

    def test_spaeter_ausgenutzt_ist_neu(self):
        self.run_with([self.CRIT])
        self.assertEqual(self.run_with([dict(self.CRIT, kev=["CVE-1"], exploited=True)]), 1)

    def test_platte_mit_abstand_und_zertifikat_stufen(self):
        self.assertEqual([self.run_with(pct=p) for p in (91, 88, 91, 80, 91)], [1, 0, 0, 0, 1])
        self.assertEqual([self.run_with(pct=91, days=d) for d in (14, 13, 3, 2, -1, -2)], [1, 0, 1, 0, 1, 0])


class Meldewege(unittest.TestCase):
    MAIL = {"account": "p@example.org", "user": "p@example.org", "password": "s+/x", "to": "a@b.org,c@d.org", "smtp": "mail.example.org", "port": "587"}

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        with mock.patch.dict(os.environ, ANSIBLE_DIR=self.dir.name, ANSIBLE_UI_DIR=self.dir.name):
            self.n = load("notify", "notify.py")
        for name, val in (("chown", None), ):
            p = mock.patch.object(self.n.os, name, lambda *a: val)
            p.start()
            self.addCleanup(p.stop)
        self.n.vm_ip = lambda: "192.0.2.10"

    def apprise(self, text):
        os.makedirs(os.path.join(self.dir.name, "apprise", "config"), exist_ok=True)
        with open(os.path.join(self.dir.name, "apprise", "config", "patch.cfg"), "w") as f:
            f.write(text)

    def test_konto_aus_apprise(self):
        neu = "mailtos://example.org:587?user=p%40example.org&pass=s%2B%2Fx&smtp=mail.example.org&mode=starttls&from=Patch-Management%20%3Cp%40example.org%3E&to=a%40b.org,c%40d.org"
        alt = "mailtos://p:s%2B%2Fx@example.org:587/a%40b.org/c%40d.org?smtp=mail.example.org&mode=starttls&from=Patch-Management"
        for url in (neu, alt):
            self.apprise(f"discord://1/2\n{url}\nbarks://api.day.app/x/")
            s = {"notify_webhook_url": "http://x", "notify_format": "apprise"}
            self.assertEqual(self.n.migrate(s), "ok")
            self.assertEqual(s, {"notify_mail": self.MAIL})

    def test_fremdes_mailziel_bleibt_liegen(self):
        self.apprise("mailtos://user:pw@gmail.com")
        self.assertEqual(self.n.migrate({}), "keep")
        self.assertEqual(self.n.migrate({"notify_mail": self.MAIL}), "ok")      # im Panel neu eingetragen
        self.apprise("discord://1/2")
        self.assertEqual(self.n.migrate({}), "ok")

    def test_push_einrichtung(self):
        s = {}
        self.assertTrue(self.n.push_config(s))
        self.assertRegex(s["notify_push"]["topic"], r"^patch-[0-9a-f]{16}$")
        s["notify_push"]["confirmed"] = True
        self.assertFalse(self.n.push_config(s))                                 # zweites Update: nichts neu
        self.n.vm_ip = lambda: "192.0.2.11"
        self.assertTrue(self.n.push_config(s))
        self.assertFalse(s["notify_push"]["confirmed"])                         # neue Adresse: iPhone muss neu abonnieren
        with open(os.path.join(self.dir.name, "ntfy", "server.yml")) as f:
            self.assertIn('base-url: "http://192.0.2.11:2586"', f.read())

    def test_ein_weg_verhindert_den_anderen_nicht(self):
        s = {"notify_mail": self.MAIL, "notify_push": {"enabled": True, "topic": "t"}}
        self.assertEqual(self.n.ways(s), ("push", "email"))
        for bad, good in (("send_push", "email"), ("send_mail", "push")):
            with mock.patch.object(self.n, "send_push"), mock.patch.object(self.n, "send_mail"):
                getattr(self.n, bad).side_effect = RuntimeError("weg")
                r = self.n.critical("x", "y", s)
            self.assertTrue(r[good])
            self.assertEqual(len(r["errors"]), 1)

    def test_passwort_nicht_an_neuen_server(self):
        with mock.patch.dict(os.environ, ANSIBLE_DIR=os.path.dirname(SCRIPTS)):
            web = load("webadmin", "webadmin.py")
        web.notifier = self.n
        self.n.save({"notify_mail": self.MAIL})
        neu = dict(self.MAIL, password="", keep_password=True)
        web.email_save(neu)
        self.assertEqual(self.n.load()["notify_mail"], self.MAIL)
        with self.assertRaises(ValueError):
            web.email_save(dict(neu, smtp="mail.anders.org"))
        self.assertNotIn("password", web.notify_get()["email"])


class NurEinServer(unittest.TestCase):
    def test_andere_server_bleiben_wie_sie_waren(self):
        with tempfile.TemporaryDirectory() as d:
            v = load("vulns", "vulns.py")
            v.STATUS, v.PENDING, v.OUT, v.HISTORY = d, os.path.join(d, "pending"), os.path.join(d, "vulns.json"), os.path.join(d, "h.jsonl")
            v.load_kev = lambda: ({}, "2026-01-01")
            v.osv_ids_batch = lambda q: [set() for _ in q]
            v.load_settings = lambda: {"greenbone_enabled": True}
            asked = []
            v.greenbone_results = lambda c: asked.append(1) or {}
            os.makedirs(v.PENDING)
            pk = [{"name": "x", "source": "x", "current": "1", "candidate": "2", "security": True}]

            def pending(name, pkgs):
                with open(os.path.join(v.PENDING, name + ".json"), "w") as f:
                    json.dump({"host": name, "ip": name, "os": "linux", "manager": "apt", "id": "debian", "version_id": "12", "packages": pkgs}, f)

            def run(*a):
                with mock.patch.object(sys, "argv", ["vulns.py", *a]), mock.patch("builtins.print"):
                    v.main()
                with open(v.OUT) as f:
                    return json.load(f)
            pending("a", pk)
            pending("b", pk)
            first = run("--only", "a")                      # noch kein Ergebnis: alle bewerten
            self.assertEqual((len(first["hosts"]), first["summary"]["pending"], len(asked)), (2, 2, 1))
            first["generated"] = "2026-01-01T00:00:00"
            next(h for h in first["hosts"] if h["name"] == "a")["greenbone"] = {"counts": {"hoch": 1}}
            with open(v.OUT, "w") as f:
                json.dump(first, f)
            pending("a", [])
            pending("b", pk * 3)                            # darf nicht gelesen werden
            now = run("--only", "a")
            by = {h["name"]: h for h in now["hosts"]}
            self.assertEqual(by["b"], next(h for h in first["hosts"] if h["name"] == "b"))
            self.assertEqual((by["a"]["pending"], by["a"]["greenbone"]), (0, {"counts": {"hoch": 1}}))
            self.assertEqual((now["summary"]["pending"], now["summary"]["servers"], now["generated"], len(asked)), (1, 2, first["generated"], 1))
            with self.assertRaises(SystemExit):
                run("--only", "gibtsnicht")


class SshSchluessel(unittest.TestCase):
    ED, ED2, RSA = ("ssh-ed25519", "AAAAC3Nz" + "a" * 60), ("ssh-ed25519", "AAAAC3Nz" + "b" * 60), ("ssh-rsa", "AAAAB3Nz" + "c" * 60)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        with mock.patch.dict(os.environ, KNOWN_HOSTS=os.path.join(self.dir.name, "k")):
            self.h = load("hostkeys", "hostkeys.py")
        self.shown = {self.ED, self.RSA}
        self.h.scan = lambda *a: self.shown

    def test_alter_schluessel_bleibt_ohne_antwort(self):
        self.assertEqual(self.h.sync("192.0.2.5"), "new")
        self.shown = set()
        self.assertEqual(self.h.sync("192.0.2.5"), "silent")
        self.assertEqual(self.h.known("192.0.2.5"), {self.ED, self.RSA})

    def test_geaendert_nur_mit_bestaetigung(self):
        self.h.sync("192.0.2.5")
        self.h.sync("192.0.2.6")
        self.shown = {self.ED2}
        for trusted in (None, set, lambda: {self.ED}):
            self.assertEqual(self.h.sync("192.0.2.5", trusted=trusted), "changed")
        self.assertIn(self.ED, self.h.known("192.0.2.5"))
        self.assertEqual(self.h.sync("192.0.2.5", trusted=lambda: {self.ED2}), "renewed")
        self.assertEqual(self.h.known("192.0.2.5"), {self.ED2})
        self.assertEqual(self.h.known("192.0.2.6"), {self.ED, self.RSA})

    def test_panel_uebernimmt_nur_den_gezeigten(self):
        hv = {"ansible_host": "192.0.2.5", "ansible_port": 2222}
        self.h.sync("192.0.2.5", 2222)
        self.shown = {self.ED2}
        i = self.h.info(hv)
        self.assertEqual((i["state"], i["verified"]), ("changed", None))
        with self.assertRaises(ValueError):
            self.h.accept(hv, [self.h.fingerprint(self.ED[1])])
        self.h.accept(hv, [k["fp"] for k in i["new"]])
        self.assertEqual((self.h.known("192.0.2.5", 2222), self.h.known("192.0.2.5")), ({self.ED2}, set()))

    def test_fremdes_geraet(self):
        hv = {"ansible_host": "192.0.2.5", "vmid": 1, "guest_type": "lxc"}
        self.h.guest_keys = lambda *a: {self.ED2}
        i = self.h.info(hv, "192.0.2.1")
        self.assertIs(i["verified"], False)
        with self.assertRaises(ValueError):
            self.h.accept(hv, [k["fp"] for k in i["new"]], "192.0.2.1")

    def test_aufraeumen(self):
        self.assertEqual(self.h.clean(["# 192.0.2.5:22 SSH-2.0-OpenSSH_10.0", "a b c", "a b c", "# mein Kommentar", ""]), ["a b c", "# mein Kommentar"])


class Paketquellen(unittest.TestCase):
    def test_saetze(self):
        v = load("vulns", "vulns.py")
        e = "https://enterprise.proxmox.com/debian/pdm"
        s = v.source_errors([f"E: Failed to fetch {e}/dists/trixie/InRelease  401  Unauthorized [IP: 192.0.2.1 443]", f"E: The repository '{e} trixie InRelease' is not signed.",
                             "W: Failed to fetch http://alt.example.org/x  404  Not Found"])
        self.assertEqual(len(s), 2)
        self.assertIn("Abo", s[0])
        self.assertIn("gibt es dort nicht mehr", s[1])


class Behebung(unittest.TestCase):
    fix = load("vulnfix", "vulnfix.py")
    HOST = {"name": "web01", "os": "linux", "time": "2026-01-02T10:00:00+01:00",
            "updates": [{"name": "openssl", "packages": ["libssl3"], "level": "kritisch"}, {"name": "tzdata", "level": "unbekannt"}],
            "greenbone": {"time": "2026-01-01T10:00:00Z", "findings": [
                {"name": "SSL/TLS: Certificate Expired", "port": "8443/tcp", "oid": "1", "level": "mittel"},
                {"name": "Weak MAC Algorithm(s) Supported (SSH)", "port": "22/tcp", "oid": "2", "level": "niedrig"},
                {"name": "Debian: Security Advisory (DSA-1-1)", "port": "general/tcp", "oid": "3", "level": "hoch"},
                {"name": "FTP Unencrypted Cleartext Login", "port": "21/tcp", "oid": "4", "level": "mittel"}]}}

    def test_plan(self):
        p = self.fix.plan("web01", self.HOST)
        self.assertEqual(([u["name"] for u in p["updates"]], p["other_updates"]), (["openssl"], 1))
        self.assertEqual([c["id"] for c in p["config"]], ["cert:8443", "ssh:22"])
        self.assertEqual(([f["oid"] for f in p["updatable"]], [f["oid"] for f in p["manual"]]), (["3"], ["4"]))
        self.assertEqual(self.fix.plan("web01", dict(self.HOST, os="windows"))["config"], [])

    def test_ergebnis(self):
        p = dict(self.fix.plan("web01", self.HOST), start="2026-01-02T11:00:00+01:00", install={"openssl": {"state": "installed"}},
                 fixes={"cert:8443": {"state": "fixed", "msg": "neu"}, "ssh:22": {"state": "confirm", "msg": ""}},
                 after={"cert:8443": {"state": "fixed", "msg": ""}, "ssh:22": {"state": "open", "msg": ""}})
        ok = {"name": "web01", "time": "2026-01-02T11:10:00+01:00", "updates": []}
        states = lambda h, **k: [i["state"] for i in self.fix.outcome(dict(p, **k), h, 0)]  # noqa: E731
        self.assertEqual(states(ok), ["fixed", "fixed", "failed", "scan", "manual"])
        self.assertEqual(states(ok, stale=["nginx"])[0], "restart")
        self.assertEqual(states(dict(ok, error="weg"))[0], "unknown")           # ohne Nachprüfung nie „behoben“ behaupten
        self.assertEqual(states(dict(ok, time="2026-01-02T10:00:00+01:00"))[0], "unknown")
        self.assertEqual(states(dict(ok, updates=[{"name": "openssl"}]))[0], "failed")

    def test_fehler_auf_deutsch(self):
        e = load("vulns", "vulns.py").error_de
        self.assertIn("getrennt", e("Failed to connect to the host via ssh: Shared connection to 192.0.2.1 closed."))
        self.assertIn("antwortet nicht", e("The script action failed to execute in the expected time frame (900) and was terminated"))


if __name__ == "__main__":
    sys.exit(unittest.main())
