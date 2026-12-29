"""Tests für Erklärungen, Sofort-Meldungen, Monatsbericht und Apprise-Ziele.  Aufruf: python -m unittest discover tests"""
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


class Ziele(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["ANSIBLE_DIR"] = os.path.dirname(SCRIPTS)
        cls.web = load("webadmin", "webadmin.py")

    def test_mail_umgeschrieben_von_apprise(self):
        m = {"account": "p@example.org", "user": "p@example.org", "password": "s+/x", "to": "a@b.org,c@d.org", "smtp": "mail.example.org", "port": "587"}
        self.assertEqual(self.web.mail_parse(self.web.mail_url(m)), m)
        alt = "mailtos://p:s%2B%2Fx@example.org:587/a%40b.org/c%40d.org?smtp=mail.example.org&mode=starttls&from=Patch-Management"
        self.assertEqual(self.web.mail_parse(alt), m)
        self.assertIsNone(self.web.mail_parse("mailtos://user:pw@gmail.com"))

    def test_mail_reparatur_nach_start(self):
        alt = "mailtos://p:s%2B%2Fx@example.org:587/?smtp=mail.example.org&mode=starttls&from=Patch-Management"
        store = []
        with mock.patch.object(self.web, "_apprise_store", store.append):
            for urls in ([alt, "discord://1/2"], [self.web.mail_url(self.web.mail_parse(alt))], ["mailtos://u:p@gmail.com"], []):
                with mock.patch.object(self.web, "_apprise_urls", lambda: urls):
                    self.web.apprise_repair(1, 0)
        self.assertEqual(store, [[alt, "discord://1/2"]])       # nur die gekürzte Form
        m = self.web.mail_parse(alt)
        self.assertEqual((m["user"], m["to"], m["password"]), ("p@example.org", "p@example.org", "s+/x"))

    def test_push_leise_und_email_bleibt(self):
        store = []
        with mock.patch.object(self.web, "_apprise_urls", lambda: ["discord://1/2", "barks://api.day.app/altalt1/"]), \
                mock.patch.object(self.web, "_apprise_store", store.append):
            self.web.push_save({"key": "https://api.day.app/AbCdEf123456/Titel"})
        self.assertEqual(store, [["discord://1/2", "barks://api.day.app/AbCdEf123456/?sound=silence&level=active&group=Patch-Management"]])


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
