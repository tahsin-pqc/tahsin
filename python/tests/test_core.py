# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tahsin import parsers, history, report
from tahsin.algorithms import expand, classify
from tahsin.analysis import analyze, mosca, merge_config
from tahsin.discovery import scan_code, to_cbom
from tahsin.models import Asset


class T(unittest.TestCase):
    def test_expand(self):
        self.assertEqual(expand("ECDHE-RSA-AES256-GCM-SHA384")[:2], [("ECDHE", "kex"), ("RSA", "signature")])
        self.assertIn(("RSA", "kex"), expand("TLS_RSA_WITH_AES_128_CBC_SHA"))
        self.assertEqual(expand("sha256WithRSAEncryption"), [("RSA", "signature"), ("SHA-256", "hash")])

    def test_classify(self):
        self.assertEqual(classify(Asset(name="RSA-1024")).klass, "deprecated")
        self.assertEqual(classify(Asset(name="RSA-2048")).klass, "vulnerable")
        self.assertEqual(classify(Asset(name="X25519MLKEM768")).klass, "hybrid")
        self.assertEqual(classify(Asset(name="ML-DSA-65")).klass, "pqc")
        self.assertEqual(classify(Asset(name="RC4")).klass, "broken")
        self.assertEqual(classify(Asset(name="TLS 1.0")).klass, "deprecated")
        self.assertEqual(classify(Asset(name="TLS 1.3")).klass, "classical")
        self.assertEqual(classify(Asset(name="AES-256")).klass, "classical")
        self.assertEqual(classify(Asset(name="banana")).klass, "unknown")

    def test_mosca(self):
        self.assertTrue(mosca(10, 3, 12)["at_risk"])
        self.assertFalse(mosca(5, 3, 15)["at_risk"])

    def test_priorities_and_readiness(self):
        assets = parsers.parse_text("t", "ECDHE-RSA-AES256-GCM-SHA384\nTLS_RSA_WITH_RC4_128_SHA\n")
        assets += parsers.parse_text("t2", "ML-KEM-768,kex,10\n")
        for a in assets:
            if a.name == "ECDHE":
                a.data_lifetime_years = 20   # long-lived data: 20 + 3 > 15
        rep = analyze(assets)
        pri = {i["canonical"] + i["role"]: i["priority"] for i in rep["items"]}
        self.assertEqual(pri["Broken cipher/suiteencryption"], "P0")
        self.assertEqual(pri["ECDHkex"], "P1")
        self.assertEqual(pri["ML-KEMkex"], "READY")
        self.assertIsNotNone(rep["summary"]["readiness_pct"])
        self.assertEqual(rep["summary"]["risk_label"], "critical")

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            merge_config({"evil": 1})
        with self.assertRaises(ValueError):
            merge_config({"primary_scenario": "nope"})

    def test_cbom_roundtrip(self):
        a = [Asset(name="RSA", key_bits=2048, role="signature", category="certificate", location="x:443")]
        got = parsers.parse_cbom("s", to_cbom(a))
        self.assertEqual((got[0].name, got[0].key_bits, got[0].role), ("RSA", 2048, "signature"))

    def test_rejections(self):
        with self.assertRaises(parsers.SourceRejected):
            parsers.parse_source("x", "-----BEGIN PRIVATE KEY-----\nabc")
        with self.assertRaises(parsers.SourceRejected):
            parsers.parse_source("x", '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b "c">]><nmaprun/>')
        with self.assertRaises(parsers.SourceRejected):
            parsers.parse_source("x", b"a" * (parsers.MAX_BYTES + 1))

    def test_nmap(self):
        xml = """<nmaprun><host><address addr="10.0.0.1"/><ports><port portid="443"><script id="ssl-enum-ciphers"><table key="TLSv1.0">
        <table key="ciphers"><table><elem key="name">TLS_RSA_WITH_AES_128_CBC_SHA</elem></table></table></table></script>
        <script id="ssl-cert"><table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table></script></port></ports></host></nmaprun>"""
        got = parsers.parse_nmap("n", xml)
        names = {a.name for a in got}
        self.assertTrue(all(a.location == "10.0.0.1:443" for a in got))
        self.assertIn("RSA", names)
        self.assertTrue(any(a.key_bits == 1024 for a in got))
        self.assertEqual(analyze(got)["summary"]["by_priority"]["P0"] >= 2, True)

    def test_code_scan(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w") as f:
                f.write("import hashlib\nhashlib.md5(b'x')\nkey = RSA.generate(2048)\n")
            names = {a.name for a in scan_code(d)[0]}
            self.assertEqual(names, {"MD5", "RSA"})

    def test_history_diff_and_keys(self):
        db = history.connect(":memory:")
        key = history.create_key(db, "acme", "pro")
        self.assertEqual(history.lookup_key(db, key)["org"], "acme")
        self.assertIsNone(history.lookup_key(db, "tsn_wrong"))
        r1 = analyze(parsers.parse_text("t", "RSA-2048\n"))
        r2 = analyze(parsers.parse_text("t", "RSA-2048\nRC4\n"))
        i1, i2 = history.save_run(db, "acme", r1), history.save_run(db, "acme", r2)
        d = history.diff_runs(history.get_run(db, "acme", i1), history.get_run(db, "acme", i2))
        self.assertEqual(len(d["added"]), 1)
        self.assertEqual(len(d["alerts_new_p0_p1"]), 1)
        self.assertIsNone(history.get_run(db, "other-org", i1))   # tenant isolation

    def test_reports(self):
        r = analyze(parsers.parse_text("t", "RSA-2048\n=cmd|' /C calc'!A0\n<script>x</script>\n"))
        self.assertNotIn("<script>x", report.to_html(r))
        self.assertIn("dir=\"rtl\"", report.to_html(r, "ar"))
        self.assertIn("priority", report.to_csv(r))


if __name__ == "__main__":
    unittest.main()
