"""Check the generator, decoder and detection logic against ground truth.

What this proves: each detection's logic, as re-implemented here in Python,
fires on its positive scenario, stays silent on its near-miss / benign
scenario, and fires nowhere else. What it does NOT prove: that the SPL in
detections/ behaves the same inside Splunk. That needs the runtime check in
README.md ("Validate in Splunk").

Run: python3 -m unittest discover -s tests -v
"""
import base64
import json
import subprocess
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "generator"))
import akamai_decode  # noqa: E402
import akamai_waf_sim  # noqa: E402

BASE = 1_765_000_200  # fixed, multiple of 600


def bin_(t, span):
    return t // span * span


def g(ev, path):
    cur = ev
    for k in path.split("."):
        cur = cur.get(k, {}) if isinstance(cur, dict) else {}
    return cur if cur != {} else None


# --- reference models: keep in step with detections/*.spl ---------------------
def w1(events):
    c = defaultdict(int)
    for e in events:
        if "WEB_ATTACK/" in e["waf_tags"]:
            c[(bin_(e["_time"], 300), g(e, "attackData.clientIP"))] += 1
    return {k for k, n in c.items() if n >= 10}


def w2(events):
    hits = set()
    for e in events:
        st = int(g(e, "httpMessage.status"))
        if "_ANOMALY" in e["waf_tags"] and g(e, "attackData.appliedAction") == "alert" and 200 <= st < 300:
            hits.add((e["_time"], g(e, "attackData.clientIP")))
    return hits


def w3(events):
    agg = defaultdict(lambda: {"n": 0, "fail": 0, "ips": set(), "users": set()})
    for e in events:
        if g(e, "httpMessage.path") == "/api/login" and g(e, "httpMessage.method") == "POST":
            a = agg[(bin_(e["_time"], 600), g(e, "httpMessage.host"))]
            a["n"] += 1
            a["fail"] += g(e, "httpMessage.status") == "401"
            a["ips"].add(g(e, "attackData.clientIP"))
            if g(e, "userRiskData.username"):
                a["users"].add(g(e, "userRiskData.username"))
    return {k for k, a in agg.items()
            if len(a["ips"]) >= 20 and len(a["users"]) >= 30 and round(a["fail"] / a["n"], 2) >= 0.8}


def w4(events):
    agg = defaultdict(lambda: {"n": 0, "nf": 0, "paths": set()})
    for e in events:
        a = agg[(bin_(e["_time"], 600), g(e, "attackData.clientIP"))]
        a["n"] += 1
        a["nf"] += g(e, "httpMessage.status") == "404"
        a["paths"].add(g(e, "httpMessage.path"))
    return {k for k, a in agg.items() if len(a["paths"]) >= 25 and round(a["nf"] / a["n"], 2) >= 0.5}


def w5(events):
    c = defaultdict(int)
    for e in events:
        score = g(e, "botData.botScore")
        if g(e, "httpMessage.path") == "/api/products" and score is not None and int(score) >= 90:
            c[(bin_(e["_time"], 600), g(e, "attackData.clientIP"))] += 1
    return {k for k, n in c.items() if n >= 100}


MODELS = {"W1": w1, "W2": w2, "W3": w3, "W4": w4, "W5": w5}


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name)
        gen = ROOT / "generator"
        subprocess.run([sys.executable, "-I", str(gen / "akamai_waf_sim.py"), "--out", str(out),
                        "--start", str(BASE)], check=True, capture_output=True)
        subprocess.run([sys.executable, "-I", str(gen / "akamai_decode.py"), str(out / "akamai_raw.ndjson"),
                        str(out / "decoded.ndjson")], check=True, capture_output=True)
        cls.raw = [json.loads(l) for l in (out / "akamai_raw.ndjson").read_text().splitlines()]
        cls.events = [json.loads(l) for l in (out / "decoded.ndjson").read_text().splitlines()]
        for e in cls.events:
            e["_time"] = int(e["httpMessage"]["start"])
        cls.truth = json.loads((out / "truth.json").read_text())["scenarios"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_raw_format_matches_akamai_shape(self):
        e = self.raw[0]
        self.assertEqual((e["type"], e["format"], e["version"]), ("akamai_siem", "json", "1.0"))
        for k in ("appliedAction", "clientIP", "configId", "policyId", "rules", "ruleTags", "ruleActions"):
            self.assertIn(k, e["attackData"])
        for k in ("start", "status", "method", "host", "path", "requestId", "requestHeaders"):
            self.assertIn(k, e["httpMessage"])
        # Rule fields are URL-encoded: no raw ';' or '=' survives.
        self.assertNotIn(";", e["attackData"]["ruleTags"])
        self.assertNotIn("=", e["attackData"]["ruleTags"])

    def test_rule_field_round_trip(self):
        vals = ["OWASP_CRS/WEB_ATTACK/SQL_INJECTION", "", "a+b/c=d;e"]
        enc = akamai_waf_sim.enc_rule_field(vals)
        self.assertEqual(akamai_decode.decode_rule_field(enc), vals)

    def test_decoder_handles_akamai_doc_example(self):
        # ruleActions example from Akamai's configuration-rule page: alert;alert;deny
        self.assertEqual(akamai_decode.decode_rule_field("YWxlcnQ%3d%3bYWxlcnQ%3d%3bZGVueQ%3d%3d"),
                         ["alert", "alert", "deny"])
        self.assertEqual(base64.b64decode("ZGVueQ==").decode(), "deny")

    def test_only_documentation_addresses(self):
        for e in self.events:
            ip = e["attackData"]["clientIP"]
            self.assertTrue(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "198.18.", "198.19.")), ip)

    def test_scenario_windows_do_not_overlap(self):
        # Lesson from C09 (D4/D3b): overlapping windows make a pass ambiguous.
        w = sorted((s["start"], s["end"], s["scenario"]) for s in self.truth)
        for (a0, a1, an), (b0, b1, bn) in zip(w, w[1:]):
            self.assertLessEqual(a1, b0, f"{an} overlaps {bn}")

    def test_each_detection_fires_only_where_expected(self):
        for det, model in MODELS.items():
            with self.subTest(detection=det):
                hits = model(self.events)
                fire = [s for s in self.truth if s["detection"] == det and s["expect"] == "fire"]
                silent = [s for s in self.truth if s["detection"] == det and s["expect"] == "silent"]
                self.assertTrue(fire and silent, f"{det} needs a positive and a negative case")
                inside = lambda t, s: s["start"] <= t < s["end"]
                for s in fire:
                    self.assertTrue(any(inside(t, s) and key == s["key"] for t, key in hits),
                                    f"{det} did not fire for {s['scenario']}")
                for s in silent:
                    self.assertFalse(any(inside(t, s) and key == s["key"] for t, key in hits),
                                     f"{det} fired on negative {s['scenario']}")
                stray = [(t, k) for t, k in hits if not any(inside(t, s) and k == s["key"] for s in fire)]
                self.assertEqual(stray, [], f"{det} fired outside its positive scenario")

    def test_savedsearches_conf_matches_spl(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/build_savedsearches.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
