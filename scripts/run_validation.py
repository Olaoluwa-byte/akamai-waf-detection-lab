#!/usr/bin/env python3
"""Run every detection against Splunk and compare with truth.json. Read-only.

For each scenario: run its detection over the scenario window and check FIRE/SILENT for the
scenario key. For each detection: run it over the whole data range and check it fires only
inside its positive windows.

Env: SPLUNK_HOST (default ubuntudesk:8089), SPLUNK_TOKEN (read-only bearer token; never printed),
SPLUNK_VERIFY_TLS=1 to verify certificates (default off: lab Splunk uses a self-signed cert).
Usage: run_validation.py out/truth.json [--out DIR]   writes DIR/validation.json and DIR/validation.md
"""
import argparse
import csv
import io
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_FIELD = {"W1": "attackData.clientIP", "W2": "attackData.clientIP", "W3": "httpMessage.host",
             "W4": "attackData.clientIP", "W5": "attackData.clientIP"}


def load_spl():
    out = {}
    for f in sorted((ROOT / "detections").glob("*.spl")):
        q = " ".join(l.strip() for l in f.read_text().splitlines() if l.strip() and not l.startswith("#"))
        out[f.stem.split("_")[0]] = (f.stem, q)
    return out


def search(spl, earliest, latest):
    host = os.environ.get("SPLUNK_HOST", "ubuntudesk:8089")
    token = os.environ.get("SPLUNK_TOKEN") or sys.exit("SPLUNK_TOKEN not set")
    ctx = ssl.create_default_context()
    if os.environ.get("SPLUNK_VERIFY_TLS") != "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    spl = spl + " | eval qa_epoch=_time"
    data = urllib.parse.urlencode({"search": "search " + spl, "earliest_time": earliest,
                                   "latest_time": latest, "output_mode": "csv"}).encode()
    req = urllib.request.Request(f"https://{host}/services/search/v2/jobs/export", data=data,
                                 headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, context=ctx, timeout=300) as r:
        text = r.read().decode()
    return list(csv.DictReader(io.StringIO(text))) if text.strip() else []


def parse_time(v):
    """Epoch seconds from the qa_epoch field the runner appends (CSV _time is locale-formatted)."""
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("truth")
    ap.add_argument("--out", default="validation")
    a = ap.parse_args()
    truth = json.loads(Path(a.truth).read_text())
    spl = load_spl()
    base, end = truth["base"], truth["base"] + 7200
    results, ok_all = [], True

    for s in truth["scenarios"]:
        name, q = spl[s["detection"]]
        rows = search(q, s["start"], s["end"])
        keyf = KEY_FIELD[s["detection"]]
        hit = [r for r in rows if r.get(keyf) == s["key"]]
        passed = bool(hit) if s["expect"] == "fire" else not hit
        ok_all &= passed
        results.append({"kind": "scenario", "scenario": s["scenario"], "detection": s["detection"],
                        "expect": s["expect"], "key": s["key"], "window": [s["start"], s["end"]],
                        "rows_total": len(rows), "rows_for_key": len(hit), "pass": passed,
                        "sample": hit[:3], "search": q})

    for det, (name, q) in spl.items():
        rows = search(q, base, end)
        pos = [s for s in truth["scenarios"] if s["detection"] == det and s["expect"] == "fire"]
        keyf = KEY_FIELD[det]
        stray = []
        for r in rows:
            t = parse_time(r.get("qa_epoch"))
            k = r.get(keyf)
            inside = t is not None and any(k == s["key"] and s["start"] <= t < s["end"] for s in pos)
            if not inside:
                stray.append(r)
        passed = bool(rows) and not stray
        ok_all &= passed
        results.append({"kind": "full_range", "detection": det, "search": q, "window": [base, end],
                        "rows_total": len(rows), "stray_rows": len(stray), "pass": passed,
                        "sample": stray[:3] or rows[:3]})

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "validation.json").write_text(json.dumps({"run_at": int(time.time()), "base": base,
                                                     "all_pass": ok_all, "results": results}, indent=2))
    fmt = lambda t: time.strftime("%H:%M", time.localtime(t))
    md = ["| Scenario | Detection | Expected | Window | Rows for key | Result |", "|---|---|---|---|---|---|"]
    for r in results:
        if r["kind"] == "scenario":
            md.append(f"| {r['scenario']} | {r['detection']} | {r['expect'].upper()} | {fmt(r['window'][0])}–{fmt(r['window'][1])} "
                      f"| {r['rows_for_key']} | {'PASS' if r['pass'] else 'FAIL'} |")
    md += ["", "| Detection | Full 2-hour range: rows | Rows outside positive window | Result |", "|---|---|---|---|"]
    for r in results:
        if r["kind"] == "full_range":
            md.append(f"| {r['detection']} | {r['rows_total']} | {r['stray_rows']} | {'PASS' if r['pass'] else 'FAIL'} |")
    (out / "validation.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    print("\nALL PASS" if ok_all else "\nFAILURES - see validation.json")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
