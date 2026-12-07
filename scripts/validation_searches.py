#!/usr/bin/env python3
"""Print one Splunk search per scenario in truth.json, with its time window and expected result.

Paste each into Splunk (or run with scripts later) after ingesting the decoded file.
A pass is: 'fire' scenarios return at least one row for the scenario key; 'silent' return none.
Usage: validation_searches.py out/truth.json
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
truth = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else "out/truth.json").read_text())
spl = {}
for f in (ROOT / "detections").glob("*.spl"):
    q = " ".join(l.strip() for l in f.read_text().splitlines() if l.strip() and not l.startswith("#"))
    spl[f.stem.split("_")[0]] = q
for s in truth["scenarios"]:
    q = spl[s["detection"]]
    q = re.sub(r"^index=", f"earliest={s['start']} latest={s['end']} index=", q)
    print(f"## {s['scenario']}  ({s['detection']}, expect {s['expect'].upper()} for {s['key']}) - {s['note']}")
    print(q)
    print()
