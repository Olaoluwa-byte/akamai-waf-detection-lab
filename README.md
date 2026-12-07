# Akamai WAF detection lab (synthetic data)

Detection content for Akamai SIEM security events (App & API Protector, Bot Manager,
Account Protector), built and tested **without an Akamai contract** by generating
synthetic events in Akamai's published format.

![tests](https://github.com/Olaoluwa-byte/akamai-waf-detection-lab/actions/workflows/tests.yml/badge.svg)

**Status:** validated in Splunk Enterprise 10.4.3 on 2026-12-06: 10/10 scenarios as expected,
and each detection fired only inside its own positive window
([evidence](docs/evidence/validation-2026-12-06/README.md)).

> **All data here is synthetic.** IPs come from documentation ranges (RFC 5737 / RFC 2544),
> ASNs from RFC 5398, and hosts/users from `example.com`. No customer, employer, or
> real Akamai data is used. Say so wherever results are shared.

## What's here

| Path | Purpose |
|---|---|
| `generator/akamai_waf_sim.py` | Writes 2 hours of events: background false-positive noise plus 10 labelled scenarios |
| `generator/akamai_decode.py` | Decodes Akamai's base64/URL-encoded rule fields into flat `waf_*` fields before indexing |
| `detections/W1–W5 *.spl` | The detections (source of truth) |
| `splunk/akamai_waf_detections/` | Splunk app: `akamai_waf` index, `akamaisiem` props, saved searches (**disabled**) |
| `scripts/build_savedsearches.py` | Rebuilds `savedsearches.conf` from the `.spl` files; `--check` reports drift |
| `scripts/validation_searches.py` | Prints one time-boxed search per scenario, to paste into Splunk |
| `scripts/run_validation.py` | Runs every scenario and full-range check over REST and writes a pass/fail report |
| `deploy/setup-ubuntudesk.sh`, `deploy/undo-ubuntudesk.sh` | One-time install on a Splunk host, and its reversal |
| `tests/test_detections.py` | Ground-truth tests |
| `docs/data-model.md` | Event format, field sources, and what's unverified |

## Detections

| ID | Detects | Threshold | ATT&CK | Positive case | Negative case |
|---|---|---|---|---|---|
| W1 | Web attack burst from one IP | ≥10 WEB_ATTACK requests / 5m / IP | T1190 | 14 SQLi/XSS | 9 attacks (near miss) |
| W2 | Anomaly score exceeded but **not blocked** (alert-only policy, 2xx) | any | T1190 | cmd injection → 200 | same attack, denied 403 |
| W3 | Distributed credential stuffing | ≥20 IPs, ≥30 accounts, ≥80% fail / 10m | T1110.004 | 40 IPs × 60 accounts, 98% fail | login rush, 40% fail |
| W4 | Content discovery / scanning | ≥25 paths, ≥50% 404 / 10m / IP | T1595.003 | 40 paths | 20 paths (near miss) |
| W5 | High-score bot scraping product API | score ≥90, ≥100 req / 10m / IP | T1119 (closest) | scraper, score 95 | partner feed, score 12 |

Scenario windows never overlap (the C09 D4/D3b lesson), and background noise runs through all of them.

## Run locally

```bash
python3 -m unittest discover -s tests -v
python3 -I generator/akamai_waf_sim.py --out out
python3 -I generator/akamai_decode.py out/akamai_raw.ndjson out/decoded.ndjson
```

## Validate in Splunk

1. On the Splunk host, copy `splunk/akamai_waf_detections` somewhere readable and run
   `sudo bash deploy/setup-ubuntudesk.sh <app dir> <user>`. It installs the app (index `akamai_waf`,
   saved searches unscheduled), creates the drop folder `/srv/akamai_waf_drop`, adds `akamai_waf` to a
   role named `claude_readonly`, and restarts Splunk. Adapt the role name to your setup.
2. Generate and decode (above), then copy `out/decoded.ndjson` into `/srv/akamai_waf_drop/` (as `*.part`, then
   rename to `*.ndjson`). Splunk indexes it once and deletes it.
3. `SPLUNK_HOST=<host>:8089 SPLUNK_TOKEN=<read-only token> python3 scripts/run_validation.py out/truth.json`
   Pass = every FIRE scenario returns a row for its key, every SILENT scenario returns none, and nothing fires outside a positive window.

The saved searches ship **unscheduled**: one-shot historical data never lands in a live `-5m` window, so validation runs the same SPL over the scenario windows instead.

## Limits

- Local tests check a Python re-implementation of each detection; the SPL itself was validated in Splunk separately (evidence above).
- Thresholds are tuned to this synthetic data and will need re-tuning against real traffic.
- Tag names for bot and Account Protector events (`AKAMAI/BOT/*`, `AKAMAI/ACCOUNT_PROTECTION/LOGIN`) are invented; real feeds may differ.
- Decoding happens before indexing. Whether the official add-on (Splunkbase 4310) decodes rule fields was not verified.
