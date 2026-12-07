# Runtime validation in Splunk — 2026-12-06

**Result: 10/10 scenarios behaved as expected, and each of the 5 detections fired only inside its own positive window.** All data is synthetic (see the repo README).

## Environment
- Splunk Enterprise 10.4.3 (homelab VM "UbuntuDesk"), no Enterprise Security.
- App `akamai_waf_detections` installed with `deploy/setup-ubuntudesk.sh`; index `akamai_waf`, sourcetype `akamaisiem`; saved searches installed with scheduling **off**.
- Searches run over REST with a read-only token (role with only `search`, `rest_properties_get`, `list_settings`; indexes `_internal`, `c09`, `akamai_waf`).

## Data
- Generated with `generator/akamai_waf_sim.py` (seed 1337), minute 0 = 2026-12-06 19:00:00 EST (epoch 1796601600), decoded with `generator/akamai_decode.py`, loaded once through the app's batch input.
- 727 events written, 727 indexed, 0 duplicate `requestId`s.
- `_time` equals `httpMessage.start` on 727/727 events.
- Fields extracted on every event: `waf_tags`, `attackData.clientIP`, `httpMessage.status`. `botData.botScore` on 488 and `userRiskData.username` on 213: the events that carry those objects.

## Detection results
See [validation.md](validation.md) (the full output, with the searches and sample rows, is in [validation.json](validation.json); ground truth in [truth.json](truth.json)).

Command: `SPLUNK_TOKEN=… python3 scripts/run_validation.py out/truth.json --out out/validation` → exit 0, `ALL PASS`.

## Do the negative cases have teeth?
Lowering W1's threshold from 10 to 9 and running it over the near-miss window returned `203.0.113.11, hits=9`: a one-step weaker rule fails the negative case. The local tests show the same for the Python models.

## Also run
- `python3 -m unittest discover -s tests` → 7 tests OK.
- `python3 scripts/build_savedsearches.py --check` → saved searches match `detections/*.spl`.

## Not covered
- Scheduled execution: the alerts stay unscheduled because one-shot historical data never falls in a live `-5m` window. The validated logic is the same SPL.
- Real Akamai traffic, invented bot/Account Protector tags, and the official add-on's decoding: see "Limits" in the repo README.
