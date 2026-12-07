# WAFSIM-01 rev 1 — Akamai WAF detections on synthetic data

- **Task ID:** WAFSIM-01 rev 1 (project number not yet assigned in the canonical record)
- **Approval:** user instruction in Claude chat, 2026-12-06 ("Simulated WAF logs"), after Claude proposed the option
- **Base:** new repository, no prior commits; branch `wafsim-01`
- **Process note:** under `~/lab/AGENTS.md` Claude normally reviews and Codex implements. Here the user asked Claude to build directly. Treat this branch as an implementation awaiting independent review.

## Scope
Generator for synthetic Akamai SIEM events, decoder, five detections (W1–W5), Splunk app config, ground-truth tests, docs.

## Exclusions
No real or employer data. No Notion edits. Rev 1 excluded deployment and publication; on 2026-12-06 the user approved deploying to the homelab Splunk (they ran the sudo setup step) and creating a GitHub repository for the project.

## Acceptance
- Each detection has a positive and a negative case in non-overlapping windows.
- Tests pass: each detection fires only on its positive scenario.
- `savedsearches.conf` matches `detections/*.spl` (`build_savedsearches.py --check`).
- Runtime validation in Splunk: **done 2026-12-06**, 10/10 scenarios as expected, no fires outside positive windows (docs/evidence/validation-2026-12-06).

## Security constraints
Documentation IP/ASN ranges and example.com only. Separate `akamai_waf` index. Saved searches disabled by default.

## Rollback
Delete the `akamai_waf_detections` app and the `akamai_waf` index on UbuntuDesk. Delete this folder locally.
