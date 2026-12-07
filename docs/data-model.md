# Event format and sources

## Raw event (what Akamai sends)
Top level: `attackData`, `botData`, `format` (`json`), `geo`, `httpMessage`, `type` (`akamai_siem`), `userRiskData`, `version` (`1.0`).
Akamai also documents `clientData` and `identity` (JA4/TLS fingerprints); the generator leaves them out.

- `attackData`: `appliedAction`, `clientIP`, `configId`, `policyId`, and the rule-prefixed members
  `rules`, `ruleVersions`, `ruleMessages`, `ruleTags`, `ruleData`, `ruleSelectors`, `ruleActions`.
- Rule-prefixed encoding: base64 each value, join with `;`, URL-encode (Akamai examples use lowercase hex, `%3b`, `%3d`).
  Element *i* of every member describes rule *i*. Decode with URL-decode (not plus-to-space), split on `;`, base64-decode.
- `httpMessage`: `bytes`, `host`, `method`, `path`, `port`, `protocol`, `query`, `requestHeaders`, `requestId`,
  `responseHeaders`, `start` (epoch seconds, string), `status`, `tls`.
- `botData`: `botScore`, `responseSegment` (0 Human … 4 Safeguard). `userRiskData`: `username`, `emailDomain`, `status`, `score`, and more.

## Added by `akamai_decode.py`
`waf_rule_ids`, `waf_rule_versions`, `waf_messages`, `waf_tags`, `waf_data`, `waf_selectors`, `waf_actions` (pipe-joined, rule order kept), `waf_query`, `waf_user_agent`.

## Verified vs. assumed
| Item | Status |
|---|---|
| Field names, rule-field encoding, `type`/`format`/`version` values | From Akamai docs (below) |
| Example rule IDs/tags (950004, 950006, OWASP_CRS/WEB_ATTACK/*, CMD-INJECTION-ANOMALY) | From Akamai docs |
| `query`/header encoding | Inferred from a doc sample; docs disagree |
| Bot / Account Protector tag names, rule IDs 950901, 3990010 | **Invented for the lab** |
| Splunk sourcetype `akamaisiem` | From Akamai's Splunk connector page |
| Whether the official add-on decodes rule fields | **Not verified** |

## Sources
- Akamai, configuration rule (rule-field decoding): https://techdocs.akamai.com/siem-integration/reference/configuration-rule
- Akamai, DataStream 2 security data format (sample event): https://techdocs.akamai.com/datastream2/docs/security-data-format
- Akamai, SIEM Splunk connector: https://techdocs.akamai.com/siem-integration/docs/siem-splunk-connector
- Splunkbase, Akamai SIEM Integration (app 4310): https://splunkbase.splunk.com/app/4310
