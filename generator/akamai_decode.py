#!/usr/bin/env python3
"""Decode Akamai SIEM rule fields into flat, searchable fields.

Akamai encodes each rule-prefixed attackData member as: base64 per value,
joined with ';', then URL-encoded. Splunk has no built-in base64 eval, and
whether the Akamai Splunk add-on decodes these fields is not verified (see
docs/data-model.md). So this lab decodes before indexing, the same way
collectors such as Sumo Logic's Akamai source offer to.

Raw fields are kept unchanged. Added top-level fields (pipe-joined, rule
order preserved, element i of each belongs to rule i):
  waf_rule_ids, waf_rule_versions, waf_messages, waf_tags, waf_data,
  waf_selectors, waf_actions
plus waf_query and waf_user_agent decoded from httpMessage.

Usage: akamai_decode.py IN.ndjson OUT.ndjson
"""
import base64
import json
import sys
from urllib.parse import unquote  # NOT unquote_plus: '+' is valid base64

FIELDS = {
    "rules": "waf_rule_ids",
    "ruleVersions": "waf_rule_versions",
    "ruleMessages": "waf_messages",
    "ruleTags": "waf_tags",
    "ruleData": "waf_data",
    "ruleSelectors": "waf_selectors",
    "ruleActions": "waf_actions",
}


def decode_rule_field(raw: str):
    if not raw:
        return []
    out = []
    for chunk in unquote(raw).split(";"):
        out.append(base64.b64decode(chunk).decode("utf-8", "replace") if chunk else "")
    return out


def decode_event(ev: dict) -> dict:
    ad = ev.get("attackData", {})
    for src, dst in FIELDS.items():
        ev[dst] = "|".join(v.replace("|", "/") for v in decode_rule_field(ad.get(src, "")))
    hm = ev.get("httpMessage", {})
    ev["waf_query"] = unquote(hm.get("query", ""))
    ua = ""
    for line in unquote(hm.get("requestHeaders", "")).split("\r\n"):
        if line.lower().startswith("user-agent:"):
            ua = line.split(":", 1)[1].strip()
    ev["waf_user_agent"] = ua
    return ev


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    n = 0
    with open(sys.argv[1]) as fin, open(sys.argv[2], "w") as fout:
        for line in fin:
            if line.strip():
                fout.write(json.dumps(decode_event(json.loads(line)), separators=(",", ":")) + "\n")
                n += 1
    print(f"decoded {n} events -> {sys.argv[2]}")


if __name__ == "__main__":
    main()
