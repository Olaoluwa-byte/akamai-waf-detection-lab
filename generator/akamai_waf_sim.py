#!/usr/bin/env python3
"""Generate SYNTHETIC Akamai SIEM security events for detection testing.

Every event is fabricated. IPs come from documentation ranges (RFC 5737,
RFC 2544), ASNs from the documentation range (RFC 5398), and hosts/users
use example.com. Nothing here is customer or employer data.

Output shape follows Akamai's published SIEM / DataStream 2 security event
format (see docs/data-model.md): rule-prefixed attackData members are
base64-encoded per value, joined with ';', then URL-encoded.

Akamai's SIEM feed contains only requests that triggered a security rule,
so "benign" traffic here means benign requests that still tripped a rule
(false-positive noise), not all site traffic.

Writes:
  <out>/akamai_raw.ndjson   events in the raw Akamai format
  <out>/truth.json          scenario windows and the detection each should fire
"""
import argparse
import base64
import json
import random
import re
import time
from pathlib import Path
from urllib.parse import quote

HOST = "shop.example.com"
CONFIG_ID = "14227"
POLICY_BLOCK = "shop_10001"
POLICY_ALERT = "shop_10002"  # policy left in alert-only mode (W2 story)

GEO = [  # (continent, country, city, regionCode, asn) - ASNs from RFC 5398
    ("NA", "US", "ASHBURN", "VA", "64496"),
    ("NA", "US", "CHICAGO", "IL", "64497"),
    ("NA", "CA", "TORONTO", "ON", "64498"),
    ("EU", "DE", "FRANKFURT", "HE", "64499"),
    ("EU", "NL", "AMSTERDAM", "NH", "64500"),
    ("AS", "SG", "SINGAPORE", "SG", "64501"),
    ("SA", "BR", "SAOPAULO", "SP", "64502"),
]

BENIGN_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15"
SCANNER_UA = "Mozilla/5.0 (compatible; lab-scanner/1.0)"
SCRAPER_UA = "python-requests/2.32.3"
PARTNER_UA = "PartnerFeedClient/3.1 (+https://partner.example.com)"


def _lower_pct(s: str) -> str:
    return re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), s)


def url(s: str) -> str:
    """Percent-encode everything, lowercase hex, as in Akamai samples."""
    return _lower_pct(quote(s, safe=""))


def enc_rule_field(values):
    """base64 each value, join with ';', URL-encode the whole string."""
    joined = ";".join(base64.b64encode(v.encode()).decode() for v in values)
    return url(joined)


class Gen:
    def __init__(self, base: int, seed: int):
        self.base = base
        self.rnd = random.Random(seed)
        self.events = []
        self.req = 0

    def rid(self):
        self.req += 1
        return f"{self.rnd.getrandbits(40):010x}{self.req:05x}"

    def geo(self, ip):
        g = GEO[sum(map(int, ip.split("."))) % len(GEO)]
        return {"continent": g[0], "country": g[1], "city": g[2], "regionCode": g[3], "asn": g[4]}

    def event(self, t, ip, *, method="GET", path="/", query="", status="200",
              rules=(), action="alert", policy=POLICY_BLOCK, ua=BENIGN_UA,
              bot_score=None, username=None, scenario="benign"):
        """rules: iterable of (rule_id, version, message, tag, data, selector, action)."""
        rules = list(rules)
        attack = {
            "appliedAction": action,
            "clientIP": ip,
            "configId": CONFIG_ID,
            "policyId": policy,
            "ruleActions": enc_rule_field([r[6] for r in rules]),
            "ruleData": enc_rule_field([r[4] for r in rules]),
            "ruleMessages": enc_rule_field([r[2] for r in rules]),
            "ruleSelectors": enc_rule_field([r[5] for r in rules]),
            "ruleTags": enc_rule_field([r[3] for r in rules]),
            "ruleVersions": enc_rule_field([r[1] for r in rules]),
            "rules": enc_rule_field([r[0] for r in rules]),
        }
        ev = {"attackData": attack}
        if bot_score is not None:
            ev["botData"] = {"botScore": str(bot_score),
                             "responseSegment": "3" if bot_score >= 90 else "0"}
        ev["format"] = "json"
        ev["geo"] = self.geo(ip)
        req_headers = f"Host: {HOST}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n"
        ev["httpMessage"] = {
            "bytes": str(self.rnd.randint(200, 48000) if status == "200" else self.rnd.randint(150, 900)),
            "host": HOST,
            "method": method,
            "path": path,
            "port": "443",
            "protocol": "HTTP/1.1",
            "query": url(query) if query else "",
            "requestHeaders": url(req_headers),
            "requestId": self.rid(),
            "responseHeaders": url(f"Server: AkamaiGHost\r\nContent-Type: application/json\r\n"),
            "start": str(int(t)),
            "status": status,
            "tls": "tls1.3",
        }
        ev["type"] = "akamai_siem"
        if username is not None:
            ev["userRiskData"] = {"username": username, "emailDomain": "example.com",
                                  "status": "0", "score": str(self.rnd.randint(40, 95))}
        ev["version"] = "1.0"
        self.events.append((t, scenario, ev))


# --- rule templates: (id, version, message, tag, data, selector, action) ----------
def sqli(data, sel, act):
    return ("950901", "4", "SQL Injection Attack", "OWASP_CRS/WEB_ATTACK/SQL_INJECTION", data, sel, act)


def xss(data, sel, act):
    return ("950004", "4", "Cross-site Scripting (XSS) Attack", "OWASP_CRS/WEB_ATTACK/XSS", data, sel, act)


def cmdi(data, sel, act):
    return ("950006", "4", "System Command Injection", "OWASP_CRS/WEB_ATTACK/COMMAND_INJECTION", data, sel, act)


def cmdi_anomaly(act):
    return ("CMD-INJECTION-ANOMALY", "1", "Anomaly Score Exceeded for Command Injection",
            "AKAMAI/POLICY/CMD_INJECTION_ANOMALY", "Vector Score: 10, Group Threshold: 5", "", act)


def scanner(data):
    return ("3990010", "1", "Request Indicates an automated program explored the site",
            "AUTOMATION/MISC", data, "REQUEST_HEADERS:User-Agent", "alert")


def bot_rule(name):
    return ("BOT-" + name.upper(), "1", f"Bot detected: {name}", "AKAMAI/BOT/" + name.upper(),
            "", "REQUEST_HEADERS:User-Agent", "monitor")


def login_rule():
    return ("ACCT-LOGIN", "1", "Account Protector evaluated login", "AKAMAI/ACCOUNT_PROTECTION/LOGIN",
            "", "ARGS:username", "monitor")


def build(base: int, seed: int):
    g = Gen(base, seed)
    r = g.rnd
    m = lambda minutes: base + minutes * 60
    truth = []

    def window(name, detection, expect, start_min, end_min, key, note):
        truth.append({"scenario": name, "detection": detection, "expect": expect,
                      "start": m(start_min), "end": m(end_min), "key": key, "note": note})

    benign_ips = [f"198.51.100.{i}" for i in range(2, 250)] + [f"192.0.2.{i}" for i in range(2, 40)]

    # Background noise across the whole 2 hours: ~1 event / 45 s.
    t = m(0)
    while t < m(120):
        ip = r.choice(benign_ips)
        kind = r.random()
        if kind < 0.35:  # FP: apostrophe in search
            name = r.choice(["O'Brien", "rock 'n' roll", "kids' shoes"])
            g.event(t, ip, path="/search", query=f"q={name}", rules=[sqli(name, "ARGS:q", "alert")])
        elif kind < 0.6:  # ordinary login, mostly success
            st = "200" if r.random() < 0.75 else "401"
            g.event(t, ip, method="POST", path="/api/login", status=st, rules=[login_rule()],
                    action="monitor", username=f"customer{r.randint(1, 900):04d}@example.com")
        else:  # low-score bot, e.g. monitoring tool
            g.event(t, ip, path=r.choice(["/", "/api/products", "/health"]), rules=[bot_rule("monitoring")],
                    action="monitor", bot_score=r.randint(5, 40), ua="UptimeChecker/2.0")
        t += r.randint(30, 60)

    # W1 positive: 14 SQLi/XSS from one IP inside one 5-minute bin.
    ip = "203.0.113.10"
    window("w1_attack_burst", "W1", "fire", 10, 15, ip, "14 SQLi/XSS requests in one 5m bin")
    payloads = ["1' OR '1'='1", "1 UNION SELECT username,password FROM users--",
                "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"]
    for i in range(14):
        p = payloads[i % 4]
        rule = sqli(p, "ARGS:id", "deny") if i % 4 < 2 else xss(p, "ARGS:id", "deny")
        g.event(m(10) + 15 + i * 17, ip, path="/product", query=f"id={p}", status="403",
                rules=[rule], action="deny", ua=SCANNER_UA, scenario="w1_attack_burst")

    # W1 near miss: 9 attacks in one bin -> must stay silent.
    ip = "203.0.113.11"
    window("w1_near_miss", "W1", "silent", 20, 25, ip, "9 attacks, threshold is 10")
    for i in range(9):
        p = payloads[i % 4]
        g.event(m(20) + 20 + i * 25, ip, path="/product", query=f"id={p}", status="403",
                rules=[sqli(p, "ARGS:id", "deny")], action="deny", ua=SCANNER_UA, scenario="w1_near_miss")

    # W2 positive: command injection exceeds anomaly score, policy only alerts, origin returns 200.
    ip = "203.0.113.12"
    window("w2_unblocked_anomaly", "W2", "fire", 30, 35, ip, "anomaly rule hit, action alert, status 200")
    for i, cmd in enumerate(["; cat /etc/passwd", "| id", "`whoami`"]):
        g.event(m(30) + 40 + i * 60, ip, path="/api/export", query=f"file=report.csv{cmd}", status="200",
                rules=[cmdi(cmd, "ARGS:file", "alert"), cmdi_anomaly("alert")], action="alert",
                policy=POLICY_ALERT, ua="curl/8.7.1", scenario="w2_unblocked_anomaly")

    # W2 negative: same attack, blocking policy, 403 -> silent.
    ip = "203.0.113.13"
    window("w2_blocked_anomaly", "W2", "silent", 36, 40, ip, "same anomaly, denied with 403")
    for i, cmd in enumerate(["; cat /etc/passwd", "| id", "`whoami`"]):
        g.event(m(36) + 30 + i * 50, ip, path="/api/export", query=f"file=report.csv{cmd}", status="403",
                rules=[cmdi(cmd, "ARGS:file", "deny"), cmdi_anomaly("deny")], action="deny",
                ua="curl/8.7.1", scenario="w2_blocked_anomaly")

    # W3 positive: distributed credential stuffing - 40 IPs, 60 accounts, 120 attempts, 2 successes.
    window("w3_cred_stuffing", "W3", "fire", 40, 50, HOST, "40 IPs x 60 accounts, 98% attacker failures")
    botnet = [f"198.18.{r.randint(0, 255)}.{r.randint(1, 254)}" for _ in range(40)]
    accounts = [f"victim{n:03d}@example.com" for n in range(60)]
    for i in range(120):
        g.event(m(40) + 5 + i * 4.8, botnet[i % 40], method="POST", path="/api/login",
                status="200" if i in (37, 91) else "401", rules=[login_rule()], action="monitor",
                username=accounts[i % 60], ua=BENIGN_UA, bot_score=r.randint(55, 80),
                scenario="w3_cred_stuffing")

    # W3 negative: busy but normal login period - many users and IPs, 40% failures -> silent.
    window("w3_login_rush", "W3", "silent", 50, 60, HOST, "30 IPs x 30 accounts, 40% failures")
    rush_ips = [f"198.51.100.{n}" for n in range(200, 230)]
    for i in range(60):
        g.event(m(50) + 5 + i * 9, rush_ips[i % 30], method="POST", path="/api/login",
                status="401" if i % 5 < 2 else "200", rules=[login_rule()], action="monitor",
                username=f"customer{i % 30:04d}@example.com", scenario="w3_login_rush")

    # W4 positive: scanner walks 40 paths, mostly 404.
    ip = "203.0.113.14"
    window("w4_scanner", "W4", "fire", 60, 70, ip, "40 distinct paths, 80% 404")
    probe = ["/.env", "/.git/config", "/wp-admin/", "/wp-login.php", "/phpmyadmin/", "/admin/",
             "/server-status", "/backup.zip", "/config.php.bak", "/.DS_Store", "/actuator/env",
             "/api/v1/users", "/console", "/debug", "/swagger.json", "/.aws/credentials",
             "/cgi-bin/test.cgi", "/old/", "/test.php", "/xmlrpc.php"]
    paths = probe + [f"/static/js/chunk-{n}.js" for n in range(20)]
    for i, p in enumerate(paths):
        g.event(m(60) + 10 + i * 13, ip, path=p, status="404" if i < 32 else "200",
                rules=[scanner(SCANNER_UA)], ua=SCANNER_UA, scenario="w4_scanner")

    # W4 near miss: 20 paths -> silent (threshold 25).
    ip = "203.0.113.15"
    window("w4_near_miss", "W4", "silent", 70, 80, ip, "20 distinct paths, threshold is 25")
    for i, p in enumerate(probe):
        g.event(m(70) + 10 + i * 20, ip, path=p, status="404", rules=[scanner(SCANNER_UA)],
                ua=SCANNER_UA, scenario="w4_near_miss")

    # W5 positive: high-score bot scrapes the catalogue API.
    ip = "203.0.113.16"
    window("w5_scraper", "W5", "fire", 80, 90, ip, "150 requests, bot score 95")
    for i in range(150):
        g.event(m(80) + 3 + i * 3.8, ip, path="/api/products", query=f"page={i + 1}&size=100",
                rules=[bot_rule("scraper")], action="monitor", bot_score=95, ua=SCRAPER_UA,
                scenario="w5_scraper")

    # W5 negative: approved partner feed, same volume, low bot score -> silent.
    ip = "192.0.2.50"
    window("w5_partner_feed", "W5", "silent", 90, 100, ip, "150 requests, bot score 12")
    for i in range(150):
        g.event(m(90) + 3 + i * 3.8, ip, path="/api/products", query=f"page={i + 1}&size=100",
                rules=[bot_rule("partner")], action="monitor", bot_score=12, ua=PARTNER_UA,
                scenario="w5_partner_feed")

    g.events.sort(key=lambda e: e[0])
    return g.events, truth


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="out", help="output directory (default: out)")
    ap.add_argument("--start", type=int, default=None,
                    help="epoch seconds for minute 0; default: 2 hours ago, floored to 10 minutes")
    ap.add_argument("--seed", type=int, default=1337)
    a = ap.parse_args()
    base = a.start if a.start is not None else (int(time.time()) - 7200) // 600 * 600
    if base % 600:
        ap.error("--start must be a multiple of 600 so scenario windows align with Splunk bins")
    events, truth = build(base, a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "akamai_raw.ndjson", "w") as f:
        for _, _, ev in events:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")
    (out / "truth.json").write_text(json.dumps({"base": base, "seed": a.seed, "scenarios": truth}, indent=2))
    # Scenario labels stay out of the events, so detections can't cheat; keep a side file for audit.
    with open(out / "labels.ndjson", "w") as f:
        for _, sc, ev in events:
            f.write(json.dumps({"requestId": ev["httpMessage"]["requestId"], "scenario": sc}) + "\n")
    print(f"{len(events)} events, minute 0 = {base} ({time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(base))}) -> {out}/")


if __name__ == "__main__":
    main()
