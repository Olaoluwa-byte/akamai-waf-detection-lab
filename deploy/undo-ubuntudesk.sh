#!/bin/bash
# Reverses setup-ubuntudesk.sh. Run as root. Removes the app, its index data, the drop folder,
# and akamai_waf from the claude_readonly role, then restarts Splunk.
set -euo pipefail
SPLUNK_HOME=${SPLUNK_HOME:-/opt/splunk}; AUTH=$SPLUNK_HOME/etc/system/local/authorize.conf
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
python3 - "$AUTH" <<'PY'
import re, sys
p = sys.argv[1]; out = []; in_role = False
for l in open(p).read().split("\n"):
    if l.strip().startswith("["): in_role = (l.strip() == "[role_claude_readonly]")
    m = re.match(r"\s*srchIndexesAllowed\s*=\s*(.*)$", l)
    if in_role and m:
        l = "srchIndexesAllowed = " + ";".join(i for i in m.group(1).split(";") if i and i != "akamai_waf")
    out.append(l)
open(p, "w").write("\n".join(out))
PY
systemctl stop Splunkd
rm -rf "$SPLUNK_HOME/etc/apps/akamai_waf_detections" "$SPLUNK_HOME/var/lib/splunk/akamai_waf" /srv/akamai_waf_drop
systemctl start Splunkd
echo "undone"
