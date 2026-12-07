#!/bin/bash
# One-time setup on the Splunk host. Run as root: sudo bash setup-ubuntudesk.sh <staged app dir> <drop-folder owner>
# 1. installs the akamai_waf_detections app (creates index akamai_waf, saved searches disabled)
# 2. creates /srv/akamai_waf_drop (owner: given user, group: splunk) for one-shot loading
# 3. adds akamai_waf to the claude_readonly role's searchable indexes (backup kept)
# 4. restarts Splunk
# Undo: deploy/undo-ubuntudesk.sh
set -euo pipefail
APP_SRC=${1:?staged app dir}; DROP_OWNER=${2:?user that drops files}
SPLUNK_HOME=${SPLUNK_HOME:-/opt/splunk}; APPS=$SPLUNK_HOME/etc/apps; AUTH=$SPLUNK_HOME/etc/system/local/authorize.conf
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
if [[ -e $APPS/akamai_waf_detections ]]; then echo "app already installed: $APPS/akamai_waf_detections - not overwriting"; exit 1; fi
echo "== installing app"
cp -r "$APP_SRC" "$APPS/akamai_waf_detections"; chown -R splunk:splunk "$APPS/akamai_waf_detections"
echo "== drop folder"
install -d -o "$DROP_OWNER" -g splunk -m 2770 /srv/akamai_waf_drop
echo "== role claude_readonly"
cp -p "$AUTH" "$AUTH.bak-akamai-waf-$(date +%Y%m%d%H%M%S)"
python3 - "$AUTH" <<'PY'
import re, sys
p = sys.argv[1]; lines = open(p).read().split("\n"); out = []; in_role = False; done = False
for l in lines:
    s = l.strip()
    if s.startswith("["): in_role = (s == "[role_claude_readonly]")
    m = re.match(r"\s*srchIndexesAllowed\s*=\s*(.*)$", l)
    if in_role and m:
        idx = [i for i in m.group(1).split(";") if i]
        if "akamai_waf" not in idx: idx.append("akamai_waf")
        l = "srchIndexesAllowed = " + ";".join(idx); done = True
    out.append(l)
if not done: sys.exit("no srchIndexesAllowed line in [role_claude_readonly] - edit the role in Splunk Web instead")
open(p, "w").write("\n".join(out))
PY
grep -A8 '^\[role_claude_readonly\]' "$AUTH"
echo "== restarting Splunk"
systemctl restart Splunkd
for i in $(seq 1 60); do curl -sk -o /dev/null https://127.0.0.1:8089 && break; sleep 2; done
echo "done: app installed, drop folder /srv/akamai_waf_drop, role updated, Splunk restarted"
