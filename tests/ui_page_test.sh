#!/usr/bin/env bash
# tests/ui_page_test.sh — cheap guards on the single-file web UI page.
#
# index.html is CSS, HTML and vanilla JS in one file with no build step, so
# nothing else in the suite looks at it at all. These are the invariants worth
# catching by grep: the page never builds DOM from strings, the pairing reply
# (which carries a private key) is only ever fetched by POST, and a displayed
# pairing cannot be destroyed by a redraw.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PAGE="$ROOT/etc/proteus/ui/index.html"

# textContent only. The page renders operator-supplied strings (check URLs,
# CIDRs) and server-supplied ones (exit names, error text); through any of these
# that becomes script injection into a page whose CSP allows inline script.
# Written as patterns so this file does not contain the literals it forbids.
for bad in 'innerHTML' 'outerHTML' 'document\.write' 'insertAdjacentHTML'; do
  grep -qE "$bad" "$PAGE" && r=present || r=absent
  assert_eq "$r" absent "the page never uses ${bad//\\/}"
done

# The pairing response contains the router's private key: it must never be
# reachable by a URL that a browser will remember, prefetch or re-issue.
assert_eq "$(grep -c '/api/udm-peer' "$PAGE")" "1" "one and only one pairing call"
grep -q '"/api/udm-peer",{method:"POST"' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "and it is a POST"

# A generated pairing cannot be reissued identically, and renderKnobs()
# replaceChildren()s the pane it is displayed in. The poll fires every five
# seconds and "Save ranges" sits directly above "Generate configuration", so without
# this guard an operator who corrects a range loses the configuration.
grep -qF 'if(!knobsDrawn&&!pairingShown)' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "a displayed pairing suppresses the settings redraw"
grep -qF 'el("button",null,"Done, hide this")' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "and the operator's own action is what clears it"

# The Cloudflare check is a setting: in advisory a flag must not read as if the
# exit were out of use. A rename would otherwise pass every other check.
grep -qF 'The Cloudflare check is not required, so this exit still takes new devices.' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the flagged tooltip has an advisory wording"
grep -qF 'const takesNew=s=>passes(s)&&!tooLow(s);' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "an exit below the health floor does not count as taking new devices"
grep -qF '!(flagged(s)&&!advisory())' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "a flagged exit counts as out of use only in the mandatory tier"
grep -qF 'std.attainable&&std.tier!=="advisory"' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the few-exits-pass note is gated on the mandatory tier"

# The card shows the measured egress IP, and the mint-time IP until one lands.
grep -qF 'const ip=s.live_exit_ip||s.exit_ip;' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the exit lane prefers the live egress IP"
grep -qF '"not required":"required"' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the facts line says whether the Cloudflare check is required"

# The panel must work with no internet access and under its own CSP, so the
# page may load nothing: the font is embedded, and the CSP allows only that.
grep -qE '(src|href)="https?://|@import|url\((https?:|//)' "$PAGE" && r=present || r=absent
assert_eq "$r" absent "the page loads nothing from another host"
grep -qF 'url(data:font/woff2;base64,' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the font is embedded"
grep -qF "font-src data:;" "$ROOT/etc/proteus/bin/proteus-ui" && r=ok || r=fail
assert_eq "$r" ok "and the CSP allows an embedded font only"
grep -qF 'SIL Open Font License' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "the font's licence notice travels with it"

# Every trigger the backend records has a wording in the history table.
for trig in install scheduled manual health playability cf-canary cf-block custom-check dns-latency; do
  grep -qE "[{,\"[:space:]]$trig\"?:\"" "$PAGE" && r=ok || r=fail
  assert_eq "$r" ok "the history has words for the trigger $trig"
done
# Every setting group the schema can carry has a page to appear on.
python3 -c '
import re, sys
sys.path.insert(0, sys.argv[2])
import ui_logic
page = open(sys.argv[1]).read()
ids = set(re.findall(r"\[\"([a-z-]+)\",\"[A-Z]", page.split("const SECTIONS=")[1].split(";")[0]))
sys.exit(bool({k.group for k in ui_logic.KNOBS.values()} - ids - {"udm"}))' \
  "$PAGE" "$ROOT/etc/proteus/bin" && r=ok || r=fail
assert_eq "$r" ok "every setting group has a page"

# A gateway can have a single exit, and the dispatcher keeps using it.
assert_eq "$(grep -c 'alone(s)?' "$PAGE")" "2" "an exit with no other to take over is not said to take no devices"

# A rotation that the gateway refuses must say so, and every field has a name.
grep -qF '"Not started: "+failed[s.name]' "$PAGE" && r=ok || r=fail
assert_eq "$r" ok "a refused rotation shows the reason in the lane"
assert_eq "$(python3 - "$PAGE" <<'PY'
import re, sys
js = open(sys.argv[1]).read()
made = re.findall(r'(?:const )?(\w+)=el\("(?:input|select)"', js)
print(sum(1 for v in set(made) if v != "s" and not re.search(rf'\b{v}\.setAttribute\("aria-label"', js)))
PY
)" "0" "every input the page builds has a label"

# Syntax check. The page has no build step, so an error here would otherwise
# reach the gateway and blank the panel for everyone.
python3 -c '
import re, sys
page = open(sys.argv[1]).read()
m = re.search(r"<script>([\s\S]*)</script>", page)
if not m:
    sys.exit("no <script> block")
open(sys.argv[2], "w").write(m.group(1))' "$PAGE" "$TMP/page.js"
if command -v node >/dev/null 2>&1; then
  node --check "$TMP/page.js" 2>/dev/null && r=ok || r=fail
  assert_eq "$r" ok "the page script parses"
else
  echo "  - node not installed, skipping the parse check"
fi

summary
