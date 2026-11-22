#!/usr/bin/env bash
# tests/slot_egress_test.sh — slot-warmup.sh live egress refresh: each pass
# re-measures one slot's public egress IP into $HEALTH_DIR/<slot>.egress, so the
# UI card shows what a site sees and not the mint-time EXIT_IP snapshot.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/etc/proteus/bin/slot-warmup.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
FIX="$TMP/fix"; mkdir -p "$TMP/bin" "$TMP/health" "$FIX"
export FIX

cat > "$TMP/bin/ip" <<'EOF'
#!/usr/bin/env bash
[ "$1" = "netns" ] && [ "$2" = "exec" ] && { shift 3; exec "$@"; }
exit 0
EOF
# timeout passes straight through to the command it wraps.
printf '#!/usr/bin/env bash\nshift; exec "$@"\n' > "$TMP/bin/timeout"
# curl prints the trace fixture; a missing fixture is a failed fetch.
cat > "$TMP/bin/curl" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do echo "$a"; done > "$FIX/curl.args"
[ -r "$FIX/trace" ] || exit 7
cat "$FIX/trace"
EOF
cat > "$TMP/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = "is-active" ]; then
  case "$2" in *"@$(cat "$FIX/rotating" 2>/dev/null).service") echo activating;; *) echo inactive;; esac
  exit 3
fi
EOF
chmod +x "$TMP/bin"/*
export PATH="$TMP/bin:$PATH"

FN="$TMP/fn.sh"
grep -E '^EGRESS_URL=' "$SRC" > "$FN" || true
for f in _rotating probe_exit_ip eg_oldest_slot _write_egress refresh_egress; do
  sed -n "/^$f()/,/^}/p" "$SRC" >> "$FN"
done
run() { HEALTH_DIR="$TMP/health" bash -c '. '"$FN"'; '"$1"; }
sidecar() { awk -F= -v k="$2" '$1==k {print $2}' "$TMP/health/$1.egress" 2>/dev/null || true; }

echo "the egress probe asks Cloudflare's trace endpoint by IP literal (no resolver)"
[[ "$(sed -n 's/^EGRESS_URL="\(.*\)"$/\1/p' "$SRC")" =~ ^https://[0-9.]+/cdn-cgi/trace$ ]] && r=ok || r=fail
assert_eq "$r" ok "EGRESS_URL is an IP-literal trace URL"

echo "probe_exit_ip reads the ip= line"
printf 'fl=1\nh=1.1.1.1\nip=198.51.100.7\nts=1\n' > "$FIX/trace"
assert_eq "$(run 'probe_exit_ip ns-proton-1')" "198.51.100.7" "the trace's ip"
printf 'ip=198.51.100.7\ncurl: (28) timeout\nip=198.51.100.8\n' > "$FIX/trace"
assert_eq "$(run 'probe_exit_ip ns-proton-1')" "198.51.100.8" "after a retry the last ip= wins"
printf '<html>captive</html>\n' > "$FIX/trace"
assert_eq "$(run 'probe_exit_ip ns-proton-1')" "" "no ip= line -> empty"
rm -f "$FIX/trace"
assert_eq "$(run 'probe_exit_ip ns-proton-1')" "" "a failed fetch -> empty"

echo "refresh_egress records the reading and when it was taken"
printf 'ip=198.51.100.7\n' > "$FIX/trace"
before=$(date +%s)
run 'refresh_egress proton-1' || true
assert_eq "$(sidecar proton-1 LIVE_EXIT_IP)" "198.51.100.7" "LIVE_EXIT_IP written"
at=$(sidecar proton-1 EGRESS_AT)
(( ${at:-0} >= before )) && r=ok || r=fail
assert_eq "$r" ok "EGRESS_AT is the measurement time"
rm -f "$FIX/trace"
run 'refresh_egress proton-1' || true
assert_eq "$(sidecar proton-1 LIVE_EXIT_IP)" "" "a failed reading clears the IP (the card falls back to the mint-time IP)"
[[ -n "$(sidecar proton-1 EGRESS_AT)" ]] && r=ok || r=fail
assert_eq "$r" ok "a failed reading still stamps EGRESS_AT, so the slot is not re-probed every pass"
assert_eq "$(find "$TMP/health" -name '*.tmp' | wc -l)" "0" "no temp file left behind"

echo "eg_oldest_slot picks the slot measured longest ago"
rm -f "$TMP/health"/*.egress
printf 'LIVE_EXIT_IP=198.51.100.1\nEGRESS_AT=300\n' > "$TMP/health/proton-1.egress"
printf 'LIVE_EXIT_IP=198.51.100.2\nEGRESS_AT=100\n' > "$TMP/health/proton-2.egress"
assert_eq "$(run 'eg_oldest_slot "proton-1 proton-2 proton-3"')" "proton-3" "a slot with no reading goes first"
printf 'LIVE_EXIT_IP=198.51.100.3\nEGRESS_AT=500\n' > "$TMP/health/proton-3.egress"
assert_eq "$(run 'eg_oldest_slot "proton-1 proton-2 proton-3"')" "proton-2" "then the oldest reading"
echo proton-2 > "$FIX/rotating"
assert_eq "$(run 'eg_oldest_slot "proton-1 proton-2 proton-3"')" "proton-1" "a rotating slot is skipped"
rm -f "$FIX/rotating"
printf 'EGRESS_AT=garbage\n' > "$TMP/health/proton-3.egress"
assert_eq "$(run 'eg_oldest_slot "proton-1 proton-2 proton-3"')" "proton-3" "a malformed stamp counts as never measured"
assert_eq "$(run 'eg_oldest_slot ""')" "" "no slots -> nothing"

echo "the warmup pass refreshes one slot per pass, in the background"
grep -qF 'eg_slot=$(eg_oldest_slot "$slot_list")' "$SRC" && r=ok || r=fail
assert_eq "$r" ok "one slot is picked per pass"
grep -qE '^\[\[ -n "\$eg_slot" \]\] && refresh_egress "\$eg_slot" &$' "$SRC" && r=ok || r=fail
assert_eq "$r" ok "its refresh runs in the background"

summary
