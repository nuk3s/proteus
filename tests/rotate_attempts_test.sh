#!/usr/bin/env bash
# tests/rotate_attempts_test.sh — rotate-slot.sh with every external dependency
# stubbed: transient failures must not consume verdict attempts, the loop must
# stay bounded, the ledger must see every verdict and promotion, in the mandatory
# tier a canary failure is never promoted, and a promotion records the gate's verdict.
# The drain marker (drainlib.sh) must follow every end of a rotation.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
FIX="$TMP/fix"
mkdir -p "$TMP/bin" "$TMP/state" "$TMP/run" "$TMP/health" "$TMP/auto" "$FIX"
cp "$ROOT/etc/proteus/bin/checklib.sh" "$ROOT/etc/proteus/bin/ledger.py" \
   "$ROOT/etc/proteus/bin/history.sh" "$ROOT/etc/proteus/bin/drainlib.sh" "$TMP/bin/"

# proton-mint: pops the next endpoint from fix/mint.queue, writes a minimal
# conf, prints its path, logs its argv.
cat > "$TMP/bin/proton-mint" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FIX/mint.log"
# The drain phase at the moment of the mint: the marker must exist by then.
awk -F= '$1=="PHASE" {print $2; exit}' "$PROTEUS_DRAIN_DIR/proton-1.marker" >> "$FIX/mint.phase" 2>/dev/null
echo "${PROTEUS_PROTON_VERSION_CHECK_S:-unset}" >> "$FIX/mint.env"
slot=""; out=""; skey=""
while [ $# -gt 0 ]; do case "$1" in
  --slot) slot=$2; shift 2;; --out-dir) out=$2; shift 2;; --staging-key) skey=$2; shift 2;; *) shift;; esac; done
ep=$(head -n1 "$FIX/mint.queue"); sed -i '1d' "$FIX/mint.queue"
[ -n "$ep" ] || exit 2
f="$out/$slot-US-XX_${ep##*.}-$(date +%s%N).conf"
printf '# logical=US-XX#%s\n# exit_country=US\n# physical_domain=x.invalid\n[Interface]\n[Peer]\nEndpoint = %s:51820\n' "${ep##*.}" "$ep" > "$f"
[ -n "$skey" ] && [ ! -e "$FIX/no.staging" ] && { cat "$f"; echo "# key=$skey"; } > "$f.staging"
echo "$f"
EOF
# vpnns-up: records the staged endpoint so curl can answer the egress probe with it.
# fix/up.fail makes the promotion (the live slot, not staging) fail. Both
# stubs and sleep append to fix/events.log, which pins the order of teardown,
# settle, and promotion.
# fix/up.returned holds the second the live slot's vpnns-up.sh returned, the
# earliest the new exit's epoch may name.
cat > "$TMP/bin/vpnns-up.sh" <<'EOF'
#!/usr/bin/env bash
echo "up $1" >> "$FIX/events.log"
case "$2" in *.staging) k=$(sed -n "s/^# key=//p" "$2");; *) k=own;; esac; echo "$1 $k" >> "$FIX/keys.log"
[ "$1" = proton-1 ] && [ -e "$FIX/up.fail" ] && exit 1
awk '/^Endpoint/ {split($3,a,":"); print a[1]}' "$2" > "$FIX/current.exit"
[ "$1" = proton-1 ] && date +%s > "$FIX/up.returned"
exit 0
EOF
cat > "$TMP/bin/vpnns-down.sh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FIX/down.log"
echo "down $1" >> "$FIX/events.log"
exit 0
EOF
# ip: runs the command, and tells it which namespace it was asked for.
cat > "$TMP/bin/ip" <<'EOF'
#!/usr/bin/env bash
[ "$1" = "netns" ] && [ "$2" = "exec" ] && { export STUB_NS=$3; shift 3; exec "$@"; }
exit 0
EOF
# wg: every endpoint completes a handshake, except those listed in fix/dead.eps.
cat > "$TMP/bin/wg" <<'EOF'
#!/usr/bin/env bash
if grep -qxF "$(cat "$FIX/current.exit" 2>/dev/null)" "$FIX/dead.eps" 2>/dev/null; then
  echo "peer 0"
else
  echo "peer $(date +%s)"
fi
EOF
# curl: an endpoint listed in fix/noegress.eps completes the handshake but
# carries no traffic, so the egress probe dies the way it does on the gateway.
cat > "$TMP/bin/curl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *cdn-cgi/trace*)
    cat "$FIX/current.exit" >> "$FIX/trace.log"
    if grep -qxF "$(cat "$FIX/current.exit" 2>/dev/null)" "$FIX/noegress.eps" 2>/dev/null; then
      echo "curl: (35) TLS connect error: error:0A000126:SSL routines::unexpected eof while reading" >&2
      exit 35
    fi
    printf 'fl=12a34\nh=1.1.1.1\nip=%s\nts=1788470000\n' "$(cat "$FIX/current.exit")";;
  *checkip*) cat "$FIX/current.exit";;
  # fix/slow.eps lists "<endpoint> <bytes per second>"; everything else does 40 Mbps.
  *speed.cloudflare*)
    b=$(awk -v ep="$(cat "$FIX/current.exit" 2>/dev/null)" '$1==ep {print $2}' "$FIX/slow.eps" 2>/dev/null)
    printf '%s 1.0' "${b:-5000000}";;
  *) exit 0;;
esac
EOF
# reputation-probe: pops fix/probe.queue lines "rc|standing|of|baseline|canaries|checks|counts"
# (counts replaces the mandatory counts of the SUMMARY line)
# and prints the real trailer format. A canary value "class:quarantined" prints
# the fourth token: q=challenge:quarantined -> "CANARY q challenge quarantined".
# rc=sleep:N hangs for N seconds (via /bin/sleep, since `sleep` on PATH is
# stubbed to a no-op) so the caller's `timeout`, or a signal, can reap it.
cat > "$TMP/bin/reputation-probe.sh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FIX/probe.log"
line=$(head -n1 "$FIX/probe.queue"); sed -i '1d' "$FIX/probe.queue"
IFS='|' read -r rc standing of baseline canaries checks counts <<<"$line"
case "$rc" in sleep:*) exec /bin/sleep "${rc#sleep:}";; esac
IFS=',' read -ra cs <<<"$canaries"; for c in "${cs[@]}"; do v=${c#*=}; [ -n "$c" ] && echo "CANARY ${c%%=*} ${v/:/ }"; done
IFS=',' read -ra ks <<<"$checks";   for k in "${ks[@]}"; do [ -n "$k" ] && echo "CHECK ${k%%=*} ${k#*=}"; done
echo "STANDING $standing/$of"; echo "BASELINE $baseline"
echo "SUMMARY mandatory: ${counts:-pass=5 block=$rc error=0} | advisory: block=0"
if [ "$rc" = 0 ]; then echo "VERDICT PASS"; else echo "VERDICT FAIL (mandatory block signals present)"; fi
exit "$rc"
EOF
# proton-agent: logs "<netns> <argv>". A staged endpoint listed in
# fix/jailed.eps is hard-jailed, one in fix/agenterr.eps gets no answer, and
# everything else is connected.
# For the promoted slot (ns-proton-1) it also records, in fix/agent.snap,
# whether the exit epoch existed and the marker's phase at that moment: both
# must be written between vpnns-up.sh and the agent presentation.
cat > "$TMP/bin/proton-agent" <<'EOF'
#!/usr/bin/env bash
echo "${STUB_NS:-?} $*" >> "$FIX/agent.log"
if [ "${STUB_NS:-}" = ns-proton-1 ]; then
  e=no; [ -e "$HEALTH_DIR/.exit-epoch.proton-1" ] && e=yes
  ph=$(awk -F= '$1=="PHASE" {print $2; exit}' "$PROTEUS_DRAIN_DIR/proton-1.marker" 2>/dev/null)
  echo "epoch=$e phase=${ph:-none}" >> "$FIX/agent.snap"
fi
ep=$(cat "$FIX/current.exit" 2>/dev/null)
if [ "${STUB_NS:-}" != "ns-proton-1" ] && grep -qxF "$ep" "$FIX/jailed.eps" 2>/dev/null; then
  echo "state=hard-jailed code=86151 final desc=Not allowed to log on this server"; exit 1
fi
if grep -qxF "$ep" "$FIX/agenterr.eps" 2>/dev/null; then echo "error: timeout"; exit 2; fi
if grep -qxF "$ep" "$FIX/agentcrash.eps" 2>/dev/null; then
  printf 'Traceback (most recent call last):\nModuleNotFoundError: agent_logic\n'; exit 1
fi
echo "state=connected"
EOF
printf '#!/usr/bin/env bash\necho "$@" >> "$FIX/systemctl.log"\n' > "$TMP/bin/systemctl"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/logger"
printf '#!/usr/bin/env bash\necho "sleep $1" >> "$FIX/events.log"\nexit 0\n' > "$TMP/bin/sleep"
chmod +x "$TMP/bin"/*
export FIX

reset() {
  rm -rf "$TMP/state" "$TMP/run" "$TMP/health" "$TMP/auto" "$FIX"
  mkdir -p "$TMP/state" "$TMP/run" "$TMP/health" "$TMP/auto" "$FIX"
  : > "$FIX/mint.log"; : > "$FIX/systemctl.log"; : > "$FIX/mint.queue"; : > "$FIX/probe.queue"
  : > "$FIX/probe.log"; : > "$FIX/down.log"; : > "$FIX/agent.log"; : > "$FIX/trace.log"
  : > "$FIX/events.log"; : > "$FIX/mint.phase"; : > "$FIX/agent.snap"
  rm -rf "$TMP/ledger.jsonl" "$TMP/history.jsonl" "$TMP/drain"
  printf 'INSTANCE=proton-2\nFWMARK=0x2\nWG_ENDPOINT_IP=10.0.0.2\n' > "$TMP/state/proton-2.state"
  printf 'INSTANCE=proton-1\nFWMARK=0x1\nWG_ENDPOINT_IP=10.0.0.1\nWG_CONF=/x\n' > "$TMP/state/proton-1.state"
}
# The scenarios below are written against a 5/10 budget, so pin it here rather
# than tracking the shipped defaults; a later "$@" entry overrides these, so a
# scenario that names MAX_ATTEMPTS still gets what it asked for. The defaults
# themselves are asserted separately at the end of this file.
# ROT_TRIGGER picks the trigger file's content (default manual), and ROT_SLOT
# the argument. The drain settle is off unless a scenario asks for it.
run_rotation() { # run_rotation [VAR=val ...]
  echo "${ROT_TRIGGER:-manual}" > "$TMP/run/proton-1"
  RC=0
  env -u INVOCATION_ID PATH="$TMP/bin:$PATH" PROTEUS_BIN="$TMP/bin" PROTEUS_STATE_DIR="$TMP/state" \
      PROTEUS_RUN_DIR="$TMP/run" HEALTH_DIR="$TMP/health" AUTO_DIR="$TMP/auto" \
      PROTEUS_LOCAL_ENV="$TMP/none.env" PROTEUS_ENV_FILE="$TMP/none.env" \
      PROTEUS_LEDGER_FILE="$TMP/ledger.jsonl" \
      PROTEUS_HISTORY_FILE="$TMP/history.jsonl" PROTEUS_STREAMING_MIN_MBPS=1 RETRY_SLEEP=0 \
      PROTEUS_DRAIN_DIR="$TMP/drain" PROTEUS_DRAIN_SETTLE_S=0 \
      MAX_ATTEMPTS=5 MAX_TOTAL_ATTEMPTS=10 \
      "$@" bash "$ROOT/etc/proteus/bin/rotate-slot.sh" "${ROT_SLOT:-proton-1}" > "$TMP/out.log" 2>&1 || RC=$?
}
MARKER="$TMP/drain/proton-1.marker"
mfield() { awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$MARKER" 2>/dev/null; }
has_marker() { [[ -e "$MARKER" ]] && echo y || echo n; }
epoch_of() { awk -F= '$1=="EPOCH" {print $2; exit}' "$TMP/health/.exit-epoch.proton-1" 2>/dev/null; }
# event_line <regex>: line number of the first matching fix/events.log entry, or 0.
event_line() { local n; n=$(grep -nE -- "$1" "$FIX/events.log" | head -n1 | cut -d: -f1); echo "${n:-0}"; }
lines() { wc -l < "$1" | tr -d ' '; }
out_has() { grep -qF -- "$1" "$TMP/out.log" && echo y || echo n; }
hist_last() { tail -n1 "$TMP/history.jsonl" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['$1'])"; }
# grep -c prints 0 and exits 1 on no match, so the fallback must not echo a second 0.
ledger_count() { local n; n=$(grep -c "\"source\":\"$1\"" "$TMP/ledger.jsonl" 2>/dev/null) || true; echo "${n:-0}"; }
ledger_field() { grep "\"source\":\"$1\"" "$TMP/ledger.jsonl" | tail -n1 | python3 -c "import json,sys; print(json.load(sys.stdin)['$2'])"; }

echo "transient failures do not consume verdict attempts"
reset
printf '10.0.0.2\n10.0.0.3\n10.0.0.4\n' > "$FIX/mint.queue"
printf '1|3|4|PASS|discord.com=clean,www.patreon.com=challenge|youtube=clean\n0|4|4|PASS|discord.com=clean,www.patreon.com=clean|youtube=clean\n' > "$FIX/probe.queue"
echo 'CF_CLEAN=no' > "$TMP/health/.cf-state.proton-1"
echo 'PLAYABLE=no' > "$TMP/health/.playability-state.proton-1"
echo 2 > "$TMP/health/.livecheck-fails.proton-1.cf:x"
run_rotation PROTEUS_CF_QUARANTINE_MIN_EXITS=3 PROTEUS_CANARIES_FILE="$TMP/canaries.json"
assert_eq "$RC" "0" "rotation succeeded"
assert_eq "$(out_has 'attempt 1 (verdict 1/5)')" y "attempt 1 announced"
assert_eq "$(out_has 'collides with proton-2')" y "collision detected"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "collision did not consume a verdict attempt"
assert_eq "$(out_has 'attempt 3 (verdict 2/5)')" y "reputation FAIL consumed one"
assert_eq "$(hist_last outcome)" promoted "history outcome"
assert_eq "$(hist_last attempts)" 3 "history counts total attempts"
assert_eq "$(ledger_count gate)" 2 "two gate records (one fail, one pass)"
assert_eq "$(ledger_count promote)" 1 "one promote record"
assert_eq "$(ledger_field promote exit_ip)" 10.0.0.4 "promote record carries the exit"
assert_eq "$(ledger_field promote verdict)" pass "clean promotion is verdict pass"
assert_eq "$(grep -cx 'CF_CLEAN=yes' "$TMP/health/.cf-state.proton-1")" 1 \
  "a promotion whose gate saw every canary clean is cf ok at once"
assert_eq "$(grep -cx 'FAILING=' "$TMP/health/.cf-state.proton-1")" 1 "nothing failing"
assert_eq "$(grep -c '^AT=[0-9][0-9]*$' "$TMP/health/.cf-state.proton-1")" 1 "verdict is time-stamped"
[[ -e "$TMP/health/.playability-state.proton-1" ]] && r=present || r=absent
assert_eq "$r" absent "stale playability verdict removed on a clean promotion"
[[ -e "$TMP/health/.livecheck-fails.proton-1.cf:x" ]] && r=present || r=absent
assert_eq "$r" absent "live-check failure counters do not outlive the exit they counted"
assert_eq "$(grep -cxF 'kill --kill-who=main --signal=HUP proteus-dispatcher.service' "$FIX/systemctl.log")" 1 \
  "promotion HUPs the dispatcher's main process only (not its nft children or ExecStartPre)"
assert_eq "$(sed -n 2p "$FIX/mint.log" | grep -c -- '--attempt 1')" 1 "second mint still attempt 1 (collision was transient)"
assert_eq "$(sed -n 3p "$FIX/mint.log" | grep -c -- '--attempt 2')" 1 "third mint is verdict attempt 2"
# The slot's own current server is excluded too: both tunnels would carry this
# slot's one persistent key, and Proton rebinds the peer to the newer one.
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--exclude-endpoints 10.0.0.1,10.0.0.2')" 1 "own and sibling endpoints excluded at mint"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- "--ledger $TMP/ledger.jsonl")" 1 "ledger path passed to mint"
# Mint tiers exits against the same standard the gate applies, so it has to read
# the same basket and the same quarantine threshold; the defaults are not
# guaranteed to match what the operator configured.
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--quarantine-min-exits 3')" 1 "quarantine threshold passed to mint"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- "--canaries-file $TMP/canaries.json")" 1 "canary basket passed to mint"
# In the advisory tier the canaries are shadow data, so they must not steer the
# draw either. Mint has to know the tier to leave them out.
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--cf-tier mandatory')" 1 "the default tier mandatory is passed to mint"

echo "advisory tier: a candidate with a flagged canary promotes and the card shows the flag"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|3|4|PASS|a=clean,b=clean,c=clean,d=challenge|\n' > "$FIX/probe.queue"
echo 'CF_CLEAN=yes' > "$TMP/health/.cf-state.proton-1"
run_rotation PROTEUS_CF_TIER=advisory
assert_eq "$RC" "0" "promoted"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--cf-tier advisory')" 1 "the advisory tier is passed to mint"
assert_eq "$(hist_last outcome)" promoted "history says promoted"
assert_eq "$(ledger_field gate verdict)" pass "the gate record is a pass"
assert_eq "$(ledger_field promote verdict)" pass "the promote record is a pass"
assert_eq "$(grep -cx 'CF_CLEAN=no' "$TMP/health/.cf-state.proton-1")" 1 "the flagged canary is recorded"
assert_eq "$(grep -cx 'FAILING=d' "$TMP/health/.cf-state.proton-1")" 1 "the flagged canary is named"
assert_eq "$(grep -c '^AT=[0-9][0-9]*$' "$TMP/health/.cf-state.proton-1")" 1 "verdict is time-stamped"

echo "mandatory tier: a quarantined canary's challenge does not flag a promotion"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|3|3|PASS|a=clean,b=clean,c=clean,q=challenge:quarantined|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(grep -cx 'CF_CLEAN=yes' "$TMP/health/.cf-state.proton-1")" 1 "cf ok, as before PROTEUS_CF_TIER came back"
assert_eq "$(grep -cx 'FAILING=' "$TMP/health/.cf-state.proton-1")" 1 "nothing failing"
assert_eq "$(grep '"source":"gate"' "$TMP/ledger.jsonl" | tail -n1 \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['canaries'].get('q'))")" challenge \
  "the gate record still carries the quarantined result (it is how the canary recovers)"

echo "only challenge and block classes flag a promotion"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|2|2|PASS|a=clean,b=clean,x=,y=weird|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(grep -cx 'CF_CLEAN=yes' "$TMP/health/.cf-state.proton-1")" 1 \
  "an empty or unknown canary class never writes a flag"
assert_eq "$(grep -cx 'FAILING=' "$TMP/health/.cf-state.proton-1")" 1 "nothing failing"

echo "a flagged canary outranks an unreached one, and every flagged canary is named"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|1|4|PASS|a=clean,b=transport,c=block-1020,d=challenge,e=not-cloudflare|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_CF_TIER=advisory
assert_eq "$RC" "0" "promoted"
assert_eq "$(grep -cx 'CF_CLEAN=no' "$TMP/health/.cf-state.proton-1")" 1 "flagged, not unchecked"
assert_eq "$(grep -cx 'FAILING=c,d' "$TMP/health/.cf-state.proton-1")" 1 \
  "only challenge and block classes are named, not transport or not-cloudflare"

echo "the loop is bounded whatever the failure mix"
reset
printf '10.0.0.2\n10.0.0.2\n10.0.0.2\n10.0.0.2\n' > "$FIX/mint.queue"
run_rotation MAX_TOTAL_ATTEMPTS=3
assert_eq "$RC" "2" "all-fail exit code"
assert_eq "$(out_has 'no promotable candidate after 3 attempts (0 verdicts)')" y "bound reported"
assert_eq "$(hist_last outcome)" all-fail "history all-fail"
assert_eq "$(wc -l < "$FIX/mint.log" | tr -d ' ')" 3 "exactly three mints"

echo "a candidate that fails only the canaries is never promoted"
reset
printf '10.0.0.5\n10.0.0.6\n' > "$FIX/mint.queue"
printf '1|2|4|PASS|a=clean,b=clean,c=challenge,d=challenge|\n1|3|4|PASS|a=clean,b=clean,c=clean,d=challenge|\n' > "$FIX/probe.queue"
printf 'CF_CLEAN=no\nAT=7\nFAILING=d\n' > "$TMP/health/.cf-state.proton-1"
run_rotation MAX_ATTEMPTS=2
assert_eq "$RC" "2" "all-fail"
assert_eq "$(hist_last outcome)" all-fail "history all-fail"
assert_eq "$(lines "$FIX/mint.log")" 2 "no extra mint after the budget"
assert_eq "$(ledger_count promote)" 0 "nothing promoted"
assert_eq "$(grep -cx 'AT=7' "$TMP/health/.cf-state.proton-1")" 1 \
  "the current exit keeps its verdict (the rotation saw nothing about it)"
assert_eq "$(grep -c 'stepping down' "$TMP/out.log" || true)" 0 "no step-down"

echo "a promotion whose gate could not reach a canary is cf unchecked"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|2|3|PASS|a=clean,b=clean,c=transport|\n' > "$FIX/probe.queue"
printf 'CF_CLEAN=no\nAT=7\nFAILING=c\n' > "$TMP/health/.cf-state.proton-1"
run_rotation
assert_eq "$RC" "0" "promoted"
[[ -e "$TMP/health/.cf-state.proton-1" ]] && r=present || r=absent
assert_eq "$r" absent "no verdict: the old exit's flag is gone and nothing claims cf ok"
assert_eq "$(ledger_field promote verdict)" pass "promote record is a pass"

echo "a promotion with no active canary at the gate is cf ok by default"
reset
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|0|0|PASS|a=not-cloudflare|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(grep -cx 'CF_CLEAN=yes' "$TMP/health/.cf-state.proton-1")" 1 "no active canary is still cf ok"
assert_eq "$(out_has 'no active canary at the gate; proton-1 is cf ok by default')" y "the default is logged"

# A root user ignores directory modes, so this case cannot run as root.
if (( $(id -u) != 0 )); then
  echo "a promotion that cannot write the cf verdict still completes"
  reset
  printf '10.0.0.9\n' > "$FIX/mint.queue"
  printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
  chmod 555 "$TMP/health"
  run_rotation
  chmod 755 "$TMP/health"
  assert_eq "$RC" "0" "promoted"
  assert_eq "$(hist_last outcome)" promoted "history says promoted"
  assert_eq "$(out_has 'could not write the cf verdict for proton-1')" y "the failed write is logged"
  [[ -e "$TMP/health/.cf-state.proton-1" ]] && r=present || r=absent
  assert_eq "$r" absent "no verdict file was left behind"
fi

echo "a throughput reject consumes a verdict attempt"
reset
printf '10.0.0.8\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation MAX_ATTEMPTS=1 PROTEUS_STREAMING_MIN_MBPS=500
assert_eq "$RC" "2" "all-fail"
assert_eq "$(out_has 'rejecting exit')" y "throughput reject logged"
assert_eq "$(out_has '(1 verdicts)')" y "counted as a verdict"
assert_eq "$(ledger_count gate)" 1 "the reject reached the ledger"
assert_eq "$(ledger_field gate verdict)" fail \
    "a slow exit is a fail, so mint does not re-draw it as known-good for 24h"

echo "a probe that outruns PROBE_TIMEOUT_S is transient, not a verdict"
reset
printf '10.0.0.3\n10.0.0.4\n' > "$FIX/mint.queue"
printf 'sleep:5|0|0||\n0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROBE_TIMEOUT_S=1
assert_eq "$RC" "0" "rotation still succeeded"
assert_eq "$(out_has 'reputation probe timed out')" y "timeout logged"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "timeout did not consume a verdict attempt"
assert_eq "$(hist_last outcome)" promoted "next candidate decides the outcome"

echo "a probe that exits with neither verdict is transient, not a verdict"
reset
printf '10.0.0.3\n10.0.0.4\n' > "$FIX/mint.queue"
printf '2|0|0||\n0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation still succeeded"
assert_eq "$(out_has 'reputation probe error (rc=2)')" y "the fault is logged as a fault"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "a broken probe did not consume a verdict attempt"
assert_eq "$(ledger_count gate)" 1 "no ledger record for a run that produced no verdict"

echo "every sibling endpoint is excluded at mint"
reset
printf 'INSTANCE=proton-3\nFWMARK=0x3\nWG_ENDPOINT_IP=10.0.0.3\n' > "$TMP/state/proton-3.state"
printf '10.0.0.9\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation succeeded"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--exclude-endpoints 10.0.0.1,10.0.0.2,10.0.0.3')" 1 "own endpoint and both siblings excluded at mint"

echo "the slot's own current server is discarded, not staged"
reset
printf '10.0.0.1\n10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "the next candidate still promotes"
assert_eq "$(out_has "candidate is the slot's current server")" y "own-server collision logged"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "it consumed no verdict attempt"
assert_eq "$(lines "$FIX/probe.log")" 1 "the discarded candidate never reached the probe"
assert_eq "$(ledger_count gate)" 1 "and left no ledger record"

echo "a mint failure is transient"
reset
run_rotation MAX_TOTAL_ATTEMPTS=2
assert_eq "$RC" "2" "all-fail"
assert_eq "$(out_has 'no promotable candidate after 2 attempts (0 verdicts)')" y "mint failure consumed no verdict attempt"
assert_eq "$(hist_last outcome)" all-fail "history all-fail"
assert_eq "$(lines "$FIX/probe.log")" 0 "no candidate ever reached the probe"

echo "the wall-clock deadline stops the loop before it starts"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation ROTATION_DEADLINE_S=0
assert_eq "$RC" "2" "all-fail"
assert_eq "$(out_has 'deadline reached after')" y "deadline logged"
assert_eq "$(hist_last attempts)" 0 "no attempt was made"
assert_eq "$(lines "$FIX/mint.log")" 0 "no mint call"

echo "a TERM mid-attempt tears down staging and exits 143"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf 'sleep:3|0|0||\n' > "$FIX/probe.queue"
echo manual > "$TMP/run/proton-1"
env PATH="$TMP/bin:$PATH" PROTEUS_BIN="$TMP/bin" PROTEUS_STATE_DIR="$TMP/state" \
    PROTEUS_RUN_DIR="$TMP/run" HEALTH_DIR="$TMP/health" AUTO_DIR="$TMP/auto" \
    PROTEUS_LOCAL_ENV="$TMP/none.env" PROTEUS_ENV_FILE="$TMP/none.env" \
    PROTEUS_LEDGER_FILE="$TMP/ledger.jsonl" \
    PROTEUS_HISTORY_FILE="$TMP/history.jsonl" PROTEUS_STREAMING_MIN_MBPS=1 RETRY_SLEEP=0 \
    PROTEUS_DRAIN_DIR="$TMP/drain" PROTEUS_DRAIN_SETTLE_S=0 \
    bash "$ROOT/etc/proteus/bin/rotate-slot.sh" proton-1 > "$TMP/out.log" 2>&1 &
rot_pid=$!
# Wait until staging is up and the probe is running, so the signal lands with a
# tunnel to clean up. Bash defers the trap until the probe child returns.
for _ in $(seq 1 200); do [[ -s "$FIX/probe.log" ]] && break; sleep 0.05; done
kill -TERM "$rot_pid"
trc=0; wait "$rot_pid" || trc=$?
assert_eq "$trc" 143 "TERM exits 143"
assert_eq "$(out_has 'terminated by signal')" y "signal logged"
assert_eq "$(grep -c 'proton-1-s' "$FIX/down.log")" 1 "staging torn down by the trap"
assert_eq "$(mfield PHASE)" probation "the trap moves the drain marker to probation"
assert_eq "$(mfield OUTCOME)" killed "a TERM is recorded as killed"

echo "the shipped attempt budget"
# Transients stopped consuming verdict attempts, so the budget buys eight real
# verdicts rather than eight failures of any kind. run_rotation pins 5/10 above.
assert_eq "$(grep -c 'MAX_ATTEMPTS="${MAX_ATTEMPTS:-8}"' "$ROOT/etc/proteus/bin/rotate-slot.sh")" 1 \
    "MAX_ATTEMPTS defaults to 8"
assert_eq "$(grep -c 'MAX_TOTAL_ATTEMPTS="${MAX_TOTAL_ATTEMPTS:-14}"' "$ROOT/etc/proteus/bin/rotate-slot.sh")" 1 \
    "MAX_TOTAL_ATTEMPTS defaults to 14"

echo "an endpoint that gives no handshake is skipped by later mints"
# A handshake failure is not a verdict, so it leaves no ledger record and the
# draw returned the same dead server again and again (59 of 119 staging attempts
# on 2026-12-03). The failure is noted in the health directory, which every
# slot's rotation reads, and passed to the next mints.
reset
echo 10.0.0.9 > "$FIX/dead.eps"
printf '10.0.0.9\n10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation succeeded on the second candidate"
assert_eq "$(out_has 'no handshake in 20s')" y "the dead endpoint gave no handshake"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--skip-endpoints' || true)" 0 "first mint has nothing to skip"
assert_eq "$(sed -n 2p "$FIX/mint.log" | grep -c -- '--skip-endpoints 10.0.0.9' || true)" 1 "second mint skips the dead endpoint"
assert_eq "$(grep -cE '^[0-9]+ 10\.0\.0\.9$' "$TMP/health/.no-handshake" || true)" 1 "the failure is noted once"
assert_eq "$(ledger_count gate)" 1 "the handshake failure wrote no ledger record"

echo "an endpoint that completes the handshake but carries no traffic is skipped too"
# A Proton Ultra server holds a session in a jail when the certificate lacks the
# account's "vpn-ultra" group (December 2026): the handshake completes and every
# flow is dropped, so the egress probe fails with a TLS EOF. That failure is no
# verdict either, and nothing else remembered it, so the draw handed one Ultra
# server back about 320 times on 2026-12-19, and that day's rotations spent all
# 14 attempts on it.
reset
echo 10.0.0.9 > "$FIX/noegress.eps"
printf '10.0.0.9\n10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation succeeded on the second candidate"
assert_eq "$(out_has 'egress probe failed')" y "the endpoint failed the egress probe"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "the failure consumed no verdict attempt"
assert_eq "$(sed -n 2p "$FIX/mint.log" | grep -c -- '--skip-endpoints 10.0.0.9' || true)" 1 \
  "second mint skips the endpoint that carried no traffic"
assert_eq "$(grep -cE '^[0-9]+ 10\.0\.0\.9$' "$TMP/health/.no-handshake" || true)" 1 "the failure is noted once"
assert_eq "$(ledger_count gate)" 1 "the egress failure wrote no ledger record"

echo "a candidate the agent reports jailed is skipped before the egress probe"
# Proton's Ultra servers hard-jail a session whose certificate lacks the
# account's groups (agent code 86151). Asking the agent turns a 12 s egress
# timeout into a 2 s answer with the reason, and the endpoint is skipped like
# one that gave no handshake.
reset
echo 10.0.0.9 > "$FIX/jailed.eps"
printf '10.0.0.9\n10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation succeeded on the second candidate"
assert_eq "$(out_has 'agent: state=hard-jailed code=86151 final desc=Not allowed to log on this server — discarding')" y \
  "the jail and its reason are logged"
assert_eq "$(grep -c '10\.0\.0\.9' "$FIX/trace.log" || true)" 0 "the jailed candidate never reached the egress probe"
assert_eq "$(out_has 'attempt 2 (verdict 1/5)')" y "the jail consumed no verdict attempt"
assert_eq "$(sed -n 2p "$FIX/mint.log" | grep -c -- '--skip-endpoints 10.0.0.9' || true)" 1 "second mint skips it"
assert_eq "$(grep -cE '^[0-9]+ 10\.0\.0\.9$' "$TMP/health/.no-handshake" || true)" 1 "the skip is noted once"
assert_eq "$(ledger_count gate)" 1 "the jail wrote no ledger record"

echo "an agent that gives no answer leaves the decision to the egress probe"
reset
echo 10.0.0.4 > "$FIX/agenterr.eps"
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(out_has 'agent check gave no answer (error: timeout, rc=2); the egress probe decides')" y "the error is logged"
assert_eq "$(grep -c '10\.0\.0\.4' "$FIX/trace.log" || true)" 1 "the egress probe ran"
[[ -e "$TMP/health/.no-handshake" ]] && r=present || r=absent
assert_eq "$r" absent "an agent error skips nothing"

echo "an agent that crashes with status 1 is an error, not a jail"
# Exit status 1 alone is not a jail answer. A missing module or a traceback
# must not put a healthy server on the skip list every slot shares.
reset
echo 10.0.0.4 > "$FIX/agentcrash.eps"
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(out_has 'agent check gave no answer (Traceback (most recent call last):, rc=1); the egress probe decides')" y \
  "logged as an error with its first line"
assert_eq "$(grep -c '10\.0\.0\.4' "$FIX/trace.log" || true)" 1 "the egress probe ran"
[[ -e "$TMP/health/.no-handshake" ]] && r=present || r=absent
assert_eq "$r" absent "nothing is skip-listed"

echo "the certificate is presented in staging and again on the promoted tunnel"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "promoted"
assert_eq "$(grep -cxF 'ns-proton-1-s --slot staging --domain x.invalid' "$FIX/agent.log")" 1 \
  "staging presents the staging key's certificate with the server's domain"
assert_eq "$(grep -cxF 'ns-proton-1 --slot proton-1 --domain x.invalid' "$FIX/agent.log")" 1 \
  "the live tunnel presents it after promotion"
assert_eq "$(out_has 'agent: state=connected')" y "the answer is logged"
# The live presentation follows vpnns-up.sh, which has already put the slot
# back in service; it does not gate clients. It must follow the bring-up, or
# there would be no live session to present to.
up_ln=$(grep -n '"$BIN"/vpnns-up.sh "$SLOT" "$good_conf"' "$ROOT/etc/proteus/bin/rotate-slot.sh" | head -n1 | cut -d: -f1)
agent_ln=$(grep -n 'agent_present "ns-\$SLOT"' "$ROOT/etc/proteus/bin/rotate-slot.sh" | head -n1 | cut -d: -f1)
assert_eq "$(( ${up_ln:-999999} < ${agent_ln:-0} ? 1 : 0 ))" 1 "the live presentation follows the promoted bring-up"

echo "the skip list is shared, expires, and is pruned"
reset
now=$(date +%s)
printf '%s 10.0.0.9\n%s 10.0.0.8\nnot a line\n%s 10.0.0.9\n' "$((now - 60))" "$((now - 30000))" "$((now - 30))" > "$TMP/health/.no-handshake"
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$RC" "0" "rotation succeeded"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -cE -- '--skip-endpoints 10\.0\.0\.9$' || true)" 1 \
  "a failure that another run noted is passed once, and the expired one is not passed"
assert_eq "$(grep -c '10\.0\.0\.8' "$TMP/health/.no-handshake" || true)" 0 "the expired entry is pruned"
assert_eq "$(grep -c 'not a line' "$TMP/health/.no-handshake" || true)" 0 "a malformed line is pruned"
assert_eq "$(grep -c '10\.0\.0\.9' "$TMP/health/.no-handshake" || true)" 2 "entries inside the window are kept"

echo "PROTEUS_NOHS_SKIP_S=0 turns the skip list off"
reset
echo 10.0.0.9 > "$FIX/dead.eps"
printf '%s 10.0.0.7\n' "$(date +%s)" > "$TMP/health/.no-handshake"
printf '10.0.0.9\n10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation PROTEUS_NOHS_SKIP_S=0
assert_eq "$RC" "0" "rotation succeeded"
assert_eq "$(grep -c -- '--skip-endpoints' "$FIX/mint.log" || true)" 0 "no mint is told to skip anything"
assert_eq "$(grep -c '10\.0\.0\.9' "$TMP/health/.no-handshake" || true)" 0 "no failure is noted"
assert_eq "$(grep -c -- 'NOHS_SKIP_S="${PROTEUS_NOHS_SKIP_S:-21600}"' "$ROOT/etc/proteus/bin/rotate-slot.sh")" 1 \
    "the skip window defaults to six hours"

echo "the version-check interval in the operator's overlay reaches proton-mint"
# proton-mint reads PROTEUS_PROTON_VERSION_CHECK_S from its environment, and
# rotate-slot.sh sources the overlay without exporting it.
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$(sed -n 1p "$FIX/mint.env")" unset "nothing is exported when the overlay does not set it"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|discord.com=clean|youtube=clean\n' > "$FIX/probe.queue"
echo 'PROTEUS_PROTON_VERSION_CHECK_S=0' > "$TMP/local.env"
run_rotation PROTEUS_LOCAL_ENV="$TMP/local.env"
assert_eq "$(sed -n 1p "$FIX/mint.env")" 0 "the overlay's value is exported to proton-mint"

echo "the egress probe needs no resolver"
# A staging namespace resolves through the tunnel it is testing, and some exits
# never answer; the probe must stay on an IP literal.
assert_eq "$(grep -c 'checkip.amazonaws.com' "$ROOT/etc/proteus/bin/rotate-slot.sh" || true)" 0 \
    "rotate-slot.sh no longer resolves checkip.amazonaws.com"
assert_eq "$(grep -c 'https://1.1.1.1/cdn-cgi/trace' "$ROOT/etc/proteus/bin/rotate-slot.sh")" 1 \
    "the egress probe fetches the trace endpoint by IP literal"

echo "the cf verdict is written after the new exit is recorded"
# A live check of the old exit discards its result once .meta names a new
# EXIT_IP, so the verdict must land after that write.
meta_ln=$(grep -n '^} > "\$meta"' "$ROOT/etc/proteus/bin/rotate-slot.sh" | head -n1 | cut -d: -f1)
# shellcheck disable=SC2016  # the pattern is the literal source text, not an expansion.
cf_ln=$(grep -nF '> "$HEALTH_DIR/.cf-state.$SLOT.tmp"' "$ROOT/etc/proteus/bin/rotate-slot.sh" | head -n1 | cut -d: -f1)
assert_eq "$(( ${cf_ln:-0} > ${meta_ln:-999999} ? 1 : 0 ))" 1 "the verdict write follows the .meta write"

echo "step-down is gone"
# CF_TIER and --cf-tier are legitimate again; the pattern must not match them.
assert_eq "$(grep -ciE 'CF_FALLBACK|step-?down|target-entry' "$ROOT/etc/proteus/bin/rotate-slot.sh" || true)" 0 \
    "rotate-slot.sh has no step-down, fallback or target entry left"

echo "drain: a paused rotation or bad arguments leave no marker"
reset
touch "$TMP/state/rotation-paused"
ROT_TRIGGER=scheduled run_rotation
assert_eq "$RC" 0 "paused run exits 0"
assert_eq "$(out_has 'rotation paused; skipping')" y "it was the pause that stopped it"
assert_eq "$(has_marker)" n "no marker for a paused run"
rm -f "$TMP/state/rotation-paused"
ROT_SLOT=bogus run_rotation
assert_eq "$RC" 1 "bad slot exits 1"
assert_eq "$(find "$TMP/drain" -type f 2>/dev/null | wc -l | tr -d ' ')" 0 "no marker for bad arguments"

echo "drain: the marker says draining before the first mint, and a promotion ends in probation"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation INVOCATION_ID=abc123
assert_eq "$RC" 0 "promoted"
assert_eq "$(head -n1 "$FIX/mint.phase")" draining "the first mint ran with the slot draining"
assert_eq "$(mfield ID)" abc123 "the marker's ID is the unit's INVOCATION_ID"
assert_eq "$(mfield TRIGGER)" manual "the trigger is recorded"
assert_eq "$(mfield PHASE)" probation "probation after the promotion"
assert_eq "$(mfield OUTCOME)" promoted "OUTCOME=promoted"
ep=$(epoch_of)
[[ "$ep" =~ ^[0-9]+$ ]] && r=ok || r=bad
assert_eq "$r" ok ".exit-epoch holds an epoch"
assert_eq "$(mfield SINCE)" "$ep" "SINCE equals the exit epoch"
cf_at=$(sed -n 's/^AT=//p' "$TMP/health/.cf-state.proton-1")
(( ${cf_at:-0} >= ${ep:-999999999999} )) && r=ok || r=bad
assert_eq "$r" ok "the gate's cf verdict is stamped at or after SINCE"
up_at=$(cat "$FIX/up.returned" 2>/dev/null)
(( ${ep:-0} >= ${up_at:-999999999999} )) && r=ok || r=bad
assert_eq "$r" ok "the exit epoch is not older than vpnns-up.sh's return ($ep >= $up_at)"
assert_eq "$(head -n1 "$FIX/agent.snap" 2>/dev/null)" "epoch=yes phase=probation" \
  "the exit epoch and the probation are written before the agent presentation"
assert_eq "$(out_has 'drain: proton-1 draining')" y "the drain start is logged"

echo "drain: without INVOCATION_ID the ID is <epoch>-<pid>"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation
[[ "$(mfield ID)" =~ ^[0-9]+-[0-9]+$ ]] && r=ok || r=bad
assert_eq "$r" ok "fallback ID shape"

echo "drain: an all-fail rotation ends in probation with OUTCOME=all-fail"
reset
run_rotation MAX_TOTAL_ATTEMPTS=1
assert_eq "$RC" 2 "all-fail"
assert_eq "$(mfield PHASE)" probation "probation"
assert_eq "$(mfield OUTCOME)" all-fail "OUTCOME=all-fail"
[[ -e "$TMP/health/.exit-epoch.proton-1" ]] && r=present || r=absent
assert_eq "$r" absent "no exit epoch: the exit did not change"

echo "drain: a failed promotion (exit 5) leaves killed"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
touch "$FIX/up.fail"
run_rotation
assert_eq "$RC" 5 "promote failed"
assert_eq "$(mfield PHASE)" probation "probation"
assert_eq "$(mfield OUTCOME)" killed "OUTCOME=killed"

echo "drain: PROTEUS_DRAIN=off writes no marker but still writes the exit epoch"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_DRAIN=off
assert_eq "$RC" 0 "promoted"
assert_eq "$(has_marker)" n "no marker"
[[ "$(epoch_of)" =~ ^[0-9]+$ ]] && r=ok || r=bad
assert_eq "$r" ok ".exit-epoch written"

# A root user ignores directory modes, so this case cannot run as root.
if (( $(id -u) != 0 )); then
  echo "drain: a marker that cannot be written does not stop the rotation"
  reset
  printf '10.0.0.4\n' > "$FIX/mint.queue"
  printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
  mkdir -p "$TMP/drain"; chmod 555 "$TMP/drain"
  run_rotation
  chmod 755 "$TMP/drain"
  assert_eq "$RC" 0 "promoted anyway"
  assert_eq "$(out_has 'WARN: could not start the drain for proton-1')" y "the failure is logged"
  assert_eq "$(has_marker)" n "no marker"
fi

echo "drain: the settle runs after staging teardown and before the promotion"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_DRAIN_SETTLE_S=900
assert_eq "$RC" 0 "promoted"
# The EXIT trap tears staging down once more after the promotion, so the
# teardown that matters is the event right before the settle.
settle_ln=$(event_line '^sleep [0-9]{3}$')
assert_eq "$(sed -n "$((settle_ln > 1 ? settle_ln - 1 : 1))p" "$FIX/events.log")" "down proton-1-s" \
  "the settle follows the staging teardown"
assert_eq "$(sed -n "$((settle_ln + 1))p" "$FIX/events.log")" "up proton-1" \
  "the promotion follows the settle"
assert_eq "$(out_has 'drain: waiting')" y "the wait is logged"

echo "drain: a gateway with one slot does not settle, because its clients have nowhere to go"
reset
mkdir -p "$TMP/aside"; for f in "$TMP"/state/proton-*.state; do [[ "$f" == */proton-1.state ]] || mv "$f" "$TMP/aside/"; done
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_DRAIN_SETTLE_S=900
mv "$TMP"/aside/* "$TMP/state/"
assert_eq "$RC $(event_line '^sleep [0-9]{3}$')" "0 0" "promoted at once"

echo "drain: the settle is skipped for TRIGGER=health, a degraded slot, and no marker"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
ROT_TRIGGER=health run_rotation PROTEUS_DRAIN_SETTLE_S=900
assert_eq "$RC" 0 "promoted"
assert_eq "$(event_line '^sleep [0-9]{3}$')" 0 "no settle for a health rotation"
assert_eq "$(mfield TRIGGER)" health "the marker still records the trigger"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
printf 'STATUS=degraded\n' > "$TMP/health/proton-1.state"
run_rotation PROTEUS_DRAIN_SETTLE_S=900
assert_eq "$RC" 0 "promoted"
assert_eq "$(event_line '^sleep [0-9]{3}$')" 0 "no settle when the old exit is degraded"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"
printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_DRAIN=off PROTEUS_DRAIN_SETTLE_S=900
assert_eq "$RC" 0 "promoted"
assert_eq "$(event_line '^sleep [0-9]{3}$')" 0 "no settle without a marker"

echo "the installer's country and minimum speed reach the rotation"
# proteus.env holds what the installer was given. Without it every install would
# mint US exits and demand 25 Mbps whatever proteus.conf says.
reset
printf 'PROTEUS_PROTON_COUNTRY=CH\nPROTEUS_STREAMING_MIN_MBPS=500\n' > "$TMP/installer.env"
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_STREAMING_MIN_MBPS= PROTEUS_ENV_FILE="$TMP/installer.env" MAX_ATTEMPTS=1
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--country CH')" 1 "the country is passed to mint"
assert_eq "$(out_has 'throughput 40.0 Mbps < 500')" y "the minimum speed applies"
reset
printf 'PROTEUS_PROTON_COUNTRY=CH   # Switzerland\nPROTEUS_STREAMING_MIN_MBPS=500   # a comment\n' > "$TMP/commented.env"
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_STREAMING_MIN_MBPS= PROTEUS_ENV_FILE="$TMP/commented.env" MAX_ATTEMPTS=1
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--country CH')" 1 "a comment after the country does not hide it"
assert_eq "$(out_has 'throughput 40.0 Mbps < 500')" y "nor does one after the speed let a slow exit pass"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_STREAMING_MIN_MBPS=fast MAX_ATTEMPTS=1
assert_eq "$(out_has 'throughput 40.0 Mbps >= 25')" y "a speed that is no number falls back to 25"
reset
printf 'PROTEUS_PROTON_COUNTRY=NL\nPROTEUS_STREAMING_MIN_MBPS=2\n' > "$TMP/local.env"
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation PROTEUS_ENV_FILE="$TMP/installer.env" PROTEUS_LOCAL_ENV="$TMP/local.env"
assert_eq "$(sed -n 1p "$FIX/mint.log" | grep -c -- '--country NL')" 1 "the operator's overlay wins"
assert_eq "$(out_has 'throughput 40.0 Mbps >= 2')" y "for the speed too"
reset
printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"
run_rotation
assert_eq "$(grep -c -- '--country' "$FIX/mint.log" || true)" 0 "with no setting, proton-mint keeps its own default"

# --- the staging key ------------------------------------------------------------
# The live tunnel loses traffic while its key is also in use on a second server,
# so a candidate is tested with the gateway's spare key.
one_pass() { reset; printf '10.0.0.4\n' > "$FIX/mint.queue"; printf '0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"; }
keys() { tr '\n' ';' < "$FIX/keys.log"; }
echo "staging key: the candidate is tested with it and promoted with the slot's own key"
one_pass; run_rotation
assert_eq "$RC $(keys)" "0 proton-1-s staging;proton-1 own;" "the live slot never gets the staging key"
assert_eq "$(grep -c 'ns-proton-1-s .*--slot staging' "$FIX/agent.log")" 1 "in staging the agent sees the staging key's certificate"
assert_eq "$(grep -c '^ns-proton-1 .*--slot proton-1' "$FIX/agent.log")" 1 "on the live slot it sees the slot's own"
assert_eq "$(find "$TMP/auto" -name '*.staging' | wc -l | tr -d ' ')" 0 "no staging conf is left behind"
echo "staging key: one rotation at a time"
one_pass; exec 7>"$TMP/run/staging-key.lock"; flock -n 7; run_rotation; exec 7>&-
assert_eq "$RC $(keys)" "0 proton-1-s own;proton-1 own;" "a rotation that finds it taken uses the slot's own key"
echo "staging key: an account without room for it"
reset; printf '10.0.0.4\n10.0.0.5\n' > "$FIX/mint.queue"; touch "$FIX/no.staging"
printf '1|3|4|PASS|a=challenge|\n0|4|4|PASS|a=clean|\n' > "$FIX/probe.queue"; run_rotation
assert_eq "$RC $(keys)" "0 proton-1-s own;proton-1-s own;proton-1 own;" "the slot's own key takes over"
assert_eq "$(grep -c -- '--staging-key' "$FIX/mint.log")" 1 "and the key is asked for once, not on every attempt"
echo "staging key: off, or with no live tunnel to protect"
one_pass; run_rotation PROTEUS_STAGING_KEY=off
assert_eq "$(keys)" "proton-1-s own;proton-1 own;" "PROTEUS_STAGING_KEY=off"
one_pass; rm -f "$TMP/state/proton-1.state"; run_rotation
assert_eq "$(keys)" "proton-1-s own;proton-1 own;" "a slot that has no exit yet"

# --- the initial mint's fallback ----------------------------------------------
# PROTEUS_INITIAL_MINT=1 comes from the installer only. A slot that has never had
# an exit then takes the best candidate that had a working tunnel, marked
# PROVISIONAL, instead of staying empty.
fresh_slot() { reset; rm -f "$TMP/state/proton-1.state"; }
meta() { sed -n "s/^$1=//p" "$TMP/state/proton-1.meta" 2>/dev/null; }
confs() { find "$TMP/auto" -maxdepth 1 -type f -name '*.conf' | wc -l | tr -d ' '; }

echo "initial mint: a slow exit beats an exit that fails its checks"
fresh_slot
printf '10.0.0.5\n10.0.0.4\n10.0.0.3\n10.0.0.6\n' > "$FIX/mint.queue"
printf '%s\n' '1|3|4|PASS|a=challenge|youtube=clean' '0|4|4|PASS|a=clean|youtube=clean' \
  '0|4|4|PASS|a=clean|youtube=clean' '1|3|4|PASS|a=challenge|youtube=clean' > "$FIX/probe.queue"
printf '10.0.0.3 1500000\n10.0.0.4 1250000\n' > "$FIX/slow.eps"
run_rotation PROTEUS_INITIAL_MINT=1 PROTEUS_STREAMING_MIN_MBPS=25 MAX_ATTEMPTS=4
assert_eq "$RC" 0 "promoted"
assert_eq "$(meta EXIT_IP)" 10.0.0.3 "the faster of the two slow exits wins"
assert_eq "$(meta PROVISIONAL)" speed "the reason is the speed"
assert_eq "$(meta LOGICAL_NAME)" 'US-XX#3' "the sidecar describes the promoted exit"
assert_eq "$(confs)" 1 "the losers' confs are deleted"
assert_eq "$(grep -c 'Endpoint = 10.0.0.3:' "$(readlink "$TMP/auto/proton-1.conf")")" 1 "the stable link names the winner"
assert_eq "$(cat "$TMP/health/.tp-seed.proton-1")" 12.0 "the health seed is the winner's own speed"
assert_eq "$(grep -cx 'CF_CLEAN=yes' "$TMP/health/.cf-state.proton-1")" 1 "its canaries were clean, and the verdict says so"
assert_eq "$(hist_last outcome) $(hist_last trigger)" "promoted install" "history says promoted, by the install"
assert_eq "$(grep -c '"verdict":"pass"' "$TMP/ledger.jsonl" || true)" 0 "the ledger holds no pass"
assert_eq "$(ledger_field promote exit_ip)" 10.0.0.3 "the promotion itself is recorded"
assert_eq "$(ledger_field promote verdict)" fail "but not as a pass"
assert_eq "$(has_marker)" n "a slot with no clients does not drain"
assert_eq "$(out_has 'PROVISIONAL')" y "the log names the exit provisional"

echo "initial mint: the fewest failed checks win, and the verdict is truthful"
fresh_slot
printf '10.0.0.5\n10.0.0.6\n10.0.0.7\n' > "$FIX/mint.queue"
printf '%s\n' '1|2|4|PASS|a=challenge,b=block-1020|youtube=clean,github=clean|pass=5 block=2 error=0' \
  '1|3|4|PASS|a=clean,b=challenge|youtube=clean,github=clean|pass=6 block=1 error=0' \
  '1|4|4|FAIL|a=clean,b=clean|youtube=error,github=block|pass=5 block=1 error=1' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1 MAX_ATTEMPTS=3
assert_eq "$RC" 0 "promoted"
assert_eq "$(meta EXIT_IP)" 10.0.0.6 "one failed check beats two"
assert_eq "$(meta PROVISIONAL)" canary "the reason is the canary"
assert_eq "$(grep -cx 'CF_CLEAN=no' "$TMP/health/.cf-state.proton-1")" 1 "the verdict says flagged"
assert_eq "$(grep -cx 'FAILING=b' "$TMP/health/.cf-state.proton-1")" 1 "and names this exit's canary, not the last candidate's"
assert_eq "$(out_has 'cf ok is not required')" n "the log does not claim that cf ok is off"
assert_eq "$(cat "$TMP/health/.tp-seed.proton-1")" "" "an unmeasured exit has an empty seed"

echo "initial mint: every reason is named once"
fresh_slot
printf '10.0.0.5\n' > "$FIX/mint.queue"
printf '%s\n' '1|2|4|FAIL|a=challenge,b=block-1020|youtube=block,custom:x.invalid=block-1005,reddit=block|pass=4 block=4 error=0' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1 MAX_ATTEMPTS=1
assert_eq "$(meta PROVISIONAL)" canary,youtube,check "canary, youtube, and check"
assert_eq "$(grep -cx 'FAILING=a,b,x.invalid' "$TMP/health/.cf-state.proton-1")" 1 "a check's Cloudflare block flags the exit as a live check would"
fresh_slot
printf '10.0.0.5\n' > "$FIX/mint.queue"
printf '%s\n' '1|4|4|FAIL|a=clean|youtube=clean,reddit=block|pass=3 block=0 error=0' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1 MAX_ATTEMPTS=1
assert_eq "$(meta PROVISIONAL)" check "a failure that no single check explains is still named"
fresh_slot
printf '10.0.0.5\n' > "$FIX/mint.queue"
printf '%s\n' '1|3|4|FAIL|a=challenge|youtube=block|pass=4 block=1 error=0' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1 PROTEUS_CF_TIER=advisory MAX_ATTEMPTS=1
assert_eq "$(meta PROVISIONAL)" youtube "in the advisory tier a canary is no reason"

echo "initial mint: a candidate without a working tunnel is never eligible"
fresh_slot
echo 10.0.0.9 > "$FIX/dead.eps"; echo 10.0.0.8 > "$FIX/noegress.eps"
printf '10.0.0.9\n10.0.0.8\n10.0.0.7\n10.0.0.6\n' > "$FIX/mint.queue"
printf '%s\n' '2|0|0||' '1|0|0|FAIL||youtube=transport|pass=0 block=0 error=5' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1 MAX_TOTAL_ATTEMPTS=4
assert_eq "$RC" 2 "all-fail"
assert_eq "$(confs)" 0 "no conf is left behind"
[[ -e "$TMP/state/proton-1.meta" ]] && r=present || r=absent
assert_eq "$r" absent "nothing was promoted"
assert_eq "$(hist_last outcome)" all-fail "history all-fail"

echo "initial mint: a candidate that passes is an ordinary promotion"
fresh_slot
printf '10.0.0.5\n10.0.0.4\n' > "$FIX/mint.queue"
printf '%s\n' '1|3|4|PASS|a=challenge|youtube=clean' '0|4|4|PASS|a=clean|youtube=clean' > "$FIX/probe.queue"
run_rotation PROTEUS_INITIAL_MINT=1
assert_eq "$RC" 0 "promoted"
assert_eq "$(meta EXIT_IP)" 10.0.0.4 "the passing candidate wins"
assert_eq "$(grep -c '^PROVISIONAL' "$TMP/state/proton-1.meta" || true)" 0 "no PROVISIONAL line"
assert_eq "$(ledger_field promote verdict)" pass "recorded as a pass"
assert_eq "$(confs)" 1 "the held candidate's conf is deleted"

echo "a later strict promotion clears PROVISIONAL, and a strict failure keeps it"
reset
echo 'PROVISIONAL=speed' > "$TMP/state/proton-1.meta"
printf '10.0.0.5\n' > "$FIX/mint.queue"; echo '1|3|4|PASS|a=challenge|youtube=clean' > "$FIX/probe.queue"
run_rotation MAX_ATTEMPTS=1
assert_eq "$RC" 2 "a rotation stays strict"
assert_eq "$(meta PROVISIONAL)" speed "the exit stays, and so does its mark"
printf '10.0.0.4\n' > "$FIX/mint.queue"; echo '0|4|4|PASS|a=clean|youtube=clean' > "$FIX/probe.queue"
run_rotation
assert_eq "$(grep -c '^PROVISIONAL' "$TMP/state/proton-1.meta" || true)" 0 "the strict promotion rewrote the sidecar"

echo "the fallback needs a slot without an exit, and the installer's own request"
for live in state conf; do
  fresh_slot
  if [[ $live == state ]]; then printf 'WG_ENDPOINT_IP=10.0.0.1\n' > "$TMP/state/proton-1.state"
  else echo x > "$TMP/auto/proton-1.conf"; fi
  printf '10.0.0.5\n' > "$FIX/mint.queue"; echo '1|3|4|PASS|a=challenge|youtube=clean' > "$FIX/probe.queue"
  run_rotation PROTEUS_INITIAL_MINT=1 MAX_ATTEMPTS=1
  assert_eq "$RC" 2 "a slot with a $live file stays strict"
  assert_eq "$(has_marker)" y "and drains as usual"
done
fresh_slot
echo 'PROTEUS_INITIAL_MINT=1' > "$TMP/local.env"
printf '10.0.0.5\n' > "$FIX/mint.queue"; echo '1|3|4|PASS|a=challenge|youtube=clean' > "$FIX/probe.queue"
run_rotation PROTEUS_LOCAL_ENV="$TMP/local.env" MAX_ATTEMPTS=1
assert_eq "$RC" 2 "a line in the overlay does not turn it on for scheduled rotations"

summary
