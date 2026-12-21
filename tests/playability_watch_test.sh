#!/usr/bin/env bash
# tests/playability_watch_test.sh
#
# rotate-slot.sh gates a CANDIDATE on playability, but an exit that passed can be
# bot-gated days later and nothing noticed: the ongoing health probe pulls from a
# CDN, which a bot-gated exit serves perfectly. These tests pin the re-check that
# closes that gap — including the two things most likely to be "simplified" later:
# it must NOT touch slot health, and it must not rotate on a single blip.
# A run that overlaps a rotation describes no exit, so it is skipped or
# discarded, and a slot in probation gets a few quick fetches (probation_pl_slots).
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/health" "$TMP/run" "$TMP/state"

# ip: `netns exec <ns> <cmd...>` runs <cmd...> locally so curl is our stub.
cat > "$TMP/bin/ip" <<'IPEOF'
#!/usr/bin/env bash
[ "$1" = "netns" ] && [ "$2" = "exec" ] && { shift 3; exec "$@"; }
exit 0
IPEOF
# curl: body comes from BODY_FILE, or empty to simulate an unreachable exit.
# FETCH_META_IP and FETCH_EPOCH stand for a rotation that lands during the
# fetch: the first rewrites .meta's EXIT_IP, the second writes an exit epoch
# later than the run's start. FETCH_ROTATING marks the unit active.
cat > "$TMP/bin/curl" <<'CURLEOF'
#!/usr/bin/env bash
echo fetch >> "${CURL_LOG}"
[ -n "${FETCH_META_IP:-}" ] && printf 'EXIT_IP=%s\n' "$FETCH_META_IP" > "${STATE_DIR_T}/proton-1.meta"
# The epoch lands strictly after the run's start and is not in the future, as a
# real promotion's is: wait for the next second, then stamp it.
if [ -n "${FETCH_EPOCH:-}" ]; then
  t0=$(date +%s); while [ "$(date +%s)" = "$t0" ]; do sleep 0.05; done
  printf 'EPOCH=%s\n' "$(date +%s)" > "${HEALTH_DIR_T}/.exit-epoch.proton-1"
fi
[ -n "${FETCH_ROTATING:-}" ] && echo activating > "${UNIT_STATE_FILE}"
[ -n "${BODY_FILE:-}" ] && [ -r "${BODY_FILE}" ] && cat "${BODY_FILE}"
exit 0
CURLEOF
# systemctl: logs every call. `is-active` answers from UNIT_STATE_FILE
# (inactive when the file is absent), so _rotating can be steered.
cat > "$TMP/bin/systemctl" <<'SCEOF'
#!/usr/bin/env bash
echo "$@" >> "${SYSTEMCTL_LOG}"
if [ "$1" = is-active ]; then cat "${UNIT_STATE_FILE}" 2>/dev/null || echo inactive; fi
exit 0
SCEOF
cat > "$TMP/bin/logger" <<'LGEOF'
#!/usr/bin/env bash
shift 2 2>/dev/null; echo "$*" >> "${LOGGER_LOG}"
LGEOF
chmod +x "$TMP/bin"/*
export PATH="$TMP/bin:$PATH"
export SYSTEMCTL_LOG="$TMP/systemctl.log" LOGGER_LOG="$TMP/logger.log" CURL_LOG="$TMP/curl.log"
export UNIT_STATE_FILE="$TMP/unit.state" STATE_DIR_T="$TMP/state" HEALTH_DIR_T="$TMP/health"
export PROTEUS_DRAIN_DIR="$TMP/drain"
: > "$SYSTEMCTL_LOG"; : > "$LOGGER_LOG"; : > "$CURL_LOG"

OK_BODY="$TMP/ok.html";   printf 'x%.0s' $(seq 5000) > "$OK_BODY"
printf '{"playabilityStatus":{"status":"OK","x":1}}' >> "$OK_BODY"
GATED="$TMP/gated.html";  printf 'x%.0s' $(seq 5000) > "$GATED"
printf '{"playabilityStatus":{"status":"LOGIN_REQUIRED"}} Sign in to confirm you are not a bot' >> "$GATED"

SRC="$ROOT/etc/proteus/bin/slot-warmup.sh"
# The helpers playability_check calls, pulled out of the real script.
fns() { local n; for n in "$@"; do sed -n "/^$n() {/,/^}/p" "$SRC"; done; }
HELPERS=$(fns _health_get _meta_get _rotating _exit_epoch _probation_retry_due _probation_too_early)

# Run just the playability_check function out of the real script.
run_check() { # run_check <body-file|""> [fails-seed]
  local body="$1" seed="${2:-}"
  [[ -n "$seed" ]] && echo "$seed" > "$TMP/health/.playability-fails.proton-1"
  BODY_FILE="$body" HEALTH_DIR="$TMP/health" LOG_TAG=slot-warmup \
  PROTEUS_PLAYABILITY_FAILS=2 PROTEUS_PLAYABILITY_ROT_COOLDOWN="${COOLDOWN:-3600}" \
  HELPERS="$HELPERS" bash -c '
    HEALTH_DIR='"$TMP"'/health; LOG_TAG=slot-warmup; STATE_DIR='"$TMP"'/state; RUN_DIR='"$TMP"'/run
    PLAYABILITY_UA=ua; PLAYABILITY_URL=http://x/; PLAYABILITY_TIMEOUT_S=5
    PLAYABILITY_MUST_CONTAIN='"'"'"playabilityStatus":{"status":"OK"'"'"'
    PLAYABILITY_FAILS_BEFORE_ROTATE=2
    PLAYABILITY_ROT_COOLDOWN=${PROTEUS_PLAYABILITY_ROT_COOLDOWN}
    PROBATION_RETRY_S=${RETRY_S:-600}
    source '"$ROOT"'/etc/proteus/bin/drainlib.sh
    eval "$HELPERS"
    # pull the function body out of the real script so the test tracks the source
    eval "$(sed -n "/^playability_check()/,/^}/p" '"$ROOT"'/etc/proteus/bin/slot-warmup.sh)"
    playability_check proton-1' 2>/dev/null
}
fails() { cat "$TMP/health/.playability-fails.proton-1" 2>/dev/null || echo 0; }
# Only starts count: is-active calls reach the stub as well now.
rotations() { local n; n=$(grep -c '^start --no-block proteus-rotate-slot@proton-1' "$SYSTEMCTL_LOG" 2>/dev/null) || true; echo "${n:-0}"; }
verdict() { awk -F= -v k="$1" '$1==k {print $2; exit}' "$TMP/health/.playability-state.proton-1" 2>/dev/null; }

echo "a playable exit is a no-op"
run_check "$OK_BODY"
assert_eq "$(fails)" "0" "playable -> fail counter stays 0"
assert_eq "$(rotations)" "0" "playable -> no rotation"

echo "one failure is not enough to rotate (a blip must not move a healthy exit)"
run_check "$GATED"
assert_eq "$(fails)" "1" "first failure counted"
assert_eq "$(rotations)" "0" "one failure -> still no rotation"

echo "two consecutive failures rotate the slot out"
run_check "$GATED"
assert_eq "$(rotations)" "1" "second failure -> rotation triggered"
assert_eq "$(fails)" "0" "counter reset after triggering"
grep -q 'bot-gated' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "bot-gating named in the log, not just 'failed'"
assert_eq "$(cat "$TMP/run/proton-1" 2>/dev/null)" "playability" "trigger file names the playability watch"

echo "recovery clears the counter"
run_check "$OK_BODY" 1
assert_eq "$(fails)" "0" "a good result resets a partial streak"
grep -q 'playability recovered' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "recovery is logged"

echo "an unreachable exit is counted but reported as transport, not reputation"
: > "$LOGGER_LOG"
run_check "" 0
assert_eq "$(fails)" "1" "empty body counts as a failure"
grep -q 'unreachable' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "unreachable is distinguished from bot-gated in the log"

echo "cooldown throttles repeat rotations"
: > "$SYSTEMCTL_LOG"
echo "$(date +%s)" > "$TMP/health/.live-lastrot.proton-1"
run_check "$GATED" 1     # would otherwise hit the threshold and rotate
assert_eq "$(rotations)" "0" "within cooldown -> no rotation"
grep -q 'on cooldown' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "cooldown is logged"

echo "the pause flag suppresses it like every other rotation path"
: > "$SYSTEMCTL_LOG"; rm -f "$TMP/health/.live-lastrot.proton-1"
mkdir -p "$TMP/state"
if [[ -w /etc/proteus/state ]] 2>/dev/null; then echo "  - skipped (would touch real state dir)"; else
  # the function reads a fixed path; assert the guard exists in the source instead
  grep -q 'rotation-paused' <(sed -n '/^playability_check()/,/^}/p' "$ROOT/etc/proteus/bin/slot-warmup.sh") && r=ok || r=fail
  assert_eq "$r" ok "playability_check honours /etc/proteus/state/rotation-paused"
fi

echo "the verdict carries the run's start and the exit it described"
printf 'EXIT_IP=198.51.100.7\n' > "$TMP/state/proton-1.meta"
before=$(date +%s)
run_check "$OK_BODY" 0
assert_eq "$(verdict PLAYABLE)" yes "PLAYABLE=yes"
assert_eq "$(verdict EXIT_IP)" 198.51.100.7 "EXIT_IP is the .meta value at the start"
st=$(verdict STARTED_AT)
[[ "$st" =~ ^[0-9]+$ ]] && (( st >= before )) && r=ok || r=bad
assert_eq "$r" ok "STARTED_AT is the run's start ($st)"
[[ "$(verdict AT)" =~ ^[0-9]+$ ]] && r=ok || r=bad
assert_eq "$r" ok "AT keeps its meaning"

echo "a slot that is rotating is skipped without a fetch"
cp "$TMP/health/.playability-state.proton-1" "$TMP/snap"
: > "$CURL_LOG"; : > "$LOGGER_LOG"
echo activating > "$UNIT_STATE_FILE"
run_check "$GATED" 1
rm -f "$UNIT_STATE_FILE"
assert_eq "$(wc -l < "$CURL_LOG" | tr -d ' ')" 0 "no fetch"
assert_eq "$(fails)" 1 "the fails count is untouched"
cmp -s "$TMP/health/.playability-state.proton-1" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "the verdict is untouched"

echo "a run is discarded when the exit IP changes mid-fetch"
: > "$LOGGER_LOG"
FETCH_META_IP=198.51.100.8 run_check "$GATED" 1
assert_eq "$(fails)" 1 "the fails count is untouched"
cmp -s "$TMP/health/.playability-state.proton-1" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "no verdict is written"
grep -q 'playability discarded: exit changed during the run' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "the discard is logged"

echo "a run is discarded when the exit epoch moves past its start"
: > "$LOGGER_LOG"
FETCH_EPOCH=1 run_check "$GATED" 1
assert_eq "$(fails)" 1 "the fails count is untouched"
cmp -s "$TMP/health/.playability-state.proton-1" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "no verdict is written"
grep -q 'playability discarded' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "the discard is logged"
rm -f "$TMP/health/.exit-epoch.proton-1"

echo "a run is discarded when a rotation starts mid-fetch"
FETCH_ROTATING=1 run_check "$GATED" 1
rm -f "$UNIT_STATE_FILE"
assert_eq "$(fails)" 1 "the fails count is untouched"
assert_eq "$(rotations)" 0 "nothing rotates"

echo "an exit epoch in the future is a clock step, not a promotion, and does not discard"
# The clock was stepped back past the last promotion. Discarding every run
# until the clock catches up would freeze the slot's playability verdict.
printf 'EPOCH=%s\n' "$(( $(date +%s) + 900 ))" > "$TMP/health/.exit-epoch.proton-1"
rm -f "$TMP/health/.playability-state.proton-1"
run_check "$GATED" 0
assert_eq "$(fails)" 1 "the failure counts"
assert_eq "$(verdict PLAYABLE)" no "the verdict is written"

echo "an exit epoch older than the run does not discard it"
printf 'EPOCH=%s\n' "$(( $(date +%s) - 60 ))" > "$TMP/health/.exit-epoch.proton-1"
run_check "$GATED" 0
assert_eq "$(fails)" 1 "the failure counts"
assert_eq "$(verdict PLAYABLE)" no "the verdict is written"

echo "it must NOT write slot health (a bot-gated exit is fine for non-streaming)"
sed -n '/^playability_check()/,/^}/p' "$ROOT/etc/proteus/bin/slot-warmup.sh" > "$TMP/fn.sh"
for forbidden in 'FAIL_STREAK' 'STATUS=' 'COMPOSITE_SCORE' 'DEGRADED'; do
  grep -q "$forbidden" "$TMP/fn.sh" && r=fail || r=ok
  assert_eq "$r" ok "playability_check does not touch $forbidden"
done

echo "the desktop UA stays pinned (a mobile UA misses bot-gating entirely)"
grep -q 'PLAYABILITY_UA=.*Windows NT' "$ROOT/etc/proteus/bin/slot-warmup.sh" && r=ok || r=fail
assert_eq "$r" ok "playability UA is a pinned desktop string"

# --- probation quick fetches ------------------------------------------------
# A slot in probation needs a playability verdict taken on its new exit before
# the dispatcher can verify it, and the round-robin turn can be 17 minutes off.
# probation_pl_slots lists the slots that get a quick fetch this pass.
PP_FNS=$(fns _health_get _rotating _probation_retry_due probation_pl_slots probation_pl_bump)
PP_CONST=$(grep -E '^PROBATION_PL_(GAP_S|MAX)=' "$SRC" || true)
# The helpers read the clock in a new process each time, so a second boundary
# between a stamp and the next listing would move every gap by one. `date +%s`
# is frozen at FAKE_NOW inside pp, which makes the 60 s boundary exact.
FAKE_NOW=$(date +%s)
pp() { # pp <fn> <args...>: run one probation helper against the temp tree
  HEALTH_DIR="$TMP/health" PP_FNS="$PP_FNS" PP_CONST="$PP_CONST" FAKE_NOW="$FAKE_NOW" \
  bash -c 'set -u; HEALTH_DIR='"$TMP"'/health; LOG_TAG=slot-warmup
    date() { if [[ "${1:-}" == +%s ]]; then echo "$FAKE_NOW"; else command date "$@"; fi; }
    source '"$ROOT"'/etc/proteus/bin/drainlib.sh
    STATE_DIR='"$TMP"'/state; PLAYABILITY_FAILS_BEFORE_ROTATE=2; PROBATION_RETRY_S=${RETRY_S:-600}
    eval "$PP_CONST"; eval "$PP_FNS"; "$@"' _ "$@" 2>/dev/null
}
# shellcheck source=etc/proteus/bin/drainlib.sh
source "$ROOT/etc/proteus/bin/drainlib.sh"
listed() { [[ " $(pp probation_pl_slots "proton-1 proton-2" | tr '\n' ' ') " == *" proton-1 "* ]] && echo y || echo n; }
stamp_back() { # move the last quick fetch's time back by $1 seconds
  local f="$TMP/health/.probation-pl.proton-1" id n at
  read -r id n at < "$f"; printf '%s %s %s\n' "$id" "$n" "$((at - $1))" > "$f"
}
now=$FAKE_NOW
since=$((now - 120))
rm -f "$TMP/health/.playability-state.proton-1"
drain_begin proton-1 rot-a scheduled; drain_finish proton-1 promoted "$since" rot-a
drain_begin proton-2 rot-b scheduled
# health <STATUS> <LAST_PASS_AT> <OK_SINCE> <EXIT_EPOCH>: proton-1's state file,
# with the fields _update_health writes.
health() {
  printf 'STATUS=%s\nLAST_PASS_AT=%s\nOK_SINCE=%s\nEXIT_EPOCH=%s\n' "$1" "$2" "$3" "$4" \
    > "$TMP/health/proton-1.state"
}
health ok "$((since - 5))" "$((since - 300))" "$((since - 4000))"
printf 'STATUS=ok\nLAST_PASS_AT=%s\nOK_SINCE=%s\n' "$now" "$now" > "$TMP/health/proton-2.state"

echo "probation_pl_slots: the shipped spacing and cap"
assert_eq "$PP_CONST" $'PROBATION_PL_GAP_S=60\nPROBATION_PL_MAX=3' "60 s apart, at most 3"

echo "probation_pl_slots: only after a good pass on the new exit"
assert_eq "$(listed)" n "a pass from before SINCE does not count"
assert_eq "$(pp probation_pl_slots "proton-1 proton-2" | grep -c proton-2 || true)" 0 "a draining slot is never listed"
health degraded "$now" "" "$since"
assert_eq "$(listed)" n "a degraded slot is not listed"
# The first pass on the new exit failed. _update_health keeps STATUS=ok until
# the second failure, but OK_SINCE is empty: no pass has reached this exit.
health ok "$now" "" "$since"
assert_eq "$(listed)" n "a failed first pass (STATUS=ok, OK_SINCE empty) is not a good pass"
health ok "$now" "$now" "$((since - 4000))"
assert_eq "$(listed)" n "a promoted slot whose health still describes the previous exit"
health ok "$now" "$now" "$since"
assert_eq "$(listed)" y "listed after a good pass at or after SINCE"

echo "probation_pl_slots: at most 3 times, 60 s apart"
pp probation_pl_bump proton-1
assert_eq "$(listed)" n "not again within 60 s"
stamp_back 59
assert_eq "$(listed)" n "not at 59 s"
stamp_back 2
assert_eq "$(listed)" y "listed again after 60 s"
pp probation_pl_bump proton-1
stamp_back 61
assert_eq "$(listed)" y "a third time"
pp probation_pl_bump proton-1
stamp_back 61
assert_eq "$(listed)" n "never a fourth time for the same marker"
assert_eq "$(awk '{print $1, $2}' "$TMP/health/.probation-pl.proton-1")" "rot-a 3" "the stamp counts per marker ID"

echo "probation_pl_slots: a new rotation starts a new count"
drain_begin proton-1 rot-c scheduled; drain_finish proton-1 all-fail "$since" rot-c
assert_eq "$(listed)" y "listed for the new marker"
health ok "$now" "$((since - 4000))" "$((since - 9000))"
assert_eq "$(listed)" y "all-fail kept the old exit, so its older EXIT_EPOCH is fine"
health ok "$now" "$now" "$since"

echo "probation_pl_slots: never once a fresh yes exists"
printf 'PLAYABLE=yes\nAT=%s\nSTARTED_AT=%s\n' "$now" "$since" > "$TMP/health/.playability-state.proton-1"
assert_eq "$(listed)" n "a yes started at or after SINCE ends the quick fetches"
printf 'PLAYABLE=yes\nAT=%s\nSTARTED_AT=%s\n' "$now" "$((since - 1))" > "$TMP/health/.playability-state.proton-1"
assert_eq "$(listed)" y "a yes from before SINCE is the old exit's"
printf 'PLAYABLE=yes\nAT=%s\n' "$now" > "$TMP/health/.playability-state.proton-1"
assert_eq "$(listed)" y "a yes without STARTED_AT is not fresh"
printf 'PLAYABLE=no\nAT=%s\nSTARTED_AT=%s\n' "$now" "$now" > "$TMP/health/.playability-state.proton-1"
assert_eq "$(listed)" y "a fresh no still gets the remaining quick fetches"

echo "probation_pl_slots: not while rotating, not once verified, not without a marker"
echo activating > "$UNIT_STATE_FILE"
assert_eq "$(listed)" n "a rotating slot is not listed"
rm -f "$UNIT_STATE_FILE"
printf 'ID=rot-c\nRESULT=verified\nAT=%s\n' "$now" > "$TMP/drain/proton-1.done"
assert_eq "$(listed)" n "a verified probation is closed"
rm -f "$TMP/drain/proton-1.done" "$TMP/drain/proton-1.marker"
assert_eq "$(listed)" n "no marker, no quick fetch"

# --- the short retry after a promotion that did not hold ------------------------
# A promoted exit that fails playability twice in probation may rotate again
# PROBATION_RETRY_S after it took over, not a full cooldown after the last one.
retry_case() { # retry_case <outcome> <age of SINCE>: one more failure, cooldown running
  local at; at=$(date +%s)
  : > "$SYSTEMCTL_LOG"; : > "$LOGGER_LOG"
  rm -f "$TMP/health/.exit-epoch.proton-1" "$TMP/drain/proton-1.done"
  drain_begin proton-1 "rot-$1-$2" playability; drain_finish proton-1 "$1" "$((at - $2))" "rot-$1-$2"
  echo "$((at - $2 - 100))" > "$TMP/health/.live-lastrot.proton-1"
}
echo "short retry: a promoted exit in probation rotates again after 10 minutes"
retry_case promoted 700; run_check "$GATED" 1
assert_eq "$(rotations)" 1 "past 600 s -> rotates inside the hour"
grep -q 'promoted exit never verified' "$LOGGER_LOG" && r=ok || r=fail
assert_eq "$r" ok "the log says why the hour did not apply"
retry_case promoted 700; run_check "$GATED" 0
assert_eq "$(rotations)" 0 "one failure is still not enough"
retry_case promoted 500; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "before 600 s -> still on cooldown"
retry_case promoted 90; rm -f "$TMP/health/.live-lastrot.proton-1"; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "nor when no check has rotated the slot in the last hour"
retry_case promoted 700; rm -f "$TMP/health/.live-lastrot.proton-1"; run_check "$GATED" 1
assert_eq "$(rotations)" 1 "after 600 s it does"
echo "short retry: every other case keeps the full cooldown"
retry_case all-fail 700; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "all-fail keeps the hour"
retry_case killed 700; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "killed keeps the hour"
retry_case promoted 700
printf 'ID=rot-promoted-700\nRESULT=verified\nAT=1\n' > "$TMP/drain/proton-1.done"
run_check "$GATED" 1
assert_eq "$(rotations)" 0 "an exit that verified keeps the hour"
retry_case promoted 1900; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "a probation past its deadline keeps the hour"
retry_case promoted 700; RETRY_S=0 run_check "$GATED" 1
assert_eq "$(rotations)" 0 "0 turns the short retry off"
retry_case promoted 700; touch "$TMP/state/rotation-paused"; run_check "$GATED" 1
assert_eq "$(rotations)" 0 "the pause flag still wins"
rm -f "$TMP/state/rotation-paused"

echo "short retry: a fetch is due when the wait ends, though the three are spent"
retry_list() { # retry_list <outcome> <age of SINCE> <fails>: listed with the cap spent?
  local s=$((FAKE_NOW - $2))
  rm -f "$TMP/drain/proton-1.done"
  drain_begin proton-1 rot-l playability; drain_finish proton-1 "$1" "$s" rot-l
  health ok "$FAKE_NOW" "$FAKE_NOW" "$s"
  printf 'rot-l 3 %s\n' "$((FAKE_NOW - 61))" > "$TMP/health/.probation-pl.proton-1"
  echo "$3" > "$TMP/health/.playability-fails.proton-1"
  listed
}
assert_eq "$(retry_list promoted 600 2)" y "promoted, two failures, 600 s"
assert_eq "$(retry_list promoted 599 2)" n "not at 599 s"
assert_eq "$(retry_list promoted 600 1)" n "not with one failure"
assert_eq "$(retry_list all-fail 600 2)" n "not after all-fail"
assert_eq "$(RETRY_S=0 retry_list promoted 600 2)" n "not when switched off"
touch "$TMP/state/rotation-paused"
assert_eq "$(retry_list promoted 600 2)" n "not while rotations are paused"
rm -f "$TMP/state/rotation-paused"
assert_eq "$(retry_list promoted 600 2)" y "listed again once unpaused"
pp probation_pl_bump proton-1
assert_eq "$(listed)" n "still spaced 60 s apart"
grep -q '^PROBATION_RETRY_S="${PROTEUS_PLAYABILITY_PROBATION_RETRY:-600}"' "$SRC" && r=ok || r=fail
assert_eq "$r" ok "the shipped wait is 600 s"

# --- the main loop's wiring ----------------------------------------------------
# The two blocks of the main loop that write .checks-enabled and launch the quick
# fetches, pulled out of the real script and run with stubbed helpers. The
# .checks-enabled file is the one contract between this script and the
# dispatcher's probation verdict, so the reader parses what the writer wrote.
WRITE_BLOCK="$TMP/write-block.sh"; LAUNCH_BLOCK="$TMP/launch-block.sh"
sed -n "/^# The dispatcher's probation verdict waives/,/^fi\$/p" "$SRC" > "$WRITE_BLOCK"
sed -n '/^# Quick fetches for slots in probation/,/^done$/p' "$SRC" > "$LAUNCH_BLOCK"
if ! grep -q 'checks-enabled' "$WRITE_BLOCK" || ! grep -q 'probation_pl_slots' "$WRITE_BLOCK"; then
  echo "FAIL: extracted the wrong .checks-enabled block"; exit 1
fi
grep -q 'probation_pl_bump' "$LAUNCH_BLOCK" \
  || { echo "FAIL: extracted the wrong launch block"; exit 1; }
LOOP_LOG="$TMP/loop.log"
loop() { # loop <PLAYABILITY_CHECK> <LIVECHECK> <pl_slot> <tp_slot>: run both blocks
  : > "$LOOP_LOG"; rm -f "$TMP/health/.checks-enabled"
  env PLAYABILITY_CHECK="$1" LIVECHECK="$2" pl_slot="$3" tp_slot="$4" \
      HEALTH_DIR="$TMP/health" LOOP_LOG="$LOOP_LOG" \
      WRITE_BLOCK="$WRITE_BLOCK" LAUNCH_BLOCK="$LAUNCH_BLOCK" bash -c '
    set -u
    slot_list="proton-1 proton-2 proton-3 proton-4"
    probation_pl_slots() { echo "list $1" >> "$LOOP_LOG"; printf "%s\n" proton-2 proton-3 proton-4; }
    probation_pl_bump() { echo "bump $1" >> "$LOOP_LOG"; }
    playability_check() { echo "fetch $1" >> "$LOOP_LOG"; }
    . "$WRITE_BLOCK"; . "$LAUNCH_BLOCK"; wait' 2>/dev/null
}
reader() { python3 -c '
import sys; sys.path.insert(0, sys.argv[1])
import dispatcher_logic
c = dispatcher_logic.load_checks_enabled(sys.argv[2])
print("play=%s live=%s" % (c["playability"], c["livecheck"]))' "$ROOT/etc/proteus/bin" "$TMP/health"; }

echo "the main loop writes .checks-enabled for every combination of the knobs"
for pc in on off; do for lc in on off; do
  loop "$pc" "$lc" "" ""
  assert_eq "$(cat "$TMP/health/.checks-enabled" 2>/dev/null)" \
    "PLAYABILITY=$pc"$'\n'"LIVECHECK=$lc" "PLAYABILITY_CHECK=$pc LIVECHECK=$lc: the file says so"
  want_p=True; [[ $pc == off ]] && want_p=False
  want_l=True; [[ $lc == off ]] && want_l=False
  assert_eq "$(reader)" "play=$want_p live=$want_l" "and the dispatcher reads it back the same"
done; done
loop bogus on "" ""
assert_eq "$(sed -n 1p "$TMP/health/.checks-enabled")" "PLAYABILITY=off" "anything but on is off"

echo "the main loop launches one bumped quick fetch per probation slot"
loop on on "" ""
assert_eq "$(grep -c '^list proton-1 proton-2 proton-3 proton-4$' "$LOOP_LOG")" 1 "probation_pl_slots gets the slot list"
assert_eq "$(grep '^bump' "$LOOP_LOG" | sort | tr '\n' ' ')" "bump proton-2 bump proton-3 bump proton-4 " "each slot's stamp is bumped once"
assert_eq "$(grep '^fetch' "$LOOP_LOG" | sort | tr '\n' ' ')" "fetch proton-2 fetch proton-3 fetch proton-4 " "each slot is fetched once"
echo "the round-robin slot and the throughput slot are skipped"
loop on on proton-2 proton-4
assert_eq "$(grep -E '^(bump|fetch)' "$LOOP_LOG" | sort | tr '\n' ' ')" "bump proton-3 fetch proton-3 " "only proton-3"
echo "nothing is launched with the playability check off"
loop off on "" ""
assert_eq "$(grep -cE '^(list|bump|fetch)' "$LOOP_LOG" || true)" 0 "no listing, no bump, no fetch"

summary
