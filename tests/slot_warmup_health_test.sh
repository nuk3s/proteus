#!/usr/bin/env bash
# tests/slot_warmup_health_test.sh — _update_health in slot-warmup.sh: the
# health file it writes for one pass. The script runs a full warmup pass when
# executed, so this test loads only the functions it needs.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# shellcheck source=tests/_assert.sh
source tests/_assert.sh
# shellcheck source=etc/proteus/bin/scoring.sh
source etc/proteus/bin/scoring.sh

src=etc/proteus/bin/slot-warmup.sh
fn() { awk -v n="$1" '$0 ~ "^"n"\\(\\) \\{" {p=1} p {print} p && /^}/ {exit}' "$src"; }
eval "$(fn _health_get)"
eval "$(fn _update_health)"
eval "$(fn _rotating)"
eval "$(fn _exit_epoch)"
eval "$(grep -E '^LOSS_WINDOW_SAMPLES=' "$src")"

HEALTH_DIR=$(mktemp -d)
RUN_DIR="$HEALTH_DIR/run"
trap 'rm -rf "$HEALTH_DIR"' EXIT
DEGRADED_AFTER=2 ROT_THRESHOLD=5 ROT_COOLDOWN=300 JITTER_WINDOW_SAMPLES=15
LOG_TAG=slot-warmup
logger() { :; }
systemctl() { :; }

f="$HEALTH_DIR/proton-9.state"
get() { _health_get "$f" "$1"; }

echo "_update_health: a probe this pass sets the value and its time"
_update_health proton-9 ok 55.0 120.50
assert_eq "$(get THROUGHPUT_MBPS)" "120.50" "measured value"
at1=$(get THROUGHPUT_AT)
[[ -n "$at1" ]] && r=yes || r=no; assert_eq "$r" "yes" "THROUGHPUT_AT set"

echo "_update_health: a pass without a probe carries the value forward"
sed -i 's/^THROUGHPUT_AT=.*/THROUGHPUT_AT=1000/' "$f"
_update_health proton-9 ok 56.0
assert_eq "$(get THROUGHPUT_MBPS)" "120.50" "value kept"
assert_eq "$(get THROUGHPUT_AT)"   "1000"   "time kept"

echo "_update_health: a rotation seed replaces the old exit's value once"
printf '88.8' > "$HEALTH_DIR/.tp-seed.proton-9"
_update_health proton-9 ok 57.0
assert_eq "$(get THROUGHPUT_MBPS)" "88.8" "seed value"
[[ "$(get THROUGHPUT_AT)" != "1000" && -n "$(get THROUGHPUT_AT)" ]] && r=yes || r=no
assert_eq "$r" "yes" "seed sets a new time"
[[ -e "$HEALTH_DIR/.tp-seed.proton-9" ]] && r=yes || r=no
assert_eq "$r" "no" "seed file used up"
_update_health proton-9 ok 57.0
assert_eq "$(get THROUGHPUT_MBPS)" "88.8" "seed value carried forward"

echo "_update_health: an empty seed clears the value (rotation could not measure)"
printf '' > "$HEALTH_DIR/.tp-seed.proton-9"
_update_health proton-9 ok 57.0
assert_eq "$(get THROUGHPUT_MBPS)" "" "value cleared"
assert_eq "$(get THROUGHPUT_AT)"   "" "time cleared, so the slot gets an early probe"
# Score counts the missing value as 0 Mbps: 30-5.7=24.3 + 20 + 0 + 20 = 64.3
assert_close "$(get COMPOSITE_SCORE)" 64.3 0.2 "score with no throughput"

echo "_update_health: a seed that is not a number counts as empty"
_update_health proton-9 ok 57.0 50.00
printf 'abc; rm -rf /' > "$HEALTH_DIR/.tp-seed.proton-9"
_update_health proton-9 ok 57.0
assert_eq "$(get THROUGHPUT_MBPS)" "" "garbage seed ignored"

echo "_update_health: a probe this pass wins over a seed and uses it up"
printf '10.0' > "$HEALTH_DIR/.tp-seed.proton-9"
_update_health proton-9 ok 57.0 99.00
assert_eq "$(get THROUGHPUT_MBPS)" "99.00" "fresh probe wins"
[[ -e "$HEALTH_DIR/.tp-seed.proton-9" ]] && r=yes || r=no
assert_eq "$r" "no" "seed removed so it cannot overwrite the probe next pass"

echo "_update_health: a file from before THROUGHPUT_AT keeps its value, unmarked"
printf 'STATUS=ok\nFAIL_STREAK=0\nTHROUGHPUT_MBPS=0.00\n' > "$f"
_update_health proton-9 ok 57.0
assert_eq "$(get THROUGHPUT_MBPS)" "0.00" "old value kept until a probe"
assert_eq "$(get THROUGHPUT_AT)"   ""     "no time, so the slot gets an early probe"

echo "_update_health: loss fields"
assert_eq "$(get LOSS_PCT)" "0.0" "clean passes -> 0.0"
_update_health proton-9 all_fail
assert_close "$(get LOSS_PCT)" 1.7 0.05 "one failed pass of 60"


# A rotation writes .exit-epoch.<slot> the moment vpnns-up.sh returns. The
# scenarios below use proton-8, so the exit epoch cannot leak into proton-9's.
f8="$HEALTH_DIR/proton-8.state"
get8() { _health_get "$f8" "$1"; }
now=$(date +%s)

echo "_update_health: OK_SINCE survives warmed and clears on all_fail"
_update_health proton-8 ok 40.0 "" "$((now - 300))"
assert_eq "$(get8 OK_SINCE)" "$((now - 300))" "the first good pass sets OK_SINCE to its start"
_update_health proton-8 warmed 41.0 "" "$((now - 290))"
assert_eq "$(get8 OK_SINCE)" "$((now - 300))" "a warmed pass keeps it"
_update_health proton-8 ok 42.0 "" "$((now - 280))"
assert_eq "$(get8 OK_SINCE)" "$((now - 300))" "an ok pass keeps it"
_update_health proton-8 all_fail "" "" "$((now - 270))"
assert_eq "$(get8 OK_SINCE)" "" "all_fail clears it"
_update_health proton-8 ok 43.0 "" "$((now - 260))"
assert_eq "$(get8 OK_SINCE)" "$((now - 260))" "the next good pass starts it again"

echo "_update_health: LAT_SAMPLES counts the latency ring"
# ok passes so far: 40, 42, 43 (warmed and all_fail add no latency sample).
assert_eq "$(get8 LAT_SAMPLES)" 3 "three first-try samples"
assert_eq "$(get8 EXIT_EPOCH)" "" "no exit epoch recorded before a rotation"

echo "_update_health: a new exit epoch resets the streak and both histories once"
_update_health proton-8 all_fail "" "" "$((now - 250))"
_update_health proton-8 all_fail "" "" "$((now - 240))"
assert_eq "$(get8 FAIL_STREAK)" 2 "the old exit's streak"
printf 'EPOCH=%s\n' "$((now - 200))" > "$HEALTH_DIR/.exit-epoch.proton-8"
_update_health proton-8 all_fail "" "" "$((now - 190))"
assert_eq "$(get8 FAIL_STREAK)" 1 "the streak restarts from zero on the new exit"
assert_eq "$(get8 STATUS)" ok "one failure on the new exit is not degraded"
assert_eq "$(get8 EXIT_EPOCH)" "$((now - 200))" "EXIT_EPOCH recorded"
assert_eq "$(get8 LAT_SAMPLES)" 0 "the latency ring was reset"
assert_eq "$(wc -w < "$HEALTH_DIR/proton-8.loss-history" | tr -d ' ')" 1 "the loss ring holds only this pass"
_update_health proton-8 ok 44.0 "" "$((now - 180))"
_update_health proton-8 all_fail "" "" "$((now - 170))"
_update_health proton-8 all_fail "" "" "$((now - 160))"
assert_eq "$(get8 FAIL_STREAK)" 2 "no second reset for the same epoch"
assert_eq "$(get8 LAT_SAMPLES)" 1 "the ring keeps the new exit's sample"
assert_eq "$(wc -w < "$HEALTH_DIR/proton-8.loss-history" | tr -d ' ')" 4 "the loss ring keeps growing"
assert_eq "$(get8 OK_SINCE)" "" "OK_SINCE is cleared by the reset and the failures"

echo "_update_health: the reset also drops the old exit's OK_SINCE"
_update_health proton-8 ok 45.0 "" "$((now - 150))"
assert_eq "$(get8 OK_SINCE)" "$((now - 150))" "good pass"
printf 'EPOCH=%s\n' "$((now - 100))" > "$HEALTH_DIR/.exit-epoch.proton-8"
_update_health proton-8 ok 46.0 "" "$((now - 90))"
assert_eq "$(get8 OK_SINCE)" "$((now - 90))" "OK_SINCE starts at the first pass on the new exit"
assert_eq "$(get8 LAT_SAMPLES)" 1 "one sample on the new exit"

echo "_update_health: a pass started before the exit epoch writes nothing"
cp "$f8" "$HEALTH_DIR/snap"
cp "$HEALTH_DIR/proton-8.loss-history" "$HEALTH_DIR/snap-loss"
_update_health proton-8 all_fail "" "" "$((now - 101))"
cmp -s "$f8" "$HEALTH_DIR/snap" && r=same || r=changed
assert_eq "$r" same "the health file is untouched"
cmp -s "$HEALTH_DIR/proton-8.loss-history" "$HEALTH_DIR/snap-loss" && r=same || r=changed
assert_eq "$r" same "the loss ring is untouched"
_update_health proton-8 ok 47.0 "" "$((now - 100))"
assert_eq "$(get8 LAT_SAMPLES)" 2 "a pass started at the epoch counts"

echo "_update_health: an exit epoch in the future is a clock step, and the pass is written"
# The clock was stepped back past the last promotion. Every pass until the
# clock caught up would otherwise be dropped, freezing STATUS while the exit
# might be dead.
printf 'EPOCH=%s\n' "$((now + 900))" > "$HEALTH_DIR/.exit-epoch.proton-6"
f6="$HEALTH_DIR/proton-6.state"
_update_health proton-6 all_fail "" "" "$now"
assert_eq "$(_health_get "$f6" FAIL_STREAK)" 1 "the first pass is written"
_update_health proton-6 all_fail "" "" "$now"
assert_eq "$(_health_get "$f6" STATUS)" degraded "and a dead exit is marked degraded"
assert_eq "$(_health_get "$f6" EXIT_EPOCH)" "$((now + 900))" "EXIT_EPOCH still names the current exit"

echo "_update_health: no tier-2 trigger while the slot's rotation unit is activating"
SYSTEMCTL_LOG="$HEALTH_DIR/systemctl.log"; : > "$SYSTEMCTL_LOG"
UNIT_STATE=activating
systemctl() {
    echo "$*" >> "$SYSTEMCTL_LOG"
    [[ "$1" == is-active ]] && echo "$UNIT_STATE"
    return 0
}
printf 'INSTANCE=proton-7\nSTATUS=degraded\nFAIL_STREAK=4\nLAST_ROT_TRIGGER_AT=0\n' > "$HEALTH_DIR/proton-7.state"
_update_health proton-7 all_fail "" "" "$now"
f7="$HEALTH_DIR/proton-7.state"
assert_eq "$(_health_get "$f7" FAIL_STREAK)" 5 "the streak is still recorded honestly"
assert_eq "$(_health_get "$f7" STATUS)" degraded "and the status"
assert_eq "$(_health_get "$f7" LAST_ROT_TRIGGER_AT)" 0 "LAST_ROT_TRIGGER_AT unchanged"
[[ -e "$RUN_DIR/proton-7" ]] && r=present || r=absent
assert_eq "$r" absent "no trigger file, so the next rotation is not mislabelled health"
assert_eq "$(grep -c '^start' "$SYSTEMCTL_LOG" || true)" 0 "no systemctl start"
echo "_update_health: the same streak triggers once the unit is idle"
UNIT_STATE=inactive
_update_health proton-7 all_fail "" "" "$now"
assert_eq "$(cat "$RUN_DIR/proton-7" 2>/dev/null)" health "trigger file written"
assert_eq "$(grep -c '^start --no-block proteus-rotate-slot@proton-7.service' "$SYSTEMCTL_LOG" || true)" 1 "rotation started"
[[ "$(_health_get "$f7" LAST_ROT_TRIGGER_AT)" != 0 ]] && r=yes || r=no
assert_eq "$r" yes "LAST_ROT_TRIGGER_AT stamped"

# --- warm_one hands the pass's start to _update_health ------------------------
# The straddle guard above only works if warm_one passes the second the pass
# began. Its probes run through stubs: `ip netns exec` runs curl here, and
# CURL_PLAN lists the answer of each try (ok or fail).
eval "$(fn warm_one)"
ip() { shift 3; "$@"; }
sleep() { :; }
CURL_N="$HEALTH_DIR/curl.n"
curl() {
    local n; n=$(( $(cat "$CURL_N" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$CURL_N"
    [[ -n "${CURL_HOOK:-}" ]] && "$CURL_HOOK"
    if [[ "$(cut -d' ' -f"$n" <<<"$CURL_PLAN")" == ok ]]; then
        echo "code=200 connect=0.040s total=0.100s"
    else
        echo "code=000 connect=0.000s total=5.000s"
    fi
}
# shellcheck disable=SC2034  # read by warm_one, which is loaded with eval
WARMUP_HOST=example.test WARMUP_IP=192.0.2.1 THROUGHPUT_TIMEOUT_S=5
# shellcheck disable=SC2034
THROUGHPUT_TARGET_URL=http://example.test/
UH_LOG="$HEALTH_DIR/uh.log"
real_update_health=$(declare -f _update_health)
_update_health() { echo "$* @$(date +%s)" >> "$UH_LOG"; }

for plan in "ok" "fail ok" "fail fail fail"; do
    : > "$UH_LOG"; rm -f "$CURL_N"
    before=$(date +%s)
    CURL_PLAN=$plan warm_one proton-5 0
    outcome=$(awk '{print $2}' "$UH_LOG")
    started=$(awk '{print $(NF-1)}' "$UH_LOG")
    called=$(awk '{sub(/^@/, "", $NF); print $NF}' "$UH_LOG")
    [[ "$(wc -l < "$UH_LOG" | tr -d ' ')" == 1 && "$started" =~ ^[0-9]+$ ]] \
        && (( started >= before && started <= called )) && r=ok || r=bad
    assert_eq "$r" ok "plan '$plan' ($outcome): the fifth argument is the pass's start ($started)"
done

echo "warm_one: a promotion during the probe drops the pass end to end"
eval "$real_update_health"
f5="$HEALTH_DIR/proton-5.state"
CURL_PLAN=ok warm_one proton-5 0
cp "$f5" "$HEALTH_DIR/snap5"
promote_mid_probe() { # on the first try only: the epoch lands after the start
    [[ "$(cat "$CURL_N")" == 1 ]] || return 0
    local t0; t0=$(date +%s)
    while [[ "$(date +%s)" == "$t0" ]]; do command sleep 0.05; done
    printf 'EPOCH=%s\n' "$(date +%s)" > "$HEALTH_DIR/.exit-epoch.proton-5"
}
rm -f "$CURL_N"
CURL_HOOK=promote_mid_probe CURL_PLAN="fail fail fail" warm_one proton-5 0
cmp -s "$f5" "$HEALTH_DIR/snap5" && r=same || r=changed
assert_eq "$r" same "the old exit's ALL_FAIL is not recorded as the new exit's first pass"

echo "PROTEUS_THROUGHPUT_CHECK: off stops the regular probe and nothing else"
# shellcheck source=etc/proteus/bin/scoring.sh
eval "$(fn regular_tp_slot)"
eval "$(grep -E '^THROUGHPUT_(EVERY_N_PASSES|CHECK)=' "$src")"
assert_eq "$THROUGHPUT_CHECK" on "the default is on"
assert_eq "$(regular_tp_slot 60 "proton-1 proton-2")" proton-2 "on: pass 60 probes a slot"
assert_eq "$(regular_tp_slot 61 "proton-1 proton-2")" "" "on: the passes in between do not"
THROUGHPUT_CHECK=off
assert_eq "$(regular_tp_slot 60 "proton-1 proton-2")" "" "off: no regular probe"
# A slot with no reading scores 0 Mbps, which puts it below the dispatcher's
# health floor. So the one early probe of such a slot stays, and the reading it
# gives carries forward from pass to pass.
early=$(grep -n 'tp_slot=$(pick_unmeasured_slot' "$src" | cut -d: -f1)
assert_eq "$(sed -n "$((early - 2)),${early}p" "$src" | grep -c 'THROUGHPUT_CHECK')" 0 "off: the early probe does not depend on the switch"

summary
