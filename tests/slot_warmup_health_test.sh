#!/usr/bin/env bash
# tests/slot_warmup_health_test.sh — _update_health in slot-warmup.sh: the
# health file it writes for one pass. The script runs a full warmup pass when
# executed, so this test loads only the two functions it needs.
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
eval "$(grep -E '^LOSS_WINDOW_SAMPLES=' "$src")"

HEALTH_DIR=$(mktemp -d)
trap 'rm -rf "$HEALTH_DIR"' EXIT
DEGRADED_AFTER=2 ROT_THRESHOLD=5 ROT_COOLDOWN=300 JITTER_WINDOW_SAMPLES=15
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

summary
