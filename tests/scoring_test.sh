#!/usr/bin/env bash
# tests/scoring_test.sh — black-box tests for etc/proteus/bin/scoring.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# shellcheck source=tests/_assert.sh
source tests/_assert.sh
# shellcheck source=etc/proteus/bin/scoring.sh
source etc/proteus/bin/scoring.sh

# Score = 100 * (lat_pts + jit_pts + tp_pts + loss_pts) / (30 + 20 + 0.3*100 + 20
# = 100) with the default weights. lat_pts = clamp(30 - lat*0.1, 0, 30),
# jit_pts = 20 - clamp(jit*0.5, 0, 20), tp_pts = 0.3 * clamp(tp, 0, 100),
# loss_pts = 20 - clamp(loss_pct*2, 0, 20).

echo "compute_score: degraded slots score 0 regardless of metrics"
assert_close "$(compute_score degraded 10 1 100 0)" 0 0.001 "degraded with great metrics"
assert_close "$(compute_score degraded 0 0 1000 0)" 0 0.001 "degraded with perfect metrics"

echo "compute_score: the scale runs from 0 to 100"
assert_close "$(compute_score ok 0 0 100 0)"     100 0.001 "perfect slot = 100"
assert_close "$(compute_score ok 0 0 1000 0)"    100 0.001 "throughput past the cap stays 100"
assert_close "$(compute_score ok 999 999 0 100)" 0   0.001 "worst healthy slot = 0"

echo "compute_score: healthy slot, fast (low lat, low jit, high tp)"
# 29 + 19.5 + 9 + 20 = 77.5
assert_close "$(compute_score ok 10 1 30 0)" 77.5 0.1 "healthy fast slot"

echo "compute_score: throughput differentiates across the real (post-fix) range"
# Same latency/jitter, 120 vs 44 Mbps -> tp_pts 30 vs 13.2
# 120: 27 + 18.5 + 30   + 20 = 95.5
# 44:  27 + 18.5 + 13.2 + 20 = 78.7
assert_close "$(compute_score ok 30 3 120 0)" 95.5 0.1 "120 Mbps slot"
assert_close "$(compute_score ok 30 3 44 0)"  78.7 0.1 "44 Mbps slot"

echo "compute_score: healthy slot, mediocre"
# 20 + 15 + 3 + 20 = 58
assert_close "$(compute_score ok 100 10 10 0)" 58 0.1 "healthy mediocre slot"

echo "compute_score: healthy slot, slow"
# Latency, jitter and throughput at their floor; no loss keeps the 20 loss points.
assert_close "$(compute_score ok 500 50 0 0)"  20 0.001 "slow slot, no loss"
assert_close "$(compute_score ok 500 50 0 10)" 0  0.001 "slow slot, 10% loss"

echo "compute_score: missing throughput treated as zero"
# 25 + 17.5 + 0 + 20 = 62.5
assert_close "$(compute_score ok 50 5 "" 0)" 62.5 0.1 "missing throughput defaults to 0"

echo "compute_score: missing loss treated as zero"
assert_close "$(compute_score ok 10 1 30 "")" 77.5 0.1 "empty loss defaults to 0"
assert_close "$(compute_score ok 10 1 30)"    77.5 0.1 "absent loss defaults to 0"

echo "compute_score: loss takes 2 points per percent, up to 20"
# 29 + 19.5 + 9 = 57.5 before loss points
assert_close "$(compute_score ok 10 1 30 5)"  67.5 0.1 "5% loss -> 10 loss points"
assert_close "$(compute_score ok 10 1 30 10)" 57.5 0.1 "10% loss -> 0 loss points"
assert_close "$(compute_score ok 10 1 30 50)" 57.5 0.1 "loss past 10% stays at 0 loss points"

echo "compute_score: the loss weight knob"
assert_close "$(SCORE_LOSS_COEF=0;  compute_score ok 10 1 30 50)" 77.5 0.1 "loss weight 0 ignores loss"
assert_close "$(SCORE_LOSS_COEF=1;  compute_score ok 10 1 30 10)" 67.5 0.1 "loss weight 1, 10% -> 10 points"
assert_close "$(SCORE_LOSS_COEF=-1; compute_score ok 10 1 30 10)" 77.5 0.1 "negative loss weight is no bonus"

echo "compute_score: the scale follows the throughput weight knob"
# TP weight 0 -> max 70: 29 + 19.5 + 20 = 68.5 -> 97.857
assert_close "$(SCORE_TP_WEIGHT=0; compute_score ok 10 1 30 0)" 97.857 0.1 "tp weight 0"
# TP weight 0.6 -> max 130: 29 + 19.5 + 18 + 20 = 86.5 -> 66.538
assert_close "$(SCORE_TP_WEIGHT=0.6; compute_score ok 10 1 30 0)" 66.538 0.1 "tp weight 0.6"
# Knob maximum (10) still tops out at exactly 100
assert_close "$(SCORE_TP_WEIGHT=10; compute_score ok 0 0 100 0)" 100 0.001 "tp weight 10, perfect slot"
# A negative weight from a hand-edited env counts as 0, not as a penalty
assert_close "$(SCORE_TP_WEIGHT=-1; compute_score ok 10 1 30 0)" 97.857 0.1 "negative tp weight -> 0"

echo "compute_score: order of loss-free slots is unchanged"
a=$(compute_score ok 10 1 30 0); b=$(compute_score ok 100 10 10 0); c=$(compute_score ok 500 50 0 0)
awk -v a="$a" -v b="$b" -v c="$c" 'BEGIN{exit !(a>b && b>c)}' && r=yes || r=no
assert_eq "$r" "yes" "fast > mediocre > slow"

echo "compute_score: loss moves a fast slot below an equal slot without loss"
# A fast slot with 10% loss against a slightly slower slot with none.
a=$(compute_score ok 55 1.7 121.94 10); b=$(compute_score ok 60 0.9 108.94 0)
assert_close "$a" 73.65 0.1 "fast slot with 10% loss"
assert_close "$b" 93.55 0.1 "slower slot with no loss"

echo "pass_is_lossy: a failed, retried or retransmitted pass counts as loss"
assert_eq "$(pass_is_lossy ok 85)"       "0" "fast first-try connect"
assert_eq "$(pass_is_lossy ok 1000)"     "0" "1000 ms is the limit, not loss"
assert_eq "$(pass_is_lossy ok 1000.1)"   "1" "over 1000 ms means a SYN retransmit"
assert_eq "$(pass_is_lossy ok 3152.1)"   "1" "two retransmits"
assert_eq "$(pass_is_lossy ok "")"       "0" "unparsed latency is not loss"
assert_eq "$(pass_is_lossy warmed 90)"   "1" "success only on a retry"
assert_eq "$(pass_is_lossy all_fail "")" "1" "every try failed"
assert_eq "$(pass_is_lossy all_fail)"    "1" "every try failed, no latency arg"

echo "compute_loss_pct: share of lossy passes in the window"
assert_close "$(compute_loss_pct "")"        0     0.001 "empty -> 0"
assert_close "$(compute_loss_pct "0 0 0 0")" 0     0.001 "no loss"
assert_close "$(compute_loss_pct "0 0 1 0")" 25    0.001 "1 of 4"
assert_close "$(compute_loss_pct "1 1")"     100   0.001 "all lossy"
assert_close "$(compute_loss_pct "0 1 0")"   33.33 0.1   "1 of 3"

echo "compute_loss_pct: a part-filled window counts the passes not seen yet as clean"
# After a rotation or a deploy the ring is short. One slow connect in the first
# pass must not read as 100% loss.
assert_close "$(compute_loss_pct "1" 60)"       1.7 0.05  "1 lossy pass of 60"
assert_close "$(compute_loss_pct "0 0 1 0" 60)" 1.7 0.05  "1 lossy of 4 seen, window 60"
assert_close "$(compute_loss_pct "0 0 1 0" 4)"  25  0.001 "a full window uses its own count"
assert_close "$(compute_loss_pct "" 60)"        0   0.001 "empty window -> 0"

echo "probe_mbps: a probe must move real data to count"
# Same rule as rotate-slot.sh measure_throughput: more than 1 MB in a time > 0.
assert_eq "$(probe_mbps 26214400 1.719999)" "121.93" "full 25 MB pull"
assert_eq "$(probe_mbps 8499456 30.000279)" "2.27"   "slow pull cut at max-time is a real reading"
assert_eq "$(probe_mbps 1000001 1)"         "8.00"   "just over 1 MB"
assert_eq "$(probe_mbps 1000000 1)"         ""       "1 MB exactly is too little"
assert_eq "$(probe_mbps 0 5.000949)"        ""       "connect timeout (0 bytes)"
assert_eq "$(probe_mbps 5000 0.2)"          ""       "small error or challenge page"
assert_eq "$(probe_mbps "" "")"             ""       "unparsed curl output"
assert_eq "$(probe_mbps 26214400 0)"        ""       "zero time"

echo "pick_unmeasured_slot: slots with no throughput reading, in turn"
hd=$(mktemp -d)
printf 'THROUGHPUT_MBPS=120\nTHROUGHPUT_AT=1791549000\n' > "$hd/proton-1.state"
# proton-2 has no health file yet (first pass after boot)
printf 'THROUGHPUT_MBPS=0.00\n' > "$hd/proton-3.state"               # written before THROUGHPUT_AT existed
printf 'THROUGHPUT_MBPS=\nTHROUGHPUT_AT=\n' > "$hd/proton-4.state"    # empty rotation seed
slots="proton-1 proton-2 proton-3 proton-4"
assert_eq "$(pick_unmeasured_slot 0 "$slots" "$hd")" "proton-2" "turn 0"
assert_eq "$(pick_unmeasured_slot 1 "$slots" "$hd")" "proton-3" "turn 1"
assert_eq "$(pick_unmeasured_slot 2 "$slots" "$hd")" "proton-4" "turn 2"
assert_eq "$(pick_unmeasured_slot 3 "$slots" "$hd")" "proton-2" "turn 3 wraps"
assert_eq "$(pick_unmeasured_slot 0 "$slots" "$hd" "proton-2 proton-9")" "proton-3" "excluded slot skipped"
assert_eq "$(pick_unmeasured_slot 0 "proton-1" "$hd")" "" "all measured -> empty"
assert_eq "$(pick_unmeasured_slot 0 "" "$hd")" "" "no slots -> empty"
rm -rf "$hd"

echo "update_lat_history: works as the loss ring too"
tmp=$(mktemp)
for v in 0 1 0 0 1; do update_lat_history "$tmp" "$v" 4; done
assert_eq "$(cat "$tmp")" "1 0 0 1" "keeps the last 4 pass flags"
assert_close "$(compute_loss_pct "$(cat "$tmp")")" 50 0.001 "2 of 4 lossy"
rm -f "$tmp"

echo "update_lat_history: appends to empty file"
tmp=$(mktemp)
update_lat_history "$tmp" 12.5 5
assert_eq "$(cat "$tmp")" "12.5" "appends first sample"

echo "update_lat_history: trims to window size"
echo "1.0 2.0 3.0 4.0 5.0" > "$tmp"
update_lat_history "$tmp" 6.0 5
assert_eq "$(cat "$tmp")" "2.0 3.0 4.0 5.0 6.0" "trims oldest when exceeding window"

echo "update_lat_history: window of 1 keeps only latest"
echo "old" > "$tmp"
update_lat_history "$tmp" 9.9 1
assert_eq "$(cat "$tmp")" "9.9" "window=1 replaces"

echo "update_lat_history: handles missing parent dir gracefully"
rm -rf /tmp/scoring_test_dir
update_lat_history /tmp/scoring_test_dir/h 7.0 3
assert_eq "$(cat /tmp/scoring_test_dir/h)" "7.0" "creates parent dir"
rm -rf /tmp/scoring_test_dir
rm -f "$tmp"

echo "compute_mean: simple mean of a history string"
out=$(compute_mean "10 20 30")
assert_close "$out" 20 0.001 "mean of 10 20 30"

echo "compute_mean: empty input returns 0"
out=$(compute_mean "")
assert_eq "$out" "0" "empty -> 0"

echo "compute_mean: single sample"
out=$(compute_mean "42.5")
assert_close "$out" 42.5 0.001 "single 42.5"

echo "compute_jitter: stddev of constant samples is 0"
out=$(compute_jitter "5 5 5 5")
assert_close "$out" 0 0.001 "constant -> 0 stddev"

echo "compute_jitter: known stddev"
# pop stddev of {2 4 4 4 5 5 7 9} = 2.0
out=$(compute_jitter "2 4 4 4 5 5 7 9")
assert_close "$out" 2.0 0.001 "stddev = 2.0"

echo "compute_jitter: empty input returns 0"
out=$(compute_jitter "")
assert_eq "$out" "0" "empty stddev -> 0"

echo "pick_throughput_slot: returns empty when not on a probe pass"
# every_n=5; pass_counter=1 -> 1 % 5 != 0 -> empty
out=$(pick_throughput_slot 1 5 "proton-1 proton-2 proton-3 proton-4 proton-5")
assert_eq "$out" "" "non-probe pass -> empty"

echo "pick_throughput_slot: returns first slot on pass 0"
out=$(pick_throughput_slot 0 5 "proton-1 proton-2 proton-3 proton-4 proton-5")
assert_eq "$out" "proton-1" "pass=0 -> first slot"

echo "pick_throughput_slot: rotates through slots"
out=$(pick_throughput_slot 5  5 "proton-1 proton-2 proton-3 proton-4 proton-5")
assert_eq "$out" "proton-2" "pass=5 -> second slot"
out=$(pick_throughput_slot 10 5 "proton-1 proton-2 proton-3 proton-4 proton-5")
assert_eq "$out" "proton-3" "pass=10 -> third slot"
out=$(pick_throughput_slot 25 5 "proton-1 proton-2 proton-3 proton-4 proton-5")
assert_eq "$out" "proton-1" "pass=25 -> wraps back to first"

echo "pick_throughput_slot: empty slot list -> empty"
out=$(pick_throughput_slot 0 5 "")
assert_eq "$out" "" "no slots -> empty"

echo "compute_median: middle value (odd) / mean of two middles (even)"
assert_close "$(compute_median "10 20 30")"    20   0.001 "odd-count median"
assert_close "$(compute_median "10 20 30 40")" 25   0.001 "even-count median"
assert_eq    "$(compute_median "")"            "0"        "empty -> 0"
assert_close "$(compute_median "42.5")"        42.5 0.001 "single sample"

echo "compute_median: robust to cold-catch outliers (the real P2 case)"
# 11 warm ~22ms samples + 4 cold-catch ~2025ms: mean ~557, median 23.
assert_close "$(compute_median "23 23 23 2030 25 22 21 2025 2022 21 21 2024 21 26 22")" \
    23 1.0 "median ignores the 2s cold-catch spikes"

echo "compute_mad: median absolute deviation (robust jitter)"
assert_close "$(compute_mad "10 20 30")" 10 0.001 "mad of {10,20,30} = 10"
assert_close "$(compute_mad "5 5 5 5")"  0  0.001 "constant -> 0"
assert_eq    "$(compute_mad "")"         "0"      "empty -> 0"
assert_close "$(compute_mad "42.5")"     0  0.001 "single sample -> 0"

echo "should_record_latency: only first-try (ok) successes feed the latency ring"
should_record_latency ok       && r=yes || r=no; assert_eq "$r" "yes" "ok (first-try) -> record"
should_record_latency warmed   && r=yes || r=no; assert_eq "$r" "no"  "warmed (cold-catch retry) -> skip"
should_record_latency all_fail && r=yes || r=no; assert_eq "$r" "no"  "all_fail -> skip"
should_record_latency ""       && r=yes || r=no; assert_eq "$r" "no"  "empty outcome -> skip"

summary
