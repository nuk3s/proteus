#!/usr/bin/env bash
# etc/proteus/bin/scoring.sh — sourceable scoring helpers for slot-warmup.sh.
#
# Pure functions: no network I/O, no service calls. Reads/writes only the
# latency- and loss-history files passed in as arguments. Tested by
# tests/scoring_test.sh.

# Score-formula coefficients. See the design notes.
# The score runs from 0 to 100. A degraded slot scores 0. A healthy slot scores
# its latency, jitter, throughput and loss points as a percentage of the
# maximum points those four terms can give (100 with the default weights).
SCORE_LAT_MAX=30           # ms-term ceiling
SCORE_LAT_COEF="${PROTEUS_SCORE_LAT_COEF:-0.1}"   # ms*coef subtracted from ceiling
SCORE_JIT_MAX=20           # ms-term ceiling
SCORE_JIT_COEF="${PROTEUS_SCORE_JIT_COEF:-0.5}"
# Throughput term. Real exit capacity is ~44-289 Mbps (see
# the design notes),
# so the old ceiling of 30 Mbps saturated for every slot. Differentiate across
# 0-100 Mbps (100+ is far past any streaming need) at a weight that keeps the
# term's max (~30) comparable to the latency term rather than dominating.
SCORE_TP_MAX=100           # Mbps-term ceiling
SCORE_TP_WEIGHT="${PROTEUS_SCORE_TP_WEIGHT:-0.3}" # multiplier on the throughput term (max term = 30)
# Loss term. The median and MAD hide a slot that loses a SYN every few passes,
# because each loss is one slow sample among normal ones. The loss term counts
# those passes instead: the percentage of recent passes that failed, needed a
# retry, or had a first-try connect over SCORE_LOSS_SLOW_MS (a SYN retransmit
# adds at least 1 s). 2 points per percent: at 10% the term gives 0.
SCORE_LOSS_MAX=20          # loss-term ceiling
SCORE_LOSS_COEF="${PROTEUS_SCORE_LOSS_COEF:-2}"   # points per percent of lossy passes
SCORE_LOSS_SLOW_MS=1000    # a first-try connect slower than this lost a packet

# compute_score <status> <median_latency_ms> <jitter_ms> <throughput_mbps> [<loss_pct>]
# Empty / missing throughput and loss are treated as 0. Status is "ok" or
# "degraded". Echoes the score, 0 to 100 (float, 1 decimal). awk handles all
# arithmetic.
compute_score() {
    local status=${1:-ok}
    local lat=${2:-0}
    local jit=${3:-0}
    local tp=${4:-0}
    local loss=${5:-0}
    [[ -z "$tp" ]] && tp=0

    awk -v status="$status" -v lat="$lat" -v jit="$jit" -v tp="$tp" -v loss="$loss" \
        -v lmax="$SCORE_LAT_MAX" -v lcoef="$SCORE_LAT_COEF" \
        -v jmax="$SCORE_JIT_MAX" -v jcoef="$SCORE_JIT_COEF" \
        -v tmax="$SCORE_TP_MAX" -v tw="$SCORE_TP_WEIGHT" \
        -v smax="$SCORE_LOSS_MAX" -v scoef="$SCORE_LOSS_COEF" \
    'function clamp(x, lo, hi) { if (x<lo) return lo; if (x>hi) return hi; return x }
     BEGIN {
         if (status == "degraded") { printf "%.1f", 0; exit }
         if (tw < 0) tw = 0
         lat_pts  = clamp(lmax - lat * lcoef, 0, lmax)
         jit_pts  = jmax - clamp(jit * jcoef, 0, jmax)
         tp_pts   = tw * clamp(tp, 0, tmax)
         loss_pts = smax - clamp(loss * scoef, 0, smax)
         # The throughput weight is a knob, so the maximum moves with it.
         printf "%.1f", clamp(100 * (lat_pts + jit_pts + tp_pts + loss_pts) / (lmax + jmax + tw * tmax + smax), 0, 100)
     }'
}

# pass_is_lossy <outcome> [<latency_ms>]
# Echoes 1 if this warmup pass shows packet loss, else 0. Loss is a pass where
# every try failed ("all_fail"), only a retry succeeded ("warmed"), or the
# first try connected but slower than SCORE_LOSS_SLOW_MS. An empty latency on
# an "ok" pass means curl output did not parse; that is not evidence of loss.
pass_is_lossy() {
    local outcome=${1:-} lat=${2:-}
    case "$outcome" in
        all_fail|warmed) echo 1; return ;;
    esac
    if [[ -n "$lat" ]] && awk -v l="$lat" -v m="$SCORE_LOSS_SLOW_MS" 'BEGIN{exit !(l > m)}'; then
        echo 1
    else
        echo 0
    fi
}

# compute_loss_pct <history_string> [<window_size>]
# Echoes the percentage of 1s in a whitespace-separated stream of 0/1 pass
# flags (1 decimal), "0.0" if empty. With a window size, the passes the ring
# does not hold yet count as clean: after a rotation or a deploy the ring is
# short, and one slow connect in it must not read as 100% loss.
compute_loss_pct() {
    awk -v s="$1" -v w="${2:-0}" 'BEGIN {
        n = split(s, a, /[ \t\n]+/); cnt = 0; lossy = 0
        for (i = 1; i <= n; i++) {
            if (a[i] == "") continue
            cnt++
            if (a[i] + 0 == 1) lossy++
        }
        if (w + 0 > cnt) cnt = w + 0
        printf "%.1f", (cnt ? 100 * lossy / cnt : 0)
    }'
}

# should_record_latency <outcome>
# True (exit 0) only for a first-try success ("ok"). A "warmed" outcome means
# the slot cold-caught and succeeded on retry N>1, so its time_connect carries
# the 2-4s cold-warming penalty; recording that as a latency sample poisons the
# rolling mean and jitter and misranks the slot (see
# the design notes #2).
# "all_fail" has no meaningful latency. On a skipped pass the ring is left
# unchanged, so mean/jitter naturally carry forward the last N warm samples.
should_record_latency() {
    [[ "${1:-}" == "ok" ]]
}

# update_lat_history <history_file> <new_sample_ms> <window_size>
# Appends new_sample to history_file as a whitespace-separated stream of
# samples, trimmed to the last <window_size> entries. Creates parent dir
# if missing. Atomic via rename.
update_lat_history() {
    local file=$1 sample=$2 window=$3
    local dir
    dir=$(dirname "$file")
    [[ -d "$dir" ]] || mkdir -p "$dir"

    local prev=""
    [[ -r "$file" ]] && prev=$(<"$file")

    # awk: split on whitespace, append sample, keep last <window> tokens.
    local trimmed
    trimmed=$(awk -v prev="$prev" -v s="$sample" -v w="$window" \
        'BEGIN {
            n = split(prev, a, /[ \t\n]+/)
            # split() puts empty first element when prev is empty
            out = ""
            start = (n > 0 && a[1] == "") ? 2 : 1
            count = n - start + 1
            count = (count < 0) ? 0 : count
            count += 1            # +1 for the new sample
            drop = count - w
            i = start
            if (drop > 0) i = start + drop
            for (; i <= n; i++) out = out a[i] " "
            out = out s
            print out
        }')

    local tmp="$file.tmp.$$"
    printf '%s' "$trimmed" > "$tmp"
    mv "$tmp" "$file"
}

# compute_mean <history_string>
# Echoes the arithmetic mean of whitespace-separated samples, "0" if empty.
compute_mean() {
    awk -v s="$1" 'BEGIN {
        n = split(s, a, /[ \t\n]+/)
        sum = 0; cnt = 0
        for (i=1; i<=n; i++) {
            if (a[i] == "") continue
            sum += a[i] + 0
            cnt++
        }
        if (cnt == 0) { print "0"; exit }
        printf "%.4g", sum / cnt
    }'
}

# compute_median <history_string>
# Echoes the median of whitespace-separated samples, "0" if empty.
# The median (not the mean) is what the score uses for latency: a cold-catch
# shows up as an occasional 2-4s connect (SYN retransmit) that drags the mean
# but leaves the median — the typical warm-path latency — unchanged. See
# the design notes #2.
compute_median() {
    awk -v s="$1" 'BEGIN {
        n = split(s, a, /[ \t\n]+/); m = 0
        for (i = 1; i <= n; i++) if (a[i] != "") b[++m] = a[i] + 0
        if (m == 0) { print "0"; exit }
        for (i = 1; i <= m; i++)
            for (j = i + 1; j <= m; j++)
                if (b[j] < b[i]) { t = b[i]; b[i] = b[j]; b[j] = t }
        med = (m % 2) ? b[(m + 1) / 2] : (b[m / 2] + b[m / 2 + 1]) / 2
        printf "%.4g", med
    }'
}

# compute_mad <history_string>
# Echoes the median absolute deviation: median(|x_i - median(x)|). This is the
# robust analogue of stddev used for the jitter term — a couple of cold-catch
# spikes don't inflate it the way population stddev does. "0" if <2 samples.
compute_mad() {
    awk -v s="$1" '
    function med(arr, k,   i, j, t) {
        for (i = 1; i <= k; i++)
            for (j = i + 1; j <= k; j++)
                if (arr[j] < arr[i]) { t = arr[i]; arr[i] = arr[j]; arr[j] = t }
        return (k % 2) ? arr[(k + 1) / 2] : (arr[k / 2] + arr[k / 2 + 1]) / 2
    }
    BEGIN {
        n = split(s, a, /[ \t\n]+/); m = 0
        for (i = 1; i <= n; i++) if (a[i] != "") b[++m] = a[i] + 0
        if (m < 2) { print "0"; exit }
        md = med(b, m)
        for (i = 1; i <= m; i++) { d = b[i] - md; dev[i] = (d < 0) ? -d : d }
        printf "%.4g", med(dev, m)
    }'
}

# compute_jitter <history_string>
# Echoes population stddev of samples (rounded to 4 sig figs), "0" if <2 samples.
compute_jitter() {
    awk -v s="$1" 'BEGIN {
        n = split(s, a, /[ \t\n]+/)
        sum = 0; cnt = 0
        for (i=1; i<=n; i++) {
            if (a[i] == "") continue
            sum += a[i] + 0
            cnt++
        }
        if (cnt < 2) { print "0"; exit }
        mean = sum / cnt
        sumsq = 0
        for (i=1; i<=n; i++) {
            if (a[i] == "") continue
            d = (a[i] + 0) - mean
            sumsq += d * d
        }
        printf "%.4g", sqrt(sumsq / cnt)
    }'
}

# pick_throughput_slot <pass_counter> <every_n> <slot_list>
# Returns the slot name to throughput-probe this pass, or empty string
# if this pass is not a probe pass. slot_list is whitespace-separated.
# Rotation: slot_index = (pass_counter / every_n) mod num_slots, applied
# only when (pass_counter mod every_n) == 0.
pick_throughput_slot() {
    local pass=$1 every=$2 slot_list=$3
    [[ -z "$slot_list" ]] && return 0
    (( pass % every != 0 )) && return 0

    # shellcheck disable=SC2206
    local slots=($slot_list)
    local n=${#slots[@]}
    (( n == 0 )) && return 0
    local idx=$(( (pass / every) % n ))
    printf '%s' "${slots[$idx]}"
}

# probe_mbps <size_bytes> <time_s>
# Echoes the throughput in Mbps (2 decimals) of one probe download, or empty
# when the probe moved too little data to measure: a connect timeout (0 bytes)
# or a small error or challenge page. Same rule as rotate-slot.sh
# measure_throughput: more than 1 MB in a time above 0. A pull cut short by
# --max-time still counts; a slow exit is a real reading.
probe_mbps() {
    local size=${1:-} t=${2:-}
    [[ -n "$size" && -n "$t" ]] || return 0
    awk -v s="$size" -v t="$t" \
        'BEGIN{ if (s > 1000000 && t > 0) printf "%.2f", (s * 8) / (t * 1000000) }'
}

# pick_unmeasured_slot <turn> <slot_list> <health_dir> [<exclude_list>]
# Echoes one slot that has no throughput reading yet, or empty. A slot has no
# reading when its health file is missing or has an empty THROUGHPUT_AT (after
# a boot, or a rotation that could not measure the new exit). <turn>
# selects among those slots in order, so one slot whose probe keeps failing
# cannot keep the others waiting.
pick_unmeasured_slot() {
    local turn=$1 slot_list=$2 hd=$3 exclude=" ${4:-} "
    local s at
    local -a todo=()
    for s in $slot_list; do
        [[ "$exclude" == *" $s "* ]] && continue
        at=""
        [[ -r "$hd/$s.state" ]] && at=$(awk -F= '$1=="THROUGHPUT_AT" {print $2; exit}' "$hd/$s.state")
        [[ -z "$at" ]] && todo+=("$s")
    done
    (( ${#todo[@]} == 0 )) && return 0
    printf '%s' "${todo[$(( turn % ${#todo[@]} ))]}"
}
