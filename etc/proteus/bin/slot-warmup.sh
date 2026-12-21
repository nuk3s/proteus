#!/bin/bash
# Fire a short TLS hit to proton.me through every rotating-pool slot, IN PARALLEL,
# to keep Proton's exit-side NAT/flow state warm. Without this, the first client
# SYN through an idle slot gets dropped and takes 10-20s of TCP retries. proton.me
# is the warmup target because Proton already sees the WG handshake every 25s
# (PersistentKeepalive) -- no third party involved.
#
# Each pass also writes a per-slot health state file under
# /run/proteus-slot-health/<slot>.state. The dispatcher reads these and
# skips DEGRADED slots when picking a new flow's destination — so a slot
# that's currently failing warmup doesn't get fresh traffic mapped to it.
#
# When a slot has been DEGRADED long enough (FAIL_STREAK >= ROT_THRESHOLD
# and the cooldown has elapsed), this script also asks systemd to fire an
# unscheduled rotation for it.
set -u
LOG_TAG=slot-warmup
HEALTH_DIR=/run/proteus-slot-health
# DNS netns name from the installer env; fall back to production's dns-6.
[[ -r /etc/proteus/proteus.env ]] && source /etc/proteus/proteus.env
# UI-set overrides survive installer re-runs
[ -f /etc/proteus/proteus-local.env ] && . /etc/proteus/proteus-local.env
DNS_NS="ns-${PROTEUS_DNS_INSTANCE:-dns-6}"
# Tunnels present their certificate to Proton's local agent again from here;
# see agent_check. Rotation presents it in staging and after a promotion, and
# rotate-dns.sh after a dns-6 swap, but a boot, a unit restart, a server
# restart, or a lost session would otherwise leave an Ultra server holding the
# tunnel in a jail. So a pass checks every tunnel that has no recorded answer
# (all of them after a boot, when /run is empty), every slot whose fail streak
# has reached DEGRADED_AFTER (before ROT_THRESHOLD rotates it away), and one
# more tunnel every AGENT_EVERY_N_PASSES passes in turn, so each about every
# five minutes at the defaults. A slot that is rotating is left alone.
# 0 turns the agent checks off.
AGENT_EVERY_N_PASSES="${PROTEUS_AGENT_EVERY_N_PASSES:-5}"
[[ "$AGENT_EVERY_N_PASSES" =~ ^[0-9]+$ ]] || AGENT_EVERY_N_PASSES=5
AGENT_BIN="${PROTEUS_BIN:-/etc/proteus/bin}/proton-agent"
# The slot probe is DNS-free: the netns resolvers are reached through the very
# tunnel being probed, so a resolver rate-limiting that slot's exit IP (seen
# live 2026-07 with the public resolvers the netns files still point at: Quad9
# dropping UDP/53 from certain Proton exits) turned into ALL_FAIL streaks that
# poisoned slot health while the data plane was fine. The target is resolved once per pass via local unbound (which
# egresses over the dedicated DNS tunnel, never the probed slot), cached under
# HEALTH_DIR, with a pinned last-resort IP. curl --resolve keeps SNI/Host
# correct, so the TLS hit is unchanged from the exit's point of view.
WARMUP_HOST="${PROTEUS_WARMUP_HOST:-proton.me}"
WARMUP_IP_FALLBACK="${PROTEUS_WARMUP_IP_FALLBACK:-185.70.42.45}"
WARMUP_IP_CACHE="$HEALTH_DIR/.warmup-target-ip"
DEGRADED_AFTER="${PROTEUS_DEGRADED_AFTER:-2}"    # consecutive ALL_FAILs before a slot is DEGRADED
ROT_THRESHOLD="${PROTEUS_ROT_THRESHOLD:-5}"      # consecutive ALL_FAILs before auto-rotation fires
ROT_COOLDOWN="${PROTEUS_ROT_COOLDOWN:-300}"      # seconds between auto-rotation triggers per slot

# --- composite scoring (see the design notes)
JITTER_WINDOW_SAMPLES=15                                                   # ~2.5 min @10s passes
# Loss is rarer than a latency sample, so it needs a longer window to read as a
# rate: 60 passes is 10 min, and one lossy pass in it costs 1.7%.
LOSS_WINDOW_SAMPLES=60
# Throughput probe: 25 MB, not 1 MB. A 1 MB download completes inside TCP
# slow-start over the tunnel RTT and reports ~15 Mbps for an exit that sustains
# 120+; 25 MB reaches steady state (see
# the design notes).
# The bigger pull is ~25x the bytes, so probe far less often — capacity is
# stable, so once per slot every ~50 min is ample and keeps daily probe traffic
# to a few GB. (EVERY_N=60 passes x 10s = one slot probed per 10 min, cycling
# 5 slots -> each ~every 50 min.)
THROUGHPUT_EVERY_N_PASSES=60
# One probe runs every 10 min whatever the number of slots, about 3.6 GB a day.
# off (any value but on) stops these regular probes. A slot with no reading yet
# still gets its one early probe (pick_unmeasured_slot), because an empty
# reading scores 0 Mbps and would keep the slot below the dispatcher's health
# floor. After that the last reading stays, until a rotation measures the next exit.
THROUGHPUT_CHECK="${PROTEUS_THROUGHPUT_CHECK:-on}"
THROUGHPUT_TARGET_URL="https://speed.cloudflare.com/__down?bytes=26214400"
THROUGHPUT_TIMEOUT_S=30
PASS_COUNTER_FILE="$HEALTH_DIR/.pass-counter"

# --- ongoing playability (streaming reputation) -------------------------------
# rotate-slot.sh gates a CANDIDATE on playability before promoting it, but an
# exit that passed can be bot-gated days later — Proton IPs get flagged over
# time. Nothing else here would notice: the throughput probe above pulls from
# speed.cloudflare.com, which a bot-gated exit serves perfectly, so the slot
# keeps reporting STATUS=ok while YouTube refuses to play on it. Observed live
# 2026-08-14: 3 of 5 slots LOGIN_REQUIRED, all STATUS=ok, one of them promoted
# (and therefore gate-passed) only hours earlier.
#
# So: re-check the promoted exit periodically and rotate it out when it goes
# bad. Deliberately NOT wired into FAIL_STREAK/DEGRADED — a bot-gated exit is
# perfectly good for everything except streaming, and degrading it would evict
# its client pins and concentrate everyone onto the remaining slots, which is a
# worse outcome than a slow YouTube fix. It triggers a rotation and nothing
# else; the slot keeps serving until a replacement passes the gate.
PLAYABILITY_CHECK="${PROTEUS_PLAYABILITY_CHECK:-on}"          # on|off
# One slot per N passes, round-robin, so each slot is re-checked every
# N x <slots> passes: 20 x 5 x ~10s ~= every 17 min per slot. The page is
# ~900KB, so this is ~3KB/s of background traffic, not the ~450KB/s that
# checking every slot every pass would cost.
PLAYABILITY_EVERY_N_PASSES=20
PLAYABILITY_URL="${PROTEUS_PLAYABILITY_URL:-https://www.youtube.com/watch?v=jNQXAC9IVRw}"
PLAYABILITY_MUST_CONTAIN='"playabilityStatus":{"status":"OK"'
# PINNED desktop UA, load-bearing in both directions (measured 2026-08-08):
# a mobile UA 302s to m.youtube.com, whose body lacks the marker, so a healthy
# exit would look broken; and m.youtube.com does not bot-gate at all, so a
# genuinely gated exit would look fine. Do not rotate this UA.
PLAYABILITY_UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
PLAYABILITY_TIMEOUT_S=20
# Two consecutive failures, ~17 min apart, before acting — one transient fetch
# failure must not rotate a healthy exit.
PLAYABILITY_FAILS_BEFORE_ROTATE="${PROTEUS_PLAYABILITY_FAILS:-2}"
# Per-slot floor between playability-triggered rotations. It mainly throttles
# the all-fail case, where no candidate was playable and retrying immediately
# would just burn Proton API mints for nothing. A promoted exit passed the
# gate's playability check, but YouTube can gate it seconds later; that case
# gets the shorter PROBATION_RETRY_S below. The stamp file (.live-lastrot.<slot>) is shared with the
# live checks below, so two different watches cannot rotate one slot twice in
# quick succession.
PLAYABILITY_ROT_COOLDOWN="${PROTEUS_PLAYABILITY_ROT_COOLDOWN:-3600}"
# A slot in probation (its rotation ended and the dispatcher has not verified
# the new exit yet) needs a playability verdict taken on that exit, and its
# round-robin turn can be 17 minutes away. So it gets up to PROBATION_PL_MAX
# quick fetches, PROBATION_PL_GAP_S apart, once a warm pass has succeeded on
# the new exit (probation_pl_slots). The cap keeps a gated exit from costing a
# fetch every minute until its deadline.
PROBATION_PL_GAP_S=60
PROBATION_PL_MAX=3
# A promoted exit that fails playability PLAYABILITY_FAILS_BEFORE_ROTATE times
# in a row in probation never worked, so its slot may rotate again this many
# seconds after the exit took over, although PLAYABILITY_ROT_COOLDOWN is still
# running. The wait stays, because the gate sometimes clears within minutes.
# 0 turns the short retry off.
PROBATION_RETRY_S="${PROTEUS_PLAYABILITY_PROBATION_RETRY:-600}"
[[ "$PROBATION_RETRY_S" =~ ^[0-9]+$ ]] || PROBATION_RETRY_S=600

# --- live checks: Cloudflare canaries + custom checks --------------------------
# The playability watch, generalised. The candidate gate's Cloudflare canaries
# and all of the operator's custom checks are re-run on promoted slots, one
# slot per LIVECHECK_EVERY_N_PASSES round-robin, and a slot that keeps failing
# a canary or a mandatory check, or keeps meeting a Cloudflare block on any
# check, is rotated out. "cf ok" is required by default
# (PROTEUS_CF_TIER=mandatory, read in checklib.sh): the first flagged canary
# writes CF_CLEAN=no and the dispatcher gives the slot no new clients from that
# moment. The slot gets a quick second check at the next turn
# (livecheck_quick_slots) and a confirmed flag rotates it. PROTEUS_CF_TIER=advisory
# records and shows the canaries only: CF_CLEAN is still written for the tunnel
# card, but a flag does not fail the exit in the ledger, gets no quick check and
# rotates nothing. The mandatory custom checks act in both tiers. Same rules as
# playability otherwise: never touches FAIL_STREAK/STATUS (degrading a
# challenged exit would evict its pins), two consecutive failures before
# acting, one shared per-slot cooldown for every live-triggered rotation.
# Rotations on a canary or on a check's Cloudflare block are also held while
# the ledger says that standard is not attainable fleet-wide. Design:
# architecture.md, "Cloudflare canaries, live checks and the exit ledger"
LIVECHECK="${PROTEUS_LIVECHECK:-on}"                                  # on|off
LIVECHECK_EVERY_N_PASSES=20
LIVECHECK_FAILS_BEFORE_ROTATE="${PROTEUS_LIVECHECK_FAILS:-2}"
LIVECHECK_ROT_COOLDOWN="${PROTEUS_LIVECHECK_ROT_COOLDOWN:-3600}"
STATE_DIR="${PROTEUS_STATE_DIR:-/etc/proteus/state}"
RUN_DIR="${PROTEUS_RUN_DIR:-/run/proteus}"
# probe(), cf_probe_canary, cf_canaries, custom_checks and the ledger wrappers.
# shellcheck source=/dev/null
. "$(dirname "${BASH_SOURCE[0]}")/checklib.sh"
# drain_field and drain_probation_open: the drain markers rotate-slot.sh writes.
# shellcheck source=/dev/null
. "$(dirname "${BASH_SOURCE[0]}")/drainlib.sh"

# shellcheck source=/dev/null
source /etc/proteus/bin/scoring.sh

mkdir -p "$HEALTH_DIR"
chmod 0755 "$HEALTH_DIR"

# Read a single key=value field from a slot's health state file.
# Empty string if file or key is missing.
_health_get() {
    local file=$1 key=$2
    [[ -r "$file" ]] || { echo ""; return; }
    awk -F= -v k="$key" '$1==k {print $2; exit}' "$file"
}

# _exit_epoch <inst>: the second at which the slot's current exit took over
# (rotate-slot.sh writes it as soon as vpnns-up.sh returns), or nothing when no
# rotation has promoted since boot.
_exit_epoch() {
    local e
    e=$(awk -F= '$1=="EPOCH" {print $2; exit}' "$HEALTH_DIR/.exit-epoch.$1" 2>/dev/null)
    [[ "$e" =~ ^[0-9]+$ ]] && printf '%s' "$e"
    return 0
}

# Write the slot's health state atomically and (if appropriate) trigger
# auto-rotation. Args: <inst> <outcome> <latency_ms> [<throughput_mbps>]
# [<started>] where outcome is ok|warmed|all_fail. throughput is optional; if
# missing the previous value is retained. started is the second the pass began
# (warm_one); without it the pass is not checked against the exit epoch.
_update_health() {
    local inst=$1 outcome=$2 latency_ms=${3:-0} throughput_mbps=${4:-} started=${5:-}
    local file="$HEALTH_DIR/$inst.state"
    local hist_file="$HEALTH_DIR/$inst.lat-history"
    local loss_file="$HEALTH_DIR/$inst.loss-history"
    local now
    now=$(date +%s)

    # A pass that began before the current exit took over straddled the
    # promotion, so it describes neither exit: drop it. An epoch later than
    # now is no promotion but a clock stepped back past one, and dropping
    # every pass until the clock caught up would freeze STATUS while the exit
    # might be dead, so such a pass is written.
    local epoch
    epoch=$(_exit_epoch "$inst")
    if [[ -n "$epoch" && "$started" =~ ^[0-9]+$ ]] && (( started < epoch && epoch <= now )); then
        return 0
    fi

    local prev_streak prev_rot prev_tp prev_tp_at prev_ok_since prev_epoch
    prev_streak=$(_health_get "$file" FAIL_STREAK)
    prev_rot=$(_health_get "$file" LAST_ROT_TRIGGER_AT)
    prev_tp=$(_health_get "$file" THROUGHPUT_MBPS)
    prev_tp_at=$(_health_get "$file" THROUGHPUT_AT)
    prev_ok_since=$(_health_get "$file" OK_SINCE)
    prev_epoch=$(_health_get "$file" EXIT_EPOCH)
    : "${prev_streak:=0}"
    : "${prev_rot:=0}"

    # The first pass on a new exit starts its history from nothing: the old
    # exit's fail streak, latency, and loss say nothing about this one, and the
    # dispatcher's probation verdict counts only this exit's samples. The
    # throughput value is handled by the rotation's seed below.
    if [[ "$epoch" != "$prev_epoch" ]]; then
        prev_streak=0
        prev_ok_since=""
        rm -f "$hist_file" "$loss_file"
    fi

    local fail_streak status
    if [[ "$outcome" == "all_fail" ]]; then
        fail_streak=$((prev_streak + 1))
    else
        fail_streak=0
    fi
    if (( fail_streak >= DEGRADED_AFTER )); then
        status=degraded
    else
        status=ok
    fi

    # Decide whether to trigger auto-rotation BEFORE writing the file so the
    # write captures the new LAST_ROT_TRIGGER_AT.
    # A slot whose rotation is already running gets no second one: the unit
    # would not start again anyway, and the trigger file would stay behind and
    # mislabel the next rotation as health. The streak and the status above
    # are still recorded, because the dispatcher needs them while it drains.
    local rot_at=$prev_rot
    local triggered=0
    if (( fail_streak >= ROT_THRESHOLD )) && (( now - prev_rot > ROT_COOLDOWN )); then
        if _rotating "$inst"; then
            logger -t "$LOG_TAG" "$inst tier-2 rotation not triggered: a rotation is running (fail_streak=$fail_streak)"
        else
            rot_at=$now
            triggered=1
        fi
    fi

    # OK_SINCE: the start of the current run of passes that reached the exit.
    # The dispatcher's probation verdict asks that run to be long enough.
    local ok_since=""
    if [[ "$outcome" != "all_fail" ]]; then
        ok_since=${prev_ok_since:-${started:-$now}}
    fi

    # Update latency history. Only first-try ("ok") successes represent
    # warm-path latency; a "warmed" retry's time_connect includes the cold
    # window and would poison the rolling mean/jitter (see scoring.sh
    # should_record_latency). On a skipped pass the ring is unchanged, so
    # mean/jitter carry forward the last N warm samples.
    local mean_lat=0 jitter=0 median_lat=0 mad=0
    if should_record_latency "$outcome" && [[ -n "$latency_ms" ]]; then
        update_lat_history "$hist_file" "$latency_ms" "$JITTER_WINDOW_SAMPLES"
    fi
    local hist=""
    [[ -r "$hist_file" ]] && hist=$(<"$hist_file")
    # median/MAD drive the score (robust to occasional cold-catch spikes);
    # mean/stddev are kept for observability — a large mean-vs-median gap is a
    # useful cold-catch-rate signal.
    mean_lat=$(compute_mean "$hist")
    jitter=$(compute_jitter "$hist")
    median_lat=$(compute_median "$hist")
    mad=$(compute_mad "$hist")
    local lat_samples
    lat_samples=$(wc -w <<<"$hist" | tr -d ' ')

    # Throughput: a value measured this pass wins. Next is the value the
    # rotation measured for a new exit (its seed file, used once). Otherwise
    # the last value carries forward. An empty value means "not measured": the
    # score counts it as 0 Mbps, and an empty THROUGHPUT_AT gets the slot an
    # early probe (pick_unmeasured_slot).
    local tp tp_at seed_file="$HEALTH_DIR/.tp-seed.$inst"
    if [[ -n "$throughput_mbps" ]]; then
        tp=$throughput_mbps; tp_at=$now
        rm -f "$seed_file"
    elif [[ -e "$seed_file" ]]; then
        tp=$(<"$seed_file"); rm -f "$seed_file"
        [[ "$tp" =~ ^[0-9]+(\.[0-9]+)?$ ]] || tp=""
        tp_at=${tp:+$now}
    else
        tp=$prev_tp; tp_at=$prev_tp_at
    fi

    # Loss: every pass adds one 0/1 flag, whatever its outcome. The latency
    # ring above skips the passes that matter here (retries and failures).
    update_lat_history "$loss_file" "$(pass_is_lossy "$outcome" "$latency_ms")" "$LOSS_WINDOW_SAMPLES"
    local loss_pct
    loss_pct=$(compute_loss_pct "$(<"$loss_file")" "$LOSS_WINDOW_SAMPLES")

    local score
    score=$(compute_score "$status" "$median_lat" "$mad" "$tp" "$loss_pct")

    local tmp="$file.tmp.$$"
    cat > "$tmp" <<EOF
INSTANCE=$inst
STATUS=$status
LAST_OUTCOME=$outcome
LAST_PASS_AT=$now
FAIL_STREAK=$fail_streak
LAST_ROT_TRIGGER_AT=$rot_at
LATENCY_MEAN_MS=$mean_lat
LATENCY_JITTER_MS=$jitter
LATENCY_MEDIAN_MS=$median_lat
LATENCY_MAD_MS=$mad
THROUGHPUT_MBPS=$tp
THROUGHPUT_AT=$tp_at
LOSS_PCT=$loss_pct
COMPOSITE_SCORE=$score
SCORE_UPDATED_AT=$now
OK_SINCE=$ok_since
EXIT_EPOCH=$epoch
LAT_SAMPLES=$lat_samples
EOF
    mv "$tmp" "$file"

    if (( triggered )); then
        if [[ -f /etc/proteus/state/rotation-paused ]]; then
            logger -t "$LOG_TAG" "$inst tier-2 rotation suppressed (paused, fail_streak=$fail_streak)"
        else
            logger -t "$LOG_TAG" "$inst auto-rotation triggered (fail_streak=$fail_streak)"
            # Filename matches proteus-ui-apply's trigger convention (bare
            # slot name under /run/proteus, no "trigger-" prefix) so
            # rotate-slot.sh's single trigger-file read path works for both.
            mkdir -p "$RUN_DIR" && echo health > "$RUN_DIR/$inst"
            systemctl start --no-block "proteus-rotate-slot@$inst.service" || \
                logger -t "$LOG_TAG" "$inst auto-rotation failed to start"
        fi
    fi
}

# _probation_retry_due <slot>: true when the slot holds a promoted exit that is
# still in open probation PROBATION_RETRY_S after it took over. All-fail and
# killed rotations kept the old exit, so they wait out the full cooldown.
_probation_retry_due() {
    local since
    (( PROBATION_RETRY_S > 0 )) || return 1
    drain_probation_open "$1" || return 1
    [[ "$(drain_field "$1" OUTCOME)" == promoted ]] || return 1
    since=$(drain_field "$1" SINCE)
    [[ "$since" =~ ^[0-9]+$ ]] && (( $(date +%s) - since >= PROBATION_RETRY_S ))
}

# _probation_too_early <slot>: true while a promoted exit in open probation has
# been in place for less than PROBATION_RETRY_S. The quick fetches can fail twice
# within a minute or two, and that alone must not start the next rotation.
_probation_too_early() {
    local since
    (( PROBATION_RETRY_S > 0 )) || return 1
    drain_probation_open "$1" || return 1
    [[ "$(drain_field "$1" OUTCOME)" == promoted ]] || return 1
    since=$(drain_field "$1" SINCE)
    [[ "$since" =~ ^[0-9]+$ ]] && (( $(date +%s) - since < PROBATION_RETRY_S ))
}

# Re-check that a PROMOTED slot can still stream, and rotate it out if not.
# Runs for at most one slot per pass (see the round-robin pick in the main
# loop). Never touches FAIL_STREAK, STATUS or the composite score — see the
# rationale at PLAYABILITY_CHECK above.
playability_check() {
    local inst=$1 ns="ns-$1"
    local fails_file="$HEALTH_DIR/.playability-fails.$inst"
    local last_rot_file="$HEALTH_DIR/.live-lastrot.$inst"
    local fails=0 body ok=0 started entry_exit_ip epoch
    # A slot mid-rotation has no stable exit, as in live_check.
    if _rotating "$inst"; then
        logger -t "$LOG_TAG" "$inst playability skipped: rotation in progress"
        return 0
    fi
    [[ -r "$fails_file" ]] && fails=$(<"$fails_file")
    # The exit this verdict will describe. The dispatcher accepts a verdict for
    # a slot in probation only when STARTED_AT is at or after the new exit's
    # takeover.
    started=$(date +%s)
    entry_exit_ip=$(_meta_get "$inst" EXIT_IP)

    body=$(ip netns exec "$ns" curl -sL -A "$PLAYABILITY_UA" \
            -H "Accept: text/html,*/*" \
            --max-time "$PLAYABILITY_TIMEOUT_S" --connect-timeout 8 \
            -- "$PLAYABILITY_URL" 2>/dev/null) || true
    # A rotation that started or promoted during the fetch leaves a result
    # about an exit the slot may no longer hold. Drop it, with no verdict and
    # no change to the fails count, as live_check does. An epoch later than
    # now is a clock step, not a promotion (see _update_health).
    epoch=$(_exit_epoch "$inst")
    if _rotating "$inst" \
       || [[ "$(_meta_get "$inst" EXIT_IP)" != "$entry_exit_ip" ]] \
       || { [[ -n "$epoch" ]] && (( epoch > started && epoch <= $(date +%s) )); }; then
        logger -t "$LOG_TAG" "$inst playability discarded: exit changed during the run"
        return 0
    fi
    # A fetch that returns nothing at all is a transport problem, not a verdict:
    # the slot may simply be mid-rotation. Treat it like a failure for counting
    # purposes but say so distinctly, so the log doesn't blame the exit's
    # reputation for what was a dead socket.
    if [[ -z "$body" ]]; then
        fails=$((fails + 1))
        logger -t "$LOG_TAG" "$inst playability probe unreachable (${fails}/${PLAYABILITY_FAILS_BEFORE_ROTATE})"
    elif grep -qF -e "$PLAYABILITY_MUST_CONTAIN" <<<"$body"; then
        ok=1
    else
        fails=$((fails + 1))
        local why="not playable"
        grep -qiE "sign in to confirm you.{0,3}re not a bot" <<<"$body" && why="bot-gated"
        logger -t "$LOG_TAG" "$inst playability FAIL ($why) (${fails}/${PLAYABILITY_FAILS_BEFORE_ROTATE})"
    fi

    # Record the verdict for the dispatcher, which biases NEW client pins away
    # from slots that cannot stream (dispatcher_logic.is_playable). Written on
    # every check, including the transient-failure passes that do not yet
    # justify a rotation — a client picking a slot right now cares about the
    # last observation, not about whether we have decided to act on it.
    # STARTED_AT and EXIT_IP tie the verdict to the exit it measured.
    _write_verdict() {
        local v=$1 f="$HEALTH_DIR/.playability-state.$inst" ip
        ip=$(printf '%s' "$entry_exit_ip" | tr -cd '0-9A-Fa-f.:')
        printf 'PLAYABLE=%s\nAT=%s\nSTARTED_AT=%s\nEXIT_IP=%s\n' "$v" "$(date +%s)" "$started" "$ip" \
            > "$f.tmp" && mv "$f.tmp" "$f"
    }

    if (( ok )); then
        [[ "$fails" != "0" ]] && logger -t "$LOG_TAG" "$inst playability recovered"
        echo 0 > "$fails_file.tmp" && mv "$fails_file.tmp" "$fails_file"
        _write_verdict yes
        return 0
    fi

    echo "$fails" > "$fails_file.tmp" && mv "$fails_file.tmp" "$fails_file"
    _write_verdict no
    (( fails < PLAYABILITY_FAILS_BEFORE_ROTATE )) && return 0

    if [[ -f "$STATE_DIR/rotation-paused" ]]; then
        logger -t "$LOG_TAG" "$inst playability rotation suppressed (paused)"
        return 0
    fi
    if _probation_too_early "$inst"; then
        logger -t "$LOG_TAG" "$inst playability rotation waits: the exit is newer than ${PROBATION_RETRY_S}s"
        return 0
    fi
    local now last=0
    now=$(date +%s)
    [[ -r "$last_rot_file" ]] && last=$(<"$last_rot_file")
    if (( now - last < PLAYABILITY_ROT_COOLDOWN )); then
        if ! _probation_retry_due "$inst"; then
            logger -t "$LOG_TAG" "$inst playability rotation on cooldown ($((now - last))s < ${PLAYABILITY_ROT_COOLDOWN}s)"
            return 0
        fi
        logger -t "$LOG_TAG" "$inst playability cooldown shortened to ${PROBATION_RETRY_S}s: the promoted exit never verified"
    fi
    echo "$now" > "$last_rot_file.tmp" && mv "$last_rot_file.tmp" "$last_rot_file"
    echo 0 > "$fails_file.tmp" && mv "$fails_file.tmp" "$fails_file"
    logger -t "$LOG_TAG" "$inst playability rotation triggered (fails=$fails)"
    mkdir -p "$RUN_DIR" && echo playability > "$RUN_DIR/$inst"
    systemctl start --no-block "proteus-rotate-slot@$inst.service" || \
        logger -t "$LOG_TAG" "$inst playability rotation failed to start"
}

_meta_get() { # <inst> <key> from the display sidecar (untrusted data: read, never sourced)
    awk -F= -v k="$2" '$1==k {print $2; exit}' "$STATE_DIR/$1.meta" 2>/dev/null
}

# probation_pl_slots <slot_list>: the slots in probation that get a quick
# playability fetch this pass, one per line. A slot qualifies when its
# probation is open, it is not rotating again, a warm pass has reached the new
# exit (STATUS=ok, LAST_PASS_AT >= SINCE, and OK_SINCE set), it has no
# PLAYABLE=yes verdict started at or after SINCE, and it has had fewer than
# PROBATION_PL_MAX quick fetches for this marker, the last at least
# PROBATION_PL_GAP_S ago. Past that cap it still qualifies once the short retry
# is due (_probation_retry_due) and the exit has failed often enough to rotate:
# the rotation starts from a failed fetch, and the round-robin turn could be 17
# minutes away with five slots. STATUS stays ok through the first failed pass, so
# OK_SINCE, which an all_fail pass clears, is what shows the pass got through;
# a fetch through a tunnel that just failed three probes would only spend one
# of the few quick fetches and count a false failure. For a promotion the
# health file must also describe the new exit (EXIT_EPOCH equal to SINCE). The
# stamp file .probation-pl.<slot> holds "<marker ID> <count> <epoch of last
# fetch>".
probation_pl_slots() {
    local s since id hf pass status pv st sid n at now fails
    now=$(date +%s)
    for s in $1; do
        drain_probation_open "$s" || continue
        _rotating "$s" && continue
        since=$(drain_field "$s" SINCE); id=$(drain_field "$s" ID)
        [[ "$since" =~ ^[0-9]+$ && -n "$id" ]] || continue
        hf="$HEALTH_DIR/$s.state"
        status=$(_health_get "$hf" STATUS); pass=$(_health_get "$hf" LAST_PASS_AT)
        [[ "$status" == ok && "$pass" =~ ^[0-9]+$ ]] || continue
        (( pass >= since )) || continue
        [[ "$(_health_get "$hf" OK_SINCE)" =~ ^[0-9]+$ ]] || continue
        if [[ "$(drain_field "$s" OUTCOME)" == promoted ]]; then
            [[ "$(_health_get "$hf" EXIT_EPOCH)" == "$since" ]] || continue
        fi
        pv="$HEALTH_DIR/.playability-state.$s"
        if [[ "$(_health_get "$pv" PLAYABLE)" == yes ]]; then
            st=$(_health_get "$pv" STARTED_AT)
            if [[ "$st" =~ ^[0-9]+$ ]] && (( st >= since )); then continue; fi
        fi
        sid=""; n=0; at=0
        [[ -r "$HEALTH_DIR/.probation-pl.$s" ]] && read -r sid n at _ < "$HEALTH_DIR/.probation-pl.$s"
        if [[ "$sid" == "$id" ]]; then
            [[ "$n" =~ ^[0-9]+$ ]] || n=0
            [[ "$at" =~ ^[0-9]+$ ]] || at=0
            if (( n >= PROBATION_PL_MAX )); then
                fails=0
                [[ -r "$HEALTH_DIR/.playability-fails.$s" ]] && fails=$(<"$HEALTH_DIR/.playability-fails.$s")
                [[ "$fails" =~ ^[0-9]+$ ]] && (( fails >= PLAYABILITY_FAILS_BEFORE_ROTATE )) || continue
                [[ -f "$STATE_DIR/rotation-paused" ]] && continue
                _probation_retry_due "$s" || continue
            fi
            (( now - at >= PROBATION_PL_GAP_S )) || continue
        fi
        echo "$s"
    done
    return 0
}

# probation_pl_bump <slot>: count one quick fetch against the slot's marker.
# A new marker ID starts the count again.
probation_pl_bump() {
    local s=$1 id sid="" n=0 at f
    id=$(drain_field "$s" ID)
    [[ -n "$id" ]] || return 0
    f="$HEALTH_DIR/.probation-pl.$s"
    [[ -r "$f" ]] && read -r sid n at _ < "$f"
    [[ "$sid" == "$id" && "$n" =~ ^[0-9]+$ ]] || n=0
    printf '%s %s %s\n' "$id" "$((n + 1))" "$(date +%s)" > "$f.tmp" && mv "$f.tmp" "$f"
}

# --- live egress IP (per-slot) ----------------------------------------------
# Proton NATs each WireGuard tunnel out of a pool of addresses on the server's
# /24, and the address it hands out can drift long after promotion, so the .meta
# EXIT_IP written once at mint goes stale: the web UI card would show an IP that
# does not match the address sites see from that tunnel. We re-measure each
# slot's live egress and record it in a $HEALTH_DIR/<slot>.egress sidecar so the
# UI can show the real number. One slot is refreshed per 10s pass (the one
# measured longest ago), i.e. ~1 small Cloudflare trace request per pass box-wide.
EGRESS_URL="https://1.1.1.1/cdn-cgi/trace"

# probe_exit_ip <netns>: echo the tunnel's current public egress IP, or "" on
# failure. Cloudflare's trace endpoint reports the source address as an "ip="
# line; the URL is an IP literal, so the probe needs no resolver. Same fetch +
# parse as rotate-slot.sh's staging egress probe. `|| true` keeps `set -e` (if
# active) out of it.
probe_exit_ip() {
    local ns=$1 trace ip
    trace=$(ip netns exec "$ns" timeout 15 curl -sS \
        --retry 3 --retry-all-errors --retry-delay 2 --max-time 12 \
        "$EGRESS_URL" 2>/dev/null) || true
    # A retried fetch can carry more than one trace body (plus retry error
    # lines), so take the LAST ip= line, like the rotation's egress probe.
    ip=$(grep -oE '^ip=([0-9]{1,3}\.){3}[0-9]{1,3}' <<<"$trace" \
        | cut -d= -f2 | tail -n1 || true)
    printf '%s' "$ip"
}

# eg_oldest_slot <slot_list>: echo the one slot whose .egress sidecar is
# oldest, or that has no sidecar yet. A slot mid-rotation is skipped (its exit
# is in flux). A failed reading still stamps EGRESS_AT (see _write_egress), so
# a slot we cannot measure waits its turn like the rest instead of taking every
# pass; its card shows the mint-time EXIT_IP until a clean reading lands.
eg_oldest_slot() {
    local slot_list=$1 best="" best_at=0 s at
    for s in $slot_list; do
        _rotating "$s" && continue
        at=""
        [[ -r "$HEALTH_DIR/$s.egress" ]] \
            && at=$(awk -F= '$1=="EGRESS_AT" {print $2; exit}' "$HEALTH_DIR/$s.egress")
        [[ "$at" =~ ^[0-9]+$ ]] || at=0
        if [[ -z "$best" ]] || (( at < best_at )); then
            best="$s"; best_at=$at
        fi
    done
    [[ -n "$best" ]] && printf '%s' "$best"
}

# _write_egress <inst> <ip>: atomically record the live egress IP + the time we
# measured it. A failed probe still advances EGRESS_AT (with an empty
# LIVE_EXIT_IP) so the slot is not re-probed every single pass; the UI falls
# back to the mint-time EXIT_IP until a clean reading arrives.
_write_egress() {
    local inst=$1 ip=$2
    {
        echo "LIVE_EXIT_IP=$ip"
        echo "EGRESS_AT=$(date +%s)"
    } > "$HEALTH_DIR/$inst.egress.tmp"
    mv "$HEALTH_DIR/$inst.egress.tmp" "$HEALTH_DIR/$inst.egress"
}

# refresh_egress <inst>: measure the slot's live egress and record it.
refresh_egress() {
    local inst=$1 ip
    ip=$(probe_exit_ip "ns-$inst") || ip=""
    _write_egress "$inst" "$ip"
}

# _live_fail <inst> <checkid> <why>: bump the per-check streak. Returns 0 when
# the streak has reached the rotation threshold; the caller decides whether
# the trigger is allowed right now.
_live_fail() {
    local inst=$1 id=$2 why=$3 fails=0
    # Separate declaration: bash 5.3 does not expose a local to later
    # assignments in the SAME local command ("inst: unbound variable" under -u).
    local f="$HEALTH_DIR/.livecheck-fails.$inst.$id"
    [[ -r "$f" ]] && fails=$(<"$f")
    fails=$((fails + 1))
    echo "$fails" > "$f.tmp" && mv "$f.tmp" "$f"
    if [[ "$why" == "transport" ]]; then
        logger -t "$LOG_TAG" "$inst live check $id unreachable (${fails}/${LIVECHECK_FAILS_BEFORE_ROTATE})"
    else
        logger -t "$LOG_TAG" "$inst live check $id FAIL ($why) (${fails}/${LIVECHECK_FAILS_BEFORE_ROTATE})"
    fi
    (( fails >= LIVECHECK_FAILS_BEFORE_ROTATE ))
}

_live_ok() { # <inst> <checkid>
    local inst=$1 id=$2
    local f="$HEALTH_DIR/.livecheck-fails.$inst.$id"
    if [[ -r "$f" && "$(<"$f")" != "0" ]]; then
        logger -t "$LOG_TAG" "$inst live check $id recovered"
    fi
    echo 0 > "$f.tmp" && mv "$f.tmp" "$f"
}

# True while slot $1 has a rotation running. `systemctl is-active` exits 3 for
# a oneshot unit that is still running ("activating"), so read the state it
# prints, not its exit status.
_rotating() {
    case "$(systemctl is-active "proteus-rotate-slot@$1.service" 2>/dev/null)" in
        active|activating|deactivating|reloading) return 0 ;;
    esac
    return 1
}

# Re-run the Cloudflare canaries and every custom check on a PROMOTED
# slot. Writes .cf-state.<inst> in both tiers (the tunnel card shows it; the
# dispatcher's cf ok rule reads it in mandatory) when the run
# observed every active canary or flagged one, and a live ledger record on every
# run; triggers a rotation only after LIVECHECK_FAILS_BEFORE_ROTATE consecutive
# failures of one check and every gate below passes.
live_check() {
    local inst=$1 ns="ns-$1" now url host cls r entry_exit_ip
    local canaries="" checks="" failing="" active_hosts="" n_active=0 n_clean=0
    local trigger="" custom_bad=0 c_tier c_url c_body
    local cf_trigger="" custom_errs="" custom_block=0
    local n_unreached=0
    # A slot mid-rotation has no stable exit — the netns is being rebuilt and any
    # verdict would describe the outgoing one. systemd serialises repeat starts
    # of this unit but knows nothing about the rotation unit, so ask.
    if _rotating "$inst"; then
        logger -t "$LOG_TAG" "$inst live check skipped: rotation in progress"
        return 0
    fi
    now=$(date +%s)
    # The exit these verdicts will describe. A full basket takes minutes, which
    # is long enough for a health-triggered rotation to replace it underneath us.
    entry_exit_ip=$(_meta_get "$inst" EXIT_IP)

    while IFS= read -r url; do
        [[ -n "$url" ]] || continue
        host=$(cf_host "$url")
        cls=$(cf_probe_canary "$ns" "$url")
        canaries="$canaries${canaries:+,}$host=$cls"
        # Off Cloudflare: not counted. A streak from when it was on Cloudflare
        # goes too, or it would pin the slot at the threshold until promotion.
        [[ "$cls" == "not-cloudflare" ]] && { _live_ok "$inst" "cf:$host"; continue; }
        # Quarantined: probed (that is how it recovers) but never counted, and
        # any count from before the quarantine goes with it.
        cf_quarantined "$host" && { _live_ok "$inst" "cf:$host"; continue; }
        n_active=$((n_active + 1)); active_hosts="$active_hosts${active_hosts:+,}$host"
        case "$cls" in
            clean) n_clean=$((n_clean + 1)); _live_ok "$inst" "cf:$host" ;;
            # Reachability is the warmup health path's job: it degrades a slot
            # whose exit is dead. Count the streak so the log shows it, but never
            # rotate on it and never let it colour the verdict — a lost socket
            # says nothing about the exit's Cloudflare standing, and calling it a
            # failure would drop the exit out of ledger.pool() for 24h.
            transport)
                   n_unreached=$((n_unreached + 1))
                   _live_fail "$inst" "cf:$host" transport ;;
            *)     failing="$failing${failing:+,}$host"
                   _live_fail "$inst" "cf:$host" "$cls" && trigger="${trigger:-cf-canary}" ;;
        esac
    done < <(cf_canaries)
    # A custom-check trigger replaces this below; keep it for the site-wide gate.
    # canary_trigger stays as the canaries left it, for the attainability gates.
    cf_trigger=$trigger
    local canary_trigger=$trigger

    # Every custom check, through the same probe() the gate uses, recorded
    # under the gate's label (custom:<first 40 characters of the host>). The
    # cf ok rule covers both tiers: a Cloudflare 1xxx error page means the site
    # refused this exit outright, so the tunnel is flagged at once (the
    # dispatcher gives it no new clients) and a second block in a row rotates
    # it, as a canary flag does. On 2026-12-11 an advisory check's 1005 (an
    # ASN ban) sat on a live slot unseen, because only the mandatory checks
    # were re-probed. The rule is judged once per host after the loop (see
    # below). Beyond it an advisory check is only recorded; a mandatory check
    # goes on to its own streak, which acts in either tier.
    # shellcheck disable=SC2034  # NS is what probe() in checklib.sh reads.
    local NS=$ns label cf_hosts=""
    local -A cf_block=() cf_seen=()
    while IFS=$'\t' read -r c_tier c_url c_body; do
        [[ -n "$c_url" ]] || continue
        host=$(cf_host "$c_url"); label="custom:${host:0:40}"
        [[ " $cf_hosts " == *" $host "* ]] || cf_hosts="$cf_hosts $host"
        r=$(probe "$label" "$c_url" '[23][0-9][0-9]' "${c_body:-}")
        # Same rule as the canaries: a lost socket is not a verdict.
        if [[ "$r" == ERROR*transport-fail ]]; then
            checks="$checks${checks:+,}$label=transport"
            [[ "$c_tier" == mandatory ]] && _live_fail "$inst" "custom:$host" transport
            continue
        fi
        cls=$(result_class "$r"); cls=${cls#* }
        checks="$checks${checks:+,}$label=$cls"
        case "$cls" in
            block-1*) cf_block[$host]=$cls ;;
            # A 5xx says nothing about the exit.
            skip) ;;
            *) cf_seen[$host]=1 ;;
        esac
        [[ "$c_tier" == mandatory ]] || continue
        case "$cls" in
            clean) _live_ok "$inst" "custom:$host" ;;
            # A 5xx: the site failed, not this exit (see probe in checklib.sh).
            # No verdict, so the streak stays where it was in either direction.
            skip)  logger -t "$LOG_TAG" "$inst live check custom:$host not counted (${r##* })" ;;
            # A browser-passable Cloudflare MANAGED CHALLENGE (served to headless
            # curl; a real browser loads the site) is recorded above but is not a
            # failure: it must neither fail the ledger verdict nor rotate the exit.
            # Mirrors the candidate-gate demotion in reputation-probe.sh. Hard
            # blocks (block-1NNN/http=/body-challenge/bot-gate) and errors still
            # fail. A non-CF captcha maps to class "block", not "challenge", so it
            # still fails.
            challenge)  _live_ok "$inst" "custom:$host" ;;
            *)          custom_bad=1
                        if _live_fail "$inst" "custom:$host" "$cls"; then
                            trigger="custom-check"
                            # An error can be the site; a block is a verdict on this exit.
                            if [[ "$cls" == error ]]; then custom_errs="$custom_errs $label"
                            else custom_block=1; fi
                        fi ;;
        esac
    done < <(custom_checks all)

    # The cf ok rule, once per host, so two checks on one site cannot bump the
    # streak twice in a run or let a clean one reset its sibling's block. A
    # block on any of the host's checks counts. The streak is cf:custom:<host>,
    # inside the canaries' cf: namespace, so the advisory tier clears it and
    # the quick checks stop at it. When the ledger shows a check's site
    # blocking every exit, the blocks reflect the site's policy, so the check
    # is set aside (cf_check_quarantined). A host
    # this run did not see (a lost socket or a 5xx on every check) keeps its
    # streak, unless it is the reason for the current flag: then the run counts
    # as unreached, so it cannot clear a flag it did not observe.
    local prev_failing block_labels=""
    prev_failing=$(sed -n 's/^FAILING=//p' "$HEALTH_DIR/.cf-state.$inst" 2>/dev/null | head -n1)
    for host in $cf_hosts; do
        label="custom:${host:0:40}"
        if [[ -n "${cf_block[$host]:-}" ]]; then
            if cf_check_quarantined "$label"; then
                logger -t "$LOG_TAG" "$inst live check $label Cloudflare block (${cf_block[$host]}) not counted: the site blocks every exit"
                _live_ok "$inst" "cf:custom:$host"
                continue
            fi
            failing="$failing${failing:+,}$host"
            if _live_fail "$inst" "cf:custom:$host" "${cf_block[$host]}"; then
                block_labels="$block_labels $label"
                cf_trigger=cf-block
                [[ "$trigger" == custom-check ]] || trigger=cf-block
            fi
        elif [[ -n "${cf_seen[$host]:-}" ]]; then
            _live_ok "$inst" "cf:custom:$host"
        elif [[ ",$prev_failing," == *",$host,"* ]]; then
            # Counted in the streak as an unreachable canary is, so a site
            # that stays down caps the quick checks; it never rotates.
            n_unreached=$((n_unreached + 1))
            _live_fail "$inst" "cf:custom:$host" transport || true
        fi
    done

    # A rotation that started while we were probing has already replaced the
    # exit, so everything above describes an IP this slot no longer holds.
    # Publishing it would bias the dispatcher against a fresh exit and file the
    # old exit's verdict in the ledger under the new one; the next scheduled
    # check re-measures in a few minutes, so drop the run instead. The counters
    # already bumped stay: rotation clears them on promotion anyway.
    if _rotating "$inst" \
       || [[ "$(_meta_get "$inst" EXIT_IP)" != "$entry_exit_ip" ]]; then
        logger -t "$LOG_TAG" "$inst live check discarded: exit changed during the run"
        return 0
    fi

    # Verdict for the dispatcher. A flag is written at once: from now on the
    # dispatcher gives the slot no new clients. "cf ok" needs an observation, so
    # a run that flagged nothing but could not reach a canary leaves the
    # previous verdict (or the lack of one) in place.
    local v=""
    if [[ -n "$failing" ]]; then
        v=no
    elif (( n_unreached == 0 )); then
        v=yes
    fi
    if [[ -n "$v" ]]; then
        printf 'CF_CLEAN=%s\nAT=%s\nFAILING=%s\n' "$v" "$now" "$failing" > "$HEALTH_DIR/.cf-state.$inst.tmp" \
            && mv "$HEALTH_DIR/.cf-state.$inst.tmp" "$HEALTH_DIR/.cf-state.$inst"
    fi
    # The ledger verdict is what mint reads. In advisory a canary must not reach
    # it: a fail takes the exit out of the known-good pool for 24h, so the
    # canaries would steer the draw after all. The operator's own mandatory
    # checks fail the exit in both tiers. .cf-state above is written the same
    # way in both tiers.
    local verdict=pass
    if (( custom_bad )) || { [[ "$CF_TIER" == "mandatory" && -n "$failing" ]]; }; then
        verdict=fail
    fi
    ledger_record --source live --slot "$inst" --verdict "$verdict" \
        --exit-ip "$entry_exit_ip" \
        --entry-ip "$(_health_get "$STATE_DIR/$inst.state" WG_ENDPOINT_IP)" \
        --logical "$(_meta_get "$inst" LOGICAL_NAME)" \
        --canaries "$canaries" --checks "$checks" --standing "$n_clean" --of "$n_active"

    # A custom check that errors (wrong status, missing body, no answer) on most
    # live slots says the site changed or broke, and rotating this exit cannot
    # fix that. Every rotation costs the live slot its tunnel while staging
    # shares its key, so on 2026-10-12 a forum outage rotated all five slots
    # every hour. A block is a verdict on this exit and rotates whatever the
    # fleet shows. A managed challenge is not a failure at all (see the case
    # above). This runs after the ledger record above, so the
    # count includes this slot. A Cloudflare trigger from the same run (a
    # canary, or a check's Cloudflare block) keeps its own trigger and gates.
    if [[ "$trigger" == "custom-check" ]] && (( ! custom_block )); then
        local l n slots why=""
        slots=$(live_slot_count)
        for l in $custom_errs; do
            n=$(custom_sitewide "$l" "$slots") || { why=""; break; }
            why="$why${why:+, }$l fails on $n of $slots live slots"
        done
        if [[ -n "$why" ]]; then
            logger -t "$LOG_TAG" "$inst live check: $why; the site is the problem, not rotating"
            trigger=$cf_trigger
        fi
    fi

    # In advisory nothing acts on the cf ok rule. Clear its streaks (the
    # canaries' and the checks' Cloudflare blocks, all under cf:) on every
    # run, so a later switch to mandatory starts from zero and needs two fresh
    # failures. This comes before the pause gate, so a pause keeps no streak.
    # A custom-check trigger goes on to the gates below.
    if [[ "$CF_TIER" != "mandatory" ]]; then
        rm -f "$HEALTH_DIR/.livecheck-fails.$inst.cf:"*
        case "$trigger" in
            cf-canary)
                logger -t "$LOG_TAG" "$inst canary failing but cf ok is not required (PROTEUS_CF_TIER=$CF_TIER); not rotating"
                return 0 ;;
            cf-block)
                logger -t "$LOG_TAG" "$inst Cloudflare block on a check but cf ok is not required (PROTEUS_CF_TIER=$CF_TIER); not rotating"
                return 0 ;;
        esac
    fi
    [[ -n "$trigger" ]] || return 0
    if [[ -f "$STATE_DIR/rotation-paused" ]]; then
        logger -t "$LOG_TAG" "$inst live-check rotation suppressed (paused)"; return 0
    fi
    # A check's Cloudflare block that too few exits get past fleet-wide would
    # mostly rotate into all-fail attempts, so it is held, as a canary is below.
    # The flag stays, so the tunnel still gets no new clients. A canary that
    # tripped in the same run goes on under its own gate.
    if [[ "$trigger" == "cf-block" ]]; then
        local l held="" n_slots
        n_slots=$(live_slot_count)
        for l in $block_labels; do
            cf_check_attainable "$l" "$n_slots" || held="$held${held:+, }$l"
        done
        if [[ -n "$held" ]]; then
            logger -t "$LOG_TAG" "$inst Cloudflare block not acted on: $held lets too few exits through fleet-wide; not rotating"
            trigger=$canary_trigger
            [[ -n "$trigger" ]] || return 0
        fi
    fi
    if [[ "$trigger" == "cf-canary" ]] && ! cf_attainable "$active_hosts" "$(live_slot_count)"; then
        logger -t "$LOG_TAG" "$inst canary failing but the standard is not attainable fleet-wide; not rotating"
        return 0
    fi
    local last=0 lf="$HEALTH_DIR/.live-lastrot.$inst"
    [[ -r "$lf" ]] && last=$(<"$lf")
    if (( now - last < LIVECHECK_ROT_COOLDOWN )); then
        logger -t "$LOG_TAG" "$inst live-check rotation on cooldown ($((now - last))s < ${LIVECHECK_ROT_COOLDOWN}s)"
        return 0
    fi
    echo "$now" > "$lf.tmp" && mv "$lf.tmp" "$lf"
    rm -f "$HEALTH_DIR/.livecheck-fails.$inst."*
    logger -t "$LOG_TAG" "$inst live-check rotation triggered ($trigger)"
    mkdir -p "$RUN_DIR" && echo "$trigger" > "$RUN_DIR/$inst"
    systemctl start --no-block "proteus-rotate-slot@$inst.service" || \
        logger -t "$LOG_TAG" "$inst live-check rotation failed to start"
}

# Slots that get a live check at this turn besides the round-robin one: a slot
# with no Cloudflare verdict yet (a reboot or a promotion that could not see
# every canary), and a slot whose flag no second check has confirmed. A verdict
# file that does not say CF_CLEAN=yes counts as no verdict, as in the
# dispatcher and the UI, so a malformed file gets a quick check. The
# dispatcher already keeps new clients off a flagged slot; this confirms the
# flag (and rotates the slot) or clears it in one turn instead of a full round.
# Both cases stop at the canary streak threshold. A flagged slot there waits on
# a rotation gate (cooldown, attainability, pause) or kept a flag that a later
# unreachable canary could not clear. A slot with no verdict there has a canary
# it cannot reach, and an unreachable canary must not cost a quick check at
# every turn. Either way the slot gets its normal turn only. Transport results
# count in the same streak; promotion and reboot clear it. A rotating slot is
# never quick: its live check would only log "skipped".
livecheck_quick_slots() { # <slot_list>
    local inst f c n max
    for inst in $1; do
        _rotating "$inst" && continue
        f="$HEALTH_DIR/.cf-state.$inst"
        [[ -e "$f" ]] && grep -qx 'CF_CLEAN=yes' "$f" 2>/dev/null && continue
        max=0
        for c in "$HEALTH_DIR/.livecheck-fails.$inst.cf:"*; do
            [[ -r "$c" ]] || continue
            n=$(<"$c")
            [[ "$n" =~ ^[0-9]+$ ]] || continue
            (( n > max )) && max=$n
        done
        (( max < LIVECHECK_FAILS_BEFORE_ROTATE )) && echo "$inst"
    done
    return 0
}

# The slots to live-check at this turn: the round-robin slot first, then each
# quick slot, each once. Each runs as its own proteus-livecheck@ unit. Quick
# slots only when cf ok is required: in advisory nothing acts on a flag, so a
# quick check has no use.
livecheck_turn_slots() { # <round-robin slot> <slot_list>
    {
        echo "$1"
        if [[ "$CF_TIER" == "mandatory" ]]; then livecheck_quick_slots "$2"; fi
    } | awk 'NF && !seen[$0]++'
}

# With PROTEUS_LIVECHECK=off nothing confirms or clears a flag, so a flag from
# before the switch would keep its slot from new clients until the next
# rotation. Drop it: the slot is unchecked, as after a reboot. A cf ok verdict
# from a promotion stays.
livecheck_off_clear_flags() { # <slot_list>
    local inst
    for inst in $1; do
        if grep -qx 'CF_CLEAN=no' "$HEALTH_DIR/.cf-state.$inst" 2>/dev/null; then
            rm -f "$HEALTH_DIR/.cf-state.$inst"
        fi
    done
    return 0
}

# Resolve the warmup target without touching any slot's tunnel: local unbound
# first (fresh answer, cached for later passes), else the cached answer from a
# previous pass, else the pinned fallback. Never blocks more than ~1s.
_warmup_ip() {
    local ip
    ip=$(dig @127.0.0.1 +time=1 +tries=1 +short "$WARMUP_HOST" A 2>/dev/null \
         | grep -m1 -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$') || true
    if [[ -n "$ip" ]]; then
        echo "$ip" > "$WARMUP_IP_CACHE.tmp.$$" && mv "$WARMUP_IP_CACHE.tmp.$$" "$WARMUP_IP_CACHE"
        echo "$ip"
        return
    fi
    if [[ -r "$WARMUP_IP_CACHE" ]]; then
        cat "$WARMUP_IP_CACHE"
        return
    fi
    echo "$WARMUP_IP_FALLBACK"
}

# Args: <inst> [<run_throughput>]   run_throughput=1 means probe throughput too.
warm_one() {
    local inst=$1 run_tp=${2:-0}
    local ns=ns-$inst
    local out="" latency_ms=0 connect_s=""
    local throughput_mbps="" started
    # _update_health drops the pass if a promotion lands after this second.
    started=$(date +%s)

    # Multi-probe per pass (existing behavior).
    for try in 1 2 3; do
        out=$(ip netns exec "$ns" curl -s -o /dev/null -I \
              --resolve "${WARMUP_HOST}:443:${WARMUP_IP}" \
              --connect-timeout 5 --max-time 6 \
              -w "code=%{http_code} connect=%{time_connect}s total=%{time_total}s" \
              "https://${WARMUP_HOST}/" 2>&1) || true
        case "$out" in
            *"code=2"*|*"code=3"*)
                # Extract connect time in seconds, convert to ms. If the
                # sed match fails (curl format drift or unusual output),
                # latency_ms stays empty so _update_health's guard skips
                # poisoning the lat-history with a fake 0.0 sample.
                connect_s=$(echo "$out" | sed -n 's/.*connect=\([0-9.]\+\)s.*/\1/p')
                if [[ -n "$connect_s" ]]; then
                    latency_ms=$(awk -v s="$connect_s" 'BEGIN{ printf "%.1f", s*1000 }')
                else
                    latency_ms=""
                fi

                # Throughput probe (only the slot picked for this pass).
                if (( run_tp )); then
                    local tp_out
                    tp_out=$(ip netns exec "$ns" curl -s -o /dev/null \
                            --connect-timeout 5 --max-time "$THROUGHPUT_TIMEOUT_S" \
                            -w "size=%{size_download} time=%{time_total}s" \
                            "$THROUGHPUT_TARGET_URL" 2>&1) || true
                    local size t
                    size=$(echo "$tp_out" | sed -n 's/.*size=\([0-9]\+\).*/\1/p')
                    t=$(   echo "$tp_out" | sed -n 's/.*time=\([0-9.]\+\)s.*/\1/p')
                    # A probe that moved no real data (connect timeout, error
                    # page) is no reading: it used to be saved as 0 Mbps and
                    # held for ~50 min. throughput_mbps stays empty, so
                    # _update_health keeps the last good value.
                    throughput_mbps=$(probe_mbps "$size" "$t")
                    if [[ -n "$throughput_mbps" ]]; then
                        logger -t "$LOG_TAG" "$inst throughput=$throughput_mbps Mbps ($size bytes / ${t}s)"
                    else
                        logger -t "$LOG_TAG" "$inst throughput probe failed, last value kept: $tp_out"
                    fi
                fi

                if (( try > 1 )); then
                    logger -t "$LOG_TAG" "$inst try=$try (warmed) lat=${latency_ms}ms $out"
                    _update_health "$inst" warmed "$latency_ms" "$throughput_mbps" "$started"
                else
                    logger -t "$LOG_TAG" "$inst lat=${latency_ms}ms $out"
                    _update_health "$inst" ok "$latency_ms" "$throughput_mbps" "$started"
                fi
                return
                ;;
        esac
        sleep 1
    done
    logger -t "$LOG_TAG" "$inst ALL_FAIL last=$out"
    _update_health "$inst" all_fail "" "" "$started"
}

# Keep the dedicated DNS tunnel (dns-6) warm too. It's not in the rotating
# pool (no scoring/health state), but its Proton exit-side flow-state goes cold
# after ~25-35s idle exactly like the slots — so under light DNS load the first
# query after an idle gap hits the cold-catch and times out (SERVFAIL/no reply)
# before a retry warms it. A cheap neutral query (root NS, answered straight out
# of the in-tunnel resolver's cache) through the tunnel keeps that path warm.
# Best-effort: if dns-6 is mid-rotation the netns is briefly gone and this
# no-ops.
warm_dns6() {
    # UDP, matching unbound's forward-zone to 10.2.0.1 — UDP flow state is what
    # needs warming again. This was +tcp @9.9.9.9 for a real reason worth
    # remembering: unbound used to forward over DoT (tcp/853), and the
    # every-pass UDP dig (~6,500 queries/day per exit) was itself the abuse
    # signal that tripped Quad9's UDP limiter and blackholed the exit. That
    # hazard is gone for an in-tunnel resolver — Proton does not rate-limit its
    # own gateway address and the query never leaves the tunnel — so if this
    # ever forwards to a public resolver again, restore +tcp first.
    # The run of failed queries is the DNS tunnel's fail streak for
    # agent_slots, which shows the tunnel its certificate again once the
    # streak reaches DEGRADED_AFTER (an Ultra server that lost the session).
    local f="$HEALTH_DIR/.${DNS_NS#ns-}-dig-fails" n=0
    if ip netns exec "$DNS_NS" dig @10.2.0.1 +time=2 +tries=1 . NS >/dev/null 2>&1; then
        n=0
    else
        [[ -r "$f" ]] && n=$(<"$f")
        [[ "$n" =~ ^[0-9]+$ ]] || n=0
        n=$((n + 1))
    fi
    printf '%s\n' "$n" > "$f.tmp" && mv "$f.tmp" "$f"
}

# agent_check <tunnel>: present <tunnel>'s certificate to Proton's local agent
# from the tunnel's namespace (see proton-agent) and keep the agent's one-line
# answer in .agent-state.<tunnel>. A change of answer is logged, so a jail
# shows up in the journal once with its reason code, not every five minutes.
# The domain comes from the conf header, which is third-party data, so it keeps
# only host-name characters.
agent_check() {
    local inst=$1 conf dom out rc=0 f prev=""
    conf=$(awk -F= '/^WG_CONF=/ {print $2; exit}' "${PROTEUS_STATE_DIR:-/etc/proteus/state}/$inst.state" 2>/dev/null)
    dom=$(sed -n 's/^# physical_domain=//p' "$conf" 2>/dev/null | head -n1 | tr -cd 'A-Za-z0-9.-')
    out=$(ip netns exec "ns-$inst" timeout 10 "$AGENT_BIN" --slot "$inst" --timeout 6 \
          ${dom:+--domain "$dom"} 2>&1) || rc=$?
    out=$(printf '%s' "$out" | head -n1 | tr -d '\000-\037')
    local cur="${out:-no answer} (rc=$rc)"
    f="$HEALTH_DIR/.agent-state.$inst"
    if [[ -r "$f" ]]; then prev=$(head -n1 "$f"); else prev="(none)"; fi
    if [[ "$cur" != "$prev" ]]; then
        logger -t "$LOG_TAG" "$inst agent: $cur"
    fi
    printf '%s\n' "$cur" > "$f.tmp" && mv "$f.tmp" "$f"
}

# agent_slots <pass> <tunnel list>: the tunnels that present their certificate
# this pass (see AGENT_EVERY_N_PASSES), space-separated.
agent_slots() {
    local pass=$1 list=$2 turn inst streak out=""
    turn=$(pick_throughput_slot "$((pass + 3))" "$AGENT_EVERY_N_PASSES" "$list")
    for inst in $list; do
        if [[ "ns-$inst" == "$DNS_NS" ]]; then
            # The DNS tunnel has no health file; warm_dns6 counts its failures.
            streak=$(cat "$HEALTH_DIR/.$inst-dig-fails" 2>/dev/null)
        else
            streak=$(_health_get "$HEALTH_DIR/$inst.state" FAIL_STREAK)
        fi
        [[ "$streak" =~ ^[0-9]+$ ]] || streak=0
        if [[ "$inst" == "$turn" || ! -e "$HEALTH_DIR/.agent-state.$inst" ]] \
                || (( streak >= DEGRADED_AFTER )); then
            [[ "$inst" == proton-* ]] && _rotating "$inst" && continue
            out="$out $inst"
        fi
    done
    printf '%s' "${out# }"
}

# regular_tp_slot <pass> <slot_list>: the slot whose regular throughput probe is
# due this pass, or nothing.
regular_tp_slot() {
    [[ "$THROUGHPUT_CHECK" == on ]] || return 0
    pick_throughput_slot "$1" "$THROUGHPUT_EVERY_N_PASSES" "$2"
}

# One-slot entrypoint for proteus-livecheck@<slot>.service. A canary basket can
# take minutes, so the live check runs as its own unit rather than inside the
# 10s warmup pass, which systemd cannot start again until the previous one
# exits — a slow check there would stall every slot's warmup and age the health
# files past the dispatcher's freshness window.
if [[ "${1:-}" == "--live-check" ]]; then
    if [[ "${2:-}" =~ ^proton-[0-9]+$ ]]; then
        live_check "$2"
        exit 0
    fi
    echo "usage: ${0##*/} --live-check <proton-N>" >&2
    exit 1
fi

# Bump the persisted pass counter and decide which slot (if any) gets the
# throughput probe this pass.
[[ -r "$PASS_COUNTER_FILE" ]] && pass_counter=$(<"$PASS_COUNTER_FILE") || pass_counter=0
pass_counter=$((pass_counter + 1))
echo "$pass_counter" > "$PASS_COUNTER_FILE.tmp"
mv "$PASS_COUNTER_FILE.tmp" "$PASS_COUNTER_FILE"

slot_list=""
for state in /etc/proteus/state/proton-*.state; do
    inst=$(basename "$state" .state)
    [[ "$inst" =~ ^proton-[0-9]+$ ]] || continue
    slot_list="$slot_list $inst"
done
slot_list=${slot_list# }

tp_slot=$(regular_tp_slot "$pass_counter" "$slot_list")

# Same round-robin picker (it is generic despite the name), offset by 10 passes
# so a playability fetch and a 25MB throughput pull never land on the same slot
# in the same pass: throughput fires at pass%60==0, playability at pass%20==10.
pl_slot=""
if [[ "$PLAYABILITY_CHECK" == "on" ]]; then
    pl_slot=$(pick_throughput_slot "$((pass_counter + 10))" "$PLAYABILITY_EVERY_N_PASSES" "$slot_list")
fi

# The dispatcher's probation verdict waives a check that is switched off here,
# so it needs to know which are on. Without this file it requires both.
{ printf 'PLAYABILITY=%s\nLIVECHECK=%s\n' \
      "$([[ "$PLAYABILITY_CHECK" == on ]] && echo on || echo off)" \
      "$([[ "$LIVECHECK" == on ]] && echo on || echo off)" > "$HEALTH_DIR/.checks-enabled.tmp" \
    && mv "$HEALTH_DIR/.checks-enabled.tmp" "$HEALTH_DIR/.checks-enabled"; } 2>/dev/null

# Slots in probation that get a quick playability fetch (probation_pl_slots).
pp_slots=""
if [[ "$PLAYABILITY_CHECK" == "on" ]]; then
    pp_slots=$(probation_pl_slots "$slot_list")
fi

# Offset by 5 more passes: throughput fires at pass%60==0, playability at
# pass%20==10, live checks at pass%20==15, so no slot ever gets two heavy
# probes in one pass.
lc_slot=""; lc_slots=""
if [[ "$LIVECHECK" == "on" ]]; then
    lc_slot=$(pick_throughput_slot "$((pass_counter + 5))" "$LIVECHECK_EVERY_N_PASSES" "$slot_list")
    [[ -n "$lc_slot" ]] && lc_slots=$(livecheck_turn_slots "$lc_slot" "$slot_list")
else
    livecheck_off_clear_flags "$slot_list"
fi

# Early probe: a slot with no throughput reading (after a boot, or after a
# rotation that could not measure the new exit) scores 0 Mbps and so falls
# below the dispatcher's health floor. Probe one such slot at pass%20==5, a
# pass that no other heavy probe uses. Such slots get a reading one every
# ~3 min instead of waiting up to ~50 min for their regular turn.
if [[ -z "$tp_slot" ]] && (( pass_counter % 20 == 5 )); then
    tp_slot=$(pick_unmeasured_slot "$(( pass_counter / 20 ))" "$slot_list" "$HEALTH_DIR" "$pl_slot $lc_slots")
fi

# The web UI runs unprivileged and cannot ask WireGuard anything, so record the
# UDM tunnel's liveness here, where we are already root once every pass. Absent
# interface means the feature is off and the file is removed, so a stale age can
# never outlive the tunnel.
if [[ -e /sys/class/net/wg-udm ]]; then
    _hs=$(wg show wg-udm latest-handshakes 2>/dev/null | awk '{print $2; exit}')
    # Shape first, then value. `[[ x -gt 0 ]]` evaluates x as arithmetic, where a
    # non-numeric word is a variable NAME — and under this script's `set -u` an
    # unset one aborts the whole pass, so an unexpected line from `wg` would cost
    # every slot its warmup and its health write, not just this file.
    if [[ "${_hs:-}" =~ ^[0-9]+$ ]] && (( _hs > 0 )); then
        printf 'HANDSHAKE_AGE_S=%s\n' "$(( $(date +%s) - _hs ))" > "$HEALTH_DIR/.udm-tunnel.tmp"
    else
        printf 'HANDSHAKE_AGE_S=\n' > "$HEALTH_DIR/.udm-tunnel.tmp"
    fi
    mv "$HEALTH_DIR/.udm-tunnel.tmp" "$HEALTH_DIR/.udm-tunnel"
else
    rm -f "$HEALTH_DIR/.udm-tunnel"
fi

# One resolution per pass, shared by every warm_one job below.
WARMUP_IP=$(_warmup_ip)

# Tunnels that show their certificate to Proton's local agent this pass
# (agent_check; see AGENT_EVERY_N_PASSES): any without a recorded answer, any
# slot that has started failing, and one in turn. The DNS tunnel takes part
# when its state file exists. The offset keeps the turn off the passes the
# heavy probes use. A slot that is rotating is skipped.
ag_slots=""
if (( AGENT_EVERY_N_PASSES > 0 )); then
    ag_list="$slot_list"
    [[ -r "/etc/proteus/state/${DNS_NS#ns-}.state" ]] && ag_list="$ag_list ${DNS_NS#ns-}"
    ag_slots=$(agent_slots "$pass_counter" "${ag_list# }")
fi

# Live egress IP for the UI: refresh the one exit measured longest ago. The
# .meta EXIT_IP is a mint-time snapshot that goes stale as Proton's exit-NAT
# address drifts, so a per-slot .egress sidecar keeps the card matching what
# sites actually see. The refresh itself is backgrounded below.
eg_slot=$(eg_oldest_slot "$slot_list")

for inst in $slot_list; do
    if [[ "$inst" == "$tp_slot" ]]; then
        warm_one "$inst" 1 &
    else
        warm_one "$inst" 0 &
    fi
done
warm_dns6 &
# Backgrounded like the rest: a slow YouTube fetch must not delay the pass.
[[ -n "$pl_slot" ]] && playability_check "$pl_slot" &
# Quick fetches for slots in probation. The round-robin slot is fetched above,
# and the throughput slot waits a pass so it never gets two heavy probes at
# once. A quick fetch counts toward the two-failure rule like any other, and
# the shared .live-lastrot cooldown, or PROBATION_RETRY_S for a promoted exit
# that never verified, bounds the rotations it can start.
for s in $pp_slots; do
    [[ "$s" == "$pl_slot" || "$s" == "$tp_slot" ]] && continue
    probation_pl_bump "$s"
    playability_check "$s" &
done
# Not backgrounded here: its own unit, so a long canary run cannot hold the pass
# open. systemd serialises repeat starts for the same slot by itself.
for s in $lc_slots; do
    systemctl start --no-block "proteus-livecheck@$s.service"
done
# Backgrounded with the rest: one small Cloudflare trace per pass, so a slow
# slot never holds the pass open.
[[ -n "$eg_slot" ]] && refresh_egress "$eg_slot" &
for s in $ag_slots; do agent_check "$s" & done
wait
