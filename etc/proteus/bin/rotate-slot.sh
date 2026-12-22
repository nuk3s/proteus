#!/usr/bin/env bash
# Rotate a proteus slot to a freshly-minted Proton WG config.
#
# Usage: rotate-slot.sh <slot>      e.g. proton-1
#
# Before the first attempt the slot starts to drain (drainlib.sh, unless
# PROTEUS_DRAIN=off): the dispatcher gives it no new clients and moves its
# clients to a slot that fails no check. The rotation itself works as before.
#
# Flow (per attempt; up to MAX_ATTEMPTS):
#   1. Mint a new WG config via proton-mint. NOTE: since 2026-08, each slot owns
#      a PERSISTENT per-slot WG key (proton-mint reuses it); a "mint" now only
#      rotates the SERVER, not the key. See gotchas.md "Per-slot persistent WG
#      keys". The candidate is tested with the gateway's spare staging key
#      (see STAGING_KEY), because the live tunnel loses traffic while the slot's
#      own key is also in use on a second server.
#   2. Stage it in a parallel namespace ($slot-s) at index +100.
#   3. Verify handshake + basic TLS egress in the staging namespace.
#   4. Run reputation-probe.sh inside the staging ns.
#   5. If probe fails: tear down staging, delete the config, loop (transient
#      failures do not count against MAX_ATTEMPTS). With PROTEUS_CF_TIER=
#      mandatory (the default) a candidate that fails a Cloudflare canary is
#      never promoted: when no candidate passes, the rotation ends all-fail
#      and the current exit stays. In the advisory tier the canaries do not
#      gate, so a promoted candidate can have a flagged canary.
# After a successful attempt:
#   6. Promote: wait out the drain settle, then rebuild the live slot via
#      vpnns-up, which deletes and recreates its namespace, so every flow still
#      on the old exit breaks here. Record the exit epoch, put the slot on
#      probation, and SIGHUP the dispatcher.
#   7. Prune old auto-mints for this slot (keep newest 2 as rollback).
# Every end of the rotation (promoted, all-fail, killed) leaves the slot on
# probation until the dispatcher verifies the exit or the deadline passes.
#
# The initial mint (PROTEUS_INITIAL_MINT=1, set by the installer only) differs in
# one case. When the slot has never had an exit and no candidate passes, the
# best candidate that had a working tunnel is promoted anyway, because a flagged
# or slow exit is more use than no tunnel at all. The slot's .meta file then
# carries a PROVISIONAL= line with the reasons, the ledger records no pass, and
# the next strict promotion removes the line. Every other rotation stays strict.
#
# Exit codes:
#   0  rotated successfully
#   1  bad args / preconditions
#   2  all mint attempts failed (see MAX_ATTEMPTS)
#   5  promote failed (should not happen — preconditions validated in staging)
set -euo pipefail

SLOT="${1:?slot required, e.g. proton-1}"
[[ "$SLOT" =~ ^proton-([1-9][0-9]?)$ ]] || {
    echo "slot must match proton-N (1-99): $SLOT" >&2
    exit 1
}
SLOT_IDX="${BASH_REMATCH[1]}"
# Staging uses a short suffix (-s) to stay under the 15-char veth name limit:
#   v-proton-1-s-ns = 15 chars, OK; v-proton-1-new-ns = 16, rejected.
STAGE_NAME="${SLOT}-s"
STAGE_IDX=$((100 + SLOT_IDX))
STAGE_NS="ns-${STAGE_NAME}"

# MAX_ATTEMPTS counts VERDICT attempts only (reputation FAIL or throughput
# reject). Transient failures (mint error, endpoint collision, staging or
# handshake failure, egress-probe failure) are not verdicts about the exit and
# no longer burn an attempt; MAX_TOTAL_ATTEMPTS bounds the loop regardless.
# 8 verdicts, not the old 5: while transients still consumed attempts, five was
# a budget for failures of every kind, and a rotation could give up having
# judged two exits. Now that it buys eight real verdicts, spend them — the
# wall-clock deadline below, not the count, is what bounds a rotation.
MAX_ATTEMPTS="${MAX_ATTEMPTS:-8}"
MAX_TOTAL_ATTEMPTS="${MAX_TOTAL_ATTEMPTS:-14}"
# Wall-clock stop, 25 min: attempts are minutes long now, so a bound on
# their count is not a bound on their duration. The unit's
# TimeoutStartSec=45min is the backstop — worst case here is one in-flight
# attempt starting just under the deadline, which lands well inside it.
ROTATION_DEADLINE_S="${ROTATION_DEADLINE_S:-1500}"
RETRY_SLEEP="${RETRY_SLEEP:-3}"
# Overridable so the test harness can run this script against a temp tree.
BIN="${PROTEUS_BIN:-/etc/proteus/bin}"
STATE_DIR="${PROTEUS_STATE_DIR:-/etc/proteus/state}"
RUN_DIR="${PROTEUS_RUN_DIR:-/run/proteus}"
HEALTH_DIR="${HEALTH_DIR:-/run/proteus-slot-health}"
AUTO_DIR="${AUTO_DIR:-/etc/proteus/wg/proton/auto}"
LOCAL_ENV="${PROTEUS_LOCAL_ENV:-/etc/proteus/proteus-local.env}"
LOG_TAG="rotate-${SLOT}"
# Read before the overlay below, so a line in that file cannot turn the
# fallback on for scheduled rotations.
INITIAL_MINT=0
if [[ "${PROTEUS_INITIAL_MINT:-0}" == 1 && ! -e "$STATE_DIR/$SLOT.state" && ! -e "$AUTO_DIR/$SLOT.conf" ]]; then
    INITIAL_MINT=1
fi

# This script is always launched fresh by systemd (ExecStart=, no
# EnvironmentFile=), so it inherits nothing from a parent shell. Load the
# UI-managed overlay directly so operator-set knobs reach this process.
# shellcheck source=/dev/null
[ -f "$LOCAL_ENV" ] && . "$LOCAL_ENV"
# The exit country and the minimum speed also have a value from the installer,
# in proteus.env. The overlay and the environment win over it. Only these two
# are read, so nothing else in that file changes how a rotation behaves.
ENV_FILE="${PROTEUS_ENV_FILE:-/etc/proteus/proteus.env}"
env_file_get() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n1 | sed 's/[[:space:]]*#.*//' | tr -d "\"' "; }
: "${PROTEUS_PROTON_COUNTRY:=$(env_file_get PROTEUS_PROTON_COUNTRY || true)}"
: "${PROTEUS_STREAMING_MIN_MBPS:=$(env_file_get PROTEUS_STREAMING_MIN_MBPS || true)}"
MINT_COUNTRY="$PROTEUS_PROTON_COUNTRY"
[[ "$MINT_COUNTRY" =~ ^[A-Za-z]{2}$ ]] || MINT_COUNTRY=""
# proton-mint reads PROTEUS_PROTON_VERSION_CHECK_S from its environment
# (app_version.daily_check), and sourcing the file does not export it. The same
# holds for PROTEUS_CERT_CHECK_S, the interval of its certificate check.
[ -n "${PROTEUS_PROTON_VERSION_CHECK_S:-}" ] && export PROTEUS_PROTON_VERSION_CHECK_S
[ -n "${PROTEUS_CERT_CHECK_S:-}" ] && export PROTEUS_CERT_CHECK_S

# shellcheck source=/dev/null
. "$BIN/history.sh"
# shellcheck source=/dev/null
. "$BIN/checklib.sh"
# shellcheck source=/dev/null
. "$BIN/drainlib.sh"

# Graceful drain (drainlib.sh). DRAIN_ID is set once this run owns a draining
# marker; DRAIN_OUTCOME is what the EXIT trap records if the run ends without
# a promotion, and it stays empty (killed) for every end but all-fail.
DRAIN_MODE="${PROTEUS_DRAIN:-on}"
# A slot that has never had an exit has no clients to move away or to return.
(( INITIAL_MINT )) && DRAIN_MODE=off
# How long after the drain started the promotion waits at the earliest, so the
# dispatcher has moved the slot's clients before the namespace is rebuilt. The
# dispatcher sweeps within seconds, and most rotations take minutes, so the
# wait is usually zero.
DRAIN_SETTLE_S="${PROTEUS_DRAIN_SETTLE_S:-30}"
[[ "$DRAIN_SETTLE_S" =~ ^[0-9]+$ ]] || DRAIN_SETTLE_S=30
DRAIN_ID=""
DRAIN_OUTCOME=""

MINT_POOL_TARGET="${PROTEUS_MINT_POOL_TARGET:-20}"
MINT_EXPLORE="${PROTEUS_MINT_EXPLORE:-0.5}"
MINT_REUSE_MIN_S="${PROTEUS_MINT_REUSE_MIN_S:-604800}"
# An endpoint that gives no working tunnel is skipped by later mints for this
# long. That covers a missing handshake, a session that Proton's local agent
# reports jailed, and a handshake that carries no traffic (the egress probe
# fails). None of these is a verdict about the exit, so none writes a ledger
# record, and without this list the draw kept returning the same dead server:
# on 2026-12-03 one endpoint took 59 of 119 staging attempts, and on 2026-12-19
# one of Proton's Ultra servers, which completed the handshake and then jailed
# the session because its certificate lacked the account's "vpn-ultra" group,
# took about 320 staging attempts. The list lives in the health directory, so
# every slot's rotation reads it, and a reboot clears it. The file keeps its
# old name, .no-handshake. 0 turns the list off.
NOHS_SKIP_S="${PROTEUS_NOHS_SKIP_S:-21600}"
NOHS_FILE="$HEALTH_DIR/.no-handshake"
# Outer bound on one proton-agent run. The program's own deadline (--timeout,
# 6 s by default) covers the connect, the TLS handshake, and the read together.
AGENT_TIMEOUT_S="${AGENT_TIMEOUT_S:-15}"

# Streaming gate: reject an exit that can't sustain streaming-grade bandwidth so
# every promoted slot is streaming-capable. 4K needs ~25 Mbps; surveyed exits do
# 44-289, so this rarely bites but stops the occasional dud. 25 MB probe (1 MB
# rides slow-start; see the throughput-probe-artifact findings).
STREAMING_MIN_MBPS="${PROTEUS_STREAMING_MIN_MBPS:-${STREAMING_MIN_MBPS:-25}}"
# awk would compare anything but a number as text and could pass a slow exit.
[[ "$STREAMING_MIN_MBPS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || STREAMING_MIN_MBPS=25
TPUT_URL="https://speed.cloudflare.com/__down?bytes=26214400"

log() { logger -t "$LOG_TAG" -- "$*"; echo "[$(date -Iseconds)] $*"; }

# Best-of-two sustained throughput (Mbps) through a staging ns. Two pulls: the
# first hit to a fresh exit rides slow-start + the cold-catch, the second
# reaches steady state. Echoes the better value, or empty if neither pull
# downloaded enough to measure (caller treats empty as "unknown, don't block").
measure_throughput() {
    local ns=$1 best="" i out size t mbps
    for i in 1 2; do
        out=$(ip netns exec "$ns" curl -s -o /dev/null --connect-timeout 8 \
              --max-time 30 -w "%{size_download} %{time_total}" "$TPUT_URL" 2>/dev/null)
        size=$(awk '{print $1+0}' <<<"$out"); t=$(awk '{print $2+0}' <<<"$out")
        if awk -v s="$size" -v tt="$t" 'BEGIN{exit !(s>1000000 && tt>0)}'; then
            mbps=$(awk -v s="$size" -v tt="$t" 'BEGIN{printf "%.1f",(s*8)/(tt*1000000)}')
            if [[ -z "$best" ]] || awk -v a="$mbps" -v b="$best" 'BEGIN{exit !(a>b)}'; then
                best=$mbps
            fi
        fi
    done
    printf '%s' "$best"
}

mkdir -p "$AUTO_DIR"
chmod 700 "$AUTO_DIR"

# Always refresh Proton API whitelist once per rotation (cheap, idempotent).
log "starting rotation for slot=$SLOT stage=$STAGE_NAME idx=$STAGE_IDX max_attempts=$MAX_ATTEMPTS"
systemctl start proteus-proton-api-whitelist.service || {
    log "WARN: proton-api-whitelist service failed — continuing with cached set"
}

cleanup_staging() {
    "$BIN"/vpnns-down.sh "$STAGE_NAME" >/dev/null 2>&1 || true
    rm -f "$AUTO_DIR/$SLOT"-*.conf.staging
}
# The EXIT trap's half of the drain: whatever ended the run, the slot goes on
# probation. After a promotion the marker is no longer draining, so this is a
# no-op. It must never fail the trap.
# shellcheck disable=SC2329  # invoked from the EXIT trap below.
drain_trap() {
    [[ -n "$DRAIN_ID" ]] || return 0
    drain_finish "$SLOT" "${DRAIN_OUTCOME:-killed}" "$(date +%s)" "$DRAIN_ID" 2>/dev/null \
        || log "WARN: could not record the drain outcome for $SLOT; it expires at its deadline"
    return 0
}
# A worst-case probe (three canaries plus the checks) runs several minutes, so a
# rotation can outlive the unit's TimeoutStartSec and get killed mid-attempt.
# Untrapped, that leaves the staging tunnel and its namespace up and the slot
# self-collides until the next run. cleanup_staging is idempotent, so the EXIT
# trap firing after the promote path already called it is a no-op. SIGKILL
# skips the trap, including the one systemd sends when the cleanup after a start
# timeout takes too long; ExecStopPost covers the drain then.
trap 'cleanup_staging; drain_trap' EXIT
trap 'log "terminated by signal — cleaning up staging"; exit 143' TERM INT

# Trigger attribution: the broker (manual, via the web UI) or slot-warmup.sh
# (health, Tier-2) drop a one-shot trigger file before starting this unit;
# absent that, treat the run as the timer-scheduled default. Consume (rm) it
# immediately so a stale file can never mis-attribute a later run.
# NOTE: filename is the bare slot name (no "trigger-" prefix) — this must
# match proteus-ui-apply's TRIGGER_DIR/slot convention (see
# etc/proteus/bin/proteus-ui-apply, cmd=="rotate": os.path.join(trigger_dir,
# slot)), which is what actually writes "manual" for a UI-initiated rotation.
TRIGGER_FILE="$RUN_DIR/$SLOT"
TRIGGER=$(cat "$TRIGGER_FILE" 2>/dev/null || echo scheduled)
(( INITIAL_MINT )) && TRIGGER=install
rm -f "$TRIGGER_FILE"
if [ -f "$STATE_DIR"/rotation-paused ] && [ "$TRIGGER" != "manual" ]; then
    log "rotation paused; skipping (trigger=$TRIGGER)"
    exit 0
fi
OLD_LOGICAL=$(grep -s '^LOGICAL_NAME=' "$STATE_DIR/$SLOT.meta" | cut -d= -f2- || true)

# Start the drain only now, after the pause check, so a run that does nothing
# leaves no marker. No SIGHUP: the dispatcher sees the drain directory change
# within a second. A marker that cannot be written costs only the graceful
# move, so the rotation carries on as it did before the drain existed.
if [[ "$DRAIN_MODE" != off ]]; then
    DRAIN_ID="${INVOCATION_ID:-$(date +%s)-$$}"
    if drain_begin "$SLOT" "$DRAIN_ID" "$TRIGGER"; then
        log "drain: $SLOT draining (id=$DRAIN_ID trigger=$TRIGGER); new clients go elsewhere"
    else
        log "WARN: could not start the drain for $SLOT; rotating without it"
        DRAIN_ID=""
    fi
fi

# drain_settle: before the namespace is rebuilt, give the dispatcher until
# DRAIN_AT + DRAIN_SETTLE_S to move the slot's clients. It is skipped for a
# health rotation and for a degraded slot: the old exit is dead, so waiting
# would only delay the recovery.
drain_settle() {
    local at status wait state others=0
    [[ -n "$DRAIN_ID" ]] || return 0
    # With no second slot there is nowhere for the clients to go.
    for state in "$STATE_DIR"/proton-*.state; do
        [[ "$(basename "$state" .state)" =~ ^proton-[0-9]+$ && "$state" != "$STATE_DIR/$SLOT.state" && -e "$state" ]] && others=1
    done
    (( others )) || return 0
    [[ "$TRIGGER" != health ]] || return 0
    status=$(awk -F= '$1=="STATUS" {print $2; exit}' "$HEALTH_DIR/$SLOT.state" 2>/dev/null || true)
    [[ "$status" != degraded ]] || return 0
    at=$(drain_field "$SLOT" DRAIN_AT)
    [[ "$at" =~ ^[0-9]+$ ]] || return 0
    wait=$(( at + DRAIN_SETTLE_S - $(date +%s) ))
    (( wait > 0 )) || return 0
    log "drain: waiting ${wait}s for clients to leave $SLOT before the promotion"
    sleep "$wait" || true
}

# --- probe trailer + ledger helpers ---------------------------------------------
# parse_probe_trailer <probe-output>: reads the CANARY/CHECK/STANDING lines
# reputation-probe.sh prints and sets probe_standing probe_of probe_canaries
# probe_checks probe_failing. probe_failing lists the canaries whose class is
# challenge or block-*, the fail classes ledger.is_fail_class names. Any other
# class (clean, transport, not-cloudflare, empty or unknown) is no flag. A
# CANARY line with a fourth token (quarantined) does not count toward the
# standard, so it never enters probe_failing. probe_canaries keeps it with its
# class: the ledger needs that result to lift the quarantine.
parse_probe_trailer() {
    local out=$1 line std
    probe_standing=0; probe_of=0
    probe_canaries=""; probe_checks=""; probe_failing=""
    # Trailer lines are three whitespace-free tokens by construction (four for
    # a quarantined canary), but the probe may be killed mid-line, so every
    # field is read with a default rather than trusting the count under `set -u`.
    while IFS= read -r line; do
        case "$line" in
            "CANARY "*)
                set -- $line
                probe_canaries="$probe_canaries${probe_canaries:+,}${2:-}=${3:-}"
                [[ -z "${4:-}" ]] || continue
                case "${3:-}" in challenge|block-*)
                    probe_failing="$probe_failing${probe_failing:+,}${2:-}" ;; esac ;;
            "CHECK "*)
                set -- $line
                probe_checks="$probe_checks${probe_checks:+,}${2:-}=${3:-}" ;;
            "STANDING "*)
                set -- $line
                std=${2:-0/0}
                probe_standing=${std%%/*}; probe_of=${std##*/} ;;
        esac
    done <<<"$out"
}

# ledger_gate <pass|fail> <exit_ip> <entry_ip> <logical>
ledger_gate() {
    ledger_record --source gate --slot "$SLOT" --verdict "$1" --exit-ip "$2" \
        --entry-ip "$3" --logical="$4" --canaries "$probe_canaries" \
        --checks "$probe_checks" --standing "$probe_standing" --of "$probe_of"
}

# nohs_record <endpoint>: note that the endpoint gave no working tunnel just now.
# The write is best effort, because a missing note only lets one more attempt
# reach the same endpoint.
nohs_record() {
    (( NOHS_SKIP_S > 0 )) || return 0
    printf '%s %s\n' "$(date +%s)" "$1" >> "$NOHS_FILE" 2>/dev/null || true
}

# Drop expired and malformed lines, so the file holds only failures inside the
# skip window.
nohs_prune() {
    local tmp
    (( NOHS_SKIP_S > 0 )) || return 0
    [[ -s "$NOHS_FILE" ]] || return 0
    tmp=$(mktemp "$NOHS_FILE.XXXXXX" 2>/dev/null) || return 0
    if awk -v now="$(date +%s)" -v ttl="$NOHS_SKIP_S" \
            '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9.]+$/ && NF == 2 && now - $1 < ttl' \
            "$NOHS_FILE" > "$tmp" 2>/dev/null; then
        chmod 0644 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$NOHS_FILE" 2>/dev/null || rm -f "$tmp"
    else
        rm -f "$tmp"
    fi
}

# Candidates are tested with one spare key that the whole gateway shares
# (keys/staging.ed25519). While a key is in use on two servers at once, the live
# tunnel stops passing traffic at intervals: on one gateway, 27 to 30% of a
# slot's health checks failed while it rotated, and about 1% at other times. The
# spare key serves one rotation at a time. A rotation that finds it taken, and a
# slot with no live tunnel to protect, use the slot's own key.
STAGING_KEY=""
if [[ "${PROTEUS_STAGING_KEY:-on}" == on && -e "$STATE_DIR/$SLOT.state" ]]; then
    mkdir -p "$RUN_DIR" 2>/dev/null || true
    if { exec 8>"$RUN_DIR/staging-key.lock"; } 2>/dev/null && flock -n 8; then
        STAGING_KEY=staging
    else
        log "the staging key is in use by another rotation; testing with the slot's own key"
    fi
fi

# agent_present <netns> <conf> [<key>]: present the certificate of <key> (this
# slot's by default) to Proton's local agent from inside <netns> and print the
# agent's one-line answer. The exit status is proton-agent's: 0 connected, 1
# jailed, anything else an error that says nothing about the server. The domain
# is third-party data from the conf header, so it keeps only the characters a
# host name can have.
agent_present() {
    local ns=$1 conf=$2 key=${3:-$SLOT} dom
    dom=$(sed -n 's/^# physical_domain=//p' "$conf" 2>/dev/null | head -n1 | tr -cd 'A-Za-z0-9.-')
    ip netns exec "$ns" timeout "$AGENT_TIMEOUT_S" "$BIN"/proton-agent --slot "$key" \
        ${dom:+--domain "$dom"} 2>&1
}

# Comma-separated endpoints that gave no working tunnel inside the window.
nohs_endpoints() {
    (( NOHS_SKIP_S > 0 )) || return 0
    [[ -r "$NOHS_FILE" ]] || return 0
    awk -v now="$(date +%s)" -v ttl="$NOHS_SKIP_S" \
        '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9.]+$/ && NF == 2 && now - $1 < ttl && !seen[$2]++ {
             printf "%s%s", sep, $2; sep = "," }' "$NOHS_FILE" 2>/dev/null || true
}

# Comma-separated WG endpoints held right now by this slot and its siblings.
# Two slots on the same physical server share an exit IP (privacy regression)
# and exit-side flow state (cold-SYN drops). This slot's own server is excluded
# for a harder reason: the slot has ONE persistent WireGuard key, so staging it
# against the server the live tunnel already uses makes Proton rebind the peer
# to the staging tunnel and blacks out the live slot until the rotation ends.
# mint excludes all of them up front; try_candidate keeps the check as a
# backstop for a mint that ignored the flag.
own_and_sibling_endpoints() {
    local state sibling ep out=""
    for state in "$STATE_DIR"/proton-*.state; do
        [[ -r "$state" ]] || continue
        sibling=$(basename "$state" .state)
        [[ "$sibling" =~ ^proton-[0-9]+$ ]] || continue
        ep=$(awk -F= '/^WG_ENDPOINT_IP=/ {print $2; exit}' "$state")
        [[ -n "$ep" ]] && out="$out${out:+,}$ep"
    done
    printf '%s' "$out"
}

# try_candidate <conf>: stage, verify handshake + egress, run the reputation
# probe (recording the ledger either way), then the throughput gate.
# Sets: new_endpoint new_logical exit_ip probe_out (+ parse_probe_trailer vars).
# Returns 0 promotable, 10 transient (no verdict), 11 reputation FAIL,
# 12 throughput reject. Staging is torn down on every non-zero return.
try_candidate() {
    local conf=$1 stage_conf=$1 stage_key=$SLOT state sibling sibling_ep own_ep i hs age trace rc verdict tput
    cand_tput=""
    new_endpoint=$(awk -F'[ =:]+' '/^Endpoint = / {print $2; exit}' "$conf")
    new_logical=$(sed -n 's/^# logical=//p' "$conf" | head -n1 | tr -d '\000-\037')
    if [[ -z "$new_endpoint" ]]; then
        log "could not parse Endpoint from $conf"; return 10
    fi
    # Our own current server: staging this slot's one persistent key against it
    # de-auths the live tunnel (see own_and_sibling_endpoints). Transient, not a
    # verdict — the server itself may be perfectly good, we just cannot test it
    # from here while we are on it.
    own_ep=$(awk -F= '/^WG_ENDPOINT_IP=/ {print $2; exit}' "$STATE_DIR/$SLOT.state" 2>/dev/null)
    if [[ -n "$own_ep" && "$own_ep" == "$new_endpoint" ]]; then
        log "candidate is the slot's current server — discarding"
        return 10
    fi
    for state in "$STATE_DIR"/proton-*.state; do
        [[ -r "$state" ]] || continue
        sibling=$(basename "$state" .state)
        [[ "$sibling" == "$SLOT" ]] && continue
        [[ "$sibling" =~ ^proton-[0-9]+$ ]] || continue
        sibling_ep=$(awk -F= '/^WG_ENDPOINT_IP=/ {print $2; exit}' "$state")
        if [[ "$sibling_ep" == "$new_endpoint" ]]; then
            log "endpoint $new_endpoint collides with $sibling — discarding"
            return 10
        fi
    done
    # proton-mint writes this one only when the staging key is usable.
    if [[ -n "$STAGING_KEY" && -r "$conf.staging" ]]; then
        stage_conf="$conf.staging"; stage_key=$STAGING_KEY
    fi
    if ! "$BIN"/vpnns-up.sh "$STAGE_NAME" "$stage_conf" "$STAGE_IDX"; then
        # vpnns-up brings wg0 up before the later steps that can fail, so a
        # partial bring-up would strand this slot's persistent key on a second
        # server for the rest of the rotation. Tear it down before retrying.
        log "staging vpnns-up failed"; cleanup_staging; return 10
    fi
    local handshake_ok=0
    for i in {1..10}; do
        sleep 2
        hs=$(ip netns exec "$STAGE_NS" wg show wg0 latest-handshakes 2>/dev/null \
             | awk '{print $2}' | head -n1)
        if [[ -n "${hs:-}" && "$hs" -gt 0 ]]; then
            age=$(( $(date +%s) - hs ))
            (( age < 60 )) && { handshake_ok=1; log "handshake ok (${age}s ago) after $((i*2))s"; break; }
        fi
    done
    if (( handshake_ok == 0 )); then
        log "no handshake in 20s"; nohs_record "$new_endpoint"; cleanup_staging; return 10
    fi
    # Ask Proton's local agent whether the server lets this session out. Showing
    # it the slot's certificate is also what unjails a session on an Ultra
    # server, which reads the account's groups only from a certificate
    # presented there (see proton-agent). A jailed session forwards nothing, so
    # it is treated like a missing handshake: the endpoint is skipped and no
    # verdict is recorded. An agent error says nothing about the server, and the egress
    # probe below decides.
    # Exit status 1 counts as a jail only together with a jail answer: a crash
    # that exits 1 must not put a healthy server on the shared skip list.
    local agent_out agent_rc=0
    agent_out=$(agent_present "$STAGE_NS" "$conf" "$stage_key") || agent_rc=$?
    agent_out=$(printf '%s' "$agent_out" | head -n1 | tr -d '\000-\037')
    if (( agent_rc == 1 )) && [[ "$agent_out" =~ ^state=(hard-)?jailed( |$) ]]; then
        log "agent: $agent_out — discarding"
        nohs_record "$new_endpoint"; cleanup_staging; return 10
    elif (( agent_rc == 0 )); then
        log "agent: $agent_out"
    else
        log "agent check gave no answer (${agent_out:-no output}, rc=$agent_rc); the egress probe decides"
    fi
    # The URL is an IP literal on purpose: nothing in this probe needs a
    # resolver. A staging namespace resolves through the tunnel that was just
    # built, and on some exits that resolver never answers, so the Amazon
    # checkip fetch this replaced (dropped 2026-09-04) died on name resolution
    # and spent the full retry budget (~45s) on a failure that says nothing
    # about the exit.
    # Cloudflare's trace endpoint reports the source address as an "ip=" line.
    if ! trace=$(ip netns exec "$STAGE_NS" timeout 60 curl -sS \
        --retry 3 --retry-all-errors --retry-delay 2 --max-time 12 \
        https://1.1.1.1/cdn-cgi/trace 2>&1); then
        # A handshake that carries no traffic is as dead as no handshake, and
        # it is no verdict either, so it goes on the same skip list. (A jailed
        # session the agent did not report ends here too.)
        log "egress probe failed: $trace"; nohs_record "$new_endpoint"; cleanup_staging; return 10
    fi
    # When curl's --retry papers over a flaky tunnel the blob also carries retry
    # error lines and, on a retried fetch, more than one trace body, so take the
    # last ip= line. `|| true` keeps `set -e` out of it.
    exit_ip=$(grep -oE '^ip=([0-9]{1,3}\.){3}[0-9]{1,3}' <<<"$trace" | cut -d= -f2 | tail -n1 || true)
    if [[ -z "$exit_ip" ]]; then
        log "trace ok but no ip= field"; cleanup_staging; return 10
    fi
    log "staging egress ip=$exit_ip"

    rc=0
    # Hard cap on the probe: the canary basket plus the checks can run several
    # minutes, and a hung probe would otherwise burn the whole unit timeout on
    # one candidate. A timeout says nothing about the exit, so rc 124 is a
    # transient, not a verdict, and no ledger record is written.
    probe_out=$(timeout "${PROBE_TIMEOUT_S:-420}" "$BIN"/reputation-probe.sh "$STAGE_NS" 2>&1) || rc=$?
    if (( rc == 124 )); then
        log "reputation probe timed out after ${PROBE_TIMEOUT_S:-420}s"
        cleanup_staging; return 10
    fi
    # 0 (PASS) and 1 (FAIL) are the only verdicts. Anything else — a usage
    # error, a missing staging netns, an interpreter that died — is a fault in
    # the probe, and a broken probe must not be recorded as a judgement on the
    # exit or burn a verdict attempt. Same reasoning as the timeout above.
    if (( rc != 0 && rc != 1 )); then
        log "reputation probe error (rc=$rc)"
        cleanup_staging; return 10
    fi
    parse_probe_trailer "$probe_out"
    verdict=$(grep -E "^VERDICT " <<<"$probe_out" | head -n1)
    if (( rc )); then
        ledger_gate fail "$exit_ip" "$new_endpoint" "$new_logical"
        log "reputation probe failed ($exit_ip): $verdict"
        echo "$probe_out" | while IFS= read -r line; do log "  $line"; done
        cleanup_staging; return 11
    fi
    log "reputation probe OK ($exit_ip): $verdict"

    # Streaming gate — every promoted slot must sustain streaming-grade
    # bandwidth. Unmeasurable throughput passes on the reputation result
    # rather than blocking rotation on a transient.
    tput=$(measure_throughput "$STAGE_NS")
    # Global: the promote step seeds the slot's health file with it.
    cand_tput=$tput
    if [[ -z "$tput" ]]; then
        log "throughput unmeasurable — passing on reputation alone"
    elif awk -v t="$tput" -v m="$STREAMING_MIN_MBPS" 'BEGIN{exit !(t>=m)}'; then
        log "throughput ${tput} Mbps >= ${STREAMING_MIN_MBPS} (streaming-capable)"
    else
        # A slow exit is a real property of the exit, so it is a verdict: record
        # the gate as a fail. Otherwise mint keeps this IP in the known-good
        # pool and hands it back on the next rotation, and the next, for the
        # 24h the pass record would have been trusted.
        log "throughput ${tput} Mbps < ${STREAMING_MIN_MBPS} — rejecting exit"
        ledger_gate fail "$exit_ip" "$new_endpoint" "$new_logical"
        cleanup_staging; return 12
    fi
    # Written only once the candidate is promotable, so a "pass" in the ledger
    # means it cleared every gate, not just the reputation probe.
    ledger_gate pass "$exit_ip" "$new_endpoint" "$new_logical"
    return 0
}

# --- the initial mint's fallback ----------------------------------------------------
# failed_mandatory <probe-output>: the number of mandatory checks that blocked or
# errored, from the SUMMARY line. It fails when the line is missing, or when no
# site answered at all, because such a tunnel does not work for a client.
failed_mandatory() {
    local re='SUMMARY mandatory: pass=([0-9]+) block=([0-9]+) error=([0-9]+)'
    [[ "$1" =~ $re ]] || return 1
    (( BASH_REMATCH[1] + BASH_REMATCH[2] > 0 )) || return 1
    printf '%s' "$(( BASH_REMATCH[2] + BASH_REMATCH[3] ))"
}

# provisional_reasons <failed-count>: why the probe rejected the candidate that
# parse_probe_trailer last read, as a comma-separated list of canary, youtube,
# and check. The trailer does not tell a mandatory check from an advisory one,
# so check stands for the failures that the canaries and YouTube leave over.
provisional_reasons() {
    local left=$1 out="" flagged=()
    if [[ "$CF_TIER" == mandatory && -n "$probe_failing" ]]; then
        IFS=, read -ra flagged <<<"$probe_failing"
        out=canary; left=$(( left - ${#flagged[@]} ))
    fi
    case ",$probe_checks," in
        *,youtube=clean,*|*,youtube=skip,*) ;;
        *,youtube=*) out="$out${out:+,}youtube"; left=$(( left - 1 )) ;;
    esac
    if (( left > 0 )) || [[ -z "$out" ]]; then out="$out${out:+,}check"; fi
    printf '%s' "$out"
}

# provisional_consider <rc> <conf>: after a verdict against a candidate, keep it
# when it is the best one so far. An exit that was only too slow (rc 12) ranks
# above one that failed the probe, then fewer failed checks win, then the higher
# known throughput; on a tie the earlier candidate stays, since the mint offers
# the nearest city first. The conf of the candidate that loses is deleted.
fb_conf=""; fb_rank=""
provisional_consider() {
    local rc=$1 conf=$2 failed=0 reasons=speed rank
    if (( rc != 12 )); then
        failed=$(failed_mandatory "$probe_out") || { rm -f "$conf"; return 0; }
        reasons=$(provisional_reasons "$failed")
    fi
    rank="$(( rc == 12 ? 0 : 1 )) $failed ${cand_tput:-0}"
    if [[ -n "$fb_conf" ]] && ! awk -v new="$rank" -v old="$fb_rank" 'BEGIN {
            split(new, n, " "); split(old, o, " ")
            if (n[1] != o[1]) exit !(n[1] < o[1])
            if (n[2] != o[2]) exit !(n[2] < o[2])
            exit !(n[3] + 0 > o[3] + 0) }'; then
        rm -f "$conf"; return 0
    fi
    [[ -z "$fb_conf" ]] || rm -f "$fb_conf"
    fb_conf=$conf; fb_rank=$rank; fb_reasons=$reasons; fb_probe_out=$probe_out
    fb_exit_ip=$exit_ip; fb_endpoint=$new_endpoint; fb_tput=$cand_tput
    log "initial mint: holding $exit_ip as the best exit so far (failed: $reasons)"
}

# --- attempt loop ------------------------------------------------------------------
good_conf=""; good_exit_ip=""; good_endpoint=""; good_tput=""; cand_tput=""
provisional=""
verdict_attempts=0; total=0
sibling_eps=$(own_and_sibling_endpoints)
nohs_prune
while (( verdict_attempts < MAX_ATTEMPTS && total < MAX_TOTAL_ATTEMPTS && SECONDS < ROTATION_DEADLINE_S )); do
    total=$((total + 1))
    log "attempt $total (verdict $((verdict_attempts + 1))/$MAX_ATTEMPTS)"

    skip_eps=$(nohs_endpoints)
    if ! new_conf=$("$BIN"/proton-mint --slot "$SLOT" --out-dir "$AUTO_DIR" \
            --ledger "$LEDGER_FILE" --attempt $((verdict_attempts + 1)) \
            --pool-target "$MINT_POOL_TARGET" --explore "$MINT_EXPLORE" \
            --reuse-min-s "$MINT_REUSE_MIN_S" \
            --quarantine-min-exits "$CF_QUARANTINE_MIN_EXITS" \
            --canaries-file "$CANARIES_FILE" --cf-tier "$CF_TIER" \
            ${STAGING_KEY:+--staging-key "$STAGING_KEY"} \
            ${MINT_COUNTRY:+--country "$MINT_COUNTRY"} \
            ${sibling_eps:+--exclude-endpoints "$sibling_eps"} \
            ${skip_eps:+--skip-endpoints "$skip_eps"}); then
        log "attempt $total: mint failed"
        sleep "$RETRY_SLEEP"; continue
    fi
    if [[ -z "$new_conf" || ! -r "$new_conf" ]]; then
        log "attempt $total: mint returned no readable path: '$new_conf'"
        sleep "$RETRY_SLEEP"; continue
    fi
    log "minted: $new_conf"
    if [[ -n "$STAGING_KEY" && ! -r "$new_conf.staging" ]]; then
        # Not registered, for example because the account has no room for one
        # more device. Asking again on every attempt would change nothing.
        log "no staging key; this rotation tests with the slot's own key"
        STAGING_KEY=""
    fi

    rc=0; try_candidate "$new_conf" || rc=$?
    case "$rc" in
        0)
            good_conf="$new_conf"; good_exit_ip="$exit_ip"
            good_endpoint="$new_endpoint"; good_tput="$cand_tput"
            break ;;
        11|12)
            verdict_attempts=$((verdict_attempts + 1))
            if (( INITIAL_MINT )); then
                provisional_consider "$rc" "$new_conf"
            else
                rm -f "$new_conf"
            fi
            sleep "$RETRY_SLEEP" ;;
        *)
            rm -f "$new_conf"; sleep "$RETRY_SLEEP" ;;
    esac
done

if [[ -z "$good_conf" ]] && (( SECONDS >= ROTATION_DEADLINE_S )); then
    log "deadline reached after ${SECONDS}s"
fi
if [[ -n "$good_conf" && -n "$fb_conf" ]]; then
    rm -f "$fb_conf"
elif [[ -n "$fb_conf" ]]; then
    good_conf=$fb_conf; good_exit_ip=$fb_exit_ip; good_endpoint=$fb_endpoint; good_tput=$fb_tput
    provisional=$fb_reasons
    # The verdict written after the promotion must describe this exit, not the
    # last candidate.
    parse_probe_trailer "$fb_probe_out"
    log "WARN: no candidate passed in $total attempts; $SLOT has no exit yet, so it gets the best one that works, marked PROVISIONAL=$provisional ($good_exit_ip)"
fi
if [[ -z "$good_conf" ]]; then
    log "ERR: no promotable candidate after $total attempts ($verdict_attempts verdicts) — leaving current slot untouched"
    history_append "$SLOT" "${OLD_LOGICAL:-?}" "${OLD_LOGICAL:-?}" "$TRIGGER" "all-fail" "$total"
    # The current exit stays; the trap puts it on probation as all-fail.
    DRAIN_OUTCOME=all-fail
    exit 2
fi

# 5/6) Promote: teardown staging, replace live slot, SIGHUP dispatcher.
cleanup_staging
drain_settle

old_conf=""
if [[ -r "$STATE_DIR/${SLOT}.state" ]]; then
    old_conf=$(awk -F= '/^WG_CONF=/ {print $2; exit}' "$STATE_DIR/${SLOT}.state")
fi

if ! "$BIN"/vpnns-up.sh "$SLOT" "$good_conf"; then
    # The trap puts the slot on probation as killed.
    log "ERR: promote vpnns-up failed — slot may be degraded"
    exit 5
fi

# The new exit took over at this second. .exit-epoch tells slot-warmup to reset
# the slot's health history and to drop any pass that started before it, and it
# is written with the drain off too. It comes before every later step, so a run
# killed from here on cannot let the old exit's cf verdict (AT < EPOCH) count
# for the new one. The probation's SINCE is the same second, so the gate's cf
# verdict written below has AT >= SINCE. Neither write may abort a promoted run.
PROMOTED_AT=$(date +%s)
{ mkdir -p "$HEALTH_DIR" \
    && printf 'EPOCH=%s\n' "$PROMOTED_AT" > "$HEALTH_DIR/.exit-epoch.$SLOT.tmp" \
    && mv "$HEALTH_DIR/.exit-epoch.$SLOT.tmp" "$HEALTH_DIR/.exit-epoch.$SLOT"; } \
    || log "WARN: could not record the exit epoch for $SLOT"
if [[ -n "$DRAIN_ID" ]]; then
    if drain_finish "$SLOT" promoted "$PROMOTED_AT" "$DRAIN_ID"; then
        log "drain: $SLOT on probation until the dispatcher verifies the new exit"
    else
        log "WARN: could not put $SLOT on probation; the trap records it as killed"
    fi
fi

# Show the promoted tunnel the certificate again. vpnns-up.sh has already put
# the slot back in service, so client traffic may pass during the second or two
# that this takes. With the staging key in use, this is the first time that the
# slot's own key reaches this server, and an Ultra server forwards nothing until
# it has seen the certificate. A failure here is logged, and slot-warmup presents
# the certificate again as soon as the slot starts failing.
if agent_out=$(agent_present "ns-$SLOT" "$good_conf"); then
    log "agent: $agent_out"
else
    log "WARN: agent on the promoted $SLOT: $agent_out"
fi

# --kill-who=main: the default (all) signals every process in the unit,
# including the dispatcher's nft children and, while the unit is starting,
# its routeguard.sh ExecStartPre. None of them handle SIGHUP, so it kills
# them: a map write fails, or routeguard.sh stops part way through.
# Spelled --kill-who, not the newer --kill-whom: older systemd rejects the
# new name, and current releases accept both.
systemctl kill --kill-who=main --signal=HUP proteus-dispatcher.service 2>/dev/null || \
    log "WARN: dispatcher SIGHUP failed (not running?)"

ln -sfn "$good_conf" "${AUTO_DIR}/${SLOT}.conf"
# Verdicts recorded against the OLD exit say nothing about this one.
rm -f "$HEALTH_DIR/.playability-state.$SLOT"
# The live watches' consecutive-failure counters belong to the OLD exit too: a
# fresh one must not inherit a streak and rotate again on its first bad check.
# The trailing dot keeps the glob off sibling slots (proton-1 vs proton-10).
rm -f "$HEALTH_DIR/.playability-fails.$SLOT" "$HEALTH_DIR/.livecheck-fails.$SLOT."*
# Lost packets on the OLD exit are often the reason for this rotation. The new
# exit starts with a clean loss window so that it is not marked down for them.
rm -f "$HEALTH_DIR/$SLOT.loss-history"
# The streaming gate measured this exit's throughput. slot-warmup takes the
# seed as the slot's value on its next pass, so the new exit is not scored on
# the OLD exit's throughput until its regular probe (up to ~50 min). An empty
# seed (gate could not measure) clears the value; the slot then gets an early
# probe.
{ mkdir -p "$HEALTH_DIR" \
    && printf '%s' "$good_tput" > "$HEALTH_DIR/.tp-seed.$SLOT.tmp" \
    && mv "$HEALTH_DIR/.tp-seed.$SLOT.tmp" "$HEALTH_DIR/.tp-seed.$SLOT"; } \
    || log "WARN: could not seed throughput for $SLOT"
log "promoted $SLOT -> $good_conf (exit_ip=$good_exit_ip)${provisional:+ PROVISIONAL=$provisional}"

# Display metadata for the web UI. proton-mint stamps every minted conf with
# "# logical=" / "# exit_country=" header comments (see proton-mint's
# out_path header) — read those back rather than re-deriving them.
#
# SECURITY: this metadata is THIRD-PARTY data (Proton's server names, via
# their API) and MUST NOT go anywhere that gets dot-sourced as shell. The
# .state file is sourced as root by repopulate-wg-peers.sh (every boot) and
# vpnns-down.sh (every teardown) — a logical name like
# "US-FREE#1$(touch /tmp/pwned)" would execute on source. So the display
# metadata lives in a SEPARATE sidecar (.meta) that nothing sources, only
# parsed as KEY=value by the daemon (proteus-ui / ui_logic.parse_kv). We also
# strip control/newline chars as defense in depth, since a newline could
# otherwise inject an extra KEY=value line into the sidecar.
logical=$(sed -n 's/^# logical=//p' "$good_conf" | head -n1)
exit_country=$(sed -n 's/^# exit_country=//p' "$good_conf" | head -n1)
domain=$(sed -n 's/^# physical_domain=//p' "$good_conf" | head -n1)
logical_clean=$(printf '%s' "$logical" | tr -d '\000-\037')
country_clean=$(printf '%s' "$exit_country" | tr -d '\000-\037')
domain_clean=$(printf '%s' "$domain" | tr -d '\000-\037')
meta="$STATE_DIR/$SLOT.meta"
{
    echo "LOGICAL_NAME=$logical_clean"
    echo "EXIT_COUNTRY=$country_clean"
    echo "PHYSICAL_DOMAIN=$domain_clean"
    echo "EXIT_IP=$good_exit_ip"
    echo "MINTED_AT=$(date -Is)"
    # Read by the web UI and the installer: this exit failed the named gates and
    # was promoted only because the slot had none.
    if [[ -n "$provisional" ]]; then echo "PROVISIONAL=$(tr -cd 'a-z,' <<<"$provisional")"; fi
} > "$meta"
chgrp proteus-ui "$meta" 2>/dev/null || true
chmod 640 "$meta" 2>/dev/null || true
# The Cloudflare verdict is the one the gate just observed on this exit. It is
# written after the .meta file above, which records the new EXIT_IP. A live
# check discards a run that ends during a rotation or after the exit changed,
# so it cannot overwrite this verdict. In the mandatory tier a promoted
# candidate has no flagged canary. In the advisory tier it can have one, and
# the card must show it, so a flagged canary writes CF_CLEAN=no. The gate
# counts an unreachable canary as SKIP, so STANDING below OF means at least
# one canary was never seen: leave the slot unchecked, and the next live-check
# turn checks it first. The slot is promoted already, so nothing here may
# abort the script. If the write fails, drop the old file: the old exit's flag
# must not outlive it.
cf_line=""
if [[ -n "$provisional" ]]; then
    # A provisional exit can also carry a Cloudflare block on one of the
    # operator's checks. The live check flags a tunnel for that, so this does too.
    IFS=, read -ra checks <<<"$probe_checks"
    for c in "${checks[@]}"; do
        [[ "$c" == custom:*=block-1* ]] || continue
        cf_check_quarantined "${c%%=*}" && continue
        c=${c%%=*}; probe_failing="$probe_failing${probe_failing:+,}${c#custom:}"
    done
fi
if [[ -n "$probe_failing" ]]; then
    if [[ -n "$provisional" ]]; then
        log "the provisional exit is flagged ($probe_failing); a tunnel that is cf ok goes first for new clients"
    else
        log "promoted with flagged canaries ($probe_failing); cf ok is not required"
    fi
    cf_line="CF_CLEAN=no"
elif (( probe_of == probe_standing )); then
    (( probe_of > 0 )) || log "no active canary at the gate; $SLOT is cf ok by default"
    cf_line="CF_CLEAN=yes"
fi
if [[ -n "$cf_line" ]]; then
    { mkdir -p "$HEALTH_DIR" \
        && printf '%s\nAT=%s\nFAILING=%s\n' "$cf_line" "$(date +%s)" "$probe_failing" > "$HEALTH_DIR/.cf-state.$SLOT.tmp" \
        && mv "$HEALTH_DIR/.cf-state.$SLOT.tmp" "$HEALTH_DIR/.cf-state.$SLOT"; } \
        || { rm -f "$HEALTH_DIR/.cf-state.$SLOT" 2>/dev/null || true
             log "WARN: could not write the cf verdict for $SLOT; it stays unchecked"; }
else
    rm -f "$HEALTH_DIR/.cf-state.$SLOT" || log "WARN: could not remove the old cf verdict for $SLOT"
fi
history_append "$SLOT" "${OLD_LOGICAL:-?}" "$logical_clean" "$TRIGGER" "promoted" "$total"
# A provisional exit failed the gate, so its promotion is no pass either. The
# record still counts as a promotion for the reuse floor.
ledger_record --source promote --slot "$SLOT" --verdict "$([[ -z "$provisional" ]] && echo pass || echo fail)" \
    --exit-ip "$good_exit_ip" --entry-ip "$good_endpoint" --logical="$logical_clean"

# 7) Prune — keep newest 2 auto-mints per slot.
mapfile -t stale < <(
    ls -1t "${AUTO_DIR}/${SLOT}-"*.conf 2>/dev/null | tail -n +3
)
for f in "${stale[@]}"; do
    [[ "$f" == "$good_conf" || "$f" == "$old_conf" ]] && continue
    rm -f -- "$f"
    log "pruned $f"
done

exit 0
