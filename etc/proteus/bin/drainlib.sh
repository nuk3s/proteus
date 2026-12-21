#!/usr/bin/env bash
# drainlib.sh — the drain marker of a rotating slot. Sourced by rotate-slot.sh
# (the marker's writer) and slot-warmup.sh (a reader), and run by the rotation
# unit's ExecStopPost as `drainlib.sh --finish <slot>`.
# Design: architecture.md, "Drain, probation, and return during a rotation".
#
# A slot is live, draining (its rotation is running), or in probation (the
# rotation ended and the exit is not verified yet). The dispatcher keeps new
# clients off a draining or probation slot, moves its clients to a slot that
# fails no check, and writes <slot>.done once the slot is verified or its
# deadline has passed. The marker lives in /run, so a reboot leaves every slot
# live.
#
# Each file is KEY=value text written through a temporary file and mv, and is
# parsed, never sourced: the trigger comes from a file other processes write.
# Every function returns non-zero on a failed write and never exits its caller,
# because the rotation must carry on as it did before this library existed.

# The rotation unit has no EnvironmentFile=, so the CLI loads the
# operator's overlay here, as rotate-slot.sh does, before the knobs are read.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    # shellcheck source=/dev/null
    [ -f "${PROTEUS_LOCAL_ENV:-/etc/proteus/proteus-local.env}" ] \
        && . "${PROTEUS_LOCAL_ENV:-/etc/proteus/proteus-local.env}"
fi

DRAIN_DIR="${PROTEUS_DRAIN_DIR:-/run/proteus/drain}"
# The unit's TimeoutStartSec (45 min) plus 120 s. A rotation that SIGKILL ends
# with no trap and no ExecStopPost leaves its marker draining; the deadline
# then returns the slot to service on its own.
DRAIN_MAX_S="${PROTEUS_DRAIN_MAX_S:-2820}"
# The longest a new exit may stay unverified before the dispatcher gives up on
# it and lets new clients back in.
PROBATION_MAX_S="${PROTEUS_PROBATION_MAX_S:-1800}"
[[ "$DRAIN_MAX_S" =~ ^[0-9]+$ ]] || DRAIN_MAX_S=2820
[[ "$PROBATION_MAX_S" =~ ^[0-9]+$ ]] || PROBATION_MAX_S=1800

# The slot name becomes a path, and ExecStopPost passes the unit's instance
# name, so anything that is not proton-N is refused.
_drain_slot_ok() { [[ "${1:-}" =~ ^proton-[0-9]{1,2}$ ]]; }

# _drain_get <file> <key>: the value after the first "=", or nothing.
_drain_get() {
    [[ -r "$1" ]] || return 0
    awk -v k="$2" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$1" 2>/dev/null
}

# A value keeps only characters that cannot start a new line or field.
_drain_clean() { printf '%s' "${1:-}" | tr -cd 'A-Za-z0-9._:-'; }

# _drain_write <slot> <content>: replace the marker in one rename, so a reader
# sees the old marker or the new one and never half of either. The temporary
# name starts with a dot and does not end in .marker, so no reader takes it for
# a marker.
_drain_write() {
    local slot=$1 content=$2 tmp
    mkdir -p "$DRAIN_DIR" 2>/dev/null || return 1
    tmp=$(mktemp "$DRAIN_DIR/.$slot.marker.XXXXXX" 2>/dev/null) || return 1
    if printf '%s' "$content" > "$tmp" 2>/dev/null \
            && chmod 0644 "$tmp" 2>/dev/null \
            && mv -f "$tmp" "$DRAIN_DIR/$slot.marker" 2>/dev/null; then
        return 0
    fi
    rm -f "$tmp" 2>/dev/null
    return 1
}

# drain_field <slot> <key>: print the field from the slot's marker, or nothing.
drain_field() {
    _drain_slot_ok "${1:-}" || return 0
    _drain_get "$DRAIN_DIR/$1.marker" "${2:-}"
}

# drain_begin <slot> <id> <trigger>: the rotation has started; the slot drains.
# This overwrites a probation marker from an earlier rotation, and the new ID
# leaves that rotation's .done behind.
drain_begin() {
    local slot=${1:-} id trigger now ret=on
    _drain_slot_ok "$slot" || return 1
    id=$(_drain_clean "${2:-}"); trigger=$(_drain_clean "${3:-}")
    [[ -n "$id" ]] || return 1
    [[ "${PROTEUS_DRAIN_RETURN:-on}" == off ]] && ret=off
    now=$(date +%s)
    _drain_write "$slot" "ID=$id
SLOT=$slot
TRIGGER=$trigger
PHASE=draining
DRAIN_AT=$now
SINCE=
OUTCOME=
DEADLINE=$((now + DRAIN_MAX_S))
RETURN=$ret
"
}

# drain_finish <slot> <outcome> <since> [<id>]: the rotation has ended; the
# slot goes on probation. It does nothing unless the marker exists, is still
# draining, has not passed its deadline, and (when <id> is given) carries that
# ID. The EXIT trap, ExecStopPost, and the promotion step can all reach this
# for one rotation, so only the first of them writes. A draining marker past its
# deadline already counts as absent, and turning it into a fresh probation would
# take the slot out of service again.
drain_finish() {
    local slot=${1:-} outcome=${2:-} since=${3:-} want=${4:-}
    local f id phase deadline now
    _drain_slot_ok "$slot" || return 1
    case "$outcome" in promoted|all-fail|killed) ;; *) return 1 ;; esac
    [[ "$since" =~ ^[0-9]+$ ]] || return 1
    f="$DRAIN_DIR/$slot.marker"
    [[ -e "$f" ]] || return 0
    phase=$(_drain_get "$f" PHASE)
    [[ "$phase" == draining ]] || return 0
    id=$(_drain_get "$f" ID)
    [[ -z "$want" || "$id" == "$want" ]] || return 0
    deadline=$(_drain_get "$f" DEADLINE)
    now=$(date +%s)
    [[ "$deadline" =~ ^[0-9]+$ ]] && (( now < deadline )) || return 0
    _drain_write "$slot" "ID=$id
SLOT=$slot
TRIGGER=$(_drain_get "$f" TRIGGER)
PHASE=probation
DRAIN_AT=$(_drain_get "$f" DRAIN_AT)
SINCE=$since
OUTCOME=$outcome
DEADLINE=$((since + PROBATION_MAX_S))
RETURN=$(_drain_get "$f" RETURN)
"
}

# drain_probation_open <slot>: true while the slot is in probation, before its
# deadline, and the dispatcher has written no .done for this marker's ID.
drain_probation_open() {
    local slot=${1:-} f id deadline
    _drain_slot_ok "$slot" || return 1
    f="$DRAIN_DIR/$slot.marker"
    [[ -r "$f" ]] || return 1
    [[ "$(_drain_get "$f" PHASE)" == probation ]] || return 1
    deadline=$(_drain_get "$f" DEADLINE)
    [[ "$deadline" =~ ^[0-9]+$ ]] && (( $(date +%s) < deadline )) || return 1
    id=$(_drain_get "$f" ID)
    [[ -n "$id" && "$(_drain_get "$DRAIN_DIR/$slot.done" ID)" == "$id" ]] && return 1
    return 0
}

# ExecStopPost: the rotation stopped, however it ended. A run that ended
# normally, or on a signal it could trap, has already written its outcome, so
# this only catches SIGKILL. It always exits 0, because a failure here must not mark
# the unit failed or hold up the next rotation.
# systemd gives ExecStopPost the same INVOCATION_ID as the run's ExecStart, and
# rotate-slot.sh uses that value as the marker's ID, so only this run's marker
# is finished. A start that exited at the pause check owns no marker and must
# not end the drain of a manual run outside systemd. Without INVOCATION_ID
# (run by hand) any draining marker of the slot is finished, as before.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    if [[ "${1:-}" == --finish ]]; then
        if _drain_slot_ok "${2:-}" && [[ "$(drain_field "$2" PHASE)" == draining ]]; then
            if drain_finish "$2" killed "$(date +%s)" "$(_drain_clean "${INVOCATION_ID:-}")"; then
                [[ "$(drain_field "$2" PHASE)" == probation ]] \
                    && echo "drain: $2 stopped while draining; probation as killed"
            else
                echo "drain: could not write the marker for $2; it expires at its deadline" >&2
            fi
        fi
        exit 0
    fi
    echo "usage: ${0##*/} --finish <proton-N>" >&2
    exit 1
fi
