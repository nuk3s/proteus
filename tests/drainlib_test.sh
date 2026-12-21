#!/usr/bin/env bash
# tests/drainlib_test.sh — the drain marker library that rotate-slot.sh,
# slot-warmup.sh, and the rotation unit's ExecStopPost share. Only a rotation
# writes the marker, so drain_finish must refuse every marker that is not
# this rotation's draining one, and the CLI must never fail the unit's stop.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
# shellcheck source=tests/_assert.sh
source tests/_assert.sh

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
export PROTEUS_DRAIN_DIR="$TMP/drain" PROTEUS_LOCAL_ENV="$TMP/none.env"
# The CLI reads systemd's INVOCATION_ID, and a test runner started by systemd
# would pass its own along. Each case below sets it explicitly.
unset INVOCATION_ID PROTEUS_DRAIN_MAX_S PROTEUS_PROBATION_MAX_S PROTEUS_DRAIN_RETURN
LIB=etc/proteus/bin/drainlib.sh
# shellcheck source=etc/proteus/bin/drainlib.sh
source "$LIB"
m="$PROTEUS_DRAIN_DIR/proton-1.marker"
field() { awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$m"; }

echo "drain_begin writes a draining marker that drain_field reads back"
before=$(date +%s)
drain_begin proton-1 inv-1 manual; rc=$?
assert_eq "$rc" 0 "drain_begin succeeds and creates the directory"
assert_eq "$(drain_field proton-1 ID)" inv-1 "ID round trip"
assert_eq "$(drain_field proton-1 SLOT)" proton-1 "SLOT"
assert_eq "$(drain_field proton-1 TRIGGER)" manual "TRIGGER"
assert_eq "$(drain_field proton-1 PHASE)" draining "PHASE=draining"
assert_eq "$(drain_field proton-1 SINCE)" "" "SINCE is empty while draining"
assert_eq "$(drain_field proton-1 OUTCOME)" "" "OUTCOME is empty while draining"
assert_eq "$(drain_field proton-1 RETURN)" on "RETURN defaults to on"
at=$(drain_field proton-1 DRAIN_AT)
(( at >= before && at <= before + 5 )) && r=ok || r=bad
assert_eq "$r" ok "DRAIN_AT is now"
assert_eq "$(drain_field proton-1 DEADLINE)" "$((at + 2820))" "DEADLINE is DRAIN_AT + 2820"
assert_eq "$(drain_field proton-1 NOPE)" "" "an unknown key prints nothing"
assert_eq "$(drain_field proton-2 ID)" "" "a missing marker prints nothing"
assert_eq "$(find "$PROTEUS_DRAIN_DIR" -name '.*' -type f | wc -l | tr -d ' ')" 0 "no temporary file is left"

echo "drain_begin copies PROTEUS_DRAIN_RETURN and strips control characters"
PROTEUS_DRAIN_RETURN=off drain_begin proton-3 "inv-3" $'health\nPHASE=probation'
assert_eq "$(drain_field proton-3 RETURN)" off "RETURN=off is copied"
assert_eq "$(grep -c '^PHASE=' "$PROTEUS_DRAIN_DIR/proton-3.marker")" 1 "an injected line cannot add a field"
assert_eq "$(drain_field proton-3 PHASE)" draining "the phase is still draining"

echo "drain_probation_open is false while draining"
drain_probation_open proton-1 && r=open || r=closed
assert_eq "$r" closed "a draining marker is not an open probation"

echo "drain_finish turns a draining marker into probation and keeps its identity"
drain_finish proton-1 promoted 1000000000 inv-1; rc=$?
assert_eq "$rc" 0 "drain_finish succeeds"
assert_eq "$(drain_field proton-1 PHASE)" probation "PHASE=probation"
assert_eq "$(drain_field proton-1 OUTCOME)" promoted "OUTCOME"
assert_eq "$(drain_field proton-1 SINCE)" 1000000000 "SINCE"
assert_eq "$(drain_field proton-1 DEADLINE)" "$((1000000000 + 1800))" "DEADLINE is SINCE + 1800"
assert_eq "$(drain_field proton-1 ID)" inv-1 "ID kept"
assert_eq "$(drain_field proton-1 TRIGGER)" manual "TRIGGER kept"
assert_eq "$(drain_field proton-1 DRAIN_AT)" "$at" "DRAIN_AT kept"
assert_eq "$(drain_field proton-1 RETURN)" on "RETURN kept"

echo "drain_finish is a no-op on a probation marker"
cp "$m" "$TMP/snap"
drain_finish proton-1 killed "$(date +%s)" inv-1; rc=$?
assert_eq "$rc" 0 "no error"
cmp -s "$m" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "the probation marker is untouched"

echo "drain_probation_open follows the deadline and the dispatcher's .done"
now=$(date +%s)
drain_begin proton-1 inv-2 scheduled
drain_finish proton-1 all-fail "$now" inv-2
drain_probation_open proton-1 && r=open || r=closed
assert_eq "$r" open "a fresh probation is open"
printf 'ID=inv-1\nRESULT=verified\nAT=%s\n' "$now" > "$PROTEUS_DRAIN_DIR/proton-1.done"
drain_probation_open proton-1 && r=open || r=closed
assert_eq "$r" open "a .done for an older ID does not close it"
printf 'ID=inv-2\nRESULT=verified\nAT=%s\n' "$now" > "$PROTEUS_DRAIN_DIR/proton-1.done"
drain_probation_open proton-1 && r=open || r=closed
assert_eq "$r" closed "a .done carrying the marker's ID closes it"
rm -f "$PROTEUS_DRAIN_DIR/proton-1.done"
drain_begin proton-1 inv-4 scheduled
drain_finish proton-1 killed "$((now - 1801))" inv-4
drain_probation_open proton-1 && r=open || r=closed
assert_eq "$r" closed "a probation past its deadline is closed"

echo "drain_finish is a no-op on a missing marker"
drain_finish proton-7 killed "$now" inv-7; rc=$?
assert_eq "$rc" 0 "no error"
[[ -e "$PROTEUS_DRAIN_DIR/proton-7.marker" ]] && r=present || r=absent
assert_eq "$r" absent "no marker is created"

echo "drain_finish is a no-op on a foreign ID"
drain_begin proton-1 inv-5 manual
cp "$m" "$TMP/snap"
drain_finish proton-1 killed "$now" inv-other; rc=$?
assert_eq "$rc" 0 "no error"
cmp -s "$m" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "another rotation's marker is untouched"

echo "drain_finish rejects an unknown outcome and a bad slot name"
drain_finish proton-1 bogus "$now" inv-5 && r=ok || r=refused
assert_eq "$r" refused "an unknown outcome is refused"
assert_eq "$(drain_field proton-1 PHASE)" draining "the marker is still draining"
drain_begin ../etc x manual && r=ok || r=refused
assert_eq "$r" refused "a slot name outside proton-N is refused"

echo "--finish converts a draining marker to killed and exits 0"
bash "$LIB" --finish proton-1 >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "exit 0"
assert_eq "$(drain_field proton-1 PHASE)" probation "probation"
assert_eq "$(drain_field proton-1 OUTCOME)" killed "OUTCOME=killed"
assert_eq "$(drain_field proton-1 ID)" inv-5 "ID kept"
s=$(drain_field proton-1 SINCE)
(( s >= now )) && r=ok || r=bad
assert_eq "$r" ok "SINCE is the time of the stop"

echo "--finish exits 0 in every other case"
cp "$m" "$TMP/snap"
bash "$LIB" --finish proton-1 >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "probation marker: exit 0"
cmp -s "$m" "$TMP/snap" && r=same || r=changed
assert_eq "$r" same "probation marker untouched"
bash "$LIB" --finish proton-9 >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "missing marker: exit 0"
bash "$LIB" --finish 'bad/slot' >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "bad slot name: exit 0"
bash "$LIB" --finish >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "no slot: exit 0"
drain_begin proton-2 inv-6 manual
chmod 555 "$PROTEUS_DRAIN_DIR"
if (( $(id -u) != 0 )); then
    bash "$LIB" --finish proton-2 >/dev/null 2>&1; rc=$?
    assert_eq "$rc" 0 "failed write: exit 0"
    drain_finish proton-2 killed "$now" inv-6 && r=ok || r=failed
    assert_eq "$r" failed "drain_finish returns non-zero on a failed write"
    assert_eq "$(drain_field proton-2 PHASE)" draining "the marker is unchanged"
fi
chmod 755 "$PROTEUS_DRAIN_DIR"

echo "--finish under systemd finishes only its own run's marker"
# A manual run outside systemd owns the marker (ID <epoch>-<pid>); a unit start
# that exits at the pause check must not end that run's drain from ExecStopPost.
drain_begin proton-4 1700000000-4242 manual
cp "$PROTEUS_DRAIN_DIR/proton-4.marker" "$TMP/snap4"
INVOCATION_ID=0123456789abcdef0123456789abcdef bash "$LIB" --finish proton-4 >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "exit 0"
cmp -s "$PROTEUS_DRAIN_DIR/proton-4.marker" "$TMP/snap4" && r=same || r=changed
assert_eq "$r" same "a draining marker with another ID is untouched"
drain_begin proton-4 0123456789abcdef0123456789abcdef scheduled
INVOCATION_ID=0123456789abcdef0123456789abcdef bash "$LIB" --finish proton-4 >/dev/null 2>&1
assert_eq "$(drain_field proton-4 PHASE)" probation "the unit's own marker goes to probation"
assert_eq "$(drain_field proton-4 OUTCOME)" killed "as killed"

echo "drain_finish leaves a draining marker past its deadline alone"
# Expiry already put the slot back in service; a late --finish must not take it
# out again for a fresh probation.
drain_begin proton-5 inv-late manual
sed -i "s/^DEADLINE=.*/DEADLINE=$(( $(date +%s) - 1 ))/" "$PROTEUS_DRAIN_DIR/proton-5.marker"
cp "$PROTEUS_DRAIN_DIR/proton-5.marker" "$TMP/snap5"
drain_finish proton-5 killed "$(date +%s)" inv-late; rc=$?
assert_eq "$rc" 0 "no error"
cmp -s "$PROTEUS_DRAIN_DIR/proton-5.marker" "$TMP/snap5" && r=same || r=changed
assert_eq "$r" same "the expired marker is byte-identical"
bash "$LIB" --finish proton-5 >/dev/null 2>&1
cmp -s "$PROTEUS_DRAIN_DIR/proton-5.marker" "$TMP/snap5" && r=same || r=changed
assert_eq "$r" same "--finish leaves it too"

echo "the knobs set both deadlines"
out=$(PROTEUS_DRAIN_MAX_S=100 PROTEUS_PROBATION_MAX_S=200 PROTEUS_DRAIN_DIR="$TMP/knobs" bash -c '
    source "$1"
    drain_begin proton-1 k1 manual
    at=$(drain_field proton-1 DRAIN_AT); dl=$(drain_field proton-1 DEADLINE)
    drain_finish proton-1 promoted "$at" k1
    echo "$((dl - at)) $(( $(drain_field proton-1 DEADLINE) - at ))"' _ "$LIB" 2>/dev/null)
assert_eq "$out" "100 200" "DEADLINE is DRAIN_AT + PROTEUS_DRAIN_MAX_S, then SINCE + PROTEUS_PROBATION_MAX_S"

echo "ExecStopPost's empty environment still gets the operator's overlay"
mkdir -p "$TMP/overlay-drain"
printf 'PROTEUS_DRAIN_DIR=%s\nPROTEUS_PROBATION_MAX_S=600\n' "$TMP/overlay-drain" > "$TMP/overlay.env"
PROTEUS_DRAIN_DIR="$TMP/overlay-drain" bash -c 'source "$1"; drain_begin proton-1 ov1 manual' _ "$LIB"
env -i PATH="$PATH" PROTEUS_LOCAL_ENV="$TMP/overlay.env" bash "$LIB" --finish proton-1 >/dev/null 2>&1; rc=$?
assert_eq "$rc" 0 "exit 0"
ov="$TMP/overlay-drain/proton-1.marker"
assert_eq "$(_drain_get "$ov" PHASE)" probation "the marker in the overlay's PROTEUS_DRAIN_DIR is finished"
assert_eq "$(( $(_drain_get "$ov" DEADLINE) - $(_drain_get "$ov" SINCE) ))" 600 \
    "the overlay's PROTEUS_PROBATION_MAX_S sets the deadline"

echo "the library never exits its caller"
out=$(bash -c 'set -u; source "$1"; drain_finish proton-1 bogus 1; drain_begin bad x y; drain_field bad ID; echo alive' _ "$LIB" 2>/dev/null)
assert_eq "$out" alive "the caller keeps running after refused calls"

summary
