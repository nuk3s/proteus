#!/usr/bin/env bash
# tests/timer_order_test.sh
#
# systemd orders every timer Before= the unit it triggers. A timer that also
# says After= that unit makes an ordering cycle, and at boot systemd breaks it by
# deleting the timer's start job: the timer stays dead until someone starts it
# by hand. proteus-proton-api-whitelist.timer once did this on every boot, so
# the daily @proton_api refresh never ran after a reboot.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

for t in "$ROOT"/etc/systemd/system/*.timer "$ROOT"/install/templates/*.timer.tmpl; do
  [ -e "$t" ] || continue
  base=$(basename "$t"); base=${base%.tmpl}
  unit=$(sed -n 's/^Unit=//p' "$t" | head -1)
  [ -n "$unit" ] || unit="${base%.timer}.service"
  cycle=$(sed -n 's/^After=//p' "$t" | tr ' ' '\n' | grep -cxF "$unit" || true)
  echo "$(basename "$t")"
  assert_eq "$cycle" "0" "not ordered After= $unit, the unit it triggers"
done

# A rotation killed by SIGKILL or by its start timeout never runs its EXIT
# trap, so the unit itself must move the drain marker to probation. systemd
# runs ExecStopPost after every stop and does not start the unit again until
# it returns, which keeps the unit the marker's only writer. The leading "-"
# keeps a failure there from marking the unit failed.
for u in "$ROOT/etc/systemd/system/proteus-rotate-slot@.service" \
         "$ROOT/install/templates/proteus-rotate-slot@.service.tmpl"; do
  basename "$u"
  n=$(grep -cxF 'ExecStopPost=-/etc/proteus/bin/drainlib.sh --finish %i' "$u" || true)
  assert_eq "$n" "1" "carries the drain ExecStopPost line"
done

summary
