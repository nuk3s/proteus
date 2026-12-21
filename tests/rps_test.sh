#!/usr/bin/env bash
# tests/rps_test.sh — proteus-rps.sh against a fake sysfs tree:
#   - a NIC with one receive queue gets RPS over every CPU;
#   - a NIC with several queues gets RPS off (the queues spread the load);
#   - PROTEUS_RPS=off turns it off everywhere;
#   - by default every NIC backed by a device (not veths, WireGuard, or dummy
#     interfaces), with no default route needed, or the list in
#     PROTEUS_RPS_IFACES; a missing interface is skipped;
#   - the CPU mask uses the kernel's comma-separated 32-bit groups;
#   - the script exits 0, also when a listed interface is missing.
set -uo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/stub"
sed -e "s#/etc/#$WORK/e/#g" "$ROOT/etc/proteus/bin/proteus-rps.sh" > "$WORK/bin/proteus-rps.sh"
if grep -vE '^[[:space:]]*#' "$WORK/bin/proteus-rps.sh" | grep -qE '/etc/'; then
    echo "  ✗ the copy still names an /etc path; not running it"; exit 1
fi
printf '#!/bin/sh\necho "${FAKE_NPROC:-4}"\n' > "$WORK/stub/nproc"
chmod +x "$WORK/stub/"*

# nic <name> <rx queue count> [nodevice]: a fake interface with RPS off,
# backed by a device unless the third argument says otherwise.
nic() {
    local q
    [[ "${3:-}" == nodevice ]] || mkdir -p "$WORK/sys/class/net/$1/device"
    for ((q = 0; q < $2; q++)); do
        mkdir -p "$WORK/sys/class/net/$1/queues/rx-$q"
        echo 0 > "$WORK/sys/class/net/$1/queues/rx-$q/rps_cpus"
    done
}
reset() { rm -rf "$WORK/sys" "$WORK/e"; mkdir -p "$WORK/e/proteus"; }
run() { OUT=$(env PATH="$WORK/stub:$PATH" PROTEUS_SYSFS="$WORK/sys" "$@" bash "$WORK/bin/proteus-rps.sh" 2>&1); RC=$?; }
rps() { cat "$WORK/sys/class/net/$1/queues/rx-${2:-0}/rps_cpus"; }

echo "every single-queue NIC gets every CPU, with no default route yet"
reset; nic ens18 1; nic ens19 1; nic v-proton-1 1 nodevice; nic wg-udm 1 nodevice
run
assert_eq "$RC" 0 "exit 0"
assert_eq "$(rps ens18)" f "the uplink gets f on 4 CPUs, before DHCP has given it a route"
assert_eq "$(rps ens19)" f "the client NIC gets f"
assert_eq "$(grep -c 'one receive queue' <<<"$OUT")" 2 "both are logged with the reason"
assert_eq "$(rps v-proton-1)" 0 "a veth (no device) is left alone"
assert_eq "$(rps wg-udm)" 0 "a WireGuard interface (no device) is left alone"

echo "a multiqueue NIC gets RPS off"
reset; nic ens18 4
echo f > "$WORK/sys/class/net/ens18/queues/rx-2/rps_cpus"
run
for q in 0 1 2 3; do assert_eq "$(rps ens18 $q)" 0 "rx-$q is off"; done
assert_eq "$(grep -c '4 receive queues spread the load already' <<<"$OUT")" 1 "the reason is logged"

echo "PROTEUS_RPS=off turns it off"
reset; nic ens18 1; echo f > "$WORK/sys/class/net/ens18/queues/rx-0/rps_cpus"
printf 'PROTEUS_RPS=off\n' > "$WORK/e/proteus/proteus-local.env"
run
assert_eq "$(rps ens18)" 0 "off"

echo "an explicit list, a duplicate, and a missing interface"
reset; nic eth7 1
run PROTEUS_RPS_IFACES="eth7 eth7 nope0"
assert_eq "$RC" 0 "exit 0"
assert_eq "$(rps eth7)" f "the listed interface is set"
assert_eq "$(grep -c 'eth7:' <<<"$OUT")" 1 "a duplicate is handled once"
assert_eq "$(grep -c 'nope0: no such interface; skipped' <<<"$OUT")" 1 "a missing one is skipped"

echo "the CPU mask uses 32-bit groups"
for case in "1 1" "4 f" "8 ff" "32 ffffffff" "36 f,ffffffff" "40 ff,ffffffff" "64 ffffffff,ffffffff"; do
    set -- $case
    reset; nic ens18 1
    run FAKE_NPROC="$1"
    assert_eq "$(rps ens18)" "$2" "$1 CPUs -> $2"
done

echo "the boot unit runs the script once the network is up"
unit="$ROOT/etc/systemd/system/proteus-rps.service"
assert_eq "$(grep -c '^ExecStart=/etc/proteus/bin/proteus-rps.sh$' "$unit")" 1 "ExecStart"
assert_eq "$(grep -c '^After=network-online.target$' "$unit")" 1 "after network-online"
assert_eq "$(grep -c 'systemctl enable --now proteus-rps.service' "$ROOT/install/install.sh")" 1 "the installer enables it"

summary
