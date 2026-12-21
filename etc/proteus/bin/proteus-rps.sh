#!/usr/bin/env bash
# proteus-rps.sh — spread the receive work of single-queue NICs over every CPU.
#
# A virtual NIC with one receive queue raises every interrupt on one CPU, and
# that CPU then does the first stretch of work for each packet (the softirq:
# reassembly, connection tracking, the firewall, routing). On one
# four-CPU gateway that CPU was 65% busy at about 710 Mbps while the others sat
# near 40%, so it would run out first. Receive packet steering
# (RPS) lets that CPU hand each packet to another one, chosen by a hash of the
# flow, so the softirq work runs on all CPUs and a flow stays on one CPU.
#
# For each interface: one receive queue gets RPS over every online CPU; more
# than one queue gets RPS off, because the queues already spread the load
# (for example after "queues=4" on a Proxmox virtio NIC). The interfaces are
# every NIC backed by a device (physical or virtio; veths, WireGuard, and dummy
# interfaces have none), or the list in PROTEUS_RPS_IFACES. The default
# route is not used to find the uplink, because at boot this can run before a
# DHCP uplink has its lease. PROTEUS_RPS=off turns RPS off everywhere.
# The settings live in sysfs and do not survive a reboot, so
# proteus-rps.service runs this at boot. It never fails the boot: an interface
# it cannot set is logged and skipped.
set -u

[[ -r /etc/proteus/proteus.env ]] && . /etc/proteus/proteus.env
# shellcheck source=/dev/null
[ -f /etc/proteus/proteus-local.env ] && . /etc/proteus/proteus-local.env

SYS="${PROTEUS_SYSFS:-/sys}"     # the test harness points this at a fake tree
MODE="${PROTEUS_RPS:-auto}"

log() { echo "proteus-rps: $*"; }

# cpu_mask <n>: the hex mask for CPUs 0..n-1 in the kernel's format, 32-bit
# groups separated by commas, most significant first (8 CPUs -> ff,
# 40 CPUs -> ff,ffffffff).
cpu_mask() {
    local n=$1 out="" bits grp
    # Groups are built from the least significant end, so every group but the
    # last one built (the most significant) is a full ffffffff.
    while (( n > 0 )); do
        bits=$(( n >= 32 ? 32 : n ))
        if (( bits == 32 )); then grp=ffffffff; else grp=$(printf '%x' $(( (1 << bits) - 1 ))); fi
        if [[ -z "$out" ]]; then out=$grp; else out="$grp,$out"; fi
        n=$(( n - bits ))
    done
    printf '%s' "${out:-0}"
}

ifaces="${PROTEUS_RPS_IFACES:-}"
if [[ -z "$ifaces" ]]; then
    for dev in "$SYS"/class/net/*/device; do
        [[ -e "$dev" ]] || continue
        ifc=${dev%/device}
        ifaces="$ifaces ${ifc##*/}"
    done
fi
mask=$(cpu_mask "$(nproc)")

seen=" "
for ifc in $ifaces; do
    [[ "$seen" == *" $ifc "* ]] && continue
    seen="$seen$ifc "
    qdir="$SYS/class/net/$ifc/queues"
    if [[ ! -d "$qdir" ]]; then
        log "$ifc: no such interface; skipped"
        continue
    fi
    rxq=("$qdir"/rx-*)
    if [[ "$MODE" == off ]]; then
        want=0; why="PROTEUS_RPS=off"
    elif (( ${#rxq[@]} == 1 )); then
        want=$mask; why="one receive queue"
    else
        want=0; why="${#rxq[@]} receive queues spread the load already"
    fi
    for q in "${rxq[@]}"; do
        if ! printf '%s\n' "$want" > "$q/rps_cpus" 2>/dev/null; then
            log "$ifc: cannot write $q/rps_cpus; skipped"
            continue 2
        fi
    done
    log "$ifc: rps_cpus=$want ($why)"
done
exit 0
