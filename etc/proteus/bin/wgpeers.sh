#!/usr/bin/env bash
# wgpeers.sh — bookkeeping for the nftables set @wg_peers. Sourced by
# vpnns-up.sh and vpnns-down.sh; set WGP_STATE_DIR (the directory of the
# slot state files) before calling any function.
#
# The output chain lets a new WireGuard handshake leave the uplink only
# toward an address in @wg_peers (`size 64` in nftables.conf). Each slot's
# state file records the slot's endpoint as WG_ENDPOINT_IP, and an address
# stays in the set while any state file records the address. Two state files
# can record one address: the DNS tunnel and a slot can land on one server,
# and so can two slots whose rotations ran at the same time.
#
# Before this file, a promotion added the new endpoint and never removed the
# old one. The set filled about a week after each nftables load, and from
# then on the firewall dropped every handshake toward a new address. The add
# error went to /dev/null, so rotate-slot.sh logged only "no handshake in
# 20s" (2026-11-16 to 2026-11-22).
#
# An established tunnel does not depend on the set: the output chain accepts
# `ct state established` before the wg-peers rule. The set gates only the
# first packet of a new flow.

# wgp_state_ip <state-file>: print the WG_ENDPOINT_IP the file records,
# or nothing. Always returns 0, so a caller under `set -e` never stops here.
# The `|| [[ -n $line ]]` reads a last line that has no newline.
wgp_state_ip() {
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" == WG_ENDPOINT_IP=* ]]; then
            printf '%s\n' "${line#WG_ENDPOINT_IP=}"
            return 0
        fi
    done < "$1" 2>/dev/null || true
    return 0
}

# wgp_in_use <ip> [instance]: true when a state file records <ip>. The
# state file of <instance>, if given, does not count.
wgp_in_use() {
    local ip=$1 except=${2:-} st
    for st in "${WGP_STATE_DIR:?}"/*.state; do
        [[ -r "$st" ]] || continue
        [[ -n "$except" && "$st" == "$WGP_STATE_DIR/$except.state" ]] && continue
        [[ "$(wgp_state_ip "$st")" == "$ip" ]] && return 0
    done
    return 1
}

# wgp_add <ip>: add <ip> to the set. A failure is a warning on stderr and
# a non-zero return; the handshake toward <ip> is then dropped.
wgp_add() {
    local err
    if ! err=$(nft "add element inet filter wg_peers { $1 }" 2>&1); then
        echo "WARN: could not add $1 to @wg_peers, so the firewall drops handshakes toward $1: ${err:-nft failed}" >&2
        return 1
    fi
}

# wgp_release <ip> [instance]: remove <ip> from the set, unless a state file
# other than the one of <instance> still records <ip>.
wgp_release() {
    [[ -n "${1:-}" ]] || return 0
    wgp_in_use "$1" "${2:-}" && return 0
    nft "delete element inet filter wg_peers { $1 }" 2>/dev/null || true
}
