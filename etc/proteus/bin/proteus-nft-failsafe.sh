#!/bin/bash
# proteus-nft-failsafe.sh — load a minimal firewall early at boot, before the
# main ruleset, so the box never has network access without one.
#
# Nothing in systemd requires nftables.service: if /etc/nftables.conf fails to
# load at boot (a typo in a hand edit, a missing file, a user that a
# "meta skuid" rule names, a kernel module missing after an update), the
# network still comes up, and everything the box itself sends then leaves
# unfiltered. proteus-nft-failsafe.service runs this script before
# nftables.service. It loads the table "inet proteus_failsafe", whose output
# and forward policies drop everything except loopback, DHCP, and private
# (RFC 1918) addresses, so the box stays reachable from the LAN for repair but
# cannot reach the internet. /etc/nftables.conf starts with "flush ruleset",
# so a successful main load replaces the failsafe table atomically. If the
# main load fails, the failsafe table stays. The units that raise the network
# also refuse to start without an output policy of drop (proteus-egress-gate.sh).
# That gate covers ifupdown only, not systemd-networkd or NetworkManager.
#
# The ruleset is written here, not kept in a file of its own, and it uses no
# include, no define, and no user names, so nothing it depends on can be
# missing at boot. A failsafe table loaded next to the main ruleset would
# block the tunnels' traffic (every output chain must accept a packet), so the
# script loads nothing when the main ruleset is already present: a manual
# start of the unit on a running gateway is a no-op.
set -u
NFT="${PROTEUS_NFT:-/usr/sbin/nft}"

# SSH and ping for repair are for the management side only. The unit reads
# PROTEUS_CLIENT_IFACE from /etc/proteus/proteus.env; with it, both are
# refused from the client VLAN and from the trusted-VLAN tunnel (wg-udm). The
# main ruleset refuses SSH from them too, but it accepts ping. Without it (or with an odd value) the rule keeps every private source,
# so repair access cannot be lost.
mgmt_only=""
if [[ "${PROTEUS_CLIENT_IFACE:-}" =~ ^[A-Za-z0-9_.:-]+$ ]]; then
    mgmt_only="iifname != { \"$PROTEUS_CLIENT_IFACE\", \"wg-udm\" } "
fi

if "$NFT" list table inet filter >/dev/null 2>&1; then
    echo "proteus-nft-failsafe: the main ruleset (table inet filter) is loaded; nothing to do"
    exit 0
fi

"$NFT" -f - <<NFT_EOF
table inet proteus_failsafe {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state established,related accept
        udp sport 67 udp dport 68 accept comment "dhcp-replies"
        ${mgmt_only}ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 22 accept comment "ssh-for-repair"
        ${mgmt_only}ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip protocol icmp accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
    chain output {
        type filter hook output priority filter; policy drop;
        oif "lo" accept
        ct state established,related accept
        udp sport 68 udp dport 67 accept comment "dhcp-client"
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept comment "lan-only"
    }
}
NFT_EOF
rc=$?
if (( rc == 0 )); then
    # This runs at every boot before nftables.service, so loading the failsafe
    # is normal; the main load replaces it a moment later. Only a failsafe
    # table that is still there afterwards means the main load failed.
    echo "proteus-nft-failsafe: failsafe ruleset loaded (LAN only, no internet) until nftables.service loads /etc/nftables.conf; if 'nft list tables' still shows inet proteus_failsafe later, fix that file and run: systemctl restart nftables"
else
    echo "proteus-nft-failsafe: loading the failsafe ruleset failed (nft exit $rc); the network gate will keep the interfaces down unless the main ruleset loads" >&2
fi
exit "$rc"
