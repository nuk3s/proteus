#!/bin/sh
# proteus-egress-gate.sh — refuse to raise the network without a firewall.
#
# Runs as ExecStartPre of networking.service and ifup@.service (drop-ins
# proteus-egress-gate.conf), after nftables.service and
# proteus-nft-failsafe.service. It succeeds only when some loaded table has a
# filter chain on the output hook whose policy is drop: the main ruleset or the
# failsafe one. Otherwise it fails, the unit does not start, and the
# interfaces stay down, because a box with no output policy at all would send
# everything it originates to the internet unfiltered. Recovery is then from
# the machine's console: "systemctl restart nftables" (the proteus drop-in makes
# that the atomic load plus the refill of the sets the slots need), then
# "systemctl start networking ifup@<management interface>".
NFT="${PROTEUS_NFT:-/usr/sbin/nft}"

if "$NFT" list ruleset 2>/dev/null \
        | grep -Eq 'type filter hook output priority [^;]+; policy drop;'; then
    exit 0
fi
msg="proteus-egress-gate: no firewall with an output policy of drop is loaded; not raising the network (fix /etc/nftables.conf, then: systemctl restart nftables; systemctl start networking ifup@<management interface>)"
echo "$msg" >&2
# The console as well, because with the network down nobody reads the journal remotely.
echo "<3>$msg" > "${PROTEUS_KMSG:-/dev/kmsg}" 2>/dev/null || true
exit 1
