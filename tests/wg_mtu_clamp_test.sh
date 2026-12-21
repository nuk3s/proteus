#!/usr/bin/env bash
# tests/wg_mtu_clamp_test.sh — vpnns-up.sh sets the tunnel MTU and clamps the
# TCP MSS inside the namespace:
#   - wg0 gets PROTEUS_WG_MTU (default 1420) before it comes up;
#   - the namespace's firewall clamps forwarded TCP handshakes, both
#     directions, to MTU-40 (IPv4) and MTU-60 (IPv6), lowering only;
#   - a value outside 1280-1420 falls back to 1420 with a warning, and the
#     bring-up goes on.
# The main namespace's clamp reads the MTU of the route to the veth (1500), so
# without this one a client could offer 1460 bytes through a 1420-byte tunnel
# and the server's replies would arrive as fragments.
#
# vpnns-up.sh runs for real from a copy whose /etc and /run point into a
# scratch dir, with ip, nft, and wg stubbed. The ip stub hands
# "ip netns exec <ns> nft -f -" to the nft stub, which keeps the ruleset.
set -uo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/etc/proteus/bin"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/stub" "$WORK/tools"

sed -e "s#/etc/#$WORK/e/#g" -e "s#/run/#$WORK/r/#g" "$BIN/vpnns-up.sh" > "$WORK/bin/vpnns-up.sh"
if grep -vE '^[[:space:]]*#' "$WORK/bin/vpnns-up.sh" | grep -qE '/etc/|/run/'; then
    echo "  ✗ the copy of vpnns-up.sh still names an /etc or /run path; not running the copy"
    exit 1
fi
[[ -e "$BIN/wgpeers.sh" ]] && cp "$BIN/wgpeers.sh" "$WORK/bin/wgpeers.sh"
cat > "$WORK/bin/routeguard.sh" <<'EOF'
rg_catch_ensure() { :; }
rg_sink_ensure() { :; }
rg_sentinel_ensure() { :; }
rg_rule_ensure() { :; }
EOF
cat > "$WORK/stub/ip" <<EOF
#!/bin/sh
echo "\$*" >> "$WORK/ip.log"
if [ "\$1" = netns ] && [ "\$2" = exec ] && [ "\$4" = nft ]; then
    shift 4; exec "$WORK/stub/nft" "\$@"
fi
exit 0
EOF
cat > "$WORK/stub/nft" <<EOF
#!/bin/sh
[ "\$1" = -f ] && [ "\$2" = - ] && cat >> "$WORK/ns.nft"
exit 0
EOF
printf '#!/bin/sh\nexit 0\n' > "$WORK/stub/wg"
chmod +x "$WORK/stub/"*
for t in awk cat chmod date dirname grep mkdir mktemp mv rm sed tr xargs; do
    ln -s "$(command -v "$t")" "$WORK/tools/$t"
done
printf '[Interface]\nPrivateKey = x\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' \
    > "$WORK/wg.conf"

# up [PROTEUS_WG_MTU value]: one bring-up of proton-1 with a fresh scratch tree.
up() {
    rm -rf "$WORK/e" "$WORK/r"; : > "$WORK/ip.log"; : > "$WORK/ns.nft"
    mkdir -p "$WORK/e/proteus/state"
    [[ $# -gt 0 ]] && printf 'PROTEUS_WG_MTU=%s\n' "$1" > "$WORK/e/proteus/proteus.env"
    RC=0
    env -i PATH="$WORK/stub:$WORK/tools" "$BASH" "$WORK/bin/vpnns-up.sh" proton-1 "$WORK/wg.conf" \
        > "$WORK/out" 2> "$WORK/err" || RC=$?
}
clamp() { grep -c -- "meta nfproto $1 tcp flags & syn == syn tcp option maxseg size > $2 tcp option maxseg size set $2" "$WORK/ns.nft"; }
line_of() { grep -n -- "$1" "$WORK/ip.log" | head -n1 | cut -d: -f1; }

echo "the default: MTU 1420, MSS 1380 (IPv4) and 1360 (IPv6)"
up
assert_eq "$RC" 0 "the bring-up succeeds"
assert_eq "$(grep -c 'link set wg0 mtu 1420' "$WORK/ip.log")" 1 "wg0 gets MTU 1420"
assert_eq "$(clamp ipv4 1380)" 1 "IPv4 handshakes are clamped to 1380"
assert_eq "$(clamp ipv6 1360)" 1 "IPv6 handshakes are clamped to 1360"
assert_eq "$(grep -c 'type filter hook forward priority mangle' "$WORK/ns.nft")" 1 \
    "the clamp is a forward chain at mangle priority, so it sees both directions"
mtu_ln=$(line_of 'link set wg0 mtu'); up_ln=$(line_of 'link set wg0 up')
assert_eq "$(( ${mtu_ln:-999} < ${up_ln:-0} ? 1 : 0 ))" 1 "the MTU is set before wg0 comes up"

echo "a router tunnel with MTU 1420 in the path: PROTEUS_WG_MTU=1360"
up 1360
assert_eq "$RC" 0 "the bring-up succeeds"
assert_eq "$(grep -c 'link set wg0 mtu 1360' "$WORK/ip.log")" 1 "wg0 gets MTU 1360"
assert_eq "$(clamp ipv4 1320)" 1 "IPv4 handshakes are clamped to 1320"
assert_eq "$(clamp ipv6 1300)" 1 "IPv6 handshakes are clamped to 1300"

echo "a value outside 1280-1420 falls back to 1420 and the bring-up goes on"
for bad in 9000 1279 junk; do
    up "$bad"
    assert_eq "$RC" 0 "'$bad': the bring-up succeeds"
    assert_eq "$(grep -c 'link set wg0 mtu 1420' "$WORK/ip.log")" 1 "'$bad': wg0 gets 1420"
    assert_eq "$(grep -c "PROTEUS_WG_MTU='$bad' is not 1280-1420; using 1420" "$WORK/err")" 1 "'$bad': a warning names it"
done

summary
