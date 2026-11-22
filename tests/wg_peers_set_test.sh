#!/usr/bin/env bash
# tests/wg_peers_set_test.sh
#
# The nftables set @wg_peers (size 64) lists every WireGuard endpoint the
# output chain lets a new handshake reach. Each slot's state file records the
# slot's endpoint. From 2026-11-16 to 2026-11-22 the set sat full, because a
# promotion added the new endpoint and nothing removed the old one, and the
# firewall dropped every staging handshake. Pinned here:
#   - a promotion (vpnns-up.sh on a slot that is already up) releases the old
#     endpoint, unless another state file still records that endpoint;
#   - a teardown (vpnns-down.sh) keeps an endpoint that another state file
#     records (the DNS tunnel and a slot on one server, or two slots after
#     concurrent rotations);
#   - many rotations leave only the live endpoints in the set;
#   - a failed add prints a warning that names the endpoint, and the bring-up
#     still finishes (the handshake check in rotate-slot.sh decides the rest).
# The scripts run from copies whose /etc and /run paths point into a scratch
# dir, with ip, routeguard.sh and nft stubbed. The nft stub keeps the set in a
# file, so nothing on the host (or a gateway running the suite as root) is
# touched.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/etc/proteus/bin"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin" "$WORK/stub" "$WORK/tools"
for s in vpnns-up.sh vpnns-down.sh; do
    sed -e "s#/etc/#$WORK/e/#g" -e "s#/run/#$WORK/r/#g" "$BIN/$s" > "$WORK/bin/$s"
    # Refuse to run a copy that still names a real /etc or /run path.
    if grep -vE '^[[:space:]]*#' "$WORK/bin/$s" | grep -qE '/etc/|/run/'; then
        echo "  ✗ the copy of $s still names an /etc or /run path; not running the copy"
        exit 1
    fi
done
if [[ -e "$BIN/wgpeers.sh" ]]; then
    cp "$BIN/wgpeers.sh" "$WORK/bin/wgpeers.sh"
    if grep -vE '^[[:space:]]*#' "$WORK/bin/wgpeers.sh" | grep -qE '/etc/|/run/'; then
        echo "  ✗ wgpeers.sh names an /etc or /run path; not running the test"
        exit 1
    fi
fi
cat > "$WORK/bin/routeguard.sh" <<'EOF'
rg_catch_ensure() { :; }
rg_sink_ensure() { :; }
rg_sentinel_ensure() { :; }
rg_rule_ensure() { :; }
EOF
printf '#!/bin/sh\nexit 0\n' > "$WORK/stub/ip"
# nft stub: keeps @wg_peers in $WORK/set, one address per line. Any other nft
# command succeeds and does nothing. NFT_FULL=1 makes an add of a new address
# fail the way a full set does.
cat > "$WORK/stub/nft" <<EOF
#!/bin/sh
set -- \$*
echo "\$*" >> "$WORK/nft.log"
[ "\$3 \$4 \$5" = "inet filter wg_peers" ] || exit 0
ip=\$7
case "\$1" in
add)
    grep -qx "\$ip" "$WORK/set" && exit 0
    if [ -n "\${NFT_FULL:-}" ]; then
        echo "Error: Could not process rule: No space left on device" >&2
        exit 1
    fi
    echo "\$ip" >> "$WORK/set" ;;
delete)
    grep -qx "\$ip" "$WORK/set" || { echo "Error: Could not process rule: No such file or directory" >&2; exit 1; }
    grep -vx "\$ip" "$WORK/set" > "$WORK/set.new" || true
    mv "$WORK/set.new" "$WORK/set" ;;
esac
exit 0
EOF
chmod +x "$WORK/stub/"*
# The real tools the scripts and the stub need; no systemctl (the scripts
# treat a missing systemctl as "dispatcher not running"), nor python3.
for t in awk cat chmod date dirname grep mkdir mktemp mv rm tr xargs; do
    ln -s "$(command -v "$t")" "$WORK/tools/$t"
done

conf() {   # conf <endpoint-ip>: path of a WireGuard config for that endpoint
    local f="$WORK/wg-$1.conf"
    [[ -e "$f" ]] || printf '[Interface]\nPrivateKey = x\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\n' \
        "$1" > "$f"
    echo "$f"
}
reset() { rm -rf "$WORK/e" "$WORK/r"; : > "$WORK/set"; : > "$WORK/nft.log"; }
# up <instance> <endpoint-ip> [index-override]; down <instance>: run the copies
# the way systemd does (clean env), sharing one scratch /etc and /run.
up() {
    env -i PATH="$WORK/stub:$WORK/tools" NFT_FULL="${NFT_FULL:-}" \
        "$BASH" "$WORK/bin/vpnns-up.sh" "$1" "$(conf "$2")" "${@:3}" > "$WORK/out" 2> "$WORK/err"
}
down() {
    env -i PATH="$WORK/stub:$WORK/tools" \
        "$BASH" "$WORK/bin/vpnns-down.sh" "$1" > "$WORK/out" 2> "$WORK/err"
}
set_is() { sort "$WORK/set" | tr '\n' ' ' | sed 's/ $//'; }

A=192.0.2.10 B=192.0.2.20 C=192.0.2.30 D=192.0.2.40

echo "a promotion releases the slot's old endpoint"
reset
up proton-1 "$A"
assert_eq "$(set_is)" "$A" "proton-1 up on A: the set holds A"
rc=0; up proton-1 "$B" || rc=$?
assert_eq "$rc" "0" "the promotion to B exits 0"
assert_eq "$(set_is)" "$B" "after the promotion to B the set holds B only"
assert_eq "$(cat "$WORK/err")" "" "... and the promotion prints nothing on stderr"

echo "a promotion keeps an old endpoint that another slot still records"
reset
up proton-1 "$A"; up proton-2 "$A"; up proton-1 "$B"
assert_eq "$(set_is)" "$A $B" "proton-2 still runs on A, so A stays"

echo "a state file whose last line has no newline still counts"
reset
up proton-1 "$A"
printf 'INSTANCE=proton-9\nWG_ENDPOINT_IP=%s' "$A" > "$WORK/e/proteus/state/proton-9.state"
up proton-1 "$B"
assert_eq "$(set_is)" "$A $B" "proton-9's file ends in WG_ENDPOINT_IP=A with no newline: A stays"

echo "a bring-up on the same endpoint keeps the endpoint"
reset
up proton-1 "$A"; up proton-1 "$A"
assert_eq "$(set_is)" "$A" "proton-1 up on A twice: the set holds A"

echo "a staging teardown keeps an endpoint another state file records"
# rotate-slot.sh discards a staging candidate on the slot's own or a live
# sibling's endpoint; the teardown keeps a shared endpoint all the same.
reset
up proton-1 "$A"; up proton-1-s "$A" 101; down proton-1-s
assert_eq "$(set_is)" "$A" "proton-1 on A, a staging copy on A torn down: A stays"
up proton-1-s "$C" 101; down proton-1-s
assert_eq "$(set_is)" "$A" "staging on an unshared IP, torn down: C is gone"

echo "a slot stop keeps an endpoint that another slot records"
reset
up proton-1 "$A"; up proton-2 "$A"; down proton-1
assert_eq "$(set_is)" "$A" "proton-1 stopped, proton-2 still on A: A stays"
down proton-2
assert_eq "$(set_is)" "" "proton-2 stopped too: the set is empty"

echo "a week of rotations leaves only the live endpoints"
reset
up proton-1 "$A"; up proton-2 "$B"
for i in $(seq 1 100); do
    # rotate-slot.sh's order: stage, tear the staging copy down, promote.
    ip1=198.51.100.$i ip2=203.0.113.$i
    up proton-1-s "$ip1" 101; down proton-1-s; up proton-1 "$ip1"
    up proton-2-s "$ip2" 102; down proton-2-s; up proton-2 "$ip2"
done
assert_eq "$(set_is)" "198.51.100.100 203.0.113.100" \
    "200 promotions later the set holds the two live endpoints"

echo "a failed add is reported and the bring-up still finishes"
reset
up proton-1 "$A"
rc=0; NFT_FULL=1 up proton-1 "$D" || rc=$?
assert_eq "$rc" "0" "the bring-up exits 0"
assert_eq "$(grep -c '^UP: proton-1 ' "$WORK/out")" "1" "... and finished"
assert_eq "$(grep -c "WARN: .*$D.*wg_peers" "$WORK/err")" "1" "... and stderr warns about $D and @wg_peers"
assert_eq "$(grep -c 'No space left on device' "$WORK/err")" "1" "... and repeats nft's error"

summary
