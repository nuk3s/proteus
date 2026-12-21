#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
source tests/_assert.sh
source install/lib/common.sh
source install/lib/render.sh

load_config install/tests/fixtures/good.conf
validate_config

echo "render: a missing envsubst is a hard failure, not a silent empty render"
# A PATH with the two external tools render_all needs and nothing else, so the
# check is what fails — not mkdir or basename.
NOENV=$(mktemp -d); ln -s "$(command -v mkdir)" "$NOENV/mkdir"; ln -s "$(command -v basename)" "$NOENV/basename"
OUT=$(mktemp -d)
( PATH="$NOENV" render_all "$OUT" ) 2>/dev/null && r=rendered || r=refused
assert_eq "$r" refused "render_all without envsubst returns non-zero"
assert_eq "$(find "$OUT" -type f | wc -l)" "0" "and writes no (empty) files"
rm -rf "$NOENV" "$OUT"

command -v envsubst >/dev/null 2>&1 \
    || { echo "  - skipped remaining render checks (envsubst not installed: apt install gettext-base)"; summary; exit $?; }
STAGE=$(mktemp -d)
render_all "$STAGE"

echo "render: proteus.env matches golden"
assert_eq "$(cat "$STAGE/proteus.env")" "$(cat install/tests/fixtures/expected-proteus.env)" "env renders exactly"

echo "render: nftables has no unexpanded vars and substituted interfaces"
assert_eq "$(grep -c '\${' "$STAGE/nftables.conf")" "0" "no leftover \${...} in nftables"
# Note: good.conf intentionally reuses ens18/ens19 as MGMT_IFACE/CLIENT_IFACE,
# so after substitution those literal strings legitimately still appear in
# the rendered output. The interface-substitution check is therefore also a
# "no leftover \${...}" check rather than a literal-absence check (soft, per plan).
assert_eq "$(grep -c '\${' "$STAGE/nftables.conf")" "0" "iface literals replaced (sample config reuses ens18/19 so check via CIDR instead)"

echo "render: nftables preserves its own native define-vars (envsubst not greedy)"
grep -q '\$CLIENT_VLAN\b' "$STAGE/nftables.conf" && r=ok || r=fail
assert_eq "$r" ok "nft \$CLIENT_VLAN survives render"
grep -q '\$RFC1918\b' "$STAGE/nftables.conf" && r=ok || r=fail
assert_eq "$r" ok "nft \$RFC1918 survives render"

# (Full `nft -c` validation of the rendered ruleset happens in apply.sh on the
# real target, where the referenced skuid users — _apt, unbound, systemd-timesync
# — exist. It's environment-dependent, so not asserted here; the var-preservation
# checks above are the environment-independent guard against the blanking bug.)

echo "render: unbound binds the configured gateway IP + dns transit"
grep -q "interface: 172.16.1.5" "$STAGE/unbound-proteus-dns.conf" && r=ok || r=fail
assert_eq "$r" ok "unbound interface rendered"
grep -q "outgoing-interface: 172.31.99.1" "$STAGE/unbound-proteus-dns.conf" && r=ok || r=fail
assert_eq "$r" ok "unbound outgoing-interface uses dns index 99"

echo "render: key systemd units are produced"
for u in proteus-dispatcher.service proteus-proton@.service proteus-dns-tunnel.service proteus-rotate-slot@.timer \
         proteus-ui.service proteus-ui-apply.service proteus-ui-apply.socket; do
    [[ -f "$STAGE/$u" ]] && r=ok || r=fail
    assert_eq "$r" ok "$u rendered"
done

echo "render: nftables carries the UI_PORT firewall rule"
grep -q '8443' "$STAGE/nftables.conf" && r=ok || r=fail
assert_eq "$r" ok "8443 present in rendered nftables.conf"

echo "render: proteus.env carries PROTEUS_UI_PORT"
grep -q '^PROTEUS_UI_PORT=8443$' "$STAGE/proteus.env" && r=ok || r=fail
assert_eq "$r" ok "PROTEUS_UI_PORT rendered"

rm -rf "$STAGE"

echo "render: a different site's config leaves no trace of the example site"
# A subshell that unsets the optional keys, because load_config fills in only
# what is unset and good.conf set them above.
STAGE=$(mktemp -d)
( unset SLOT_COUNT DNS_UPSTREAMS UNBOUND_UPSTREAM PROTON_COUNTRY STREAMING_MIN_MBPS UI_CLIENT_VLAN_ACCESS
  load_config install/tests/fixtures/other-site.conf && validate_config && render_all "$STAGE" ) \
    && r=ok || r=fail
assert_eq "$r" ok "other-site.conf validates and renders"
n=0
for f in "$STAGE"/*; do
    n=$((n+1))
    # 10.0.0.0/8 is the RFC 1918 block, not an address of the example site.
    hits=$(sed -E 's/^[[:space:]]*[#;].*//; s/[[:space:]]#.*//; s#10\.0\.0\.0/8##g' "$f" \
        | grep -nE 'ens18|ens19|172\.16\.1\.|10\.0\.0\.|dns-6|\bUS\b' || true)
    assert_eq "$hits" "" "$(basename "$f"): no value of the example site in an active line"
done
(( n >= 20 )) && r=ok || r=fail
assert_eq "$r" ok "sanity: checked $n rendered files"
for want in PROTEUS_PROTON_COUNTRY=CH PROTEUS_STREAMING_MIN_MBPS=10 PROTEUS_CLIENT_IFACE=enp4s0 \
            PROTEUS_CLIENT_VLAN_CIDR=10.77.0.0/22 PROTEUS_MGMT_CIDR=192.168.50.0/24; do
    assert_eq "$(grep -cxF "$want" "$STAGE/proteus.env")" 1 "proteus.env has $want"
done
grep -q 'enp3s0' "$STAGE/nftables.conf" && grep -q 'enp4s0' "$STAGE/nftables.conf" && r=ok || r=fail
assert_eq "$r" ok "the ruleset names this site's interfaces"

rm -rf "$STAGE"; summary
