#!/usr/bin/env bash
# tests/egress_gate_test.sh — the boot-time egress guards:
#   - proteus-egress-gate.sh (ExecStartPre of networking.service and
#     ifup@.service) passes only when a loaded table has a filter chain on the
#     output hook with policy drop;
#   - proteus-nft-failsafe.sh loads nothing while the main ruleset (table inet
#     filter) is loaded, and otherwise loads a LAN-only table whose output and
#     forward policies drop, with no flush, include, define, or user name;
#   - the unit, the drop-ins, the installer, and the IPv6 keys are wired up.
# nft is stubbed; the real syntax was checked with nft -c on a gateway.
set -uo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/etc/proteus/bin"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Fake nft: "list ruleset" prints fix/ruleset (or fails if fix/fail exists);
# "list table inet filter" succeeds only if fix/main exists; "-f -" keeps stdin.
cat > "$WORK/nft" <<EOF
#!/bin/sh
[ -e "$WORK/fail" ] && exit 1
case "\$*" in
  "list ruleset") cat "$WORK/ruleset" 2>/dev/null; exit 0 ;;
  "list table inet filter") [ -e "$WORK/main" ] && exit 0; exit 1 ;;
  "-f -") cat > "$WORK/loaded.nft"; exit 0 ;;
esac
exit 0
EOF
chmod +x "$WORK/nft"
gate() { RC=0; PROTEUS_KMSG=/dev/null PROTEUS_NFT="$WORK/nft" sh "$BIN/proteus-egress-gate.sh" > "$WORK/out" 2>&1 || RC=$?; }
failsafe() { RC=0; PROTEUS_NFT="$WORK/nft" bash "$BIN/proteus-nft-failsafe.sh" > "$WORK/out" 2>&1 || RC=$?; }
reset() { rm -f "$WORK/ruleset" "$WORK/main" "$WORK/fail" "$WORK/loaded.nft"; }

echo "the gate passes with the main ruleset's output chain"
reset
cat > "$WORK/ruleset" <<'EOF'
table inet filter {
	chain output {
		type route hook output priority mangle; policy accept;
	}
	chain out_filter {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
	}
}
EOF
gate; assert_eq "$RC" 0 "exit 0"

echo "the gate passes with the failsafe ruleset"
reset; failsafe; cp "$WORK/loaded.nft" "$WORK/ruleset"
gate; assert_eq "$RC" 0 "exit 0"

echo "the gate fails without an output policy of drop"
reset
printf 'table inet filter {\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n\tchain r {\n\t\ttype route hook output priority mangle; policy drop;\n\t}\n}\n' > "$WORK/ruleset"
gate; assert_eq "$RC" 1 "an accept policy, or a drop on a non-filter chain, is not enough"
assert_eq "$(grep -c 'not raising the network' "$WORK/out")" 1 "the reason is printed"
assert_eq "$(grep -c 'systemctl restart nftables; systemctl start networking ifup@' "$WORK/out")" 1 \
    "the recovery names the restart that also refills the sets, then the network units"
reset; : > "$WORK/ruleset"; gate; assert_eq "$RC" 1 "an empty ruleset fails"
reset; touch "$WORK/fail"; gate; assert_eq "$RC" 1 "an nft that fails is a failure"

echo "the failsafe loads nothing while the main ruleset is loaded"
reset; touch "$WORK/main"; failsafe
assert_eq "$RC" 0 "exit 0"
[[ -e "$WORK/loaded.nft" ]] && r=loaded || r=nothing
assert_eq "$r" nothing "no table is loaded next to the main ruleset"
assert_eq "$(grep -c 'main ruleset (table inet filter) is loaded' "$WORK/out")" 1 "said so"

echo "the failsafe ruleset: LAN only, no internet, nothing that can be missing"
reset; failsafe
assert_eq "$RC" 0 "exit 0"
L="$WORK/loaded.nft"
assert_eq "$(grep -c '^table inet proteus_failsafe {' "$L")" 1 "its own table, so the main load's flush removes it"
assert_eq "$(grep -c 'type filter hook output priority filter; policy drop;' "$L")" 1 "output drops"
assert_eq "$(grep -c 'type filter hook forward priority filter; policy drop;' "$L")" 1 "forward drops"
assert_eq "$(grep -c 'type filter hook input priority filter; policy drop;' "$L")" 1 "input drops"
assert_eq "$(grep -cE 'flush|include|define|skuid|skgid' "$L")" 0 "no flush, include, define, or user name"
assert_eq "$(grep -c 'udp sport 68 udp dport 67 accept' "$L")" 1 "DHCP out"
assert_eq "$(grep -c 'ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept' "$L")" 1 "private addresses out"
assert_eq "$(grep -cE 'ip daddr .*accept' "$L")" 1 "no other destination is allowed out"
assert_eq "$(grep -c 'tcp dport 22 accept' "$L")" 1 "SSH in from private addresses, for repair"
assert_eq "$(grep -c 'iifname' "$L")" 0 "without PROTEUS_CLIENT_IFACE, SSH stays open to every private source"

echo "with PROTEUS_CLIENT_IFACE, repair SSH and ping refuse the client side and wg-udm"
reset; RC=0; PROTEUS_CLIENT_IFACE=ens19 PROTEUS_NFT="$WORK/nft" bash "$BIN/proteus-nft-failsafe.sh" >/dev/null 2>&1 || RC=$?
assert_eq "$RC" 0 "exit 0"
assert_eq "$(grep -c 'iifname != { "ens19", "wg-udm" } ip saddr .* tcp dport 22 accept' "$WORK/loaded.nft")" 1 "SSH"
assert_eq "$(grep -c 'iifname != { "ens19", "wg-udm" } ip saddr .* ip protocol icmp accept' "$WORK/loaded.nft")" 1 "ping"
reset; PROTEUS_CLIENT_IFACE='ens19" } accept; #' PROTEUS_NFT="$WORK/nft" bash "$BIN/proteus-nft-failsafe.sh" >/dev/null 2>&1
assert_eq "$(grep -c 'iifname' "$WORK/loaded.nft")" 0 "an odd interface name is ignored, not pasted into the ruleset"

echo "a failsafe that fails to load says so and fails"
reset
cat > "$WORK/nft-bad" <<'EOF'
#!/bin/sh
case "$*" in "list table inet filter") exit 1 ;; "-f -") cat >/dev/null; exit 1 ;; esac
EOF
chmod +x "$WORK/nft-bad"
RC=0; PROTEUS_NFT="$WORK/nft-bad" bash "$BIN/proteus-nft-failsafe.sh" > "$WORK/out" 2>&1 || RC=$?
assert_eq "$RC" 1 "exit 1"
assert_eq "$(grep -c 'loading the failsafe ruleset failed' "$WORK/out")" 1 "said so"

echo "wiring: the unit, the drop-ins, the installer"
U="$ROOT/etc/systemd/system/proteus-nft-failsafe.service"
assert_eq "$(grep -c '^Before=nftables.service network-pre.target shutdown.target$' "$U")" 1 "before nftables and the network"
assert_eq "$(grep -c '^DefaultDependencies=no$' "$U")" 1 "early, as nftables.service is"
assert_eq "$(grep -c '^WantedBy=sysinit.target$' "$U")" 1 "pulled in by sysinit"
assert_eq "$(grep -c '^EnvironmentFile=-/etc/proteus/proteus.env$' "$U")" 1 "reads PROTEUS_CLIENT_IFACE, optionally"
for u in networking.service ifup@.service; do
    D="$ROOT/etc/systemd/system/$u.d/proteus-egress-gate.conf"
    assert_eq "$(grep -c '^ExecStartPre=/etc/proteus/bin/proteus-egress-gate.sh$' "$D")" 1 "$u runs the gate first"
    assert_eq "$(grep -c '^After=nftables.service proteus-nft-failsafe.service$' "$D")" 1 "$u waits for both rulesets"
    assert_eq "$(grep -c '^Wants=proteus-nft-failsafe.service$' "$D")" 1 "$u pulls the failsafe in, enabled or not"
done
assert_eq "$(grep -cE '^[[:space:]]+systemctl enable proteus-nft-failsafe\.service' "$ROOT/install/install.sh")" 1 "the installer enables the failsafe"

echo "IPv6: no autoconfiguration, and off on the two interfaces"
S="$ROOT/etc/sysctl.d/90-proxy-hardening.conf"
for k in all.accept_ra default.accept_ra '*.accept_ra' all.autoconf default.autoconf '*.autoconf'; do
    assert_eq "$(grep -cxF "net.ipv6.conf.$k=0" "$S")" 1 "net.ipv6.conf.$k=0"
done
assert_eq "$(grep -c 'disable_ipv6=1' "$ROOT/install/lib/apply.sh")" 2 "the installer writes disable_ipv6 for both interfaces"
for v in MGMT_IFACE CLIENT_IFACE; do
    assert_eq "$(grep -cF "net.ipv6.conf.\${$v//./\\/}.disable_ipv6=1" "$ROOT/install/lib/apply.sh")" 1 "$v: a dot in the name becomes a slash in the key"
done

summary
