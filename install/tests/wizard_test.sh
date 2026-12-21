#!/usr/bin/env bash
# install/tests/wizard_test.sh — the setup wizard: what it writes to
# proteus.conf, its --help and --demo output, and the boxes tui.sh draws.
# Every run uses a private copy of install/, so nothing in the checkout changes.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
source tests/_assert.sh
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
cp -r install "$TMP/install"
rm -f "$TMP/install"/proteus.conf "$TMP/install"/proteus.conf.bak*
CONF="$TMP/install/proteus.conf"

# ask_config <answer>...: run the config screen with one answer per prompt (an
# empty answer takes the default). Two interfaces are detected.
ask_config() {
    printf '%s\n' "$@" > "$TMP/answers"
    ( set --   # the wizard reads its options from the positional parameters
      source "$TMP/install/proteus"
      clear() { :; }
      ip() { case "$*" in
          "-o -4 addr show") echo "2: enp3s0    inet 192.168.50.9/24 brd x scope global enp3s0";;
          "-o -4 addr show enp3s0") echo "2: enp3s0    inet 192.168.50.9/24 brd x scope global enp3s0";;
          "-o -4 addr show enp5s0") echo "4: enp5s0    inet 192.168.60.9/24 brd x scope global enp5s0";;
          "-o -4 route show default") echo "default via 192.168.50.1 dev enp3s0";;
          "-o link show") printf '1: lo: <UP>\n2: enp3s0: <UP>\n3: enp4s0: <UP>\n';;
          esac; }
      screen_config ) < "$TMP/answers" > "$TMP/out" 2>&1
}
val() { ( set +u; source "$CONF"; printf '%s' "${!1}" ); }
backups() { find "$TMP/install" -name 'proteus.conf.bak*' | wc -l | tr -d ' '; }

echo "a first run writes a complete config from the example"
ask_config "" "" "" 10.77.0.0/22 10.77.0.1 2 ch 10 y
assert_eq "$(val MGMT_IFACE) $(val CLIENT_IFACE) $(val MGMT_CIDR)" "enp3s0 enp4s0 192.168.50.9/24" "the detected values are the defaults"
assert_eq "$(val CLIENT_VLAN_CIDR) $(val CLIENT_GW_IP) $(val SLOT_COUNT) $(val PROTON_COUNTRY) $(val STREAMING_MIN_MBPS)" \
    "10.77.0.0/22 10.77.0.1 2 CH 10" "the answers are written"
assert_eq "$(val UI_PORT) $(val NFT_REVERT_SECONDS) $(val UNBOUND_UPSTREAM) $(val UI_CLIENT_VLAN_ACCESS)" "8443 900 10.2.0.1 no" \
    "the keys the wizard does not ask about keep the example's values"
( source install/lib/common.sh; load_config "$CONF" && validate_config ) 2>/dev/null && r=ok || r=fail
assert_eq "$r" ok "the result validates"
assert_eq "$(backups)" 0 "there was nothing to back up"

echo "a second run offers the existing values and keeps everything else"
cat > "$CONF" <<'OLD'
# my notes
MGMT_IFACE=enp3s0
CLIENT_IFACE=enp9s0      # the blue cable
MGMT_CIDR="192.168.0.0/16"
CLIENT_VLAN_CIDR=10.88.0.0/24
CLIENT_GW_IP=10.88.0.254
SLOT_COUNT=3
UI_PORT=9443
UI_MGMT_EXTRA=192.168.70.0/24
NFT_REVERT_SECONDS=1200
PROTON_COUNTRY=NL
OLD
cp "$CONF" "$TMP/old.conf"
ask_config "" "" "" "" "" "" "" "" y
assert_eq "$(diff "$TMP/old.conf" "$CONF")" "$(printf '11a12\n> STREAMING_MIN_MBPS=25')" \
    "accepting every default changes nothing but the key that was missing"
assert_eq "$(backups)" 1 "the previous file is kept"
cmp -s "$TMP/old.conf" "$TMP/install"/proteus.conf.bak* && r=same || r=differs
assert_eq "$r" same "and the copy is exact"
cp "$TMP/old.conf" "$CONF"; rm -f "$TMP/install"/proteus.conf.bak*
ask_config "" enp4s0 "" "" "" 4 "" 8 y
assert_eq "$(diff "$TMP/old.conf" "$CONF" | grep '^>')" \
    "$(printf '> CLIENT_IFACE=enp4s0      # the blue cable\n> SLOT_COUNT=4\n> STREAMING_MIN_MBPS=8')" \
    "only the answers that differ change, and a comment on the line stays"

echo "a default that depends on a changed answer is worked out again"
cp "$TMP/old.conf" "$CONF"
ask_config enp5s0 "" "" 10.99.0.0/24 "" "" "" "" y
assert_eq "$(val MGMT_CIDR) $(val CLIENT_GW_IP)" "192.168.60.9/24 10.99.0.5" "the subnet follows the interface, and the gateway follows the VLAN"

echo "an answer cannot run a command when the config is sourced"
cp "$TMP/old.conf" "$CONF"
ask_config "" "" "" "" "" "3; touch $TMP/pwned" "" "" y
val SLOT_COUNT >/dev/null
[[ -e "$TMP/pwned" ]] && r=ran || r=inert
assert_eq "$r" inert "the value is quoted"

echo "backups and the config stay out of git"
for f in install/proteus.conf install/proteus.conf.bak-20300101000000; do
    git check-ignore -q --no-index "$f" 2>/dev/null; rc=$?
    # 128: not a git checkout (a release archive), where the question is moot.
    (( rc == 0 || rc == 128 )) && r=ok || r=tracked
    assert_eq "$r" ok "$f is ignored"
done

echo "conf_set: a value it quoted itself can be replaced, and one it cannot delimit is refused"
( source install/lib/conf.sh; f="$TMP/again.conf"
  for old in 'K=10\ Mbps  # note' 'K="a \" b"  # note' "K='x y'  # note"; do
      printf '%s\nNEXT=kept\n' "$old" > "$f"; conf_set "$f" K 10; echo "$? $(head -1 "$f") $(conf_get "$f" NEXT)"
  done
  printf 'K=$(echo a b)\nNEXT=kept\n' > "$f"; conf_set "$f" K 10; echo "$? $(head -1 "$f")" ) > "$TMP/again"
assert_eq "$(sort -u <(head -3 "$TMP/again"))" "0 K=10  # note kept" "escaped, double-quoted, and single-quoted values"
assert_eq "$(tail -1 "$TMP/again")" '1 K=$(echo a b)' "a command substitution stays as it was, with an error"

echo "--help prints the whole header"
bash install/proteus --help > "$TMP/help"; rc=$?
assert_eq "$rc" 0 "exit 0"
assert_eq "$(cat "$TMP/help")" "$(sed -n '2,/^[^#]/p' install/proteus | grep '^#' | sed 's/^# \{0,1\}//')" "every line of the comment block"
assert_eq "$(tail -c 2 "$TMP/help" | head -c 1)" "." "the last sentence is complete"

echo "--demo: the revert time matches the installer's default, and the colors are on"
demo() { env -u NO_COLOR PROTEUS_SPEED=0 TERM=dumb "$@" timeout 60 bash "$TMP/install/proteus" --demo < /dev/null 2>/dev/null; }
demo > "$TMP/demo"
default=$( unset NFT_REVERT_SECONDS; source install/lib/common.sh; _apply_defaults; echo "$NFT_REVERT_SECONDS" )
grep -q "arming ${default}s auto-revert" "$TMP/demo" && r=ok || r=fail
assert_eq "$r" ok "arming ${default}s"
grep -q $'\e\[38;5;' "$TMP/demo" && r=on || r=off
assert_eq "$r" on "the palette is on although the output is a file"
demo NO_COLOR=1 > "$TMP/demo.plain"
grep -q $'\e\[38;5;' "$TMP/demo.plain" && r=on || r=off
assert_eq "$r" off "NO_COLOR still wins"

echo "box: every border has the same width in every locale"
for loc in C C.UTF-8; do
    # Rendered under the locale, measured as UTF-8 characters by python.
    widths=$(LC_ALL=$loc NO_COLOR=1 TERM=dumb bash -c '
        source install/lib/tui.sh; box "Título · x" "plain" "a · b — c → d" "you••••" ""; rule_title "é"' \
        | python3 -c 'import sys; print(*[len(l.rstrip("\n")) for l in sys.stdin.buffer.read().decode().splitlines()])')
    assert_eq "$(cut -d' ' -f1-6 <<<"$widths" | tr ' ' '\n' | sort -u | wc -l | tr -d ' ')" 1 "$loc: box lines are $widths wide"
done

summary
