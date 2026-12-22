#!/usr/bin/env bash
# install/tests/go_live_test.sh — the --confirm phases that decide whether a
# fresh install ends with working tunnels: the settings carried over from
# proteus.conf, the Proton fit check, and the initial mint. proton-mint,
# rotate-slot.sh, and rotate-dns.sh are stubs.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
source tests/_assert.sh
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/state"
export FIX="$TMP" PROTEUS_BIN="$TMP/bin" PROTEUS_STATE_DIR="$TMP/state" PROTEUS_ENV_FILE="$TMP/proteus.env"

cat > "$TMP/bin/proton-mint" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$FIX/calls"
cat "$FIX/facts"; exit "$(cat "$FIX/rc" 2>/dev/null || echo 0)"
STUB
# fix/<slot>.result: "strict", "none", or the reasons of a provisional exit.
cat > "$TMP/bin/rotate-slot.sh" <<'STUB'
#!/usr/bin/env bash
echo "rotate $1 initial=${PROTEUS_INITIAL_MINT:-unset}" >> "$FIX/calls"
r=$(cat "$FIX/$1.result"); [ "$r" = none ] && exit 2
: > "$PROTEUS_STATE_DIR/$1.state"; echo "LOGICAL_NAME=x" > "$PROTEUS_STATE_DIR/$1.meta"
[ "$r" = strict ] || echo "PROVISIONAL=$r" >> "$PROTEUS_STATE_DIR/$1.meta"
STUB
cat > "$TMP/bin/rotate-dns.sh" <<'STUB'
#!/usr/bin/env bash
echo "dns $* initial=${PROTEUS_INITIAL_MINT:-unset}" >> "$FIX/calls"
[ -e "$FIX/dns.fail" ] && exit 1
exit 0
STUB
chmod +x "$TMP/bin/proton-mint" "$TMP/bin/rotate-slot.sh" "$TMP/bin/rotate-dns.sh"

# phase <function>: run one install.sh phase as --confirm would, for the second
# fixture. Sets OUT and RC.
phase() {
    OUT=$( source install/install.sh; load_config install/tests/fixtures/other-site.conf; "$1" 2>&1 ); RC=$?
}
has() { grep -qF -- "$1" <<<"$OUT" && echo y || echo n; }
facts() { printf '%s\n' "$@" > "$TMP/facts"; echo 0 > "$TMP/rc"; : > "$TMP/calls"; }

echo "the fit check passes a paid account in a country with enough servers"
facts tier=2 max_connections=10 tunnels=4 country=CH servers=40 servers_streaming=4 cities=Geneva,Zurich
phase proton_fit_check
assert_eq "$RC" 0 "the install goes on"
assert_eq "$(cat "$TMP/calls")" "--fit --country CH --slots 2" "it asks about the configured country and slots"
assert_eq "$(has WARN)" n "and warns about nothing"
assert_eq "$(has '4 of them')" y "the facts are printed"

echo "a free account stops the install before any key is registered"
facts tier=0 max_connections=1 tunnels=4; echo 2 > "$TMP/rc"
phase proton_fit_check
assert_eq "$RC" 1 "stopped, although the server list could not be read"
assert_eq "$(has 'paid Proton VPN plan')" y "it says what is needed"
assert_eq "$(has 'install.sh --confirm')" y "and how to resume"

echo "a country without a usable server stops the install"
facts tier=2 tunnels=4 country=CH servers=0 servers_streaming=0 cities= countries=FR,US
phase proton_fit_check
assert_eq "$RC" 1 "stopped"
assert_eq "$(has 'PROTON_COUNTRY')$(has 'FR,US')$(has 'install.sh --confirm')" yyy \
    "it names the setting, the alternatives, and the next command"

echo "too few servers or connections only warn"
facts tier=2 max_connections=2 tunnels=4 country=CH servers=2 servers_streaming=0 cities=Zurich
phase proton_fit_check
assert_eq "$RC" 0 "the install goes on"
assert_eq "$(has 'SLOT_COUNT=1')" y "a SLOT_COUNT that fits is named"
assert_eq "$(has 'allows 2')" y "so is the plan's connection limit"

echo "an error in the check itself only warns"
for rc in 1 2 4; do
    facts; : > "$TMP/facts"; echo "$rc" > "$TMP/rc"
    phase proton_fit_check
    assert_eq "$RC $(has WARN)" "0 y" "proton-mint exit $rc"
done
facts tier=2 tunnels=4 servers=lots
phase proton_fit_check
assert_eq "$RC $(has WARN)" "0 y" "unreadable facts"

echo "--confirm carries the country and the speed over to the installed settings"
# --confirm does not render, so an edit made after a stop must still arrive.
printf 'PROTEUS_CLIENT_IFACE=enp4s0\nPROTEUS_STREAMING_MIN_MBPS=25\nPROTEUS_PROTON_COUNTRY=US\n' > "$TMP/proteus.env"
phase sync_proton_settings
assert_eq "$RC" 0 "exit 0"
assert_eq "$(sort "$TMP/proteus.env" | tr '\n' ' ')" \
    "PROTEUS_CLIENT_IFACE=enp4s0 PROTEUS_PROTON_COUNTRY=CH PROTEUS_STREAMING_MIN_MBPS=10 " \
    "two lines change, and the rest stays"
rm -f "$TMP/proteus.env"
phase sync_proton_settings
assert_eq "$RC $(has WARN)" "0 y" "a missing file is a warning"

echo "the initial mint asks for the fallback"
echo strict > "$TMP/proton-1.result"; echo strict > "$TMP/proton-2.result"; : > "$TMP/calls"
phase initial_mint
assert_eq "$RC" 0 "exit 0"
assert_eq "$(tr '\n' ';' < "$TMP/calls")" \
    "rotate proton-1 initial=1;rotate proton-2 initial=1;dns -f initial=1;" "each slot, then the DNS tunnel"
assert_eq "$(has 'every slot (2)')" y "the summary says that every slot passed"
assert_eq "$(has WARN)" n "without a warning"

echo "the summary counts provisional and empty slots"
rm -f "$TMP/state/"*; echo canary,youtube > "$TMP/proton-1.result"; echo none > "$TMP/proton-2.result"
phase initial_mint
assert_eq "$RC" 0 "a slot without an exit does not stop the install"
assert_eq "$(has '1 of 2 slot(s) got a provisional exit')" y "provisional slots are counted"
assert_eq "$(has 'proton-1 (canary,youtube)')" y "and named with their reasons"
assert_eq "$(has '1 of 2 slot(s) have no exit')" y "empty slots are counted"
assert_eq "$(has 'proteus-rotate-slot@proton-1')" y "the next step is named"
assert_eq "$(has 'PROTEUS_CF_TIER=advisory')" y "and the setting for the canaries"
assert_eq "$(has 'PROTEUS_STREAMING_MIN_MBPS')" n "but not the speed, which was no reason"
assert_eq "$(grep -c '^rotate proton-1 initial=unset$' "$TMP/calls")" 1 "a canary failure gets one strict second try"
# The second try finds a passing exit once the canary is set aside.
cp "$TMP/bin/rotate-slot.sh" "$TMP/rs.keep"
sed -i 's|^r=$(cat|[ "${PROTEUS_INITIAL_MINT:-0}" = 1 ] \|\| echo strict > "$FIX/$1.result"\nr=$(cat|' "$TMP/bin/rotate-slot.sh"
rm -f "$TMP/state/"*; echo canary > "$TMP/proton-1.result"; echo strict > "$TMP/proton-2.result"
phase initial_mint
assert_eq "$(has 'every slot (2)')" y "and when that finds a passing exit, nothing is provisional"
cp "$TMP/rs.keep" "$TMP/bin/rotate-slot.sh"
rm -f "$TMP/state/"*; echo speed > "$TMP/proton-1.result"; echo strict > "$TMP/proton-2.result"; touch "$TMP/dns.fail"; : > "$TMP/calls"
phase initial_mint
assert_eq "$(has 'PROTEUS_STREAMING_MIN_MBPS')$(has 'PROTEUS_CF_TIER')" yn "a slow exit points at the speed setting"
assert_eq "$(grep -c 'initial=unset' "$TMP/calls" || true)" 0 "and gets no second try, which would be as slow"
assert_eq "$(has 'DNS tunnel')" y "a missing DNS tunnel is named"

echo "main runs the phases in order"
order=$(sed -n '/mode == confirm/,/^    fi/p' install/install.sh \
    | grep -oE '\b(confirm +#|sync_proton_settings|proton_bootstrap|proton_fit_check|initial_mint|enable_services)' \
    | tr -d ' #' | tr '\n' ' ')
assert_eq "$order" \
    "confirm sync_proton_settings proton_bootstrap proton_fit_check initial_mint enable_services " \
    "the fit check sits between the login and the first mint"

echo "confirm can be repeated after a stop"
OUT=$( source install/lib/common.sh; source install/lib/apply.sh; install_egress_gate() { :; }
       # No timer to stop, no failed unit, no running revert.
       systemctl() { [[ "$1" == daemon-reload || "$1" == enable ]]; }
       NFT_REVERTED_MARK="$TMP/none"; confirm && confirm ); RC=$?
assert_eq "$RC" 0 "the second run finds no timer and goes on"

echo "the wizard asks for the country and the speed, and the demo asks for nothing"
assert_eq "$(grep -cE '^PROTON_COUNTRY=US|^STREAMING_MIN_MBPS=25' install/proteus)" 0 "neither value is hard-coded"
assert_eq "$(sed -n '/^screen_confirm/,/^}/p' install/proteus | grep -oE 'proton_bootstrap|proton_fit_check|initial_mint' \
    | uniq | tr '\n' ' ')" "proton_bootstrap proton_fit_check initial_mint " "the wizard runs the fit check too"
before=$(cksum install/proteus.conf 2>/dev/null)
OUT=$(PROTEUS_SPEED=0 TERM=dumb timeout 60 bash install/proteus --demo < /dev/null 2>&1); RC=$?
assert_eq "$RC" 0 "the demo runs to its end without input"
assert_eq "$(has 'step 6/6')$(has 'step 7/')" yn "six steps"
assert_eq "$(cksum install/proteus.conf 2>/dev/null)" "$before" "the demo writes no config"

echo "enable_services starts the rotation timers, not only at the next boot"
OUT=$( source install/install.sh; SLOT_COUNT=2; systemctl() { echo "$*"; }; enable_services 2>&1 )
assert_eq "$(grep -c '^enable --now proteus-rotate-slot@proton-[12].timer$' <<<"$OUT")" 2 "both slots' timers are started"
assert_eq "$(grep -c '^enable proteus-proton-api-whitelist.service$' <<<"$OUT")" 1 "the Proton API set is filled at boot"

summary
