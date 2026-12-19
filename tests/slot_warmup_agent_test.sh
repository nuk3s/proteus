#!/usr/bin/env bash
# tests/slot_warmup_agent_test.sh — agent_check in slot-warmup.sh: it presents a
# tunnel's certificate to Proton's local agent (proton-agent, stubbed here),
# keeps the answer in .agent-state.<tunnel>, and logs only a change. Also the
# wiring that the script cannot run here: the per-pass turn, the DNS tunnel in
# the rotation, and rotate-dns.sh presenting after a swap.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# shellcheck source=tests/_assert.sh
source tests/_assert.sh

src=etc/proteus/bin/slot-warmup.sh
fn() { awk -v n="$1" '$0 ~ "^"n"\\(\\) \\{" {p=1} p {print} p && /^}/ {exit}' "$src"; }
eval "$(fn agent_check)"
eval "$(fn agent_slots)"
eval "$(fn _health_get)"
eval "$(fn warm_dns6)"
# shellcheck source=etc/proteus/bin/scoring.sh
source etc/proteus/bin/scoring.sh

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
HEALTH_DIR="$T/health"; mkdir -p "$HEALTH_DIR"
export PROTEUS_STATE_DIR="$T/state"; mkdir -p "$PROTEUS_STATE_DIR"
LOG_TAG=slot-warmup
DNS_NS=ns-dns-6
LOGS="$T/logger.log"; : > "$LOGS"
logger() { shift 2; echo "$*" >> "$LOGS"; }
# ip netns exec <ns> cmd...: record the namespace, run the command.
ip() { echo "$3" >> "$T/ns.log"; shift 3; "$@"; }

AGENT_BIN="$T/proton-agent"
cat > "$AGENT_BIN" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$(dirname "$0")/agent.argv"
cat "$(dirname "$0")/agent.reply"
exit "$(cat "$(dirname "$0")/agent.rc")"
EOF
chmod +x "$AGENT_BIN"
reply() { printf '%s\n' "$1" > "$T/agent.reply"; echo "$2" > "$T/agent.rc"; }

printf '# logical=US-CA-ULTRA#70\n# physical_domain=node-us-554.protonvpn.net\n[Peer]\n' > "$T/p3.conf"
printf 'INSTANCE=proton-3\nWG_CONF=%s\n' "$T/p3.conf" > "$PROTEUS_STATE_DIR/proton-3.state"

echo "agent_check: the first answer is recorded and logged"
reply "state=connected" 0
agent_check proton-3
assert_eq "$(cat "$HEALTH_DIR/.agent-state.proton-3")" "state=connected (rc=0)" "answer recorded"
assert_eq "$(cat "$LOGS")" "proton-3 agent: state=connected (rc=0)" "first answer logged"
assert_eq "$(cat "$T/ns.log")" "ns-proton-3" "runs in the tunnel's namespace"
assert_eq "$(cat "$T/agent.argv")" "--slot proton-3 --timeout 6 --domain node-us-554.protonvpn.net" \
  "presents the tunnel's certificate with the server's domain"

echo "agent_check: the same answer again is not logged"
agent_check proton-3
assert_eq "$(wc -l < "$LOGS" | tr -d ' ')" 1 "no repeat log line"

echo "agent_check: a jail is logged once with its reason"
reply "state=hard-jailed code=86151 final desc=Not allowed to log on this server" 1
agent_check proton-3
agent_check proton-3
assert_eq "$(tail -n1 "$LOGS")" \
  "proton-3 agent: state=hard-jailed code=86151 final desc=Not allowed to log on this server (rc=1)" \
  "the jail and its reason are logged"
assert_eq "$(wc -l < "$LOGS" | tr -d ' ')" 2 "once"

echo "agent_check: a host name from the conf keeps only host-name characters"
printf '# physical_domain=node$(touch x);rm -rf /\n' > "$T/p3.conf"
: > "$T/agent.argv"
reply "state=connected" 0
agent_check proton-3
assert_eq "$(cat "$T/agent.argv")" "--slot proton-3 --timeout 6 --domain nodetouchxrm-rf" "the domain is sanitised"

echo "agent_check: no state file means no domain, not a failure"
: > "$T/agent.argv"
agent_check dns-6
assert_eq "$(cat "$T/agent.argv")" "--slot dns-6 --timeout 6" "no --domain"
assert_eq "$(cat "$HEALTH_DIR/.agent-state.dns-6")" "state=connected (rc=0)" "answer recorded"

echo "agent_check: multi-line or control-character output is one clean line"
reply "$(printf 'error: tls: x\x1b[31m\nsecond line')" 2
agent_check proton-3
assert_eq "$(cat "$HEALTH_DIR/.agent-state.proton-3")" "error: tls: x[31m (rc=2)" "first line only, controls stripped"

echo "agent_check: a first answer with no output is still logged"
rm -f "$HEALTH_DIR/.agent-state.proton-5"; : > "$LOGS"
reply "" 2
agent_check proton-5
assert_eq "$(cat "$LOGS")" "proton-5 agent: no answer (rc=2)" "logged against the no-record sentinel"

echo "agent_slots: who presents this pass"
AGENT_EVERY_N_PASSES=5 DEGRADED_AFTER=2
ROTATING=""
_rotating() { [[ " $ROTATING " == *" $1 "* ]]; }
rm -f "$HEALTH_DIR"/.agent-state.* "$HEALTH_DIR"/*.state
list="proton-1 proton-2 proton-3 dns-6"
assert_eq "$(agent_slots 1 "$list")" "$list" "after a boot every tunnel without an answer presents"
for i in $list; do echo "state=connected (rc=0)" > "$HEALTH_DIR/.agent-state.$i"; done
assert_eq "$(agent_slots 1 "$list")" "" "a pass off the turn with everything recorded presents nothing"
# The turn falls on passes where (pass+3) % 5 == 0, at index ((pass+3)/5) % 4.
assert_eq "$(agent_slots 2 "$list")" "proton-2" "pass 2 is the second tunnel's turn"
assert_eq "$(agent_slots 12 "$list")" "dns-6" "pass 12 is the DNS tunnel's turn"
printf 'FAIL_STREAK=2\n' > "$HEALTH_DIR/proton-3.state"
assert_eq "$(agent_slots 1 "$list")" "proton-3" "a slot at the degraded streak presents before it is rotated away"
printf 'FAIL_STREAK=1\n' > "$HEALTH_DIR/proton-3.state"
assert_eq "$(agent_slots 1 "$list")" "" "one failure is not enough"
rm -f "$HEALTH_DIR/.agent-state.proton-2"; ROTATING="proton-2"
assert_eq "$(agent_slots 1 "$list")" "" "a rotating slot is left alone"
echo "state=connected (rc=0)" > "$HEALTH_DIR/.agent-state.proton-2"; ROTATING=""

echo "warm_dns6 counts failed queries, and the count marks the DNS tunnel degraded"
DIG_OK=0
ip() { shift 3; [[ "$1" == dig ]] && return "$DIG_OK"; "$@"; }
DIG_OK=1; warm_dns6; warm_dns6
assert_eq "$(cat "$HEALTH_DIR/.dns-6-dig-fails")" 2 "two failures in a row"
assert_eq "$(agent_slots 1 "$list")" "dns-6" "the DNS tunnel at the degraded streak presents"
DIG_OK=0; warm_dns6
assert_eq "$(cat "$HEALTH_DIR/.dns-6-dig-fails")" 0 "a success resets the count"
assert_eq "$(agent_slots 1 "$list")" "" "and the DNS tunnel waits for its turn again"

echo "wiring: the per-pass turn, the DNS tunnel, and the off switch"
assert_eq "$(grep -c 'AGENT_EVERY_N_PASSES="${PROTEUS_AGENT_EVERY_N_PASSES:-5}"' "$src")" 1 "every 5 passes by default"
assert_eq "$(grep -c 'ag_list="$ag_list ${DNS_NS#ns-}"' "$src")" 1 "the DNS tunnel takes a turn"
assert_eq "$(grep -c 'for s in $ag_slots; do agent_check "$s" & done' "$src")" 1 "backgrounded with the pass"
assert_eq "$(grep -c '(( AGENT_EVERY_N_PASSES > 0 ))' "$src")" 1 "0 turns it off"

echo "wiring: rotate-dns.sh presents the certificate after the swap, before unbound restarts"
dns=etc/proteus/bin/rotate-dns.sh
up_ln=$(grep -n 'vpnns-up.sh "$SLOT"' "$dns" | head -n1 | cut -d: -f1)
ag_ln=$(grep -n 'proton-agent' "$dns" | head -n1 | cut -d: -f1)
ub_ln=$(grep -n 'systemctl restart unbound' "$dns" | head -n1 | cut -d: -f1)
assert_eq "$(( ${up_ln:-999999} < ${ag_ln:-0} && ${ag_ln:-999999} < ${ub_ln:-0} ? 1 : 0 ))" 1 \
  "after vpnns-up, before the unbound restart"

summary
