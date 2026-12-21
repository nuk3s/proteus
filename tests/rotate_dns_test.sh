#!/usr/bin/env bash
# tests/rotate_dns_test.sh — rotate-dns.sh with its dependencies stubbed: after
# the swap it presents dns-6's certificate to Proton's local agent; a jail
# answer rolls the tunnel back to its previous conf, writes no cooldown stamp,
# and exits 1; an agent that gives no answer keeps the swap.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
# shellcheck source=tests/_assert.sh
source tests/_assert.sh
ROOT=$(pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
export FIX="$TMP/fix"

mkdir -p "$TMP/bin"
cp "$ROOT/etc/proteus/bin/history.sh" "$TMP/bin/"
# proton-mint: records its arguments, and writes a newer conf for the endpoint
# in fix/mint.ep.
cat > "$TMP/bin/proton-mint" <<'EOF'
#!/usr/bin/env bash
echo "$*" > "$FIX/mint.args"
slot=""; out=""
while [ $# -gt 0 ]; do case "$1" in --slot) slot=$2; shift 2;; --out-dir) out=$2; shift 2;; *) shift;; esac; done
ep=$(cat "$FIX/mint.ep")
f="$out/$slot-US-XX_${ep##*.}-new.conf"
printf '# logical=US-XX#%s\n# exit_country=US\n# physical_domain=node-%s.example\n[Peer]\nEndpoint = %s:51820\n' \
  "${ep##*.}" "${ep##*.}" "$ep" > "$f"
EOF
cat > "$TMP/bin/vpnns-up.sh" <<'EOF'
#!/usr/bin/env bash
echo "$1 $2 $3" >> "$FIX/up.log"
printf 'INSTANCE=%s\nWG_CONF=%s\n' "$1" "$2" > "$PROTEUS_STATE_DIR/$1.state"
EOF
printf '#!/usr/bin/env bash\necho "$*" >> "$FIX/down.log"\n' > "$TMP/bin/vpnns-down.sh"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/repopulate-wg-peers.sh"
cat > "$TMP/bin/ip" <<'EOF'
#!/usr/bin/env bash
[ "$1" = "netns" ] && [ "$2" = "exec" ] && { shift 3; exec "$@"; }
exit 0
EOF
# proton-agent: the answer comes from fix/agent.mode.
cat > "$TMP/bin/proton-agent" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FIX/agent.log"
case "$(cat "$FIX/agent.mode")" in
  connected) echo "state=connected" ;;
  jailed) echo "state=hard-jailed code=86151 final desc=Not allowed to log on this server"; exit 1 ;;
  *) echo "error: timeout"; exit 2 ;;
esac
EOF
printf '#!/usr/bin/env bash\necho "$*" >> "$FIX/systemctl.log"\n' > "$TMP/bin/systemctl"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/unbound-control"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TMP/bin/chgrp"
chmod +x "$TMP/bin"/*

reset() {
  rm -rf "$FIX" "$TMP/state" "$TMP/auto"
  mkdir -p "$FIX" "$TMP/state" "$TMP/auto"
  : > "$FIX/up.log"; : > "$FIX/down.log"; : > "$FIX/agent.log"
  rm -f "$TMP/history.jsonl"
  echo 10.0.0.2 > "$FIX/mint.ep"
}
# old_tunnel: dns-6 currently runs on an older conf, plus two even older ones.
old_tunnel() {
  OLD="$TMP/auto/dns-6-US-XX_1-old.conf"
  printf '# logical=US-XX#1\n[Peer]\nEndpoint = 10.0.0.1:51820\n' > "$OLD"
  touch -d '-1 hour' "$OLD"
  for n in 7 8; do echo x > "$TMP/auto/dns-6-US-XX_$n-older.conf"; touch -d "-$n hours" "$TMP/auto/dns-6-US-XX_$n-older.conf"; done
  ln -sfn "$OLD" "$TMP/auto/dns-6.conf"
  printf 'INSTANCE=dns-6\nWG_CONF=%s\n' "$OLD" > "$TMP/state/dns-6.state"
  printf 'LOGICAL_NAME=US-XX#1\n' > "$TMP/state/dns-6.meta"
}
run_dns() {
  RC=0
  env PATH="$TMP/bin:$PATH" PROTEUS_BIN="$TMP/bin" PROTEUS_STATE_DIR="$TMP/state" AUTO_DIR="$TMP/auto" \
      PROTEUS_ENV_FILE="$TMP/none.env" PROTEUS_LOCAL_ENV="$TMP/none.env" \
      PROTEUS_HISTORY_FILE="$TMP/history.jsonl" FORCE=1 "$@" \
      bash "$ROOT/etc/proteus/bin/rotate-dns.sh" > "$TMP/out.log" 2>&1 || RC=$?
}
out_has() { grep -qF -- "$1" "$TMP/out.log" && echo y || echo n; }
hist_last() { tail -n1 "$TMP/history.jsonl" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }
NEW="$TMP/auto/dns-6-US-XX_2-new.conf"

echo "a connected answer keeps the swap"
reset; old_tunnel; echo connected > "$FIX/agent.mode"
run_dns
assert_eq "$RC" 0 "exit 0"
assert_eq "$(readlink "$TMP/auto/dns-6.conf")" "$NEW" "the symlink names the new conf"
assert_eq "$(cat "$FIX/agent.log")" "--slot dns-6 --timeout 5 --domain node-2.example" "the certificate is presented with the domain"
[[ -s "$TMP/state/dns-6-rotate.last" ]] && r=yes || r=no; assert_eq "$r" yes "cooldown stamp written"
assert_eq "$(grep -c 'LOGICAL_NAME=US-XX#2' "$TMP/state/dns-6.meta")" 1 "meta names the new server"
assert_eq "$(hist_last outcome)" promoted "history: promoted"
# The mint draws from a few servers in the nearest city, so without this it
# could hand back the server being rotated away from.
assert_eq "$(grep -c -- '--exclude-endpoints 10.0.0.1$' "$FIX/mint.args")" 1 "the current endpoint is excluded from the draw"

echo "a jail answer rolls back to the previous conf"
reset; old_tunnel; echo jailed > "$FIX/agent.mode"
run_dns
assert_eq "$RC" 1 "exit 1"
assert_eq "$(out_has 'ERR: the new server holds dns-6 in a jail: state=hard-jailed code=86151')" y "the jail is logged"
assert_eq "$(sed -n 2p "$FIX/up.log")" "dns-6 $OLD 6" "the tunnel is brought up on the old conf again"
assert_eq "$(readlink "$TMP/auto/dns-6.conf")" "$OLD" "the symlink names the old conf"
[[ -e "$NEW" ]] && r=present || r=absent; assert_eq "$r" absent "the jailed conf is deleted"
[[ -e "$OLD" ]] && r=present || r=absent; assert_eq "$r" present "the prune keeps the live conf"
[[ -e "$TMP/state/dns-6-rotate.last" ]] && r=present || r=absent; assert_eq "$r" absent "no cooldown stamp"
assert_eq "$(grep -c 'LOGICAL_NAME=US-XX#1' "$TMP/state/dns-6.meta")" 1 "meta still names the old server"
assert_eq "$(hist_last outcome)" all-fail "history: all-fail"
assert_eq "$(grep -c 'restart unbound' "$FIX/systemctl.log")" 1 "unbound is restarted for the rebuilt veth"
assert_eq "$(grep -c '^start proteus-proton-api-whitelist.service$' "$FIX/systemctl.log")" 1 "the Proton API set is refilled before the mint"
assert_eq "$(sed -n 2p "$FIX/agent.log")" "--slot dns-6 --timeout 5" "the old server's new session is shown the certificate"

echo "after a boot the state file names the symlink, and the rollback still finds the real conf"
# proteus-dns-tunnel.service brings dns-6 up on auto/dns-6.conf, so WG_CONF is
# the symlink the swap repoints. Unresolved, the rollback would re-up the jailed
# server, loop the symlink onto itself, and delete the real conf.
reset; old_tunnel; echo jailed > "$FIX/agent.mode"
printf 'INSTANCE=dns-6\nWG_CONF=%s\n' "$TMP/auto/dns-6.conf" > "$TMP/state/dns-6.state"
run_dns
assert_eq "$RC" 1 "exit 1"
assert_eq "$(sed -n 2p "$FIX/up.log")" "dns-6 $OLD 6" "the rollback brings up the real old conf"
assert_eq "$(readlink "$TMP/auto/dns-6.conf")" "$OLD" "the symlink names the real old conf, not itself"
[[ -e "$OLD" ]] && r=present || r=absent; assert_eq "$r" present "the old conf survives"
[[ -e "$NEW" ]] && r=present || r=absent; assert_eq "$r" absent "the jailed conf is deleted"
cat "$TMP/auto/dns-6.conf" >/dev/null 2>&1 && r=readable || r=broken
assert_eq "$r" readable "the symlink resolves"

echo "a jail with nothing to roll back to still writes no stamp"
reset; echo jailed > "$FIX/agent.mode"
run_dns
assert_eq "$RC" 1 "exit 1"
assert_eq "$(wc -l < "$FIX/up.log" | tr -d ' ')" 1 "no rollback bring-up"
[[ -e "$TMP/state/dns-6-rotate.last" ]] && r=present || r=absent; assert_eq "$r" absent "no cooldown stamp"
assert_eq "$(out_has 'no conf to roll back to')" y "said so"
assert_eq "$(grep -c -- '--exclude-endpoints' "$FIX/mint.args")" 0 "no current endpoint, nothing excluded"

echo "an agent that gives no answer keeps the swap"
reset; old_tunnel; echo error > "$FIX/agent.mode"
run_dns
assert_eq "$RC" 0 "exit 0"
assert_eq "$(out_has 'WARN: agent gave no answer (error: timeout, rc=2)')" y "logged as a warning"
assert_eq "$(readlink "$TMP/auto/dns-6.conf")" "$NEW" "the new conf stays"
[[ -s "$TMP/state/dns-6-rotate.last" ]] && r=yes || r=no; assert_eq "$r" yes "cooldown stamp written"

echo "the DNS tunnel uses the configured country"
reset; old_tunnel; echo connected > "$FIX/agent.mode"
printf 'PROTEUS_DNS_INSTANCE=dns-6\nPROTEUS_PROTON_COUNTRY=CH\n' > "$TMP/installer.env"
run_dns PROTEUS_ENV_FILE="$TMP/installer.env"
assert_eq "$RC" 0 "exit 0"
assert_eq "$(grep -c -- '--country CH' "$FIX/mint.args")" 1 "the country is passed to mint"
run_dns PROTEUS_PROTON_COUNTRY=
assert_eq "$(grep -c -- '--country' "$FIX/mint.args")" 0 "without one, proton-mint keeps its own default"

echo "the mint's check intervals from the overlay are exported"
assert_eq "$(grep -c 'export PROTEUS_CERT_CHECK_S' "$ROOT/etc/proteus/bin/rotate-dns.sh")" 1 "certificate check interval"
assert_eq "$(grep -c 'export PROTEUS_PROTON_VERSION_CHECK_S' "$ROOT/etc/proteus/bin/rotate-dns.sh")" 1 "version check interval"

summary
