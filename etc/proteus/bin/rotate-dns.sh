#!/bin/bash
# Re-mint and swap the dns-6 tunnel. Triggered by dns-latency-check.sh or
# manually. The swap causes a short DNS outage, which is accepted. It lasts
# about 2-3 s, plus about 1 s for the local-agent check below (at most 5 s when
# the agent does not answer), plus a second bring-up when the new server jails
# the tunnel.
#
# Cooldown-gated: will refuse to rotate more than once per hour unless -f.
set -euo pipefail

FORCE=${FORCE:-0}
[[ ${1:-} == "-f" || ${1:-} == "--force" ]] && FORCE=1

# Overridable so the test harness can run this script against a temp tree.
AUTO_DIR="${AUTO_DIR:-/etc/proteus/wg/proton/auto}"
BIN="${PROTEUS_BIN:-/etc/proteus/bin}"
STATE_DIR="${PROTEUS_STATE_DIR:-/etc/proteus/state}"
# DNS instance/index come from the installer-rendered env; fall back to the
# historical production values (dns-6 / index 6) so an un-migrated box works.
[[ -r "${PROTEUS_ENV_FILE:-/etc/proteus/proteus.env}" ]] && source "${PROTEUS_ENV_FILE:-/etc/proteus/proteus.env}"
# UI-set overrides survive installer re-runs
[ -f "${PROTEUS_LOCAL_ENV:-/etc/proteus/proteus-local.env}" ] && . "${PROTEUS_LOCAL_ENV:-/etc/proteus/proteus-local.env}"
# proton-mint reads these intervals from its environment, and sourcing the file
# does not export them (same as rotate-slot.sh).
[ -n "${PROTEUS_PROTON_VERSION_CHECK_S:-}" ] && export PROTEUS_PROTON_VERSION_CHECK_S
[ -n "${PROTEUS_CERT_CHECK_S:-}" ] && export PROTEUS_CERT_CHECK_S
# shellcheck source=/dev/null
. "$BIN"/history.sh
SLOT="${PROTEUS_DNS_INSTANCE:-dns-6}"
# The reason shown in the history: the installer sets PROTEUS_INITIAL_MINT.
TRIGGER=dns-latency; [[ "${PROTEUS_INITIAL_MINT:-0}" == 1 ]] && TRIGGER=install
DNS_IDX="${PROTEUS_DNS_INDEX:-6}"
STATE_MARK="$STATE_DIR/${SLOT}-rotate.last"
COOLDOWN="${PROTEUS_DNS_ROTATE_COOLDOWN:-3600}"

log() { printf "[%(%FT%T%z)T] rotate-dns: %s\n" -1 "$*" >&2; }

if [[ $FORCE -eq 0 && -f $STATE_MARK ]]; then
    last=$(cat "$STATE_MARK")
    now=$(date +%s)
    delta=$((now - last))
    if [[ $delta -lt $COOLDOWN ]]; then
        log "cooldown: last rotation ${delta}s ago, skipping (use -f to override)"
        exit 0
    fi
fi

log "rotating $SLOT (FORCE=$FORCE)"

# Read before this rotation overwrites it, for the history row below.
OLD_LOGICAL=$(grep -s '^LOGICAL_NAME=' "$STATE_DIR/$SLOT.meta" | cut -d= -f2- || true)
# The tunnel's current conf, to roll back to if the new server jails it. After
# a boot the state file names the stable symlink auto/dns-6.conf, which the
# swap below repoints at the new conf, so resolve it to the real file now.
OLD_CONF=$(awk -F= '/^WG_CONF=/ {print $2; exit}' "$STATE_DIR/$SLOT.state" 2>/dev/null || true)
[[ -n "$OLD_CONF" ]] && OLD_CONF=$(readlink -f -- "$OLD_CONF" 2>/dev/null || true)

# The mint draws from the nearest city's servers, Ultra first, and there may
# be only a few of those, so keep it from handing back the current server.
mint_args=(--slot "$SLOT" --out-dir "$AUTO_DIR")
OLD_EP=""
[[ -n "$OLD_CONF" ]] && OLD_EP=$(awk -F'[ =:]+' '/^Endpoint/ {print $2; exit}' "$OLD_CONF" 2>/dev/null || true)
[[ -n "$OLD_EP" ]] && mint_args+=(--exclude-endpoints "$OLD_EP")
[[ "${PROTEUS_PROTON_COUNTRY:-}" =~ ^[A-Za-z]{2}$ ]] && mint_args+=(--country "$PROTEUS_PROTON_COUNTRY")

# The firewall lets only the addresses in @proton_api through to the Proton API,
# and that set is empty for a while after a boot (same call as rotate-slot.sh).
systemctl start proteus-proton-api-whitelist.service \
    || log "WARN: proton-api-whitelist service failed; continuing with the cached set"

if ! "$BIN"/proton-mint "${mint_args[@]}" >/dev/null; then
    log "ERR: mint failed"
    exit 1
fi

new_conf=$(ls -1t $AUTO_DIR/$SLOT-*.conf | head -1)
log "minted: $new_conf"

# Snapshot the resolver cache before touching the tunnel: clients depend on
# it (serve-stale), and the restart below used to wipe it on every rotation.
CACHE_DUMP=$(mktemp /tmp/unbound-cache-dump.XXXXXX)
unbound-control dump_cache > "$CACHE_DUMP" 2>/dev/null || true

"$BIN"/vpnns-down.sh $SLOT || true
"$BIN"/vpnns-up.sh "$SLOT" "$new_conf" "$DNS_IDX"
ln -sfn "$new_conf" "$AUTO_DIR/$SLOT.conf"

# Show the new server this tunnel's certificate through Proton's local agent
# (see proton-agent). An Ultra server forwards nothing, DNS included, until it
# has seen a certificate that carries the account's groups. If the server
# still answers with a jail, presenting again will not help, so the tunnel
# goes back to its previous conf, the cooldown stamp is not written, and the
# script exits 1, so the next latency check can rotate again. An agent that
# gives no answer is only logged; slot-warmup presents again when its DNS
# probe through the tunnel starts failing.
JAILED=0; ROLLED_BACK=0
dom=$(sed -n 's/^# physical_domain=//p' "$new_conf" | head -n1 | tr -cd 'A-Za-z0-9.-')
if agent_out=$(ip netns exec "ns-$SLOT" timeout 10 "$BIN"/proton-agent \
        --slot "$SLOT" --timeout 5 ${dom:+--domain "$dom"} 2>&1); then
    log "agent: $agent_out"
else
    agent_rc=$?
    agent_first=$(printf '%s' "$agent_out" | head -n1 | tr -d '\000-\037')
    if (( agent_rc == 1 )) && [[ "$agent_first" =~ ^state=(hard-)?jailed( |$) ]]; then
        JAILED=1
        log "ERR: the new server holds $SLOT in a jail: $agent_first"
    else
        log "WARN: agent gave no answer (${agent_first:-no output}, rc=$agent_rc)"
    fi
fi
NEW_REAL=$(readlink -f -- "$new_conf" 2>/dev/null || echo "$new_conf")
if (( JAILED )) && [[ -n "$OLD_CONF" && -f "$OLD_CONF" && ! -L "$OLD_CONF" && "$OLD_CONF" != "$NEW_REAL" ]]; then
    log "rolling back to $OLD_CONF"
    "$BIN"/vpnns-down.sh $SLOT || true
    if "$BIN"/vpnns-up.sh "$SLOT" "$OLD_CONF" "$DNS_IDX"; then
        ln -sfn "$OLD_CONF" "$AUTO_DIR/$SLOT.conf"
        rm -f -- "$NEW_REAL"
        ROLLED_BACK=1
        # A new WireGuard session on the old server: show it the certificate.
        old_dom=$(sed -n 's/^# physical_domain=//p' "$OLD_CONF" | head -n1 | tr -cd 'A-Za-z0-9.-')
        old_out=$(ip netns exec "ns-$SLOT" timeout 10 "$BIN"/proton-agent --slot "$SLOT" --timeout 5 \
            ${old_dom:+--domain "$old_dom"} 2>&1) || true
        log "agent after rollback: $(printf '%s' "$old_out" | head -n1 | tr -d '\000-\037')"
    else
        log "ERR: the rollback bring-up failed; $SLOT may be down"
    fi
fi

# Display metadata: $new_conf was minted by the same proton-mint used for the
# proton-N slots, so it carries the same "# logical=" / "# exit_country="
# header comments — parse those for the history row and the .meta sidecar.
# SECURITY: same rule as rotate-slot.sh — this is third-party (Proton) data,
# so it goes ONLY into the .meta sidecar, never the .state file (.state is
# dot-sourced as root by repopulate-wg-peers.sh/vpnns-down.sh). Strip control
# chars as defense in depth.
if (( ROLLED_BACK )); then
    history_append "$SLOT" "${OLD_LOGICAL:-?}" "${OLD_LOGICAL:-?}" "$TRIGGER" "all-fail" "1"
else
    NEW_LOGICAL=$(sed -n 's/^# logical=//p' "$new_conf" | head -n1)
    new_country=$(sed -n 's/^# exit_country=//p' "$new_conf" | head -n1)
    logical_clean=$(printf '%s' "$NEW_LOGICAL" | tr -d '\000-\037')
    country_clean=$(printf '%s' "$new_country" | tr -d '\000-\037')
    meta="$STATE_DIR/$SLOT.meta"
    {
        echo "LOGICAL_NAME=$logical_clean"
        echo "EXIT_COUNTRY=$country_clean"
        echo "MINTED_AT=$(date -Is)"
    } > "$meta"
    chgrp proteus-ui "$meta" 2>/dev/null || true
    chmod 640 "$meta" 2>/dev/null || true
    history_append "$SLOT" "${OLD_LOGICAL:-?}" "${logical_clean:-?}" "$TRIGGER" "promoted" "1"
fi

"$BIN"/repopulate-wg-peers.sh

# Unbound binds its outgoing socket to the dns transit IP on the veth. When
# we tore down and recreated the veth, that socket went stale — unbound keeps
# sending queries that never return. A restart rebinds cleanly. 1-2s DNS gap.
systemctl restart unbound

# Reload the pre-rotation cache once the control socket is back.
for _i in 1 2 3 4 5; do
    unbound-control status >/dev/null 2>&1 && break
    sleep 1
done
if [[ -s "$CACHE_DUMP" ]]; then
    if unbound-control load_cache < "$CACHE_DUMP" >/dev/null 2>&1; then
        log "restored resolver cache across restart"
    else
        log "WARN: cache restore failed (starting cold)"
    fi
fi
rm -f "$CACHE_DUMP"

# Prune — keep newest 2 dns-6 mints
mapfile -t stale < <(ls -1t $AUTO_DIR/$SLOT-*.conf 2>/dev/null | tail -n +3)
live_conf=$(readlink -f "$AUTO_DIR/$SLOT.conf" 2>/dev/null || true)
for f in "${stale[@]}"; do
    [[ "$(readlink -f "$f")" == "$live_conf" ]] && continue
    log "pruned $f"
    rm -f "$f"
done

if (( JAILED )); then
    log "done: $SLOT jailed on the new server; $( (( ROLLED_BACK )) && echo "back on $OLD_CONF" || echo "no conf to roll back to"); no cooldown stamp"
    exit 1
fi
date +%s > "$STATE_MARK"
log "done: $SLOT -> $new_conf"
