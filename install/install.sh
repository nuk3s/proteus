#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib/common.sh"
source "$HERE/lib/render.sh"
source "$HERE/lib/doctor.sh"
source "$HERE/lib/apply.sh"
CONF="$HERE/proteus.conf"
STAGE="$HERE/.staging"

usage() { echo "usage: sudo $0 [--check | --render | --confirm]"; exit 1; }

main() {
    local mode=install
    case "${1:-}" in
        --check) mode=check;; --render) mode=render;; --confirm) mode=confirm;;
        "") ;; *) usage;;
    esac
    [[ -r "$CONF" ]] || die "copy install/proteus.conf.example to $CONF and edit it first"
    load_config "$CONF"; validate_config

    if [[ $mode == check ]]; then
        log "== doctor (read-only) =="; doctor_pre || die "preflight failed (see FAIL lines)"; return
    fi
    if [[ $mode == confirm ]]; then
        confirm                       # cancel the revert (you reached here, so SSH survived)
        sync_proton_settings
        log "== phase: bootstrap =="; proton_bootstrap
        log "== phase: fit =="; proton_fit_check || return 1
        log "== phase: mint =="; initial_mint
        log "== phase: enable =="; enable_services
        [[ -f /etc/proteus/ui/secrets/passwd ]] || \
            log "Web UI: set a passphrase with 'sudo /etc/proteus/bin/proteus-ui-passwd', then 'systemctl start proteus-ui'."
        log "== phase: verify =="; doctor_post
        log "install complete."
        return
    fi

    log "== phase: doctor =="; doctor_pre || die "preflight failed; fix FAILs and re-run"
    log "== phase: deps =="; install_deps
    # A minimal image gets curl only with the dependencies.
    [[ "${LINE_SPEED_SKIPPED:-0}" == 1 ]] && { check_line_speed || true; }
    log "== phase: render =="; render_all "$STAGE"; log "-- diff vs live --"; stage_diff "$STAGE"
    [[ $mode == render ]] && { log "dry-run: rendered + diffed, nothing applied"; return 0; }
    log "== phase: apply =="; apply_files "$STAGE"; apply_network
    log "Network applied behind a ${NFT_REVERT_SECONDS}s auto-revert."
    log "NOW: open a NEW SSH session to confirm you're not locked out, and that"
    log "clients still reach the LAN. Then finish the install with:"
    log "    sudo $0 --confirm"
    log "(cancels the revert; runs Proton login + initial mint + services)."
    log "If you cannot reconnect, do nothing — it auto-reverts in ${NFT_REVERT_SECONDS}s."
}

install_deps() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # systemd-timesyncd matters twice: it keeps the clock correct (TLS cert
    # validation on the Proton control plane fails on a skewed clock) AND it
    # creates the `systemd-timesync` system user that the kill-switch's NTP rule
    # scopes egress to (meta skuid "systemd-timesync") — without the user, the
    # rendered ruleset fails `nft -c` and the install aborts. unbound/_apt users
    # are likewise created by the unbound package / apt itself.
    # python3-netfilterqueue + python3-scapy back the NFQUEUE dispatcher
    # (dispatcher.py: `from netfilterqueue import NetfilterQueue` and
    # `from scapy.layers.inet import IP`); without them the dispatcher crash-loops
    # and no client traffic is routed. Both are in Debian 13 main.
    # openssl mints the web UI's self-signed TLS cert in apply_files (not
    # guaranteed present on a minbase image).
    apt-get install -y -qq nftables unbound wireguard-tools gettext-base curl dnsutils \
        python3 python3-netfilterqueue python3-scapy conntrack tcpdump iproute2 procps \
        systemd-timesyncd openssl || die "dependency install failed"
    # Proton VPN python lib. Debian 13 (trixie) ships python3-proton-vpn-api-core
    # 0.39.0-1 in main — the exact build production runs — pulling python3-proton-core.
    # (The PyPI name "proton-vpn-api-core" is an unrelated empty placeholder with no
    # releases, so `pip install` can never work; use the distro package.) On distros
    # that don't carry it, fall back to Proton's official APT repo.
    if ! python3 -c 'import proton.vpn.core' 2>/dev/null; then
        apt-get install -y -qq python3-proton-vpn-api-core 2>/dev/null || add_proton_repo
    fi
    python3 -c 'import proton.vpn.core' 2>/dev/null \
        || warn "proton.vpn.core still not importable — install the proton-vpn python packages before --confirm (bootstrap/mint need them)"
}

# Fallback for non-Debian-13 targets: add Proton's official, GPG-signed APT repo
# via their release .deb (version-pinned + checksum-verified), then apt-install.
add_proton_repo() {
    warn "python3-proton-vpn-api-core not in this distro's apt; adding Proton's official repo"
    local deb=/tmp/protonvpn-stable-release_1.0.8_all.deb
    local want=0b14e71586b22e498eb20926c48c7b434b751149b1f2af9902ef1cfe6b03e180
    curl -fsSL -o "$deb" \
        "https://repo.protonvpn.com/debian/dists/stable/main/binary-all/protonvpn-stable-release_1.0.8_all.deb" \
        || { warn "could not download Proton release deb"; return 1; }
    echo "$want  $deb" | sha256sum --check --status \
        || { warn "Proton release deb checksum mismatch — refusing to install"; rm -f "$deb"; return 1; }
    dpkg -i "$deb" >/dev/null 2>&1 || true      # 'apt-get install ./x.deb' rejects local debs on trixie
    apt-get update -qq
    apt-get install -y -qq python3-proton-vpn-api-core || warn "Proton-repo install of python3-proton-vpn-api-core failed"
}

proton_bootstrap() {
    # Don't pre-check the session here. proton-mint/proton-bootstrap force
    # proton-sso onto the JsonFiles keyring (a headless box has no DBus/
    # SecretService), and the session is persisted under THAT backend. A raw
    # ProtonVPNAPI().is_user_logged_in() without the same override always reports
    # False on a headless box even when the session is valid — so it's a useless
    # gate. proton-bootstrap already applies the override and no-ops if a valid
    # session exists; otherwise it runs the one-time interactive login.
    log "Proton login (skips automatically if a valid session already exists):"
    /etc/proteus/bin/proton-bootstrap
}

# --confirm does not render, but it is also the way to resume after the fit check
# has stopped the install over the exit country. So carry the two Proton settings
# from proteus.conf over to the installed file, where the rotation reads them.
sync_proton_settings() {
    local f="${PROTEUS_ENV_FILE:-/etc/proteus/proteus.env}"
    [[ -f "$f" ]] || { warn "$f is missing; run the install without --confirm first"; return 0; }
    sed -i -e "s/^PROTEUS_PROTON_COUNTRY=.*/PROTEUS_PROTON_COUNTRY=$PROTON_COUNTRY/" \
        -e "s/^PROTEUS_STREAMING_MIN_MBPS=.*/PROTEUS_STREAMING_MIN_MBPS=$STREAMING_MIN_MBPS/" "$f" \
        || warn "could not update $f; rotations use the country and the speed it holds"
}

# Compare the Proton account and the exit country with the config, before the
# first mint registers a key. Returns 1 only when no tunnel could work: a free
# account, or a country without a usable server. A fault in the check itself is
# a warning, because the mint that follows gives its own errors.
proton_fit_check() {
    local out rc=0 tier servers flagged cities countries limit need=$((SLOT_COUNT + 1)) conns=$((SLOT_COUNT + 2)) fit
    local resume="Then resume with: sudo ./install/install.sh --confirm (the new ruleset is confirmed and stays in place)."
    out=$(timeout 300 "${PROTEUS_BIN:-/etc/proteus/bin}/proton-mint" --fit \
          --country "$PROTON_COUNTRY" --slots "$SLOT_COUNT") || rc=$?
    _fact() { sed -n "s/^$1=//p" <<<"$out" | head -n1; }
    tier=$(_fact tier); servers=$(_fact servers); flagged=$(_fact servers_streaming)
    cities=$(_fact cities); countries=$(_fact countries); limit=$(_fact max_connections)
    if [[ "$tier" == 0 ]]; then
        die "this is a free Proton account. Proteus needs a paid Proton VPN plan. This run has registered no key. Upgrade the plan. $resume"
        return 1
    fi
    if (( rc != 0 )) || [[ ! "$servers" =~ ^[0-9]+$ ]]; then
        warn "the Proton fit check gave no answer (proton-mint --fit exited $rc); going on without it"
        return 0
    fi
    if (( servers == 0 )); then
        die "Proton offers this account no usable server in $PROTON_COUNTRY. This run has registered no key. Set PROTON_COUNTRY in install/proteus.conf to a country that has one${countries:+ ($countries)}. $resume"
        return 1
    fi
    log "Proton: $servers usable server address(es) in $PROTON_COUNTRY, ${flagged:-0} of them with the streaming flag${cities:+; cities: $cities}"
    if (( servers < need )); then
        fit=$(( servers > 2 ? servers - 1 : 1 ))
        warn "$SLOT_COUNT slot(s) and the DNS tunnel need $need server addresses, and $PROTON_COUNTRY has $servers. Some slots will stay empty. Set SLOT_COUNT=$fit in install/proteus.conf, or choose another PROTON_COUNTRY."
    fi
    if [[ "$limit" =~ ^[0-9]+$ ]] && (( limit < conns )); then
        warn "the Proton plan allows $limit connection(s) at a time, and this config opens up to $conns, one of them only while a rotation tests a server. Lower SLOT_COUNT in install/proteus.conf, or some tunnels will not connect."
    fi
}

# A fresh box has no minted WG configs, so the slot/dns units (ConditionPathExists)
# would come up empty and the rotation timers wouldn't fire for up to ~12h. Mint an
# initial config for each slot + dns now via the normal rotation pipeline (which
# also brings each up and writes the stable .conf symlink the units read).
initial_mint() {
    local n bin="${PROTEUS_BIN:-/etc/proteus/bin}" state="${PROTEUS_STATE_DIR:-/etc/proteus/state}"
    local dns_ok=1 reasons provisional=() empty=() all_reasons=""
    log "minting initial config for $SLOT_COUNT slot(s) + dns (each runs mint+probe+gate: ~1-2 min, or up to 25 min when exit after exit is rejected)"
    for (( n=1; n<=SLOT_COUNT; n++ )); do
        log "  proton-$n ..."
        # PROTEUS_INITIAL_MINT lets a slot that has never had an exit take the
        # best one that works when none passes every gate (rotate-slot.sh).
        PROTEUS_INITIAL_MINT=1 "$bin/rotate-slot.sh" "proton-$n" \
            || warn "initial mint for proton-$n failed — its daily timer will retry"
        if [[ ! -e "$state/proton-$n.state" ]]; then
            empty+=("proton-$n"); continue
        fi
        reasons=$(sed -n 's/^PROVISIONAL=//p' "$state/proton-$n.meta" 2>/dev/null | head -n1) || true
        # A canary site that blocked every server tried so far is set aside once
        # 8 of them are on record, which one slot's attempts can reach. A second,
        # strict try then often finds an exit that passes.
        if [[ ",$reasons," == *,canary,* ]]; then
            log "  proton-$n works but failed a Cloudflare canary; looking once more for an exit that passes"
            "$bin/rotate-slot.sh" "proton-$n" || true
            reasons=$(sed -n 's/^PROVISIONAL=//p' "$state/proton-$n.meta" 2>/dev/null | head -n1) || true
        fi
        [[ -z "$reasons" ]] && continue
        provisional+=("proton-$n ($reasons)"); all_reasons="$all_reasons,$reasons,"
    done
    log "  dns ..."
    PROTEUS_INITIAL_MINT=1 "$bin/rotate-dns.sh" -f || { dns_ok=0; warn "initial dns mint failed — dns-latency timer will retry"; }

    if (( ${#provisional[@]} == 0 && ${#empty[@]} == 0 )); then
        log "every slot ($SLOT_COUNT) has an exit that passed every gate"
    fi
    if (( ${#provisional[@]} > 0 )); then
        warn "${#provisional[@]} of $SLOT_COUNT slot(s) got a provisional exit, which works but failed the gates named here: $(IFS=';'; echo "${provisional[*]}" | sed 's/;/, /g')"
        log "Each daily rotation looks for an exit that passes. To try one slot now: sudo systemctl start proteus-rotate-slot@proton-1"
        [[ "$all_reasons" == *,speed,* ]] && log "For the reason speed, lower PROTEUS_STREAMING_MIN_MBPS (web UI, Settings) if the line is slow."
        [[ "$all_reasons" == *,canary,* ]] && log "For the reason canary, PROTEUS_CF_TIER=advisory (web UI, Settings, Require the Cloudflare check) stops the Cloudflare canaries from rejecting exits."
    fi
    if (( ${#empty[@]} > 0 )); then
        warn "${#empty[@]} of $SLOT_COUNT slot(s) have no exit: ${empty[*]}. No candidate had a working tunnel. The reasons are in the output above; the daily rotation retries."
    fi
    (( dns_ok )) || warn "the DNS tunnel has no exit, so clients cannot resolve names yet. Retry with: sudo /etc/proteus/bin/rotate-dns.sh -f"
    return 0
}

enable_services() {
    systemctl daemon-reload
    # Arms the catch rule and the ingress sink at every boot, before the
    # network comes up (see the unit). apply_network already armed them for
    # this boot; --now only makes the unit read active until the next one.
    # Not fatal: the dispatcher and the slots arm the same rules, and stopping
    # here would leave every unit below disabled.
    systemctl enable --now proteus-routeguard.service \
        || warn "proteus-routeguard.service not enabled; fail-closed routing is armed only once the network is up"
    local n
    for (( n=1; n<=SLOT_COUNT; n++ )); do systemctl enable --now "proteus-proton@proton-$n" || true; done
    systemctl enable --now proteus-dns-tunnel.service unbound proteus-dispatcher.service
    # Regenerates /etc/proteus/nft/client-pivot-seed.nft (the boot-time fail
    # direction) and applies the live isolation mode on top of the freshly-loaded
    # ruleset; re-runs at every boot after nftables.service. daemon-reload above
    # is what makes this unit known on a fresh install.
    systemctl enable --now proteus-client-isolation.service || true
    # Reconciles trusted.json against nftables at boot; safe to enable unconditionally
    # since it no-ops (leaves the feature off) until an operator configures a range.
    systemctl enable --now proteus-trusted-egress.service || true
    # Loads a LAN-only firewall early at every boot, so the network never comes
    # up without one if /etc/nftables.conf fails to load; the gate drop-ins for
    # networking.service and ifup@.service check for it. A no-op while the
    # main ruleset is loaded, so it only needs enabling, not starting.
    systemctl enable proteus-nft-failsafe.service \
        || warn "proteus-nft-failsafe.service not enabled; the gate drop-ins pull it in at boot, but check: systemctl enable proteus-nft-failsafe.service"
    # Spreads the receive work of single-queue NICs over every CPU (RPS), and
    # turns RPS off on multiqueue NICs; re-runs at every boot.
    systemctl enable --now proteus-rps.service || true
    systemctl enable --now proteus-slot-warmup.timer proteus-dns-latency.timer \
        proteus-proton-api-whitelist.timer
    # At boot as well: the timer first runs minutes later, and until then the
    # firewall drops every call to the Proton API.
    systemctl enable proteus-proton-api-whitelist.service || true
    for (( n=1; n<=SLOT_COUNT; n++ )); do
        # --now: without it the slots would not rotate until the first reboot.
        # A timer that has never run does not fire at once.
        systemctl enable --now "proteus-rotate-slot@proton-$n.timer" || true
    done
    # The socket is safe to start now (it just listens); proteus-ui.service
    # refuses to start without a passphrase (no plaintext fallback), so it's
    # enabled for boot but NOT started here — see the post-enable message.
    systemctl enable --now proteus-ui-apply.socket
    systemctl enable proteus-ui.service
}

# Only run when executed. The wizard (install/proteus) sources this file for
# install_deps / proton_bootstrap / initial_mint / enable_services, and a
# `source` must define those functions, not start an install.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
