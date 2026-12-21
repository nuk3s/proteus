#!/usr/bin/env bash
# Preflight/postflight checks. Each: 0 pass, 1 hard-fail, 2 warn. Prints result.
# Depends on common.sh (config loaded).

_pass() { printf '  PASS  %s\n' "$*"; return 0; }
_fail() { printf '  FAIL  %s\n' "$*" >&2; return 1; }
_warn() { printf '  WARN  %s\n' "$*" >&2; return 2; }

check_os() {
    # The doctor runs BEFORE deps, so require only what a base Debian/Ubuntu
    # always has (apt + systemd). nftables/python3/tcpdump/conntrack are
    # dependencies THIS installer installs — checking for them here would
    # false-fail a minimal image. The rendered ruleset is validated with
    # `nft -c` in apply_files once nftables is actually installed.
    { command -v apt-get && command -v systemctl; } >/dev/null 2>&1 \
        && _pass "apt + systemd present (nftables + other deps are installed by this installer)" \
        || _fail "not an apt+systemd system (spec-1 supports the Debian/Ubuntu family only)"
}

check_ifaces() {
    local i
    for i in "$MGMT_IFACE" "$CLIENT_IFACE"; do
        ip link show "$i" >/dev/null 2>&1 || { _fail "interface '$i' not found — fix MGMT_IFACE/CLIENT_IFACE in proteus.conf"; return 1; }
    done
    case "$MGMT_IFACE$CLIENT_IFACE" in *eth[0-9]*) _warn "eth* names may not be stable across reboots; prefer predictable names";; esac
    _pass "interfaces $MGMT_IFACE, $CLIENT_IFACE present"
}

check_two_nics() {
    [[ "$MGMT_IFACE" != "$CLIENT_IFACE" && -n "$CLIENT_IFACE" ]] \
        && _pass "two distinct NICs (gateway mode)" \
        || _fail "gateway mode needs two distinct NICs; single-NIC = SOCKS mode (spec 2, not yet available)"
}

check_forwarding() {
    # Read the proc knob directly. doctor runs BEFORE deps, so `sysctl` (procps)
    # may not be installed yet; /proc/sys/net/ipv4/ip_forward is always present
    # on any IPv4-capable Linux. The installer sets+persists it in apply_network.
    [[ -r /proc/sys/net/ipv4/ip_forward ]] \
        && _pass "IP forwarding controllable (installer will enable+persist)" \
        || _fail "cannot read /proc/sys/net/ipv4/ip_forward — is this a Linux host with IPv4?"
}

check_no_conflict() {
    if ip netns list 2>/dev/null | grep -qE 'ns-(proton|dns)'; then
        _warn "pre-existing proteus netns/ip-rules present — vpnns-up.sh will reconcile them on bring-up (fine for a re-run; investigate if this is a fresh box)"; return 2
    fi
    if ip rule 2>/dev/null | grep -qE '172\.31\.'; then
        _warn "pre-existing proteus netns/ip-rules present — vpnns-up.sh will reconcile them on bring-up (fine for a re-run; investigate if this is a fresh box)"; return 2
    fi
    _pass "no conflicting netns / ip rules"
}

# _ssh_connection: the SSH_CONNECTION value of the session this script runs in
# ("<client address> <port> <server address> <port>"), or nothing. sudo drops the
# variable, so the parent processes are asked when it is not set.
_ssh_connection() {
    local pid=$$ found n
    if [[ -n "${SSH_CONNECTION:-}" ]]; then printf '%s' "$SSH_CONNECTION"; return 0; fi
    for (( n=0; n<20; n++ )); do
        [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 1 )) || return 0
        found=$( { tr '\0' '\n' < "/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=//p' | head -n1; } 2>/dev/null ) || true
        if [[ -n "$found" ]]; then printf '%s' "$found"; return 0; fi
        pid=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status" 2>/dev/null) || return 0
    done
}

# _ssh_addr <address>: without brackets and interface scope. An IPv4-mapped
# address (::ffff:192.0.2.1) is IPv4.
_ssh_addr() {
    local a=${1#[}
    a=${a%]}; a=${a%%%*}
    [[ "$a" == ::ffff:*.*.*.* ]] && a=${a#::ffff:}
    printf '%s' "$a"
}

# _ssh_cut_reason <source> <local address> <local port> <MGMT_IFACE addresses>:
# why the new ruleset would cut this session and what to change, or nothing when
# it keeps it. This mirrors the "ssh-mgmt" rule: port 22, IPv4, any RFC 1918
# source, on MGMT_IFACE. MGMT_CIDR decides only when that interface's addresses
# could not be read.
_ssh_cut_reason() {
    local src=$1 dst=$2 port=$3 mgmt=$4 block private=0
    local use="the IPv4 address of $MGMT_IFACE${mgmt:+ (${mgmt%% *})}"
    [[ "$src" == 127.* || "$src" == ::1 ]] && return 0
    if [[ "$src" == *:* ]]; then
        echo "it uses IPv6, which the installer turns off. Connect to $use instead"; return 0
    fi
    if [[ "$port" != 22 ]]; then
        echo "sshd serves it on port $port, and the ruleset opens only port 22. Add 'Port 22' to the sshd configuration, restart sshd, and connect to port 22"; return 0
    fi
    for block in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
        ip_in_cidr "$src" "$block" && private=1
    done
    if (( ! private )); then
        echo "its source is not a private (RFC 1918) address, and the ruleset accepts SSH from no other. Connect from the management network or use the console"; return 0
    fi
    [[ " $mgmt " == *" $dst "* ]] || { [[ -z "$mgmt" ]] && ip_in_cidr "$src" "$MGMT_CIDR"; } \
        || echo "it arrives on $dst, which is not an address of $MGMT_IFACE. Connect to $use, or correct MGMT_IFACE in proteus.conf"
}

check_ssh_source() {
    local ports mgmt own own_key="" listed="" l laddr lport src sport dst reason kept="" own_cut="" others=() x
    own=$(_ssh_connection) || true
    # sshd's ports: its own listeners, and the port that serves this session,
    # which covers a socket-activated sshd whose listener belongs to systemd.
    ports=" $(ss -tlnp 2>/dev/null | awk '/sshd/ {n = split($4, a, ":"); printf "%s ", a[n]}') "
    if [[ -n "$own" ]]; then
        read -r src sport dst lport <<<"$own"
        own_key="$(_ssh_addr "$src")|$sport"
        ports="$ports$lport "
    fi
    [[ "$ports" =~ [0-9] ]] || ports=" 22 "
    mgmt=$(ip -o -4 addr show "$MGMT_IFACE" 2>/dev/null | awk '{split($4, a, "/"); printf "%s ", a[1]}') || true
    mgmt=${mgmt% }
    # One line per session on those ports: source, source port, local address, local port.
    while read -r l x; do
        lport=${l##*:}; laddr=$(_ssh_addr "${l%:*}")
        [[ "$ports" == *" $lport "* ]] || continue
        listed+="$(_ssh_addr "${x%:*}") ${x##*:} $laddr $lport"$'\n'
    done < <(ss -tnp 2>/dev/null | awk '$1 == "ESTAB" {print $4, $5}')
    if [[ -z "$listed" && -n "$own" ]]; then
        listed="${own_key%|*} ${own_key#*|} $(_ssh_addr "$dst") $lport"$'\n'
    fi
    [[ -n "$listed" ]] || { _warn "no active SSH session detected, so lockout safety is unverified"; return 2; }
    # A value that matches no live session is stale (tmux keeps the one it was
    # started with), so it says nothing about the current session.
    [[ -n "$own_key" && $'\n'"$listed" == *$'\n'"${own_key%|*} ${own_key#*|} "* ]] || own_key=""
    while read -r src sport dst lport; do
        [[ -n "$src" ]] || continue
        reason=$(_ssh_cut_reason "$src" "$dst" "$lport" "$mgmt")
        if [[ -z "$reason" ]]; then
            [[ " $kept " == *" $src "* ]] || kept="$kept${kept:+ }$src"
        elif [[ "$src|$sport" == "$own_key" ]]; then
            own_cut="this SSH session from $src would be cut: $reason."
        else
            others+=("the SSH session from $src would be cut: $reason.")
        fi
    done <<<"$listed"
    if [[ -n "$own_cut" || ( -z "$own_key" && ${#others[@]} -gt 0 ) ]]; then
        [[ -z "$own_cut" ]] || _fail "$own_cut"
        for x in "${others[@]}"; do
            if [[ -n "$own_key" ]]; then _warn "$x"; else _fail "$x"; fi
        done
        return 1
    fi
    if (( ${#others[@]} > 0 )); then
        for x in "${others[@]}"; do _warn "$x"; done
        return 2
    fi
    _pass "live SSH from $kept is kept by the input ruleset"
}

check_client_traffic() {   # network; not unit-tested
    # tcpdump isn't in the base system and is installed with the deps (after the
    # pre-apply doctor runs); if it's missing, say so rather than guess.
    command -v tcpdump >/dev/null 2>&1 \
        || { _warn "tcpdump not installed yet — skipping client-VLAN traffic check (re-run post-apply)"; return 2; }
    # Count only real packet lines. `... | wc -l` over-counts because tcpdump can
    # emit a non-packet line (and an empty capture can still yield one line),
    # which produced a false PASS on an idle interface; grep for packet lines.
    local pkts
    pkts=$(timeout 6 tcpdump -ni "$CLIENT_IFACE" -c1 -q "net ${CLIENT_VLAN_CIDR} and not arp" 2>/dev/null | grep -cE ' IP6? ')
    (( pkts > 0 )) && _pass "saw client-VLAN traffic on $CLIENT_IFACE" \
        || _warn "no client-VLAN traffic on $CLIENT_IFACE in 6s. Confirm this VM is the VLAN's default gateway (point the VLAN gateway at $CLIENT_GW_IP; the upstream/UniFi holds the /24 for DHCP). A brand-new VLAN is legitimately quiet."
}

check_upstream() {         # network; not unit-tested
    getent ahostsv4 vpn-api.proton.me >/dev/null 2>&1 \
        && _pass "Proton API resolves from mgmt" \
        || _warn "cannot resolve vpn-api.proton.me — check upstream DNS/reachability before bootstrap"
}

# A 25 MB download over the bare line, before any tunnel exists. Every exit has to
# reach STREAMING_MIN_MBPS through that line, so a line that is not clearly
# faster would make rotation reject every exit. The time cap may cut the
# download short, and the bytes received by then still give a rate.
LINE_SPEED_URL="https://speed.cloudflare.com/__down?bytes=26214400"
check_line_speed() {       # network; the tests stub curl
    LINE_SPEED_SKIPPED=0
    command -v curl >/dev/null 2>&1 || {
        LINE_SPEED_SKIPPED=1   # the caller can try again once the dependencies are in
        _warn "line speed check skipped: curl is not installed yet"; return 2; }
    local out code size secs mbps fits
    out=$(curl -s -o /dev/null --connect-timeout 5 --max-time 15 \
          -w '%{http_code} %{size_download} %{time_total}' "$LINE_SPEED_URL" 2>/dev/null) || true
    read -r code size secs <<<"$out" || true
    mbps=$(awk -v c="${code:-0}" -v s="${size:-0}" -v t="${secs:-0}" \
        'BEGIN { if (c == 200 && s >= 100000 && t > 0) printf "%.1f", s * 8 / (t * 1000000) }')
    [[ -n "$mbps" ]] || {
        _warn "line speed check skipped: the test download from speed.cloudflare.com gave no measurable rate (the ruleset of an earlier install blocks it)"; return 2; }
    if awk -v m="$mbps" -v min="$STREAMING_MIN_MBPS" 'BEGIN { exit !(m >= 1.3 * min) }'; then
        _pass "line speed about $mbps Mbps (each exit must reach $STREAMING_MIN_MBPS Mbps)"; return 0
    fi
    fits=$(awk -v m="$mbps" 'BEGIN { v = int(m / 2); print (v < 1 ? 1 : v) }')
    if (( fits < STREAMING_MIN_MBPS )); then
        _warn "line speed about $mbps Mbps, but each exit must reach $STREAMING_MIN_MBPS Mbps through this line, so most exits would be rejected. Set STREAMING_MIN_MBPS=$fits in install/proteus.conf."
    else
        _warn "line speed about $mbps Mbps. STREAMING_MIN_MBPS is already at $STREAMING_MIN_MBPS, and exits may still be rejected as too slow."
    fi
}

check_return_path() {      # post-apply; network — the asymmetric mgmt->VLAN SSH scar
    local first
    first=$(nft list chain inet filter forward 2>/dev/null \
        | grep -nE 'client-to-private|ct state invalid' | head -1)
    if grep -q client-to-private <<<"$first"; then
        _pass "forward chain: client-to-private precedes ct-state-invalid drop (return path OK)"
    else
        _warn "forward chain ordering: client-to-private must precede the ct-state-invalid drop for mgmt->VLAN SSH return traffic — check the nftables template"
    fi
}

# Runs the pre-apply gate; hard fails (rc 1) abort the install.
doctor_pre() {
    local rc=0
    for c in check_os check_ifaces check_two_nics check_forwarding check_no_conflict check_ssh_source; do
        "$c" || { [[ $? -eq 1 ]] && rc=1; }
    done
    check_client_traffic || true
    check_upstream || true
    check_line_speed || true
    return $rc
}

# Post-apply verification (all network; prints, never blocks).
doctor_post() {
    check_client_traffic || true
    check_return_path || true
    check_upstream || true
    command -v /etc/proteus/bin/slot-rank >/dev/null && /etc/proteus/bin/slot-rank || true
}
