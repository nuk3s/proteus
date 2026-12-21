# Operations

All commands below run on the gateway, as root via sudo.

## Quick health check

```bash
# All five rotating slots + dns-6 handshaking
sudo systemctl is-active proteus-dispatcher unbound
for n in 1 2 3 4 5 6; do
    ns=ns-proton-$n; [[ $n == 6 ]] && ns=ns-dns-6
    echo -n "$ns: "; sudo ip netns exec "$ns" wg show wg0 | grep "latest handshake"
done

# Dispatcher pool should list exactly 5 instances, no dns-6, no -s
sudo journalctl -u proteus-dispatcher -n 5 --no-pager | grep -oE 'loaded .*instance.*'

# DNS working
dig @127.0.0.1 +short cloudflare.com A
dig @172.16.1.5 +short example.com A

# Kill-switch drop counter (should be near-zero in steady state)
sudo nft list chain inet filter output | grep output-dropped

# Marked-egress guards. In steady state neither counter moves. Two operator
# actions raise marked_leak_fwd by design, because each briefly leaves an
# established trusted flow without its mark: a full `nft -f` reload, and
# removing a trusted range. Any other increase means a VPN-bound packet was
# routed somewhere other than a slot veth and the firewall stopped it; routing
# should have stopped it first. `sudo journalctl -k | grep nft-marked-leak`
# shows which interface (logging is rate-limited to 5 lines a second).
# own_icmp_err_tunnelled is NOT a leak signal: it counts the box's own ICMP
# errors about a tunnelled flow (a client left while a remote kept sending)
# that would have left off-tunnel, dropped in chain output by design. It moves
# in normal operation. One exception: on a box whose client or wg-udm MTU is
# below the tunnel MTU (1420), a value that climbs steadily can mean PMTU
# errors the remote never got. The rule's comment in /etc/nftables.conf says
# how to route those into the tunnel instead.
sudo nft list counters table inet filter

# Kernel settings, from /etc/sysctl.d/90-proxy-hardening.conf (the repo's
# etc/sysctl.d, installed under the same name) and the installer's
# 99-proteus.conf. Expect ip_forward 1, rp_filter 2 (1 drops every tunnel
# reply), IPv6 forwarding 0 and both fwmark knobs 0. The file's comments say
# why each one matters.
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv6.conf.all.forwarding \
    net.ipv4.fwmark_reflect net.ipv4.tcp_fwmark_accept
# What the next boot sets: every sysctl.d file in boot order, the last line for
# a key wins. A file listed after 90-proxy-hardening.conf that sets one of its
# keys overrides it at boot while the box still runs the file's value (the
# installer warns about it).
systemd-analyze cat-config sysctl.d | grep -E '^# /|rp_filter|ip_forward|ipv6\.conf\..*\.forwarding|fwmark'

# Fail-closed routing (routeguard.sh): the catch rule, the ingress sink, and a
# blackhole sentinel at the end of every table a mark rule points at (listed
# after the real default route while the slot is up).
# The catch rule is `not fwmark 0x0/0xffffffff blackhole`. A line reading
# "not from all blackhole" (no "fwmark 0") is that rule typed without the mask:
# the kernel stored mark 0/mask 0, which matches nothing. Re-run
# routeguard.sh, which adds the masked rule; don't type it in by hand.
ip rule show pref 32000                  # "not from all fwmark 0 blackhole"
ip rule show pref 32020                  # "iif <client iface> lookup 900", "iif wg-udm lookup 900" ([detached] until wg-udm exists)
ip route show table 900                  # "default dev proteus-null"
for t in $(ip rule show | awk '/fwmark/ && /lookup/ {print $NF}' | sort -un); do
    echo "table $t: $(ip route show table "$t" | tr '\n' ';')"
done
# proteus-routeguard.service arms the catch rule and the sink at every boot,
# before any interface is up; vpnns-up.sh, vpnns-down.sh and the dispatcher
# arm them again once the network is up.
systemctl is-enabled proteus-routeguard.service   # "enabled"
# Expect nothing. A line names a PROTEUS_CLIENT_IFACE that does not exist or
# does not hold PROTEUS_CLIENT_GW_IP (the sink is armed on that name anyway,
# so it covers the wrong interface), an unknown client interface, a refused
# table, or a rule that failed.
sudo journalctl -b --no-pager | grep 'routeguard: '

# The ingress sink transmits nothing while nftables is loaded: chain forward
# drops unmarked client egress (unmarked-client-egress) before the sink's
# device ever sends it, and the box's own traffic never matches the sink's
# iif-keyed rules. So watch the DELTA, not the value: note TX packets now and
# compare later. Growth means packets got past chain forward to the sink (no
# ruleset, or an edited one). A proteus-null created before routeguard.sh
# turned IPv6 off on it can carry a nonzero baseline from router
# solicitations. Do NOT delete and recreate proteus-null to reset the count:
# deleting it removes table 900's route, and the sink falls through to main
# until routeguard.sh runs again.
ip -s link show proteus-null             # TX packets: same as your last reading
```

## Web UI

`https://<mgmt-ip>:8443/` (the cert is self-signed, so the browser warns on first visit). That's
expected; there's no public CA behind it (see architecture.md → "Web UI").

First-time setup, or resetting a lost passphrase:

```bash
sudo /etc/proteus/bin/proteus-ui-passwd
# interactive: prompts twice, no echo, refuses anything under 12 characters

# or scripted:
printf '%s\n' "$PASSPHRASE" | sudo /etc/proteus/bin/proteus-ui-passwd --stdin

sudo systemctl start proteus-ui.service
```

The installer enables `proteus-ui.service` but does not start it. Until a passphrase is set the
daemon refuses to start (there's no plaintext fallback), so on a fresh install (or after any
reboot before the first `proteus-ui-passwd` run) it will show up in `systemctl --failed`. That's
expected. Set the passphrase and start it; it won't self-recover on its own.

Pause/resume auto-rotation lives on the knobs tab. It writes/removes
`/etc/proteus/state/rotation-paused`; every rotation script checks that flag on entry. A
rotate-now from the UI always overrides the pause.

Every other knob write lands in `/etc/proteus/proteus-local.env`, an overlay sourced after
`proteus.env` that survives installer re-runs (`install.sh` never touches it). Most knobs apply on
the next warmup pass, rotation, or DNS check; no restart needed. Four restart
`proteus-dispatcher.service` when set: `PROTEUS_CF_TIER` under Quality gates, and
`PROTEUS_SCORE_FLOOR`, `PROTEUS_SPREAD_BAND` and `PROTEUS_PIN_TTL_S` under Advanced. Client pins
live in the kernel and survive the restart; new connections can fail for about a second. The UI
shows a confirm step before sending those. The UI
does not display or edit DNS upstreams at all. Changing the gateway resolver means re-rendering
unbound's config from `UNBOUND_UPSTREAM` (and with it `UNBOUND_MODULE_CONFIG`, which decides
whether the validator runs), not writing an env var.

The privileged broker (`proteus-ui-apply.service`) listens on the unix socket
`/run/proteus/apply.sock`, group `proteus-ui`, socket-activated. The web daemon
(`proteus-ui.service`) holds no root; it can only ask the broker to act.

The regular speed probes download 25 MB every ten minutes, about 3.6 GB a day for any number of
slots. On a metered or slow line, add `PROTEUS_THROUGHPUT_CHECK=off` to
`/etc/proteus/proteus-local.env` by hand; the next warmup pass reads it. Each slot then keeps the
speed that its rotation measured, and only a slot with no reading, for example after a reboot, is
still probed once.

Logging posture: the UI writes no access log. Rotation history is RAM-only, capped at the last 50
events, and is lost on reboot. As of this feature the dispatcher no longer logs per-client flow
lines at the default level (moved to DEBUG); the box keeps no browsing trail by default.

## Deploy a config change to nftables safely

Always stage a revert timer before swapping the live ruleset. Fifteen minutes is long enough to test, short enough that a lockout self-recovers.

```bash
# 1. Snapshot known-good
sudo cp /etc/nftables.conf /etc/nftables.conf.pre-change

# 2. Arm the revert (cancels itself if we succeed). It copies the old file
#    back over /etc/nftables.conf, loads it, and repopulates exactly as step 4
#    does. Restoring the file matters as much as the load: step 3 overwrites
#    it, so a revert that only reloaded the ruleset would leave the new file
#    for the next boot to load. And a revert that fires unattended must not
#    leave @trusted_src empty or the client pivot in the wrong mode.
sudo systemctl reset-failed nft-revert.timer nft-revert.service 2>/dev/null || true
sudo systemd-run --unit=nft-revert --on-active=900 /bin/sh -c \
    'cp /etc/nftables.conf.pre-change /etc/nftables.conf && /usr/sbin/nft -f /etc/nftables.conf && { /etc/proteus/bin/repopulate-wg-peers.sh; systemctl restart proteus-proton-api-whitelist.service; systemctl restart proteus-client-isolation.service; /etc/proteus/bin/proteus-trusted-egress.sh; }'

# 3. Apply the new ruleset
sudo cp /path/to/new.conf /etc/nftables.conf
sudo nft -f /etc/nftables.conf

# 4. Repopulate what `flush ruleset` empties (the same list install/lib/apply.sh runs)
sudo /etc/proteus/bin/repopulate-wg-peers.sh
sudo systemctl restart proteus-proton-api-whitelist.service
sudo systemctl restart proteus-client-isolation.service   # re-asserts the isolation MODE and the pinholes over the boot seed
sudo /etc/proteus/bin/proteus-trusted-egress.sh           # @trusted_src has no seed at all

# 5. Test. If good:
sudo systemctl stop nft-revert.timer
# If bad, it reverts itself at T+15min: the old file is back in place and
# loaded. Don't manually hurry that.
```

A full reload also empties `@source_pin` and `@vpn_dispatch`. Established flows keep their slot (the mark lives in conntrack), but a client's next new flow is dispatched afresh and may get a different exit. Between steps 3 and 4 an established trusted flow has no mark and is dropped, which is what `marked_leak_fwd` counts. To change a few chains without either effect, load a delta file with no `flush ruleset` that runs `flush chain inet filter <chain>` and then redefines only those chains; sets and maps keep their contents. The revert in step 2 still reloads the whole old file, so if it fires you get both effects once.

`systemctl restart nftables` and `systemctl reload nftables` are safe on a box with the proteus drop-in, `/etc/systemd/system/nftables.service.d/proteus.conf` (the installer puts it there; `systemctl cat nftables` shows it last). Debian's stock unit runs `nft flush ruleset` as its ExecStop, so a stock restart, including the try-restart the nftables package runs on upgrade, leaves the box with no ruleset until the reload finishes, and with none at all if the reload fails. The drop-in clears that ExecStop. A restart or reload is then a single `nft -f /etc/nftables.conf`, and because the file starts with `flush ruleset` the kernel either swaps in the whole new ruleset or, if the file fails to load, keeps the old one with its sets intact.

After a successful load, `proteus-nft-repopulate.sh` queues the four refills from step 4 as their units: `proteus-wg-peers`, `proteus-client-isolation`, `proteus-proton-api-whitelist` and `proteus-trusted-egress`. They start as systemctl returns and run in the background, so the sets stay empty until each one finishes, and a failure shows in that unit's status and the journal rather than in systemctl's exit code: `journalctl -u nftables -u 'proteus-*' --since -5min`. Everything above about a full reload still applies: client pins are gone, and each client's next flow may get a different exit. With the new file in place, `sudo systemctl reload nftables` does steps 3 and 4 in one command, but a delta file is still the better tool for a small change. The helper queues nothing while `systemctl is-system-running` reports `initializing`, `stopping`, or `maintenance`. At boot, `initializing` is where the first load normally lands, and none of the refill units has run yet: the enabled ones start in their boot order, `vpnns-up.sh` adds each slot's endpoint to `@wg_peers` as the slot comes up, and the whitelist timer fills `@proton_api` (`OnBootSec=5min`, plus up to 30 minutes of `RandomizedDelaySec`) unless a slot rotation starts the whitelist service first. In rescue or emergency mode, run step 4 by hand if you need the sets.

With the drop-in, `systemctl stop nftables` leaves the ruleset loaded, and so does shutdown. The unit is inactive after a stop all the same, and the next start of any unit with `Wants=nftables.service` starts it again: a full load of whatever `/etc/nftables.conf` holds at that moment, then the refill. The four refill units all want it, so a web UI save (it restarts `proteus-trusted-egress`), the whitelist timer and every slot rotation (`rotate-slot.sh` starts the whitelist service) each trigger that load. Don't leave nftables stopped: run `sudo systemctl start nftables` once you are done. If you edit `/etc/nftables.conf` while it is stopped, whichever start comes next, yours or one of theirs, loads the new file with no revert timer armed, so arm one (steps 1 and 2) before you edit. If you really need the box with no ruleset, run `sudo nft flush ruleset` yourself. (The ingress sink in `routeguard.sh` keeps client traffic off the uplink even with no ruleset, but the box has no firewall while it lasts.) A box without the drop-in, such as one built by hand, still has Debian's behaviour: there, use `nft -f` and never `systemctl restart` or `stop`.

`nft -c` checks that a ruleset loads, not what the ruleset blocks: a ruleset that passes can still cut the SSH session, so keep the revert timer (steps 1 and 2) for every change.

## Bootstrap Proton SSO (one-time + whenever token expires)

```bash
sudo /etc/proteus/bin/proton-bootstrap
# Prompts for Proton username, password, TOTP. Writes refresh token to
# /etc/Proton/ (0600, owned root). After this, rotation runs unattended
# until the refresh token expires (weeks-months typically).
```

Symptom of expired token: rotation logs "auth failed / 401 from /auth/v4". Run `proton-bootstrap` again. There is **no** API key — Proton doesn't offer one, and the "OpenVPN/IKEv2 credentials" shown in the Proton dashboard are for tunnel auth only.

## Retired Proton app version (HTTP 422 / 5003)

Every Proton API call carries a version header. The official Proton VPN Linux app puts the version of its API library, `python-proton-vpn-api-core`, in that header, and proteus sends the same number. The number is not the version of that app itself (`proton-vpn-gtk-app`). On 2026-12-08 the app was at 4.21.0 and the library at 6.3.0, and Proton rejected 5.1.0 and accepted 5.1.2.

Proton rejects a retired version with `[HTTP/422, 5003] This version of the app is no longer supported`. proton-mint handles the error by itself. The mint fetches `versions.yml` from the library's repository through a live slot, writes the newer version to `/etc/proteus/state/proton-app-version`, and retries once. A run that starts from a retired version (5.1.0 in this example) logs two lines:

```
app version 5.1.0 retired by Proton ([HTTP/422, 5003] ...); checking versions.yml
app version 5.1.0 -> 6.3.0 (versions.yml, ok); retrying
```

During a mint, proton-mint exits 5 when the fetch fails or `versions.yml` lists no newer version, and the message names the reason. Check and refresh by hand:

```bash
sudo /etc/proteus/bin/proton-mint --refresh-app-version
# app version 6.3.0: versions.yml lists 6.3.0, not newer than 6.3.0
```

`--refresh-app-version` exits 0 when the cache is current or updated, and 5 when `versions.yml` cannot be fetched or read. proton-mint ignores a cached version that is not newer than the version pinned in `app_version.py`. To try one version for one run: `sudo PROTEUS_PROTON_APP_VERSION=X.Y.Z /etc/proteus/bin/proton-mint --list`. proton-bootstrap sends the same version. On a 5003, proton-bootstrap stops; run `proton-mint --refresh-app-version`, then `proton-bootstrap` again.

A retired version can also end the login without any 5003 in the log. When the access token expires, the Proton library asks `/auth/refresh` for a new one. Proton answers a retired version there with HTTP 422, and the library deletes the stored session on any 422 from that endpoint. The rotation log then shows `401 Invalid access token` once and `not logged in` on every later attempt. Refresh the version first, then run `proton-bootstrap`.

Because the login can be lost before any call answers 5003, a mint also reads `versions.yml` at most once a day and moves to a newer version as soon as the library publishes one. The log line has the form `app version 6.3.0 -> X.Y.Z (daily check of versions.yml, ok)`. The time of the last check is the modification time of `/etc/proteus/state/proton-app-version.checked`, which is written before the fetch, so a fetch that fails is tried again a day later. `PROTEUS_PROTON_VERSION_CHECK_S` in `/etc/proteus/proteus-local.env` sets the interval in seconds, and 0 turns the check off. A `PROTEUS_PROTON_APP_VERSION` override on proton-mint's own command line also turns the check off for that run.

To test a version without logging in, ask the login endpoint about a made-up user. Proton answers `"Code":1000` to an accepted version and `"Code":5003` to a retired one (observed on 2026-12-09 with 6.3.0 and 5.1.0):

```bash
sudo curl -s -X POST https://vpn-api.proton.me/auth/v4/info \
    -H 'x-pm-appversion: linux-vpn@6.3.0' -H 'Content-Type: application/json' \
    -d '{"Username":"no-such-user"}' | grep -o '"Code":[0-9]*'
```

## Proton certificates and the local agent (Ultra servers)

Each slot's WireGuard key has a persistent certificate from Proton, and Proton writes the account's entitlements into the certificate when it issues it. The entitlements include a list of groups, such as `vpn-paid` and `vpn-ultra`. A certificate does not change when the account does, so a certificate issued before the account gained a group does not carry that group until the certificate is renewed.

Proton's Ultra servers need `vpn-ultra`. They are a server class for the Visionary and Family plans, named like `US-CA-ULTRA#70`, with feature bit 64 set in the server list. They check the certificate through the local agent, a TLS service that every Proton server runs inside the tunnel at `10.2.0.1:65432`. Until a client presents a certificate there that carries the group, the server keeps the session "hard-jailed": the WireGuard handshake completes, a ping to `10.2.0.1` answers, and nothing reaches the internet. A TCP connection still seems to open, because Proton's VPN Accelerator, a server feature that accepts each TCP connection at the server and relays it, answers the connection and then closes it without forwarding anything, so curl reports `TLS connect error ... unexpected eof`. On the gateway where proteus was developed, all six certificates (one for each of the five slots and one for dns-6) had been issued on 2026-08-06 and lacked `vpn-ultra`, and that gateway logged about 2,600 rotation attempts on Ultra servers that failed this way between 2026-11-22 and 2026-12-19.

Proteus keeps the certificates current and presents them to the servers in four ways:

- Once a day, the first `proton-mint` run that mints a configuration for a slot (every rotation attempt runs one) also saves each slot's certificate to `/etc/proteus/wg/proton/keys/<slot>.cert.pem` and renews any certificate that lacks one of the account's groups or expires within 30 days. This daily check uses only a certificate that Proton issued for the slot's own key, so a stray device of the same name on the account is never saved or renewed in its place. A renewal keeps the key, so configs and live tunnels do not change. It is the same request as "Extend" on account.protonvpn.com, and it keeps the certificate's own NetShield and VPN Accelerator settings. When a renewal succeeds but the new certificate still lacks the group or still expires within 30 days, the check does not renew that certificate for the same reason again for seven days, unless the account's groups change. A renewal that fails outright is retried after 20 hours. The check records the time and the reason of both kinds of renewal in `/etc/proteus/state/proton-certs.json`.
- A rotation first builds a staging tunnel, a trial tunnel to a candidate server that runs beside the live one. As soon as the staging tunnel completes its handshake, `rotate-slot.sh` runs `proton-agent`, the proteus command that presents a slot's certificate to the local agent and prints the state that the agent reports. When the local agent reports the candidate jailed, the rotation logs the reason code and adds the endpoint to the skip list in `/run/proteus-slot-health/.no-handshake`, which every slot's rotation avoids for six hours. The exit ledger, the file `/etc/proteus/state/exit-ledger.jsonl` that records the outcome of the checks on each exit, gets no record for that candidate. When `proton-agent` gives no usable answer, the rotation relies on the egress probe, which sends a request through the staging tunnel to Cloudflare's trace page at `https://1.1.1.1/cdn-cgi/trace`. After a promotion, `rotate-slot.sh` presents the certificate again on the live tunnel. By then `vpnns-up.sh` has already returned the slot to service, so client traffic can pass for the second or two before the presentation finishes, but the staging tunnel presented the same key's certificate to the same server moments earlier.
- `rotate-dns.sh` presents dns-6's certificate after a swap. If the local agent on the new server reports the session jailed, `rotate-dns.sh` brings dns-6 back up on its previous configuration file, presents the certificate on that restored tunnel as well, and exits 1 without starting its one-hour cooldown, so the next run of `proteus-dns-latency.timer` (every 15 minutes) can rotate dns-6 again. Before the swap, `rotate-dns.sh` resolves the previous configuration to the real file, because after a boot dns-6's state file names the symlink `auto/dns-6.conf`, which the swap points at the new configuration.
- `slot-warmup.sh` runs a pass every 10 seconds, and it presents a tunnel's certificate in four cases: for every tunnel with no recorded answer (all of them after a boot); for every slot that has failed two passes in a row (`PROTEUS_DEGRADED_AFTER`, the point at which the dispatcher stops giving the slot new clients, which comes before the five failures that rotate it); for dns-6 after two failed DNS probes in a row through it; and, on every fifth pass, for the next tunnel in turn, so that each of the six tunnels presents its certificate about every five minutes. It leaves a rotating slot alone, keeps the answer in `/run/proteus-slot-health/.agent-state.<tunnel>`, and logs it when it changes.

Check and act by hand:

```bash
# Ask the server for one tunnel's session state (this also presents the certificate):
sudo ip netns exec ns-proton-1 /etc/proteus/bin/proton-agent --slot proton-1
# state=connected

# Save every slot's certificate now, renewing any that is stale:
sudo /etc/proteus/bin/proton-mint --sync-certs
# certs: proton-1: serial=<serial> expires=<YYYY-MM-DD> groups=vpn-paid,vpn-ultra current

# Renew one slot's certificate even though it is current (only that slot;
# exit 3 if Proton returns no new certificate for its key):
sudo /etc/proteus/bin/proton-mint --renew-cert --slot proton-1

# Show the changes of agent state on every tunnel:
journalctl -t slot-warmup | grep ' agent: '
```

`proton-agent` exits 0 when the local agent reports the session connected, 1 when the agent reports it jailed, and 2 for anything else, such as a missing certificate file, no answer from the agent, or a timeout. A Python program that crashes also exits with status 1, so the callers treat a server as jailed only when the status is 1 and the output starts with a `state=...jailed` line. `--sync-certs` exits 3 when a slot has no usable certificate or a needed renewal failed. A renewal made on the account page takes effect on the server only after `proton-mint --sync-certs` saves it and the next presentation shows it. `PROTEUS_CERT_CHECK_S` sets the interval of the daily certificate check in seconds (default 86400, and 0 turns the check off). `PROTEUS_AGENT_EVERY_N_PASSES` sets how many warmup passes separate one tunnel's turn to present its certificate from the next (default 5), and 0 turns off every presentation the warmup makes, including those after a boot and those for failing tunnels. Both go in `/etc/proteus/proteus-local.env`.

The table lists the reason codes that matter here, with the names that Proton's open-source clients give them.

| Code | Meaning | What helps |
|---|---|---|
| 86151 | `POLICY_VIOLATION_LOW_PLAN`, shown as "Not allowed to log on this server": the certificate lacks a group the server requires | `proton-mint --sync-certs`, which renews it |
| 86101 | certificate expired | `proton-mint --renew-cert --slot <slot>` |
| 86102, 86105 | certificate revoked, or a bad signature | a new key: `proton-mint --slot <slot> --force-new-key` |
| 86103 | the key is in use on more than one session | wait; a rotation's staging tunnel uses the slot's key briefly |
| 86104 | restricted server | another server; Proton's clients wait for the server to unblock |
| 86110 to 86115 | too many sessions for the plan | close sessions on other devices |

## Tunnel MTU and fragmentation (`PROTEUS_WG_MTU`)

Each tunnel's WireGuard interface `wg0` gets the MTU in `PROTEUS_WG_MTU`, which defaults to 1420. The tunnel's namespace also clamps the maximum segment size (MSS) that forwarded TCP connections announce in their handshakes, in both directions, to the MTU minus 40 bytes for IPv4 and minus 60 for IPv6. WireGuard adds 60 bytes to each packet when the server's address is IPv4 and 80 when it is IPv6, so an MTU of 1420 fits a 1500-byte path in both cases.

A narrower path needs a smaller value, because otherwise every full-size packet is split into fragments on the way, and a stream of fragments runs at a fraction of the line rate. One case is a router that sends the gateway's own traffic through another VPN tunnel whose MTU is 1420: the slots' packets then travel inside that tunnel, and `PROTEUS_WG_MTU=1360` makes them fit. Set the value in `/etc/proteus/proteus.env`. Each tunnel picks it up at its next bring-up. To apply it to a running tunnel without a rebuild, set the MTU and add the clamp chain by hand (shown for `proton-1` and 1360; repeat for each tunnel):

```bash
sudo ip -n ns-proton-1 link set wg0 mtu 1360
sudo ip netns exec ns-proton-1 nft 'add chain inet filter mss { type filter hook forward priority mangle; policy accept; }'
sudo ip netns exec ns-proton-1 nft 'add rule inet filter mss meta nfproto ipv4 tcp flags & syn == syn tcp option maxseg size > 1320 tcp option maxseg size set 1320'
sudo ip netns exec ns-proton-1 nft 'add rule inet filter mss meta nfproto ipv6 tcp flags & syn == syn tcp option maxseg size > 1300 tcp option maxseg size set 1300'
```

The clamp affects only connections opened afterwards. To see whether fragments still arrive, count the fragments that the gateway receives for reassembly over ten seconds; under load the number should stay near zero:

```bash
nstat -n; sleep 10; nstat -az IpReasmReqds
```

A value outside 1280-1420 is ignored with a warning, and the tunnel comes up with 1420.

## Receive packet steering (`proteus-rps.service`)

A virtual NIC with one receive queue raises every interrupt on one CPU, and that CPU does the first stretch of work for each packet: reassembly, connection tracking, the firewall rules, and routing. Under load it becomes the busiest CPU. On one gateway at about 710 Mbps it was 65% busy while the other three sat near 40%. Receive packet steering (RPS) lets that CPU hand each packet to another one, chosen by a hash of the flow, so the work runs on every CPU and each flow stays on one of them. On that gateway the busiest CPU fell to about 55%, with no dropped packets.

`proteus-rps.service` runs `proteus-rps.sh` at boot, because the setting lives in sysfs and does not survive a reboot. The script handles every NIC backed by a device (physical or virtio; veths, WireGuard, and dummy interfaces have none), or the list in `PROTEUS_RPS_IFACES`. It does not look for the default route, because at boot it runs before a DHCP uplink has its lease. It gives an interface with one receive queue RPS over every CPU, and turns RPS off on an interface with several queues, because those queues already spread the load. `PROTEUS_RPS=off` turns it off everywhere. Check and apply by hand:

```bash
cat /sys/class/net/<interface>/queues/rx-0/rps_cpus   # f = CPUs 0-3, 0 = off
sudo systemctl restart proteus-rps.service; journalctl -u proteus-rps -n 5
```

## Boot egress gate and failsafe firewall

Nothing in systemd requires `nftables.service`, so without further protection, a ruleset that fails to load at boot (a typo in a hand edit, a missing file, a user that a `meta skuid` rule names, or a kernel module missing after an update) still lets the network come up, and everything the box itself sends leaves unfiltered. Two pieces prevent that.

- `proteus-nft-failsafe.service` runs early in boot, before `nftables.service`, and loads the table `inet proteus_failsafe`. Its forward chain drops everything, and its output chain drops everything except loopback, DHCP, replies on established connections, and traffic to private (RFC 1918) addresses. It accepts SSH and ping only from private addresses on the management side (it reads `PROTEUS_CLIENT_IFACE` from `/etc/proteus/proteus.env` and refuses that interface and `wg-udm`). `/etc/nftables.conf` starts with `flush ruleset`, so a successful main load replaces the failsafe table. If the main load fails, the failsafe stays, and the box is reachable from the LAN for repair but cannot reach the internet. The script loads nothing while the main ruleset is loaded, so starting the unit by hand on a running box changes nothing.
- Drop-ins for `networking.service` and `ifup@.service` (`proteus-egress-gate.conf`) run `proteus-egress-gate.sh` first. It lets the unit start only when some loaded table has a filter chain on the output hook with policy drop: the main ruleset or the failsafe. With neither, the interfaces stay down. The drop-ins also pull the failsafe unit in, so it runs at boot even if nobody enabled it.

If `nft list tables` still shows `inet proteus_failsafe` after the boot has finished, the main ruleset did not load. The journal of `proteus-nft-failsafe` reports at every boot that the failsafe was loaded, so that line alone does not mean a failure. After such a failure, fix `/etc/nftables.conf`, then load it with the set refill that the slots need:

```bash
sudo nft -c -f /etc/nftables.conf     # check the file first
sudo systemctl restart nftables       # atomic load plus the set refill (see the nftables.service drop-in)
```

When neither ruleset loaded, the interfaces stay down and the gate's message is on the console. From the machine's console (the hypervisor's console for a VM), fix the file, then run `systemctl restart nftables`, then `systemctl start networking ifup@<management interface>`. To turn the failsafe off, run `systemctl disable proteus-nft-failsafe.service`. `systemctl mask` does not work, because the unit file sits where the mask link would go, and the gate drop-ins still pull the unit in, so remove them as well.

The installer installs the gate drop-ins only at `--confirm`. A reverted or abandoned install on a fresh box therefore cannot leave a gate that no ruleset on the box passes.

IPv6 is off on the management and client interfaces (`disable_ipv6=1`, written by the installer into `/etc/sysctl.d/99-proteus.conf`), and router advertisements and autoconfiguration are off everywhere else (`90-proxy-hardening.conf`). Proteus is IPv4 only: the kill switch, the routing guards, and a router's VPN routing all cover IPv4, so a router advertisement would otherwise give the box a native IPv6 address and default route that nothing filters.

## Add or replace a slot

Rotation is automatic, but manual mint is occasionally needed:

```bash
# Mint a fresh config for slot N
sudo /etc/proteus/bin/proton-mint --slot proton-3 --out-dir /etc/proteus/wg/proton/auto

# Bring it up (or replace what's live). For a proton-N slot, vpnns-up.sh
# then tells the dispatcher to re-read state itself.
sudo /etc/proteus/bin/vpnns-up.sh proton-3 /etc/proteus/wg/proton/auto/proton-3-<latest>.conf

# The same signal by hand (main process only: the default --kill-who=all
# would also HUP its nft children and ExecStartPre)
sudo systemctl kill --kill-who=main --signal=HUP proteus-dispatcher.service
```

The signal handler only sets a flag. The next new flow or the janitor's next
pass (at most 60 s) applies it, so the "loaded N VPN instance(s)" log line can
lag the signal by up to a minute on a quiet VLAN. Each pick applies a pending
reload before it chooses, so a flow that arrives after the signal normally
gets the new list. For an instant it may not: a pick already under way when
the signal lands, or one that arrives while the janitor is mid-reload, uses
the previous list for that one decision. Without the signal, the janitor
still finds the new slot on its next pass (the log line then ends "found by
the janitor's re-read"); the signal only makes it sooner.

## Force a rotation now (bypass the timer)

```bash
sudo systemctl start proteus-rotate-slot@proton-4.service
sudo journalctl -u proteus-rotate-slot@proton-4.service -f
```

Expect ~10-60s for mint + handshake + probes. On success you'll see "promoted" in the log.

The rotation drains the slot first, so the log also shows the drain lines described in the next section, and the dispatcher's journal shows the sweep, the verdict, and the return.

## Provisional exits

A slot whose first mint found no exit that passes every gate holds a provisional exit (see `architecture.md`, "Rotation lifecycle"). The exit works, but it failed the gates that its `.meta` file names:

```bash
# No output means that no slot is provisional
sudo grep -H '^PROVISIONAL=' /etc/proteus/state/proton-*.meta
```

| Reason | Failed gate | Setting to check |
|---|---|---|
| `speed` | the minimum speed | `PROTEUS_STREAMING_MIN_MBPS`, when the line itself is slow |
| `canary` | a Cloudflare canary | `PROTEUS_CF_TIER=advisory`, when exits in the country rarely pass |
| `youtube` | the YouTube playability check | none; another exit may pass |
| `check` | another mandatory check, built in or the operator's own | the custom checks in the web UI |

The mark goes away when a rotation promotes an exit that passes every gate. Each daily rotation tries that, and so do the live checks for an exit that keeps failing a canary, a mandatory check, or YouTube. To try at once, change the setting first if one applies, and then start a rotation:

```bash
sudo systemctl start proteus-rotate-slot@proton-1.service
sudo journalctl -u proteus-rotate-slot@proton-1.service | tail
```

When that rotation ends without a passing candidate, the provisional exit stays in service and keeps its mark. A slot with no exit at all has no `.state` file in `/etc/proteus/state/`. The same command retries it, but under the strict rules, because only the installer asks for the fallback. To use the fallback for an empty slot by hand, run `sudo PROTEUS_INITIAL_MINT=1 /etc/proteus/bin/rotate-slot.sh proton-1`.

## Drain, probation, and return

A rotation drains its slot before the promotion. The dispatcher gives the slot no new clients, moves its clients to a slot that fails no check, and moves them back once the new exit is verified. `architecture.md`, "Drain, probation, and return during a rotation", explains the design. This section lists the files and the journal lines to check, the knobs, the manual override, and the steps for rollout and rollback.

### Files

| File | Writer | Contents |
|---|---|---|
| `/run/proteus/drain/proton-N.marker` | the rotation unit | the phase (`draining` or `probation`), the outcome, the deadline, and whether moved hosts return |
| `/run/proteus/drain/proton-N.done` | dispatcher | the `ID` of the marker it closes, and `RESULT=verified` or `RESULT=expired` |
| `/run/proteus/drain-ledger.json` | dispatcher | the client addresses waiting to move back, each with its home mark (mode 0600) |
| `/run/proteus-slot-health/.exit-epoch.proton-N` | `rotate-slot.sh` | `EPOCH=`, the second at which the current exit took over |
| `/run/proteus-slot-health/.checks-enabled` | `slot-warmup.sh` | `PLAYABILITY=on\|off` and `LIVECHECK=on\|off` |
| `/run/proteus-slot-health/.probation-pl.proton-N` | `slot-warmup.sh` | the marker `ID`, the number of quick playability fetches spent on it, and the time of the last one |

All of them live in `/run`, so a reboot clears them and leaves every slot live.

```bash
# Markers and the .done files that close them
sudo grep -H . /run/proteus/drain/*.marker /run/proteus/drain/*.done 2>/dev/null
# Hosts waiting to move back
sudo cat /run/proteus/drain-ledger.json; echo
```

A slot is excluded (draining or in probation) when its marker says `PHASE=draining` or `PHASE=probation`, the current time is before `DEADLINE`, and no `.done` carries the marker's `ID`. A marker whose `ID` matches its `.done` is finished and stays until the next rotation overwrites it.

### Journal lines

A rotation with another slot to move to logs these lines in order. The rotation unit's lines are in `journalctl -u proteus-rotate-slot@proton-N`, and the dispatcher's in `journalctl -u proteus-dispatcher`.

1. `drain: proton-N draining (id=<ID> trigger=<trigger>); new clients go elsewhere` (rotation unit).
2. `janitor: moved N map entries off excluded slot(s) proton-N` (dispatcher, within seconds). The count covers destination entries and pins together, and the addresses are logged only at DEBUG.
3. `drain: waiting Ns for clients to leave proton-N before the promotion` (rotation unit), only when the run reached the promotion less than `PROTEUS_DRAIN_SETTLE_S` after the drain began.
4. `drain: proton-N on probation until the dispatcher verifies the new exit` (rotation unit).
5. `proton-N verified Ns after promoted; new clients resume` (dispatcher). After a run that kept the old exit, the line reads `after all-fail` instead of `after promoted`, and after a run that was stopped or failed part-way, it reads `after killed`.
6. `janitor: returned N host(s) to proton-N` (dispatcher), when a moved host still had a pin elsewhere.

When line 2 never appears, either the slot had no map entries to move, or no other slot was a good target as `architecture.md` defines it under "The sweep". In the second case, the slot's clients stayed on it until the promotion. The other lines that matter are these:

- `proton-N probation expired after Ns after <outcome>, still missing: <checks>; new clients may use it again, and its former hosts stay where they are` (dispatcher, WARN). The exit did not pass within `PROTEUS_PROBATION_MAX_S`. The missing checks are named as `warm`, `score`, `play`, or `cf`, as in `architecture.md`.
- `proton-N drain expired while its rotation was still marked running; new clients may use it again` (dispatcher, WARN). The marker stayed draining past its deadline, which happens when the rotation was killed and neither the EXIT trap nor `ExecStopPost` ran.
- `drain: proton-N stopped while draining; probation as killed` (rotation unit, from `ExecStopPost`). A SIGKILL ended the run. `ExecStopPost` finishes only a marker whose `ID` is the unit's `INVOCATION_ID`, so a marker written by a manual run outside systemd is left to that run's EXIT trap or to its deadline.
- `WARN: could not start the drain for proton-N; rotating without it`, `WARN: could not record the drain outcome for proton-N; it expires at its deadline`, and `WARN: could not put proton-N on probation; the trap records it as killed` (rotation unit). A write to `/run/proteus/drain` failed. The rotation itself goes on.
- `could not write proton-N.done (...); will retry` and `could not write the drain ledger (...)` (dispatcher). The deadline still ends the exclusion, and the ledger rows stay in memory until the next write succeeds.
- `drain view failed; picking from every slot` (dispatcher, at most once a minute). The filter for new clients failed, and dispatch goes on without it.
- `proton-N playability skipped: rotation in progress`, `proton-N playability discarded: exit changed during the run`, and `proton-N tier-2 rotation not triggered: a rotation is running` (`journalctl -t slot-warmup`). These are expected during a rotation.
- `proton-N playability cooldown shortened to 600s: the promoted exit never verified` (`journalctl -t slot-warmup`). The new exit failed playability twice in a row in probation, so the slot rotates again without waiting the full hour.

### Knobs

The knobs below go in `/etc/proteus/proteus-local.env`, edited by hand; the web UI does not set them. `rotate-slot.sh` reads them when a rotation starts, and `drainlib.sh --finish` loads the same file, so a change applies from the next rotation and needs no dispatcher restart. A marker that is already written keeps its deadline and its `RETURN` value.

| Knob | Default | Effect |
|---|---|---|
| `PROTEUS_DRAIN` | `on` | `off` writes no marker, so the rotation behaves as it did before the drain existed. The exit epoch is still written. |
| `PROTEUS_DRAIN_RETURN` | `on` | `off` records no host in the ledger: hosts are moved off the slot but not back, and the verified slot fills up again through the least-loaded rule of `pick_distributed`. |
| `PROTEUS_DRAIN_SETTLE_S` | `30` | The earliest promotion, in seconds after the drain began. |
| `PROTEUS_DRAIN_MAX_S` | `2820` | The deadline of a draining marker, in seconds after the drain began. |
| `PROTEUS_PROBATION_MAX_S` | `1800` | The deadline of a probation, in seconds after the promotion, or after the end of a run that kept the old exit. |
| `PROTEUS_PLAYABILITY_PROBATION_RETRY` | `600` | How long a promoted exit in probation stays in place, in seconds, before two playability failures in a row may rotate its slot. After that time they may do so although the one-hour cooldown is still running. `0` removes the wait and keeps the one-hour cooldown (`PROTEUS_PLAYABILITY_ROT_COOLDOWN`) for this case too. `slot-warmup.sh` reads it on every pass, so a change applies within seconds. |

Keep `PROTEUS_DRAIN_MAX_S` above the unit's start timeout of 2700 s. With a smaller value, the marker of a long rotation expires while the run is still going, and the end of the run then writes no probation. Keep both deadlines at or below 3600 s, because the dispatcher treats a marker whose deadline is more than an hour away as corrupt and ignores it. The other limits (the 20 s warm time, the two latency samples, the three quick fetches 60 s apart, and the 256 ledger rows) are constants in `dispatcher_logic.py`, `dispatcher.py`, and `slot-warmup.sh`.

### Manual override

To end a drain or a probation at once and let new clients use the slot again, remove its marker:

```bash
sudo rm /run/proteus/drain/proton-N.marker
```

The dispatcher sees the change within a second. Its next drain step drops the slot's ledger rows, so hosts already moved stay where they are. If the rotation is still running, its end finds no marker and writes none, so the slot stays live for the rest of that run, and the promotion still breaks the connections on the slot. To run rotations without the drain for a while, set `PROTEUS_DRAIN=off` instead.

### Rollout and rollback

A new installation includes the drain, so it needs no extra step. To add the drain by hand to a box that already runs the previous release, copy the files from `etc/proteus/bin/` and `etc/systemd/system/` of the repository to the same paths on the box, in this order:

1. `dispatcher_logic.py` and `dispatcher.py`, then `sudo systemctl restart proteus-dispatcher`. With no markers it behaves as before.
2. `drainlib.sh` (mode 0755, because `ExecStopPost` runs it directly) and `slot-warmup.sh`, which the next warmup pass picks up.
3. The unit file `proteus-rotate-slot@.service`, then `sudo systemctl daemon-reload`, and then `rotate-slot.sh`, the only writer of markers.
4. Start one rotation by hand (see "Force a rotation now") and look for `moved N map entries`, `verified Ns after promoted`, and `returned N host(s)` in the journals.

To turn the drain off, add `PROTEUS_DRAIN=off` to `/etc/proteus/proteus-local.env` and run `sudo rm -f /run/proteus/drain/*.marker`. Both steps are safe at any time: the first stops new markers, and the second makes every slot live within a second. To remove the code as well, restore the previous files in the reverse order (`rotate-slot.sh` first, the dispatcher last, with a restart). The files left in `/run` are ignored by the old code and disappear at the next reboot.

## Diagnose a DNS failure

```bash
# Is unbound alive?
sudo systemctl status unbound

# Is dns-6 handshaking?
sudo ip netns exec ns-dns-6 wg show | grep handshake

# Does the tunnel reach Proton's in-tunnel resolver? (ICMP to 10.2.0.1 is not
# the client path — query it the way unbound does.)
sudo ip netns exec ns-dns-6 dig @10.2.0.1 . NS

# Is NetShield actually filtering? First returns nothing (NXDOMAIN), second an address.
dig +short @172.16.1.5 doubleclick.net
dig +short @172.16.1.5 cloudflare.com

# Is the fwmark/source-IP steering in place?
ip rule | grep -E '172.31.6.1|fwmark 0x6'
ip route show table 106

# Egress counter (should grow with query volume)
sudo nft list chain inet filter output | grep unbound-dns-egress

# Unbound internal stats
sudo unbound-control stats_noreset | grep -E 'cachehits|cachemiss|queries_timed_out|recursivereplies'
```

Occasional first-query timeouts are unbound's UDP retry budget on a cold cache: the tunnel RTT to `10.2.0.1` is 11-16ms, but qname-minimisation turns one cold name into several sequential upstream queries and any single lost UDP datagram costs a full retry. `+time=5 +tries=2` on dig gets ~100% pass rate. Not worth tuning `infra-host-ttl` unless rate drops below ~90%.

### Manually rotate dns-6 (force past the cooldown)

```bash
sudo /etc/proteus/bin/rotate-dns.sh -f
```

Use when you suspect the current dns-6 exit has a slow path to Proton's resolver and don't want to wait for the 15-min timer. The automatic `proteus-dns-latency.timer` handles the unattended case (rotates when a UDP `. NS` query from `ns-dns-6` to `10.2.0.1` crosses 150ms, throttled to once per hour). Restarting unbound is part of the rotation, so expect a 1-2s DNS gap and a cold cache afterward.

## Diagnose a client slot problem

```bash
# Is the slot's WG interface handshaking?
sudo ip netns exec ns-proton-N wg show

# Is its state file current?
cat /etc/proteus/state/proton-N.state

# Are its ip rules in place?
ip rule | grep "fwmark 0x${N}"
ip route show table $((100+N))

# Is @wg_peers up-to-date? Expect each endpoint the state files record, once
# (two slots on one server share an address). The set holds at most 64
# addresses. A full set refuses new addresses, so the firewall drops every
# handshake toward a new endpoint; `sudo journalctl -k | grep nft-output-dropped`
# shows UDP to the dropped peer.
sudo nft list set inet filter wg_peers

# Which slot is each client pinned to? source_pin holds client-VLAN hosts;
# vpn_dispatch is their per-destination fallback, and the ONLY map for trusted
# traffic from wg-udm (the router masquerades, so it dispatches per destination)
sudo nft list map inet filter source_pin
sudo nft list map inet filter vpn_dispatch | head -30

# Force a refresh of peer whitelist after any manual change
sudo /etc/proteus/bin/repopulate-wg-peers.sh
```

## Recover from a total netns mess

```bash
# Wipe everything related to slot N and bring it back from scratch
sudo /etc/proteus/bin/vpnns-down.sh proton-N
sudo /etc/proteus/bin/vpnns-up.sh proton-N /etc/proteus/wg/proton/auto/proton-N.conf
# No manual HUP: vpnns-down.sh and vpnns-up.sh each signal the dispatcher for a live slot.
```

If a *staging* instance (`proton-N-s`) got orphaned because `rotate-slot.sh` was killed mid-attempt:

```bash
sudo /etc/proteus/bin/vpnns-down.sh proton-N-s
```

(Note the index math: staging index = `100 + slot_idx`, so fwmark `0x65..0x69` and table `201..205` for slots 1..5.)

A slot's two `ip rule`s **stay behind on purpose**, for staging and live slots alike. Live slot N has `from 172.31.N.1` at pref 400+N and `fwmark 0xN` at pref 500+N, both looking up table 100+N; its staging twin `proton-N-s` has `from 172.31.$((100+N)).1` at pref 500+N and `fwmark $((0x64+N))` at pref 600+N, looking up table 200+N. `vpnns-down.sh` leaves them pointing at a table that holds only `blackhole default`, so a stopped slot's traffic fails closed instead of falling through to `main`. Don't delete them by hand. If you do anyway, marked traffic falls to the `pref 32000 not fwmark 0x0/0xffffffff blackhole` catch rule, which is also closed, but you have removed one of the routing layer's defences for that slot. Never `ip route flush table 10N`/`20N`: an empty table is exactly the fall-through the fix removed. If a table ever lacks its sentinel, run `sudo /etc/proteus/bin/routeguard.sh 10N` (it also re-asserts the catch rule and the ingress sink).

## Rebuild dispatcher after code changes

`SIGHUP` re-reads **state files only**, not the Python source. Dispatcher code changes require a restart:

```bash
sudo systemctl restart proteus-dispatcher.service
sudo journalctl -u proteus-dispatcher.service -n 5 --no-pager
```

Confirm the pool count in the "loaded N VPN instance(s)" log line.

## Check rotation timer spread

```bash
systemctl list-timers 'proteus-rotate-slot@proton-*.timer'
```

Good spread means the five slots rotate at different hours — if all cluster at the same time, reduce load by staggering the `Persistent=true` schedule (or just let `RandomizedDelaySec=12h` do its work over a few days).

## Inspect slot-health (Tier 1 / Tier 2 signals)

```bash
# Per-slot judgment by slot-warmup
for f in /run/proteus-slot-health/proton-*.state; do
    echo "=== $(basename "$f" .state) ==="
    sudo cat "$f"
done

# Auto-rotations triggered by Tier 2 (FAIL_STREAK >= 5 + cooldown)
sudo journalctl -t slot-warmup --since "30 min ago" | grep -E "auto-rotation|ALL_FAIL"

# Confirm dispatcher is honoring DEGRADED state. From a fresh client,
# new flows should never be assigned to a slot whose state file says
# STATUS=degraded:
sudo nft list map inet filter vpn_dispatch | head -20
```

Smoke-test the dispatcher's filter without breaking anything:

```bash
# 1. Mark proton-3 as degraded for ~10s
sudo tee /run/proteus-slot-health/proton-3.state <<EOF
INSTANCE=proton-3
STATUS=degraded
LAST_OUTCOME=all_fail
LAST_PASS_AT=$(date +%s)
FAIL_STREAK=4
LAST_ROT_TRIGGER_AT=0
EOF

# 2. Hit a fresh destination from a client and confirm it didn't
#    map to mark 0x3:
#       from a VLAN client:  curl -sI https://example.com/
sudo nft list map inet filter vpn_dispatch | grep example.com
# expected: a mark other than 0x00000003

# 3. The next slot-warmup pass (within 10s) overwrites the state
#    file with STATUS=ok if the slot is actually healthy. No cleanup needed.
```

## Diagnose "first connection to a fresh site is slow"

Symptom: LXC / VLAN client reports `tcp_connect` of 2-20s on the first HTTPS hit to a domain not seen recently; subsequent hits to the same host are fast. This is Proton's exit-side flow-state going cold after ~25-35s of no user-plane traffic per slot — the WG transport stays up but the first SYN through the cold path is dropped.

The `proteus-slot-warmup.timer` (10s cadence) is the fix. Verify:

```bash
# Timer is running
systemctl list-timers proteus-slot-warmup.timer --no-pager | head -3

# Recent passes — most slots should show code=200 connect<0.5s total<1.5s
sudo journalctl -t slot-warmup --since "2 min ago" --no-pager | tail -30
```

Some per-pass failures (code=000) are expected and benign — they're the warmup itself catching the cold window. What matters is that the *next* pass 10s later shows the slot warm again. If you see consistent fails on the same slot across many passes, that slot's Proton exit is actually bad — it'll be rotated out by the next `proteus-rotate-slot@proton-N.timer` fire.

Measure the effect from an actual client (LXC on 172.16.1.0/24):

```bash
for host in openbsd.org apache.org python.org nginx.org gnu.org; do
    ip=$(dig +short $host A | head -1)
    curl -s -o /dev/null --resolve $host:443:$ip \
         -w "$host: connect=%{time_connect}  total=%{time_total}\n" \
         --max-time 15 https://$host/
done
```

Expect ≥80% of runs under 200ms TCP connect. If most are >2s, check `proteus-slot-warmup.service` status and whether the timer is actually firing.

## Emergency: client VLAN is losing connectivity

Typical causes in order of likelihood:

1. `@wg_peers` got flushed by an `nft -f` without a follow-up `repopulate-wg-peers.sh`. Run it.
2. All five slots failed rotation in the same window. Check `journalctl -u 'proteus-rotate-slot@*'`. A failed rotation leaves the incumbent exit in place, so the old slots stay up. An auth error (401) needs `proton-bootstrap`; a 5003 that proton-mint could not resolve needs a newer app version (see "Retired Proton app version (HTTP 422 / 5003)"); Proton API 5xx errors pass with time. Every attempt ending in `no handshake in 20s` points to a full `@wg_peers`. Rotation lists each endpoint that gave no handshake, that completed a handshake but passed no traffic (`egress probe failed`), or that Proton's local agent reported jailed (`agent: state=...jailed`), in `/run/proteus-slot-health/.no-handshake`, and skips that endpoint for six hours. After a failure on the gateway's side, delete that file, and the endpoints become eligible again at once.
3. Dispatcher crashed. `sudo systemctl status proteus-dispatcher`. `bypass` on the NFQUEUE rule means that with no dispatcher listening, a new flow's first packet goes on unmarked, and chain forward drops it at `unmarked-client-egress` (that rule's counter climbs while the dispatcher is down) — this is the safe behavior, not a bug.
4. UniFi IPS rule dropping SSH / client traffic from upstream. Toggle it off at the controller to confirm. The VM is not at fault — don't blame the kill-switch without evidence of output-chain drops.

## Before reporting success after a change

1. Ruleset counters sane (`nft-*-dropped` not climbing for normal traffic).
2. At least one full rotation cycle completed cleanly (watch `proteus-rotate-slot@proton-1.service` fire).
3. DNS resolution via both `127.0.0.1` and `172.16.1.5`.
4. A forwarded HTTPS connection from a client in 172.16.1.0/24 actually reaches the internet.
5. `ss -tnp | grep sshd` on the VM shows your live SSH source IP — narrowing any inbound rule without this check risks lockout, and has caused one before.
