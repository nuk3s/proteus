# Architecture

## Why network namespaces per tunnel

Proton WireGuard configs all use the same inner subnet (`10.2.0.0/24`) with `AllowedIPs=0.0.0.0/0`. Running two Proton tunnels in one namespace collides on both the address and the default route. Per-netns isolation sidesteps this uniformly, and the same pattern applies cleanly to Mullvad when it's added later.

WireGuard interface creation follows the wireguard.com/netns pattern: `ip link add wg0 type wireguard` in the **main ns** so its encrypted UDP socket binds there (subject to the main-ns kill-switch), then `ip link set wg0 netns <ns>` moves the plaintext end into the target ns. The peer endpoint is added to `@wg_peers` **before** the interface comes up so the handshake is never dropped.

## Routing — how a client packet finds its tunnel

Inbound flow from `ens19`:

1. **prerouting_mangle** (priority mangle, -150). Filters out the packets we don't touch (non-IPv4, not from the client VLAN or a trusted source on `wg-udm`, private destinations, multicast, etc.).
2. If the packet already has a ct mark → copy to meta mark, return. Flows stay on their tunnel even if the map entries expired.
3. Else look up `ip saddr map @source_pin` (the per-client pin). Hit → use that mark, save to ct mark, return. This is what makes every flow from one device leave through the same exit.
4. Else look up `ip daddr map @vpn_dispatch` (per-destination fallback). Hit → same.
5. Miss + `ct state new` → **NFQUEUE 0**. The dispatcher picks a slot (`pick_distributed`, below), pins the source in `@source_pin` for `PROTEUS_PIN_TTL_S` (default 6h), records `(daddr, mark)` in `@vpn_dispatch` (12h), sets the mark, re-injects. The verdict sets the packet mark; `chain prerouting_ctsave`, the next chain on the hook, copies it into the ct mark so the rest of the flow keeps it even if the map insert failed. If the key is already in the map with another mark (two new flows from one host raced through the queue), nft keeps the old mark, and the dispatcher reads it back and verdicts with it, so the host and the flow stay on one exit.
6. After mark is set, `ip rule fwmark 0xN lookup 10N` routes to the per-slot veth → into `ns-proton-N` → out `wg0` (MASQUERADE on wg0 in the ns).

Trusted traffic arriving on `wg-udm` (see Trusted-VLAN egress below) takes the same path minus step 3: the router masquerades, so every trusted host shares one source address and a pin would carry nothing. It dispatches per destination, `@vpn_dispatch` is its primary map, and the dispatcher writes it no source pin. Each decision is balanced against the map it lands in.

The dispatcher re-reads the slot list on SIGHUP (rotate-slot.sh sends one after every promotion, vpnns-up.sh and vpnns-down.sh whenever a live slot comes up or stops). The handler only sets a flag; the reload happens at the next pick or janitor pass, because the handler can fire while the dispatcher already holds its own lock (see `_install_signal_handlers` in `dispatcher.py`). Two re-reads cover a lost signal. The janitor (every 60 s) re-reads the list itself, so a slot that comes back with no SIGHUP is used again within a minute; a read that finds no slot at all is ignored there. And while the list is empty (the only slot, or every slot, restarting), each new flow is dropped, so a new flow re-reads it too, at most once a second.

The janitor also drains the map entries of a slot that has stopped or been removed: those lead to the slot's blackhole sentinel, and a pinned client would hang until its pin expired. It waits until two passes in a row find no state file for the mark, since a restart is gone for a few seconds only, and it only ever removes live-slot marks (0x1-0x63, never the DNS tunnel's). A degraded slot's entries are evicted too, on the first pass. A slot whose rotation is running is handled by a separate drain step, which moves the slot's entries to another slot before the promotion rebuilds the slot (see "Drain, probation, and return during a rotation" below).

Return traffic follows the ct state established,related accept on the forward chain.

**VPN-bound traffic fails closed.** A dispatched packet leaves by its slot veth or not at all, including mid-rebuild, after a failed rebuild, while a slot is stopped, and with no ruleset loaded. Two layers enforce it (see `gotchas.md` → "An empty slot table routes VPN traffic out the uplink"):
- **Routing** (`routeguard.sh`, armed at boot by `proteus-routeguard.service` before any interface comes up, then by `vpnns-up.sh`/`vpnns-down.sh`, the dispatcher's `ExecStartPre` and the installer). Every slot table ends in `blackhole default metric 4294967295`, below the real `default via <veth>`. The slot's rules persist across rebuild and stop. A static `pref 32000 not fwmark 0x0/0xffffffff blackhole` catches marks with no slot rule (typed without the mask, the kernel stores mark 0/mask 0 and the rule matches nothing; `routeguard.sh` adds it correctly, so re-run that rather than adding it by hand). The ingress sink (pref 32010/32020, table 900 → dummy `proteus-null`) sends anything from the client interface or `wg-udm` that reaches it with a public destination to a dummy device instead of `main`, with or without nftables. An empty table would otherwise let the rule walk fall through to `main`.
- **Firewall.** `chain prerouting_ctsave` saves the dispatcher's verdict in conntrack. `chain forward` opens with drops for meta-marked, and original-direction ct-marked, packets whose `oifname` is not `v-proton-*` (counter `marked_leak_fwd`), and for unmarked client/trusted traffic to a public address (`unmarked-client-egress`), ahead of every accept, the ct-established one included. `chain postrouting_guard` allows marked egress only via `v-proton-*`, the DNS veth and `lo`, for forwarded and locally generated packets alike (counter `marked_leak_post`). `chain output` drops the box's own ICMP errors about a tunnelled flow's reply leg that would leave off-tunnel: they carry the flow's ct mark but, with the default `net.ipv4.icmp_errors_use_inbound_ifaddr=0`, route via `main` (counter `own_icmp_err_tunnelled`). Errors routed into a slot veth are left alone.

## The kill-switch

`/etc/nftables.conf` `chain output` (main ns) has policy **drop**. Locally-generated traffic must match one of:

- `oif lo`
- ct state established,related (so we answer returning flows without listing every peer)
- `ip daddr $RFC1918` — mgmt LAN, client VLAN, transit /30s
- icmp / icmpv6
- `oifname ens18 udp sport 68 dport 67` — dhcp client
- `oifname ens18 udp dport 51820 ip daddr @wg_peers` — WG handshakes / keepalives to active peers only
- `meta skuid "_apt" oifname ens18 tcp dport {80,443}` — apt fetches
- `meta skuid "systemd-timesync" oifname ens18 udp dport 123` — NTP
- `oifname ens18 tcp dport 443 ip daddr @proton_api` — Proton control-plane
- `meta skuid "unbound" meta mark 0x6 oifname v-dns-6` — DNS resolver to dedicated tunnel

Anything else is counter-logged (`nft-output-dropped`) and dropped. Packets generated *inside* a VPN netns traverse that ns's own output chain (policy accept), not this one.

Three explicit drops sit **above** `ct state established,related accept` and every accept after it:

- `unbound-dns-killswitch` (uid `unbound`, daddr `10.2.0.1`, leaving anything but `v-dns-6`) and `unbound-upstream-tunnel-only` (uid `unbound`, original direction, dport 53/853 off `v-dns-6`; upstream-agnostic if the forwarder ever changes, and `ct direction original` keeps replies to clients untouched). The DNS upstream (`10.2.0.1`) is RFC1918 and would otherwise be covered by the `$RFC1918` accept. They precede the ct-established accept because conntrack keys on the 5-tuple: a flow that established over the tunnel would stay ESTABLISHED after a route flip.
- `own-icmp-error-for-tunnelled-flow`: the box's own ICMP errors about the reply leg of a dispatched flow, when they would leave by anything but a slot veth (see the Routing section above). As RELATED packets they would otherwise pass the ct-established accept.

The unbound egress accept (`unbound-dns-egress`) also sits above the ct-established accept, right after the two DNS drops.

After `chain output` comes `chain postrouting_guard`, which sees locally generated and forwarded packets alike: anything with a nonzero meta mark, or an original-direction ct mark, leaving by an interface other than `v-proton-*`, the DNS veth or `lo` is dropped (counter `marked_leak_post`). For the box's own traffic that covers unbound's marked queries if routing ever sends them elsewhere.

## Reputation gating (rotation)

**Design:** run empirical probes from inside the staging netns. This tests the thing that actually matters — "does this exit IP behave like a normal user" — without leaking the correlation "mgmt IP queried reputation service about exit X" to any third party.

Two tiers:

- **Mandatory** (≥4 of 5 must PASS, max 1 ERROR, any BLOCK fails):
  - `api.github.com/zen` — GitHub's "zen" plaintext endpoint, simple and rarely blocked by legitimate ISPs.
  - `www.google.com/generate_204` — captive-portal probe that returns 204. Google aggressively blocks exits with bad reputation.
  - `duckduckgo.com/?q=…&format=json` — DuckDuckGo's JSON API. Blocks on bad rep; permissive on well-behaved VPN exits.
  - `www.cloudflare.com/` — accepts 200/301/302/308 (Cloudflare regional redirects are normal). Cloudflare TLS-resets exits with bad reputation, and a *huge* fraction of the consumer web sits behind Cloudflare — so an exit that fails Cloudflare is a user-visible disaster regardless of what `generate_204` says.
  - `www.youtube.com/` — accepts 200/3xx (YouTube geo-redirects are normal). Same logic as Cloudflare: the captive-portal probes are far more permissive than user-facing services. An exit that gets reset by YouTube means video streaming will visibly fail, so reject it at mint.
- **Advisory** (block → flag, don't fail):
  - `www.reddit.com/.json` — Reddit 403s a large fraction of Proton streaming exits by **policy, not reputation**. Treating this as mandatory would fail most candidates.

Each probe rotates through 5 user agents (Chrome/Windows, Safari/Mac, Firefox/Linux, Safari/iPhone, Chrome/Android) to avoid UA-based heuristic blocks. The Cloudflare canaries and the YouTube playability probe are the exceptions: their UA is pinned, because their verdict depends on which site variant answers. Before any probe runs, the script issues a single warmup `HEAD https://proton.me/` through the staging netns so the first real probe doesn't catch Proton's 25–35s exit-side cold window — without that, transient cold-catches falsely fail otherwise-good exits.

`rotate-slot.sh` does **mint-retry with N=5 attempts per rotation**. First passer is promoted. All-fail = leave the old slot alone; next timer fire tries again. AbuseIPDB is reserved as a fallback if empirical probes prove insufficient later.

### Cloudflare canaries, live checks and the exit ledger

Added 2026-09. Status-code probes cannot see a Cloudflare challenge, and a
challenge is what a client on a bad exit actually experiences. So:

- Every probe (built-in and custom) now classifies Cloudflare's own verdict from
  the response: `cf-mitigated: challenge` is a challenge page, an `error code:
  1NNN` body is a hard block (1015 rate limit, 1006 to 1008 IP ban, 1020 site
  rule), and a response without a `cf-ray` header is not Cloudflare at all and
  is skipped rather than judged. `BLOCK` lines say which. A 5xx that is not a
  block page means the site failed, not the exit. The probe prints `SKIP`. That
  counts as neither pass, block nor error, and the ledger records `skip`.
- A built-in canary basket (`/etc/proteus/canaries.json`, default discord,
  digitalocean, patreon) is probed with a pinned desktop user agent and
  fixed headers so verdicts compare across exits and over time. Measured
  2026-09-03 from five gate-approved US exits: discord and digitalocean passed
  all five, patreon three, udemy two. udemy left the default basket on
  2026-09-04: it challenges about 90% of Proton exits and flags rejected and
  accepted candidates at the same rate, so it costs a probe per exit and tells
  the two apart no better than a coin. Exits in other countries were not part of
  these tests, and the default basket fits some of them badly: in one test on
  2026-12-21, Patreon challenged all 8 servers tried in Canada and all 8 tried in
  the Netherlands. A canary that blocks every one of 8 or more exits in 24 hours
  is set aside, so a later rotation can pass there. Where too few exits
  pass, set `PROTEUS_CF_TIER=advisory` or replace the list. `PROTEUS_CF_TIER` ("Require the
  Cloudflare check" in the UI) decides what a canary verdict does. With `mandatory`, the default,
  every active canary gates and "cf ok" is required. With `advisory` the
  canaries run and the UI shows the results, but nothing acts on them: the gate does not
  reject on a canary, mint does not steer by canary results, the dispatcher
  keeps flagged slots eligible, and a live check never rotates on a canary.
  Set it in the UI or in `proteus-local.env`: `reputation-probe.sh` does not read
  `proteus.env`, and `rotate-slot.sh` takes only the exit country and the minimum
  speed from it.
- `slot-warmup.sh` re-runs the canaries and every custom check on
  promoted slots (one slot every 20 passes, offset from the streaming check).
  It rotates a slot after two consecutive failures of a canary or a mandatory
  check, or after two Cloudflare blocks in a row on any check (the cf ok rule
  below), behind a shared per-slot cooldown. Any other failure of an advisory
  check is only recorded. A custom check that answers 5xx does not change its
  streak. A custom check that errors (wrong status, missing body, no answer) on
  most live slots, and on two at least, is a site problem. The live check does
  not rotate for it. A block is a verdict on the exit and still rotates. A
  managed challenge on a custom check is not a failure (see below). On
  2026-10-12 a forum outage rotated all five slots every hour. Each rotation
  cuts the live tunnel while staging shares its key. The first flagged canary writes `CF_CLEAN=no` to
  `.cf-state.<slot>`. With cf ok required, from then on the dispatcher gives
  the slot no new clients on every pick path. When no slot is cf ok, new clients use a flagged
  slot. A flag holds until a newer verdict replaces it. Existing pins stay
  until the rotation. A run writes a verdict only from an observation: a run
  with an unreachable canary and no flagged canary leaves the verdict as it was.
  With cf ok required, a slot with no verdict, or with a flag, gets a quick
  check at the next live-check turn, about 200 s later, beside the round-robin
  slot. So a flag is
  confirmed or cleared in one turn. The canary streak counts flags and
  unreachable results. It caps the quick checks per exit at
  `PROTEUS_LIVECHECK_FAILS`. A slot that is rotating gets none. With
  `PROTEUS_LIVECHECK=off` nothing can confirm a flag, so each warmup pass
  removes a `CF_CLEAN=no` verdict. A live check never touches the health score.
  Each live check runs as its own oneshot unit,
  `proteus-livecheck@<slot>.service` (started from the warmup pass with
  `--no-block`), so a slow canary run never stalls the ten-second warmup, and
  it skips itself while that slot is rotating. The rotation guards in
  `slot-warmup.sh` and the UI read the state that `systemctl is-active` prints
  for `proteus-rotate-slot@<slot>.service`, because it exits 3 for a running
  oneshot unit.
- The web UI shows the Cloudflare result of each exit, and a flagged exit gives
  the number of sites that flagged it. The line at the top of the page says when
  no exit passes every check.
- A Cloudflare managed challenge on an operator's custom check is shown and
  recorded as `challenge`, but it does not fail the exit and it does not rotate
  the slot. A browser passes that page. On 2026-10-10 one site's own challenge
  rule failed every candidate. A hard block (an `error code: 1NNN` body, a
  bot-gate, a non-Cloudflare 403 or 429, a challenge page body) or a missing
  body still fails. Canaries and the built-in checks keep the challenge rule.
- The cf ok rule also covers the operator's custom checks, in either tier. A
  Cloudflare error page on a custom check (`block-1NNN`, or `block-1xxx` for a
  block page with no code) means that the site refused the exit outright. While
  cf ok is required, the gate fails such a candidate, and the live check flags
  the tunnel at once and rotates it after a second block in a row, as it does
  for a canary. The live check stores the block streak under the key
  `cf:custom:<host>`, beside the canary streaks (`cf:<host>`), so the canary
  rules apply to it: while `PROTEUS_CF_TIER` is `advisory`, each run clears it,
  and it counts toward the `PROTEUS_LIVECHECK_FAILS` cap on quick checks. The
  live check records such a rotation with the trigger `cf-block`. The canary
  basket's attainability rule, which pauses canary rotations when too few exits
  pass the canaries (described in a later item), does not apply to it, but the
  check's own attainability rule, described below, does. A managed challenge, a
  plain 403 from a site that is not on Cloudflare, an error, and a 5xx keep
  their usual meaning, and beyond this rule an advisory check is only recorded.
  When a check's site has blocked 8 or more distinct exits through Cloudflare
  in 24 h and let none through, the blocks reflect the site's own policy rather
  than the exits, so the rule quarantines the check
  (`ledger.py quarantined --check`), as it does a canary: the check still runs
  under its own tier, but its blocks no longer flag the tunnel or fail a
  candidate under this rule. When fewer exits than live slots got past the
  check's site without a block in 24 h, a live rotation on its block is held
  (`ledger.py attainable --check`), as a canary's is, and the flag stays. The
  rule is judged once per host in each live run, so two checks on one site
  count one failure. When a run gets no usable answer from a check's site (a
  lost socket or a 5xx on every check of that host), that run cannot clear a
  flag the check raised. If the current flag names that host, the run counts
  the host as unreachable, as it does an unreachable canary, so the host's
  streak grows toward the cap on quick checks, but an unreachable result never
  starts a rotation. Otherwise the streak is left alone. A lost socket is recorded as
  `transport`, at the gate as well as live, because the quarantine counts every
  `error` as an exit that the site let through, so one dropped connection
  recorded as `error` could lift a quarantine. A mandatory check still fails
  the exit on its own terms. The rule was added on 2026-12-12, after an
  advisory check answered 1005 on an exit that had been promoted. Error 1005
  means that the site has banned every address in the exit's autonomous system
  (ASN), the block of networks that one provider announces. In the week
  before, an advisory check had answered 1005 on 34 of 64 promoted exits. Each
  of those exits counted as a pass, so the /24 of its entry address (the Proton
  server address that the tunnel connects to) was exempt from the mint's 1005
  range rule. That rule makes `proton-mint` draw a server last when its entry
  /16 produced a Cloudflare 1005 in the past seven days, unless the server's
  own entry /24 has already produced a passing exit.
- The tunnel card shows the slot's live egress IP. Proton's exit NAT address
  can change after promotion, so the mint-time `EXIT_IP` goes stale. Each
  warmup pass measures one slot, the one measured longest ago, through
  Cloudflare's trace endpoint by IP literal, in the background. It writes
  `LIVE_EXIT_IP` and `EGRESS_AT` to `<slot>.egress` in the health directory.
  A failed reading writes an empty IP, and the card then shows `EXIT_IP`.
- `proton-mint` draws by distance first. Proton's `Score` for a server grows
  with its distance from the caller of the Proton API and with its load.
  Proteus reaches the API and the slot servers over the same uplink, so the
  city whose servers have the best (lowest) median score is normally the one
  nearest the point where that uplink reaches the internet. That point is the
  exit of the router's VPN tunnel when the router sends the gateway's own
  traffic through one. The draw applies the ledger rules below in
  that city first and moves to the next city only when the first has no
  known-good or untried server left. A server whose last failure is at least
  six hours old is retried by distance too: on a rotation's first three
  attempts it comes right after the eligible servers of its own group (a city's
  Ultra servers form one group and its other servers a second), and on later
  attempts after every city's, so after at most three attempts that end in a
  verdict, the draw goes to proven or untried servers in any city first. Fresher failures and the banned ranges come last,
  oldest failure first wherever it is, so retries spread over the fleet.
  Within a city, Ultra servers go before the rest, but an Ultra server does
  not pull the draw to a farther city. `dns-6` has no ledger, so it takes a
  random server from the nearest city's first group, other than the one it is
  leaving. On one gateway, slots drawn in distant cities without this rule had
  ping times of 54-84 ms, while a server in the nearest city answered in 23 ms.
- Proton's streaming flag is a preference. When the exit country has at least
  `PROTEUS_MINT_POOL_TARGET` (20) usable entry IPs with the flag, only those are
  candidates. With fewer, the country's other servers become candidates too,
  except Secure Core servers (which add a second hop) and Tor servers (whose
  exits many sites block), and the log says so. Every rule above then runs
  twice: the draw works through the flagged servers first, city by city, and
  reaches the rest only when no known-good or untried flagged server is left. A
  flagged server that failed recently keeps its place in the retry order.
  `proton-mint --no-streaming` ignores the flag.
- Every verdict lands in `/etc/proteus/state/exit-ledger.jsonl`, keyed by exit
  and entry IP. `proton-mint` uses it: load is a filter, not a ranking; odd
  rotation attempts explore servers with no history until the known-good pool
  reaches `PROTEUS_MINT_POOL_TARGET`; exits promoted within
  `PROTEUS_MINT_REUSE_MIN_S` are set aside; the least recently promoted exit is
  drawn first, preferring a /24 no sibling holds. A staging attempt that
  ends in `no handshake in 20s` or `egress probe failed` is not a verdict, so
  the ledger does not record it. `rotate-slot.sh` adds the endpoint to a skip
  list instead, the file `.no-handshake` in the health directory, and every
  slot's mints skip it for `PROTEUS_NOHS_SKIP_S` seconds. The default is six hours, and 0 turns
  the list off. From the ledger, `proteus-cf-report` prints
  pass rates, attainability, diversity, and the agreement table used to
  calibrate the basket against an operator's own checks.
- The ledger also decides when strictness would be self-defeating. A canary no
  exit passes across 8 distinct exits is quarantined (probed, not counted). When
  fewer exits than slots met the standard in 24 h the standard is "not
  attainable" and canary-triggered live rotations pause. When a rotation
  exhausts its verdict attempts it ends all-fail and the current exit stays.
  With cf ok required, a candidate that fails a canary is never promoted, except
  by the initial mint (see "Rotation lifecycle"). A flagged slot then keeps
  its place with no new clients, and the next confirmed flag after the cooldown
  starts the next attempt. A promotion writes the verdict its gate observed:
  flagged when a canary challenged or blocked it (possible only in advisory, or
  on a provisional exit),
  cf ok when every active canary was clean, unchecked when one was unreachable.
- In a staging attempt, between the handshake and the egress probe,
  `rotate-slot.sh` runs `proton-agent`, a proteus command that presents the
  slot's VPN certificate to Proton's local agent (a TLS service at
  `10.2.0.1:65432` that every Proton server runs inside the tunnel) and reads
  the session state. The agent answers "jailed" or "hard-jailed" when the
  server has accepted the handshake but will forward no traffic, for example
  when one of Proton's Ultra servers (a server class for the Visionary and
  Family plans) receives a certificate that lacks the account's `vpn-ultra`
  group. Such an answer puts the endpoint on the `.no-handshake` skip list
  described above. `rotate-slot.sh` presents the certificate again after a
  promotion, `rotate-dns.sh` presents it after it moves the DNS tunnel
  (`dns-6`) to a new server, and `slot-warmup.sh` presents it for tunnels with
  no recorded answer (after a boot), for slots that start failing, and for one
  tunnel every five passes. Once a day, `proton-mint` saves every slot's
  certificate and renews any that lacks one of the account's groups or expires
  within 30 days (`cert_logic.py`; see operations.md, "Proton certificates and
  the local agent").
- `rotate-slot.sh` now counts only verdict failures against `MAX_ATTEMPTS`;
  mint errors, endpoint collisions and staging or egress transients no longer
  burn an attempt (the loop is bounded at 14 iterations regardless). With
  transients no longer charged to it, the verdict budget went from 5 to 8 on
  2026-09-04. Rotation now
  has a 25-minute wall-clock deadline of its own and an exit trap that tears
  down the staging tunnel, and the unit's start timeout is 45 minutes.

## Health-aware dispatch (Tier 1)

Each `slot-warmup` pass writes a per-slot health file at `/run/proteus-slot-health/proton-N.state`:

```
INSTANCE=proton-N
STATUS=ok|degraded
LAST_OUTCOME=ok|warmed|all_fail
LAST_PASS_AT=<unix-ts>
FAIL_STREAK=<int>
LAST_ROT_TRIGGER_AT=<unix-ts>
```

`STATUS=degraded` after `FAIL_STREAK >= DEGRADED_AFTER` (default 2 consecutive ALL_FAILs ≈ 20s of solid failure). Any single PASS resets `FAIL_STREAK=0` → `STATUS=ok`.

`COMPOSITE_SCORE` runs from 0 to 100. A degraded slot scores 0. A healthy slot gets latency points (30 minus 0.1 per ms of median latency, minimum 0), jitter points (20 minus 0.5 per ms of MAD, minimum 0), throughput points (0.3 per Mbps, up to 100 Mbps) and loss points (20 minus 2 per percent of lossy passes, minimum 0). The score is those points as a percentage of their maximum, which is 100 with the default weights. `etc/proteus/bin/scoring.sh` holds the formula.

A pass is lossy when every try fails, when only a retry succeeds, or when the first try takes more than 1000 ms to connect. A connect that slow means a lost SYN and a retransmit. `LOSS_PCT` in the health file is the percentage of lossy passes among the last 60 (10 min), from `/run/proteus-slot-health/proton-N.loss-history`. The median and the MAD do not show this loss, because each lost packet is one slow sample among normal ones. A rotation deletes the loss history, and the first warmup pass on the new exit deletes the latency and loss histories and restarts the fail streak, so the new exit starts clean (see `gotchas.md`, "Health history resets per exit").

The health file also carries three fields for the drain described below. `OK_SINCE` is the start of the current run of passes that reached the exit, and it is empty after an `all_fail`. `EXIT_EPOCH` is the second at which the exit that the history describes took over, and `LAT_SAMPLES` is the number of latency samples in the ring.

Throughput comes from a 25 MB download. Each slot gets a regular probe about every 50 min. A probe that moves 1 MB or less (a connect timeout or an error page) gives no reading, and the last good value stays. `THROUGHPUT_AT` is the time of the last good reading. A rotation writes the throughput that its streaming gate measured to `.tp-seed.proton-N`, and the next warmup pass uses it as the new exit's value. A slot with no reading (empty `THROUGHPUT_AT`: after a boot, or after a rotation that could not measure) scores 0 Mbps and gets an early probe. One such slot is probed every 20 passes, at pass 5 of 20, which no other heavy probe uses.

The regular probes run one at a time, one every 60 passes (10 min), whatever the number of slots, so they use about 3.6 GB a day. With five slots that gives the 50 min above. `PROTEUS_THROUGHPUT_CHECK=off` in `proteus-local.env` stops them. The last reading then stays until a rotation measures the next exit. The early probe of a slot with no reading still runs, because an empty reading scores 0 Mbps and would leave the slot below the health floor described next.

`dispatcher.py` picks a slot for each new client in two steps. First it leaves out the slots that are draining or in probation, as long as another slot that is not degraded remains (see "Drain, probation, and return during a rotation"); the narrowed list is what `pick_distributed` and both fallbacks below see. Then `pick_distributed` applies its rules in this order: cf ok first, then playable. Next is the health floor (`SCORE_FLOOR`, default 70): only slots that score at least 70 take new clients. When no slot reaches 70, for example when a WAN problem lowers every slot at once, the floor does not apply to that pick. Of the slots left, it takes those within `SPREAD_BAND` (default 40) of the current best — "slots that don't suck" — and assigns the **least-loaded** of those by current pin count, tie-breaking toward the higher score. This fans clients out across the strong slots (spreading bandwidth and handing each a distinct exit IP) instead of piling everyone onto the single top-scored slot. If no slot has a fresh score it falls back to a healthy random pick; if all are DEGRADED it rides the full pool with a warning. Only real client-VLAN sources are pinned (`is_pinnable_source` drops stray 0.0.0.0/off-VLAN packets). Existing sticky-map entries are unaffected (a source already pinned to slot N stays until its pin TTL expires, the janitor evicts it because the slot degraded or stopped, or the drain step moves it off a slot whose rotation is running).

Effect: a transient ALL_FAIL window on one slot stops affecting NEW clients within ~10s of the warmup detecting it, and load spreads across the healthy slots as clients connect.

## Trusted-VLAN egress (added 2026-09)

The isolated client VLAN is not the only way to reach the rotating exits. A host
on an ordinary VLAN can egress through them while keeping its own address, its
own VLAN and its own local DNS, with the choice of *which* hosts made in the
upstream router's UI rather than here.

The upstream router (a UniFi gateway) cannot point a policy route at a LAN next
hop — its Traffic Routes select a WAN, a VPN tunnel or a local network, and
nothing else. So proteus presents itself as a WireGuard **VPN client target**:
it runs a WireGuard server on `wg-udm` (default `10.99.99.0/30`, UDP 51821, MTU
1420), the router connects to it exactly as it would to a commercial VPN
provider, and that connection then appears as a selectable egress in Traffic
Routes, per network or per device.

- **Ingress.** `prerouting_mangle` accepts two origins: the client VLAN on its
  own interface, and sources inside `@trusted_src` arriving on `wg-udm`. The set
  is empty unless configured, so an unpaired box behaves exactly as it did
  before the feature existed. `iifname` is used rather than `iif` so the ruleset
  loads on a box where the tunnel does not exist.
- **Dispatch.** Per destination, not per source: the router masquerades, so
  every trusted host arrives as the tunnel address. `@source_pin` is skipped
  for `wg-udm` and each new destination gets a `@vpn_dispatch` entry (12h),
  with the same health-aware placement as the client VLAN.
- **Return.** Replies leave through the tunnel via routing table 110, selected by
  an `ip rule` on destination alone. Two higher-priority rules keep that from
  capturing traffic it should not: one pins packets *originating* on proteus to
  the main table, the other pins the client VLAN **to that destination** — a rule
  per trusted range, source and destination both. The first keeps proteus'
  replies to a trusted VLAN (web UI, SSH) on the management interface instead of
  the tunnel; it fixes the reply route only. Whether a trusted VLAN may reach the
  UI at all is the input chain's call: `proteus-ui-mgmt` accepts `LAN_MGMT` plus
  the one CIDR in `UI_MGMT_EXTRA` on the management interface, so a trusted VLAN
  that should reach the UI goes in `UI_MGMT_EXTRA`. That traffic must also arrive
  on the management interface: a UniFi Traffic Route scoped to all destinations
  (not just Internet) sends it in through `wg-udm` instead, where the input chain
  drops it. The second rule keeps a client-VLAN host's transit to a trusted VLAN
  going out the management interface instead of into the tunnel.
  Scoping the second by destination is what keeps it from matching all
  client-VLAN egress: a source-only rule would resolve on `main`'s default route
  and stop evaluation before the `fwmark` rules that select a slot's table, so
  client traffic would leave over the WAN with the VPN skipped.
  The reconcile adds before it removes: new rules and routes go in first and
  only stale ones come out, so a range that stays configured never loses its
  return path, and a removed range's return routes leave the slots before its
  rules go. Table 110 ends in a blackhole catch, and the tunnel subnet has a
  rule and a route there as well, so a reply whose route went away with
  `wg-udm` is dropped rather than routed out the uplink (see gotchas.md).
- **MTU.** 1420 to match the Proton tunnels, so the forward chain's existing
  `rt mtu` MSS clamp produces the right value in both directions. This also
  covers for the router, which does not clamp on its own VPN-client interfaces.
- **Boundaries.** The range list is validated to be private, to avoid the client
  VLAN, and to avoid the management subnet unless it names a single host — the
  guard that stops an operator routing the subnet holding the gateway into a
  tunnel. Traffic from the tunnel to an RFC1918 destination is dropped and
  logged as `nft-trusted-lan`, because the cause is a Traffic Route scoped to
  all destinations rather than to Internet.
- **Pairing.** Generated in the web UI under Settings, downloaded as a `.conf`,
  and pasted into the router. The router's private key is rendered once and
  never stored on the gateway; re-pairing issues a new one and invalidates the
  old. A paired box raises the tunnel even with an empty range list, so the peer
  can be confirmed and the arriving source addresses observed before anything is
  routed — until a range is added, nothing is forwarded and no route or policy
  rule exists. An unpaired box has no interface at all.

Example ranges in this document use `192.168.7.0/24` and `10.99.99.0/30`; the
shipped default list is empty.

## Auto-rotation of persistently bad slots (Tier 2)

When `FAIL_STREAK >= ROT_THRESHOLD` (default 5 ≈ 50s of solid failure) and the per-slot cooldown has elapsed (default 300s), `slot-warmup.sh` invokes `systemctl start --no-block proteus-rotate-slot@proton-N.service`. The cooldown prevents mint-storms when a slot is borderline. The 50s threshold is intentionally above the ~25-35s cold-window so a transient cold-catch doesn't trigger a rotation — only a slot that's been failing through multiple warmup passes (and presumably the dispatcher has already DEGRADED it for live traffic) gets evicted.

The rotation itself is the same code path as the daily timer — mint, stage, probe, promote — so the auto-trigger is just a faster heartbeat for "this exit is broken, find a new one" without waiting for the next scheduled rotation. One difference is that a health rotation skips the drain's settle wait before the promotion, because the old exit is already failing and waiting would only delay the recovery.

While the slot's rotation unit is already running, the trigger is held: `slot-warmup.sh` writes no trigger file, starts nothing, and leaves `LAST_ROT_TRIGGER_AT` unchanged, and it logs `tier-2 rotation not triggered: a rotation is running`. A trigger file written at that point would stay behind and label the next rotation as a health rotation. The fail streak and the status are still recorded, because the dispatcher reads them while the slot drains.

## DNS — dedicated tunnel

Separate `dns-6` Proton tunnel carrying DNS traffic only. Local unbound listens on `127.0.0.1` + `172.16.1.5` and forwards `.` to `10.2.0.1` (`UNBOUND_UPSTREAM`) over plain UDP — Proton's in-tunnel NetShield resolver. `10.2.0.1` is the gateway address inside *every* Proton WireGuard tunnel, so it survives a dns-6 rotation without any config rewrite. NetShield (level from `PROTEUS_NETSHIELD_LEVEL`, baked into the tunnel certificate at key registration) filters ads/trackers/malware; because client port-53 traffic is redirected to unbound, this is the layer that actually reaches clients.

DNSSEC validation is off: the drop-in sets `module-config: "iterator"`. NetShield answers a blocked name with a bare unsigned NXDOMAIN and NXDOMAINs the DS query for it too, so a validating resolver can't prove insecure delegation and returns SERVFAIL for every blocked ad domain instead of a clean NXDOMAIN. `10.2.0.1` validates upstream itself, so the loss is last-hop only and that hop is inside WireGuard. Anyone pointing `UNBOUND_UPSTREAM` back at a public resolver must restore both the validator and `forward-tls-upstream`. `UNBOUND_MODULE_CONFIG` picks the line automatically: `iterator` for an upstream in `10.2.0.0/16`, `validator iterator` otherwise.

Single upstream by design. A public fallback resolver would silently disable NetShield filtering the moment `10.2.0.1` hiccups, which defeats the point; `serve-expired` plus `rotate-dns.sh` cover short outages instead.

Because the upstream is now RFC1918, a routing fallback is a privacy leak rather than a firewall drop, so `chain output` carries a dedicated kill-switch (`unbound-dns-killswitch`): any packet from uid `unbound` to `10.2.0.1` leaving on anything other than `v-dns-6` is logged and dropped, above the ct-established accept.

Two mechanisms steer unbound's upstream queries into the dns-6 tunnel:

1. **Source-IP routing rule.** Unbound is configured with `outgoing-interface: 172.31.6.1` — the main-ns side of the dns-6 transit /30. `ip rule from 172.31.6.1 lookup 106 priority 406` (installed by `vpnns-up.sh`) routes any packet with that source via table 106 → `v-dns-6`. **This is the primary steering mechanism.**
2. **Fwmark stamp.** `chain output_route { type route hook output priority mangle; meta skuid "unbound" meta mark set 0x6; }` stamps unbound's packets with mark 0x6. The kill-switch then requires all three of `skuid=unbound`, `mark=0x6`, `oifname=v-dns-6` to accept the egress — defense-in-depth.

*Why both?* The route-hook reroute didn't work on this kernel (see `gotchas.md`). The source-IP rule is the reliable steering; the mark-stamp is retained purely so the kill-switch rule can require a three-way match for the accept.

`dns-6` is not part of the client-traffic rotation pool — the dispatcher's `load_instances()` (in `dispatcher_logic.py`) filters on `^proton-\d+$`. DNS survives slot rotation cleanly because it rides its own independent tunnel.

`dns-6` has its own separate rotation trigger: `proteus-dns-latency.timer` fires every 15 min, measures a UDP `. NS` query from `ns-dns-6` to `10.2.0.1`, and calls `rotate-dns.sh` if the query time exceeds 150ms. The cooldown in `rotate-dns.sh` (1h) prevents thrashing when no available exit has a good path. The threshold is sized to the target: the old 300ms figure assumed a TCP transaction over a ~220ms Quad9 path and could never fire against an 11-16ms in-tunnel resolver, which would have retired health-driven DNS rotation without anyone noticing. Worst measured exit was 71ms, so 150 leaves roughly 2x headroom. The cold-DNS experience is dominated by tunnel RTT × qname-minimisation steps, so a faster exit directly shortens first-hit latency for users.

Per-netns resolv.conf files (`/etc/netns/ns-proton-N/resolv.conf`) still point at Quad9 (`DNS_UPSTREAMS`), so `ip netns exec` bind-mounts that over `/etc/resolv.conf` for reputation probes and anything else run inside a rotating netns — no leak to the mgmt network's resolver (which the kill-switch doesn't permit anyway). The split from the gateway resolver is deliberate: clients get NetShield filtering via unbound, while the probe namespaces stay on an unfiltered public resolver so exit health-checking is never coupled to an ad blocklist. Point the probes at NetShield and a user who adds an ad domain to their custom check list makes every exit look broken, wedging rotation.

## Rotation lifecycle

`proteus-rotate-slot@proton-N.timer` (daily + 12h jitter, persistent) → `rotate-slot.sh N`. Before the first attempt, and after the check for the rotation-paused flag, the script marks the slot as draining, so the dispatcher gives the slot no new clients and moves its clients to another slot (see "Drain, probation, and return during a rotation" below). Then:

1. For attempt in 1..8 (verdict attempts; at most 14 iterations in total):
   1. `proton-mint --slot proton-N-s --out-dir /etc/proteus/wg/proton/auto` → writes a fresh WG config using a brand-new keypair and a Proton API-registered peer selection.
   2. `vpnns-up.sh proton-N-s <conf> $((100 + N))` — stage under name `proton-N-s`, index `100+N` (so staging slots use fwmark `0x65..0x69`, table `201..205`, veth `v-proton-N-s`/`v-proton-N-s-ns` — fits in 15-char kernel veth name limit because the suffix is `-s`, not `-new`).
   3. Wait for handshake (poll `wg show` up to 30s).
   4. Egress probe: `ip netns exec ns-proton-N-s curl https://1.1.1.1/cdn-cgi/trace --retry 3 --retry-all-errors --retry-delay 2 --max-time 12`, parsing the exit IP out of the `ip=` line. The URL is an IP literal so the probe needs no resolver: a staging namespace resolves through the tunnel it is testing, and on some exits that resolver does not answer, which used to fail the probe on name resolution and burn the whole retry budget for a reason unrelated to the exit. (It replaced `checkip.amazonaws.com` on 2026-09-04.)
   5. `reputation-probe.sh ns-proton-N-s` — tiered verdict.
   6. Pass → `break`; Fail → cleanup staging (`vpnns-down.sh proton-N-s`, `rm` config), sleep, retry.
2. If no passer after 8 verdict attempts (or 14 iterations, or the 25-minute deadline) → log + exit 2. Old slot untouched. The EXIT trap puts the slot on probation with the outcome `all-fail`, and a run that is stopped or fails part-way gets the outcome `killed`.
3. On passer:
   1. Wait until `PROTEUS_DRAIN_SETTLE_S` (30 s) have passed since the drain began, so the dispatcher has moved the slot's clients. The wait is skipped for a health rotation and for a degraded slot.
   2. `vpnns-up.sh proton-N <new_conf>` — rebuild the live slot. `vpnns-up.sh` deletes the slot's namespace and creates it again around the new config, so every connection still on the slot breaks at this point (see `gotchas.md`, "Long-lived flows still break at a promotion"). The fwmark, the routing table, and the transit addresses stay the same, so map entries on the mark stay valid. During the sub-second rebuild the slot's traffic hits the blackhole sentinel and is dropped silently, never routed out the uplink.
   3. Write `EPOCH=<now>` to `/run/proteus-slot-health/.exit-epoch.proton-N` (also with the drain off), then put the slot on probation with the outcome `promoted` and the same second as `SINCE`.
   4. `systemctl kill --kill-who=main --signal=HUP proteus-dispatcher.service` — re-read state (the pool names have not changed, only the endpoint). `--kill-who=main` because the default, `all`, also signals the dispatcher's `nft` children and its `routeguard.sh` ExecStartPre, which SIGHUP kills.
   5. Prune old `/etc/proteus/wg/proton/auto/proton-N-*.conf` except the two most recent.

**The initial mint's fallback**: a slot of a new install has no old exit to keep, so a strict all-fail would leave it with no tunnel. The installer therefore runs its first mint with `PROTEUS_INITIAL_MINT=1`. The variable has an effect only when the slot has neither a state file nor a stable config link, and `rotate-slot.sh` ignores it in the overlay file, so no scheduled, manual, or health rotation can use the fallback. While the attempts run, the script holds on to the best rejected candidate that had a working tunnel. An exit that was only too slow ranks above one that failed the reputation probe. Among those, the one with the fewest failed mandatory checks (blocks and errors together) wins, then the one with the higher known throughput, and on a tie the earlier one. A candidate that ended in a transient failure, or on which no site answered, is not eligible. When no candidate passes, the held one is promoted. Its `.meta` file gets the line `PROVISIONAL=` with one or more of the reasons `speed`, `canary`, `youtube`, and `check` (any other mandatory check). The ledger keeps the gate's `fail`, and the promotion is recorded as `fail` as well, so the exit never counts as known-good. The Cloudflare verdict file says what the gate saw. The slot skips the drain, because it has no clients. The next strict promotion rewrites `.meta` without the line.

**Endpoint-collision dedup**: after mint, `rotate-slot.sh` parses the new
config's `Endpoint = X.X.X.X:51820` line and compares against
`WG_ENDPOINT_IP=` in every sibling `proton-N.state` file. On match, the
mint is discarded and the attempt is counted as a failure (the existing
5-retry loop handles it). Reason: two slots on the same Proton physical
server share an exit IP (privacy regression) AND share exit-side flow-
state, which silently degrades the warmup keepalive and reintroduces
cold-SYN drops. See `gotchas.md` → "Two slots on the same Proton physical
server degrade each other" for the full story.

**On client keypair freshness**: an earlier version of this design assumed
each `proton-mint` call would register a fresh client pubkey with Proton.
In practice the Proton API at `/vpn/v1/certificate` accepts a fresh pubkey
in the request body and signs a cert for it, but does NOT register that
pubkey with the WG edge — handshakes from a freshly-minted key fail.
`proton-mint` therefore reuses the account's pre-registered WG keypair
across all mints; only the chosen server endpoint changes per rotation
(see the comment block in `proton-mint` line ~131). Unlinkability across
rotations comes from the changing exit IP — and from the endpoint-collision
dedup above ensuring rotations actually produce a different IP — NOT from
a per-rotation client pubkey.

**Why 5 rotation attempts per timer fire**: mint latency is ~2-4s, handshake ~1-3s, probes ~5-15s. Five attempts is ~2 minutes worst-case, which is well inside `RandomizedDelaySec=12h`. Gives tolerance to a bad-reputation exit without aborting the daily rotation entirely.

## Drain, probation, and return during a rotation

A promotion rebuilds the slot's namespace around the new exit (see "Rotation lifecycle"), so every connection still on the slot breaks at that moment, and a client pinned to the slot comes back with a new exit IP. A rotation therefore drains its slot first. The dispatcher gives the slot no new clients and moves the slot's clients to a slot that fails no check. After the rotation ends, it keeps new clients away until the exit the slot now holds has passed the same checks as the other slots, and then it moves the clients back. `operations.md`, "Drain, probation, and return", has the files, the journal lines, and the knobs.

### States and files

A slot is in one of three states. It is live in normal service, draining while its rotation unit runs, and in probation after the rotation ends, until the dispatcher verifies the slot's exit or a deadline passes. A slot that is draining or in probation is called excluded. Every end of a rotation leads to probation: a promotion (outcome `promoted`), a run that found no promotable candidate and kept the old exit (`all-fail`), and a run that was stopped or failed part-way (`killed`). The old exit after an all-fail is judged like a new one, because it may be the exit that failed a check and triggered the rotation.

The state lives in small `KEY=value` files under `/run/proteus/drain` (override `PROTEUS_DRAIN_DIR`). Each file has one writer, is replaced through a temporary file and a rename, and is parsed rather than sourced. `/run` is tmpfs, so a reboot leaves every slot live.

- `<slot>.marker` belongs to the rotation unit. `rotate-slot.sh` writes it as draining once the run has passed the pause check, and rewrites it as probation when the run ends: at the promotion, in its EXIT trap, or, after a SIGKILL, through the unit's `ExecStopPost=-/etc/proteus/bin/drainlib.sh --finish %i`. systemd gives `ExecStopPost` the run's `INVOCATION_ID`, so it finishes only the marker of its own run; a start that stopped at the pause check cannot end the drain of a manual run outside systemd. Its fields are `ID` (the unit's `INVOCATION_ID`, or `<epoch>-<pid>` for a run outside systemd), `SLOT`, `TRIGGER`, `PHASE`, `DRAIN_AT`, `SINCE` (the second at which the new exit took over after a promotion, or at which the run ended when the old exit stayed), `OUTCOME`, `DEADLINE`, and `RETURN`. The shell functions that write and read it are in `etc/proteus/bin/drainlib.sh`.
- `<slot>.done` belongs to the dispatcher. It closes the marker whose `ID` it carries, with `RESULT=verified` or `RESULT=expired`. A new rotation writes a marker with a new `ID`, so an old `.done` never closes it.
- `/run/proteus/drain-ledger.json` (mode 0600, outside the drain directory) also belongs to the dispatcher. It records each client host that was moved off an excluded slot, with the mark of that home slot, so that the host can be moved back.

A marker stops excluding its slot at its `DEADLINE` without any write. The deadline is 2820 s after the drain began while the slot drains (the unit's 45-minute start timeout plus 120 s), and 1800 s after `SINCE` in probation. The dispatcher also ignores a marker that fails to parse or that names a time too far ahead (`DRAIN_AT` or `SINCE` more than 300 s in the future, or `DEADLINE` more than 3600 s away), so a corrupt file or a clock step leaves the slot live.

### New clients

`pick()` removes the excluded slots from the candidate list before `pick_distributed` and its two fallbacks see it (`prefer_not_excluded` in `dispatcher_logic.py`). When every candidate is excluded, it keeps the slots in probation, and when that leaves none it keeps them all, because an unverified new exit is better than one about to be rebuilt, and any exit is better than a dropped flow. A group of candidates counts only when at least one of its slots is not degraded, because a degraded exit passes no traffic. When every slot that is not draining is degraded, for example during a Proton outage that left the other slots in probation after an all-fail rotation, the healthy draining slot stays in the list and `pick_distributed` chooses it. A slot that only fails a check (cf or playability) is not degraded, so new clients still avoid a rotating slot while such a slot exists. The filter costs one `stat` of the drain directory per decision, and the files are read again only when the directory changes. A failure in the filter keeps the full list, so a broken file costs the drain and never a flow.

### The sweep

While a slot is excluded and another slot is a good target, the drain step deletes every `@vpn_dispatch` entry on the excluded slot's mark, then every `@source_pin` entry on it. A good target is a slot that is not excluded, is not degraded, has a score at most 120 s old, is cf ok when the Cloudflare tier is mandatory, and is playable, so it survives every filter of `pick_distributed`. The next new connection from a swept host goes back to the queue, and `pick()` places it on a slot that fails no check. The destinations go first because the ruleset reads `@source_pin` first: a host whose pin went first would, for a moment, reach its known destinations through the draining slot without passing the queue.

Before it deletes the pins, the step adds a ledger row for each pinned host whose marker says `RETURN=on`. A host that already has a row keeps it, so a host moved off two slots in turn still returns to the first, and no row is added once the ledger holds 256 rows (the size of `@source_pin`). Destination entries, including all trusted traffic from `wg-udm`, are never recorded; their next connections are placed per destination as usual. When no slot is a good target, nothing is swept, so the slot's clients stay on it as they did before the drain existed, and only new clients avoid it.

### The probation verdict

For each slot in probation, `probation_verdict` in `dispatcher_logic.py` checks four conditions, and its log line names the ones still missing.

- `warm`: the health file says `STATUS=ok`; the time from the later of `OK_SINCE` and `SINCE` to the last pass is at least 20 s; the score is at most 120 s old; the latency ring holds at least two samples (`LAT_SAMPLES`); and after a promotion, the health file's `EXIT_EPOCH` equals `SINCE`, so the samples come from the new exit.
- `score`: the composite score reaches `SCORE_FLOOR` (70), unless no slot that is not excluded has a fresh score at the floor either.
- `play`: a `PLAYABLE=yes` verdict from a fetch that started at or after `SINCE`. The condition is waived when `slot-warmup.sh` reports `PLAYABILITY=off` in `.checks-enabled`.
- `cf`: when the Cloudflare tier is mandatory, `CF_CLEAN=yes` written at or after the slot's exit epoch. The rotation gate writes its canary verdict for the same server right after the promotion, and that verdict satisfies the condition. With `PROTEUS_LIVECHECK=off`, the condition falls back to the ordinary cf ok rule.

When all four hold, the dispatcher writes `.done` with `RESULT=verified`, and new clients may use the slot again. At the deadline it writes `RESULT=expired` with a warning that names what was missing. New clients may then use the slot again, but no host is moved back to it.

### The return

A ledger row is kept while its home slot is excluded. Once the home is verified, the drain step looks up the host's pin. A host with no pin left, or one already pinned to its home, is left alone, and any other host loses its pin and gets a new one on the home mark. The row is then dropped. Rows whose home expired, lost its marker, or left the slot list, and rows older than `PROTEUS_PIN_TTL_S`, are dropped without a move, and `pick()` places those hosts like any other. Open connections keep the exit they have through conntrack, and only new connections follow the pin.

### Cadence and restarts

The janitor thread wakes every second. It still runs its full pass every 60 s, counted from the end of the previous pass, because the drain of a stopped slot (`_drainable_marks`) compares two reads that far apart. Between passes it runs only the drain step: at once when the drain directory changes, and every 5 s while a marker is open, so a probation is judged within seconds of passing. The full pass runs the drain step before its own eviction, so the hosts of a slot that degraded mid-drain are recorded before the eviction removes their pins. The markers, the `.done` files, and the ledger are files, so a restarted dispatcher carries on where the old one stopped.

### The rotation and the warmup

`rotate-slot.sh` writes the draining marker after it reads the trigger and checks the pause flag, so a paused run leaves no marker. It sends no SIGHUP for the marker, because the janitor notices the change within a second. Before the promotion it waits until `PROTEUS_DRAIN_SETTLE_S` (30 s) have passed since the drain began, so the dispatcher has moved the slot's clients before the namespace is rebuilt. Most rotations take minutes, so the wait is usually zero. As soon as `vpnns-up.sh` returns, the script writes the exit epoch and rewrites the marker as probation with that second as `SINCE`.

`slot-warmup.sh` ties its health data to the exit it measured:

- A warm pass that started before the exit epoch straddled the promotion, so it is dropped. An epoch later than the current time is a clock stepped back past the promotion, not a promotion, so the pass is written; otherwise the slot's health would stay frozen until the clock caught up. The first pass on a new exit restarts the fail streak, clears `OK_SINCE`, and deletes the latency and loss histories, so the verdict counts only samples of the new exit.
- A playability fetch is not started while the slot's rotation unit runs. Its result is discarded when the exit changed during the fetch: the unit started, the exit IP in the slot's `.meta` file changed, or the exit epoch moved past the start of the fetch (an epoch in the future is a clock step and discards nothing). Each verdict carries `STARTED_AT` and `EXIT_IP`.
- A slot in probation gets up to three quick playability fetches, 60 s apart, once a warm pass has reached the exit, because its round-robin turn can be about 17 minutes away with five slots. They stop once a fresh `PLAYABLE=yes` exists, and they count toward the existing two-failure rule for playability rotations. A playability check does not rotate a promoted exit in its first 10 minutes on probation, because a YouTube block often clears by itself. Rotations started by a playability check or a live check are also at least an hour apart per slot, with one exception: a promoted exit that fails twice in a row in probation may be replaced 10 minutes after it took over (`PROTEUS_PLAYABILITY_PROBATION_RETRY`), and an extra fetch runs at that point to decide it. A rotation that kept the old exit (all-fail or killed) waits the full hour, so a search that found no playable server is not repeated early.
- Each pass writes `.checks-enabled`, so the dispatcher knows which checks are switched off.

The drain changes no ruleset, route, or blackhole sentinel. The dispatcher only deletes map entries and re-pins a host to the mark of a verified slot in its list, so the kill switch and fail-closed dispatch work as before. `PROTEUS_DRAIN=off` turns the drain off from the next rotation.

## Stickiness vs rotation — why they coexist cleanly

Both sticky maps (`@source_pin`: `saddr → mark`, `@vpn_dispatch`: `daddr → mark`) map to a **mark**, not to an endpoint. Rotation replaces the endpoint (WG peer) associated with a mark but leaves the mark itself alone. When nothing is swept (`PROTEUS_DRAIN=off`, or no other slot is a good target), the entries survive the rotation. Taking the destination map as the example:

- A flow to destination D got mark 3 this morning, went through the proton-3 slot.
- Midday, proton-3 rotates to a new Proton exit. `@vpn_dispatch[D] = 3` is untouched.
- A new flow to D this afternoon still maps to mark 3 → now goes out the new exit.
- Same destination, same slot, but a different IP on the exit side — the user's per-destination consistency is preserved semantically (same "lane") without pinning to a specific exit IP.

With the drain on, the dispatcher deletes the slot's entries before the promotion and re-pins the moved hosts once the new exit is verified. The stable mark is what lets the return be a plain re-pin to the same mark.

Conntrack keeps an open flow on its slot when the map entry expires or is swept: `meta mark set ct mark` in `prerouting_mangle` restores the mark from the flow's own ct state. That does not carry a flow across a promotion, because the rebuild replaces the slot's namespace (see `gotchas.md`, "Long-lived flows still break at a promotion").

## Web UI

`proteus-ui.service` is an unprivileged Python-stdlib TLS daemon (`ThreadingHTTPServer` wrapped in
an `ssl.SSLContext`) listening on `UI_PORT` (default 8443). Who reaches it is decided by the input
chain: `proteus-ui-mgmt` accepts `LAN_MGMT` plus `UI_MGMT_EXTRA` (one extra CIDR, e.g. a trusted
VLAN) on the management interface, and `proteus-ui-client` adds the client VLAN only when the
installer renders it (`UI_CLIENT_VLAN_ACCESS=yes`; the default is `no`). Nothing accepts the UI port
on `wg-udm`. It runs as system user `proteus-ui` with an empty `CapabilityBoundingSet` and
`NoNewPrivileges=yes`, and never writes production state directly: it reads the per-slot
`.state`/`.meta` files, the slot-health files, and the `/run/proteus` snapshots
(`dispatcher-status.json`, `rotation-history.jsonl`) through group membership, and reads timer
schedules via unprivileged `systemctl show`. Every mutation (set a knob, force a rotation,
pause/resume auto-rotation, restart the dispatcher) goes out as one JSON line to
`proteus-ui-apply`'s unix socket; the daemon itself has no path to root.

`proteus-ui-apply.socket` / `.service` is the privileged broker on the other side of that socket,
`/run/proteus/apply.sock` (mode 0660, group `proteus-ui`), socket-activated so root code only
runs on demand. It's the sole writer of `/etc/proteus/proteus-local.env`, the rotation-paused flag
file, the `proteus-rotate-slot@.timer` drop-in, and the manual-rotation trigger files under
`/run/proteus`. It validates every command against a fixed schema (ranges, not just types) and
builds argv arrays directly, no shell on any input path, so the unprivileged daemon is untrusted
from the broker's point of view. It's the same trust boundary sudo would give, without a sudoers
file.

`/run/proteus` (tmpfiles.d) and `/etc/proteus/state` are SETGID group `proteus-ui` (mode 2750), so
files written by the root-run dispatcher and rotation scripts inherit the group automatically;
no `CAP_CHOWN` needed on either side.

## Boot ordering

`proteus-routeguard.service` arms the catch rule and the ingress sink and `nftables.service` loads the ruleset, both before `network-pre.target` and neither waiting for the other, so a ruleset that fails to load still leaves the routing layer in place before any interface is up (the sink needs `PROTEUS_CLIENT_IFACE` for that: the client address does not exist yet) → `proteus-dns-tunnel.service` brings up dns-6 → `unbound.service` starts (Before relationship) → `proteus-proton@proton-{1..5}.service` bring up the rotating slots (each `ExecStart=vpnns-up.sh %i /etc/proteus/wg/proton/auto/%i.conf`, Before=`proteus-dispatcher.service`) → `proteus-dispatcher.service` binds NFQUEUE 0 with the 5-slot pool loaded. `proteus-proton-api-whitelist.service` and `repopulate-wg-peers.sh` refresh the sets that `flush ruleset` empties. nftables.service also carries the proteus drop-in (`nftables.service.d/proteus.conf`): stop runs no flush, and after every start or reload `proteus-nft-repopulate.sh` queues the set refills. At boot the helper normally sees `initializing` and queues nothing, leaving the refills to the boot order; its job is a later `systemctl restart` or `reload`, including the package's try-restart on upgrade. `proteus-slot-warmup.timer` starts 45s after boot (once the pool is up) and fires every 10s to keep Proton's exit-side flow state warm.

`proteus-ui-apply.socket` is `WantedBy=sockets.target`, independent of the dispatch chain above:
it just listens, so it's always ready even before the broker service itself has run once.
`proteus-ui.service` (`After=`/`Wants=proteus-ui-apply.socket`) starts in parallel with the rest of
boot; the installer enables it but the service itself refuses to start until a passphrase has been
set (see `operations.md`), so on a freshly installed or freshly rebooted box it's expected to sit
in `systemctl --failed` until `proteus-ui-passwd` runs.

The `proton-N.conf` stable symlink is what `proteus-proton@.service` reads — `rotate-slot.sh` updates it on every successful promotion, so the next boot always picks up the most recently promoted config for each slot.

## Forward-chain ordering vs asymmetric client-to-mgmt flows

The VM is the default gateway for the client VLAN (172.16.1.0/24). The upstream switch (UniFi) also has an interface on that VLAN as the DHCP server, so when a host on the mgmt LAN (10.0.0.0/24) SSHes into a VLAN client, UniFi short-cuts the forward path directly to the VLAN — the VM never sees the SYN. The SYN-ACK, however, leaves the VLAN client through its default gateway (us) and has to forward out ens18 toward UniFi → mgmt.

From the VM's conntrack perspective this is a SYN-ACK with no prior SYN in the state table, which gets classified `ct state invalid` and would be dropped by the default hygiene rule. To allow the legitimate VLAN→RFC1918 transit, the forward chain places the `client-to-private` accept **before** `ct state invalid drop`. Internet-bound flows still hit the invalid drop after that, so the kill-switch story is intact; only RFC1918 transit is exempt.

UniFi won't let us install a non-/32 route via 172.16.1.5 (it holds the /24 for DHCP), so symmetric routing at the upstream isn't available. The forward-chain reorder is the pragmatic workaround.

## Cold-tunnel warmup

Observed behavior (empirical, confirmed with tcpdump on v-proton-N and wg0 inside the ns): if a Proton slot has no user-plane TCP activity for ~25-35s, the first SYN on the next client flow is silently dropped upstream of the WG tunnel, even though the WG handshake is fresh (PersistentKeepalive=25 keeps the *transport* alive; Proton's *exit-side* NAT/flow-state decays independently). TCP retries fix it in 2-20s at the cost of user-visible first-hit latency.

`proteus-slot-warmup.service` fires every 10s (timer + 2s accuracy jitter). Each pass issues parallel `curl -I https://proton.me/` against every slot in the rotating pool (`^proton-\d+$`, matches the dispatcher filter, skips dns-6 and `-s` staging). proton.me is chosen because it's operated by Proton — they already see our WG handshake every 25s, so this keepalive adds no third-party correlation.

Parallelization matters. With a serial loop, a pass over 5 cold slots took ~20s (5 × 4s timeout), pushing per-slot re-hit interval past the cold threshold. Backgrounding the curls and `wait`-ing bounds wall time to the slowest single slot, so every slot gets refreshed every ~10s regardless of how many are momentarily cold.

Measured effect on fresh client connections (LXC curl to 8 unique public hostnames, sampled post-warmup steady-state): 7/8 under 200ms TCP connect. Before the warmup, the same test had all 5-8 destinations in the 2-20s range. The remaining occasional slow hit is tolerable — it lines up with Proton's 30-35s cold-cycle hitting the exact instant a client SYN goes out.
