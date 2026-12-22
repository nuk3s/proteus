<p align="center">
  <img src="docs/banner.png" alt="Proteus: a new face for every device" width="820">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/gateway-transparent%20L3-E0883C?style=flat-square&labelColor=1B1815">
  <img src="https://img.shields.io/badge/tunnels-Proton%20WireGuard-D7A55F?style=flat-square&labelColor=1B1815">
  <img src="https://img.shields.io/badge/OS-Debian%2013-7E7A46?style=flat-square&labelColor=1B1815">
  <img src="https://img.shields.io/badge/tests-2895%20passing-7E8A4E?style=flat-square&labelColor=1B1815">
  <img src="https://img.shields.io/badge/deps-bash%20%2B%20python3-8F8A7A?style=flat-square&labelColor=1B1815">
</p>

Proteus is a transparent gateway for a whole VLAN. Point a VLAN's default route at it and every device behind it leaves for the internet through a rotating set of Proton WireGuard exits. Each device gets pinned to its own healthy exit, a slow or flagged exit is swapped out before you notice, and if a tunnel drops, nothing leaks — traffic that can't reach its assigned exit is dropped, not sent in the clear.

No client software, no per-device config. The devices think they have a normal gateway.

<p align="center">
  <img src="docs/demo.gif" alt="Proteus setup wizard walkthrough" width="820">
</p>

## Try the walkthrough

The wizard runs the whole setup, and it has a demo mode that changes nothing on your machine:

```bash
git clone https://github.com/nuk3s/proteus.git && cd proteus
./install/proteus --demo      # cinematic walkthrough: no root, changes nothing
```

That is the recording above. When you're ready to install for real on a fresh Debian 13 box:

```bash
sudo ./install/proteus         # config → preflight → apply → go-live, guided
```

The plain scripted path is in `install/README.md`: `install.sh --check`, then `install.sh`, then `install.sh --confirm`.

## How it works

<p align="center">
  <img src="docs/architecture.png" alt="Proteus data path" width="900">
</p>

Each exit lives in its own network namespace with a single WireGuard interface. A namespace can only reach the internet through its tunnel, so a dead tunnel means no egress for that slot rather than a leak. A dispatcher on `NFQUEUE 0` decides which slot a new flow takes: it pins a source to a slot, keeps that flow sticky through a conntrack mark, and skips any slot that warmup has marked unhealthy. DNS gets its own dedicated tunnel so name lookups don't ride the rotating pool and don't fall back to the clear.

A minted exit has to earn its place. Rotation stages the new tunnel in a parallel namespace, waits for the handshake, checks egress, runs a reputation probe (is this IP blocked by the sites people actually use?), and measures throughput against a streaming floor. Only an exit that clears all of that gets promoted, and the old exit stays up until its replacement has passed every gate.

The first mint of a new install makes one exception, because a new slot has no old exit to keep. When no candidate passes every gate, the slot takes the best candidate that had a working tunnel, and the exit is marked provisional with the reasons. Later rotations are strict again, so a provisional exit stays only until a candidate passes. `operations.md` describes how to find and replace such an exit.

A rotation also moves the slot's devices out of the way first. When it starts, the slot gets no new clients, and the dispatcher moves the devices pinned to it to another slot, provided that one passes every check. After the swap, the slot stays out of use until its new exit has passed the score, Cloudflare, and YouTube playability checks, and then its devices move back. If the new exit does not pass within 30 minutes, those devices stay where they are. Connections still open on the slot at the moment of the swap break and have to reconnect.

Candidates are drawn from the nearest city first, judged by the score that Proton's server list gives each server, and Proton's Ultra servers go first within a city. Servers that Proton flags for streaming are preferred. In a country with fewer than 20 of them, the other servers are candidates too, after every flagged one that has not failed recently.

## Control panel

A passphrase-gated web UI on `:8443` (TLS, self-signed by the installer) shows what every slot
is doing and exposes the tuning knobs without editing files on the box.

<p align="center">
  <img src="docs/ui-overview.png" alt="Proteus overview: five exits with their checks, speeds, and devices, one of them being checked after a rotation, and the recent changes" width="880">
</p>

The page opens with a sentence that says how many exits take new devices, and it names each exit
that does not and why. Below it, each exit has a row with its Proton server and live address, the
checks it passes, its health score (0 to 100), latency, jitter, speed, and packet loss, the devices
on it, and the time until it changes server. During a rotation, the devices appear on the exits
they moved to, marked with the exit they came from. The dedicated DNS tunnel and a list of recent
changes follow.

Settings has a page each for the health checks, the quality gates, rotation, the exit country and
DNS, the device network, the router tunnel, and advanced tuning. Each setting has a plain
description, its default, and the time at which a change takes effect.

<p align="center">
  <img src="docs/ui-settings.png" alt="Proteus settings: the quality gates page" width="880">
</p>

Health checks are the interesting part. A candidate exit is probed in a throwaway tunnel *before*
promotion, and a check can assert on page content rather than just an HTTP status — which is the
only way to catch a streaming service that answers `200` from an exit it will not actually serve
video to. Mandatory checks reject the exit, and advisory ones are only recorded, with one
exception: a Cloudflare block page on any check flags the exit under the cf ok rule below.

<p align="center">
  <img src="docs/ui-login.png" alt="Proteus login" width="620">
</p>

Screenshots are rendered from synthetic data: exit addresses are RFC 5737 documentation ranges,
client addresses are the project's default RFC 1918 client VLAN (`172.16.1.0/24`).

## The cf ok rule

Many sites sit behind Cloudflare. Cloudflare scores the address a request comes from. When it does
not trust a VPN exit, it shows a challenge page or a block page in place of the site. For a device
on the VLAN that exit is broken, even if its latency and throughput are good.

Proteus checks for this. It loads a few canary sites that sit behind Cloudflare (Discord,
DigitalOcean and Patreon by default, set in `/etc/proteus/canaries.json`). It does this from every
candidate exit before promotion, and from each live exit in turn, about every 17 minutes with five
tunnels. An exit is "cf ok" when no canary challenges or blocks it. The panel shows the
result for each exit: "passes", the number of sites that flagged it, or "not checked yet".

The setting is "Require the Cloudflare check" under Quality gates (`PROTEUS_CF_TIER`). It is on by default
(`mandatory`):

- A candidate that fails a canary is never promoted, except by the first mint of a new install. If
  no candidate passes, the rotation ends and the current exit stays.
- When a live tunnel is flagged, it gets no new clients from that moment. Devices already pinned to
  it stay until a rotation starts, which moves them to a tunnel that passes every check, if there
  is one, and back once the new exit has passed too.
- A flag gets a second check at the next live-check turn, about three and a half minutes later.
  Two flags in a row start a rotation, at most one per tunnel per hour.
- If no tunnel is cf ok, new clients still get a tunnel and the panel says so at the top. A flagged
  exit is better than no connection.
- The rule also covers the operator's own health checks, whether advisory or mandatory. When the
  site behind one of those checks answers with a Cloudflare error page, the exit counts as
  flagged, exactly as for a canary. Error 1005 means that the site has banned the exit's whole
  network, and error 1020 means that one of the site's own firewall rules blocked the request.
  Any other answer is judged by the check's own tier, so on an advisory check a managed challenge
  (a Cloudflare check page that a normal browser passes on its own) or a plain 403 is only
  recorded. When a check's site has blocked every exit through Cloudflare, with at least 8
  different exits blocked in 24 hours and none let through, the cf ok rule ignores that check,
  because no rotation could find an exit that passes it. If a check's site has let fewer exits
  through in the last 24 hours than there are tunnels, a tunnel that the site blocks stays
  flagged, but the live rotation that the block would start is held back until enough exits get
  through again, as it is for a canary.

Set it to `advisory` and the canaries still run and the panel still shows the results, but nothing acts on
them. Use that while you tune your own canary list, or if your exits cannot meet the standard.
The default canaries were chosen from tests on exits in the United States, and exits in another
country may fail them more often. If rotations there keep ending without a new exit, switch to
`advisory` or replace the list.

I made it the default because the measurements showed the margin to do it. Until October 2026 a
fallback called step-down promoted the best candidate that failed only the canaries when no clean
one turned up. I needed it while I calibrated the canaries and did not know yet how many Proton
exits could pass. In the 25 days before the change, step-down promoted 5 flagged exits, the last
one on 24 September. About 90 different exits met the standard in a week, against a target pool of
20. Each tunnel was flagged for 0.2 to 1.8 percent of that week. So step-down is gone: if no clean
exit turns up, I want the rotation to fail and say so. The off switch stays for a setup where the
standard is out of reach.

A flag alone does not move the devices already pinned to a tunnel, because a site can end a session
when the address behind it changes. They move when the rotation starts, and connections that are
already open keep the old exit until the swap. The second check is there for the same reason: some
challenges clear on the next request, and a rotation on a single flag would move those devices for
nothing.

## What keeps it from stranding you

The install is the dangerous part. It rewrites the firewall and routing on a box you may only reach over SSH. Proteus assumes that and builds in the recovery.

- **Preflight doctor:** before anything changes, it checks that you have two NICs, that IP forwarding is available, that no conflicting namespaces exist, and that the SSH session you're on right now sits inside the management subnet the new rules will keep open. If applying the ruleset would lock you out, it refuses and tells you why.
- **Auto-reverting apply:** the kill-switch and routing go in behind a self-cancelling timer. You open a second SSH session to confirm you still have access; if you can't, you do nothing and the box rolls back to its previous ruleset on its own. Only after you confirm does the install commit.
- **The kill-switch itself:** the main namespace can talk to RFC1918, its WireGuard peers, the Proton control API, NTP, and apt, and nothing else. Every real flow is forced through a tunnel namespace or dropped.

These guardrails came from getting bitten in testing.

## Under the hood

Everything installs under `/etc/proteus/` and runs as `proteus-*` systemd units. The pieces that do the work:

| Component | Job |
|-----------|-----|
| `dispatcher.py` | NFQUEUE consumer. Per-source pinning, conntrack-backed stickiness, slot selection that skips unhealthy and flagged exits. Moves devices off a rotating slot and back once its new exit passes. |
| `rotate-slot.sh` | Mint → stage → handshake → egress → reputation and canaries → streaming gate → promote, up to 8 verdict attempts. The old exit stays up until the new one passes. |
| `proton-mint` | Registers a WireGuard key against a cached Proton session and picks a server in the configured country, nearest city first, with a preference for servers that Proton flags for streaming. |
| `slot-warmup.sh` | Keeps each exit's Proton-side flow state warm, scores slots on latency, jitter, packet loss and throughput, and re-checks the canaries on live exits. Triggers an unscheduled rotation for a slot that keeps failing. |
| `rotate-dns.sh` / `dns-latency-check.sh` | Run and health-check the dedicated DNS tunnel; re-mint it when the DNS path degrades. |
| `proteus-egress-gate.sh` / `proteus-nft-failsafe.sh` | Keep the network down at boot unless a default-drop ruleset is loaded, and load a minimal one in case the main ruleset fails. |
| nftables kill-switch | Default-drop egress with a narrow allow-list, plus the `@vpn_dispatch` / `@wg_peers` / `@proton_api` sets the dispatcher and rotation maintain. |

Slot `N` uses fwmark `N`, routing table `100+N`, and transit `/30` `172.31.N.0/30`; the DNS tunnel takes index 99. Dispatch entries reference fwmarks, not endpoints, so routing follows a promotion instantly; established connections on the swapped slot re-emerge from the new exit and reconnect.

## Requirements

- Debian 13 (trixie) or another apt + systemd distro. Debian 13 ships the Proton library (`python3-proton-vpn-api-core`) in `main`; on other distros the installer adds Proton's official repo.
- Two network interfaces: one for management, one facing the client VLAN.
- An upstream router that keeps the client VLAN off the internet except through Proteus. Proteus protects only the traffic sent to it. If the router also has an address on the client VLAN (a router that runs DHCP there usually does), block forwarding from that VLAN to the internet on the router, and send no IPv6 router advertisements on that VLAN. Otherwise a device that picks the router as its gateway, or takes IPv6 from it, goes around Proteus. `gotchas.md` shows how to check both.
- A paid Proton VPN plan. A free account is not enough, and the installer stops before it registers any key when it finds one. The one-time login prompts for 2FA; after that, minting is unattended.
- Enough free connections on that plan. Proteus registers `SLOT_COUNT` + 2 devices with Proton: one for each rotating slot, one for the DNS tunnel, and one that tests new servers during a rotation. Each of them counts against the plan's limit of simultaneous connections. With the default of five slots that makes seven. Rotations still work when the plan has no room for the last one, but the exit being replaced then loses traffic while new servers are tested.
- A line faster than the slowest exit Proteus should accept. An exit must reach `STREAMING_MIN_MBPS` (25 by default) through the line, so the preflight measures the line and names a lower value when the default does not fit. On a slow line, about half of the measured speed is a reasonable value.
- About 3.6 GB of traffic a day for the regular speed probes. One 25 MB download runs every ten minutes, on one slot at a time, so the total does not depend on the number of slots. Rotations add about 50 MB for each candidate that reaches the speed test. `PROTEUS_THROUGHPUT_CHECK=off` in `/etc/proteus/proteus-local.env` stops the regular probes.
- Root on the target. The wizard's `--demo` needs neither root nor an account.

## Development

The tests need no root, no gateway, and no Proton account. On Debian 13:

```bash
sudo apt install curl gettext-base git iproute2 nftables nodejs openssl procps python3 python3-cryptography \
  python3-netfilterqueue python3-pytest python3-scapy rsync systemd wireguard-tools
tests/run.sh             # everything, in about two minutes
tests/run.sh drain       # only the files whose name contains "drain"
```

A test that needs something the machine does not allow, such as unprivileged network namespaces,
says that it was skipped. The same suite runs on GitHub for every push and pull request.

`python3 scripts/ui-preview.py` serves the control panel on `http://127.0.0.1:8080` with made-up
data, and "Rotate now" plays a short rotation. The page is a single file, `etc/proteus/ui/index.html`,
with no build step, so a reload shows an edit.

The files under `etc/` are those of a gateway that was set up before the installer existed. They name
the DNS tunnel `dns-6` and use index 6 for it, while a new installation renders the files in
`install/templates/` and gets `dns` and index 99. Code reads the name and the index from
`/etc/proteus/proteus.env`.

## Notes

Proteus is an independent project and isn't affiliated with or endorsed by Proton AG. It uses Proton VPN through the same client library Proton's own Linux app uses.
