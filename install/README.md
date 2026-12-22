# install/ — gateway installer quickstart

Stands up the L3-gateway proteus proxy on a fresh Debian/Ubuntu VM from one
config file, with a preflight doctor and an SSH-lockout apply guard.

## Prerequisite

This box must already be the client VLAN's default gateway — point the
VLAN's gateway at the chosen `CLIENT_GW_IP` (the upstream router, for example
a UniFi gateway, still runs DHCP for the VLAN; the installer does not touch DHCP).

The Proton account needs a paid Proton VPN plan with `SLOT_COUNT` + 2 free
connections: one for each rotating slot and one for the DNS tunnel.

## Steps

```bash
cp install/proteus.conf.example install/proteus.conf
$EDITOR install/proteus.conf              # set MGMT_IFACE, CLIENT_IFACE, CIDRs, etc.

sudo ./install/install.sh --check          # read-only preflight doctor
sudo ./install/install.sh                  # doctor -> deps -> render -> apply, then stops
```

The wizard, `sudo ./install/proteus`, asks for the eight settings that depend on
the site and writes them to `install/proteus.conf`. When the file exists, its
values are the defaults, every other line stays as it is, and the previous
version is saved next to it as `proteus.conf.bak-<time>`.

The doctor fails when the SSH session that runs the installer would not survive
the new ruleset, which accepts SSH only over IPv4, on port 22 of `MGMT_IFACE`,
from a private (RFC 1918) address. Other sessions that would be cut are a
warning.

The doctor also downloads up to 25 MB from `speed.cloudflare.com`, for at most
15 seconds, to measure the line. When the line is slower than about 1.3 times
`STREAMING_MIN_MBPS`, the doctor warns and names a value that fits. The warning
does not stop the install.

The bare run deliberately stops after apply: nothing is minted, enabled or
started until you confirm you can still reach the box.

The apply phase snapshots the current nftables ruleset and arms a revert
timer (`NFT_REVERT_SECONDS`, default 900s) before loading the new one. If
the new ruleset locks you out or breaks something, it reverts on its own —
no action needed. The revert reloads the old ruleset and puts the previous
`/etc/nftables.conf` back, so a reboot afterwards does not bring the new one
back. (On Debian that previous file is usually the nftables package's stock
accept-all table; a box that had no `/etc/nftables.conf` keeps the new file.)
If the revert has already fired, `--confirm` refuses and says so: re-run the
install. If the
current ruleset cannot be listed, the apply stops before arming anything.
Once the new ruleset has loaded, the apply installs the kernel settings in
`etc/sysctl.d/` under the same names in `/etc/sysctl.d/` (so a hand-made
`90-proxy-hardening.conf` is replaced), loads them with `sysctl -p`, and
writes `99-proteus.conf`. The revert leaves those files in place. The apply
warns when a sysctl.d file that sorts after these sets one of their keys to
another value: the box runs the installer's value until the next reboot and
the other one after it.
If everything looks right (you still have SSH, and once bootstrapped, client
egress), cancel the timer:

```bash
sudo ./install/install.sh --confirm        # cancels the revert, then runs Proton
                                           # login -> fit check -> initial
                                           # mint -> enable services -> verify
```

The fit check asks Proton what the account and `PROTON_COUNTRY` offer, before
any key is registered. It stops the install when the account is a free one, or
when the country has no usable server. It warns when the country has fewer
servers than `SLOT_COUNT` + 1, or when the plan allows fewer connections than
`SLOT_COUNT` + 2. After a stop, the confirmed ruleset stays in place, and it
loads again at every boot. Upgrade the plan or edit `install/proteus.conf`,
then run `sudo ./install/install.sh --confirm` again. It finds no revert timer
to cancel, takes over `PROTON_COUNTRY`, `STREAMING_MIN_MBPS`, and `SLOT_COUNT`
from the edited file, and goes on. A change to any other setting needs a full
run without `--confirm` first. A value for the country or the speed that was
set in the web UI still wins over `proteus.conf`.

Initial mint runs the full rotation pipeline for every slot plus the DNS
tunnel, so `--confirm` takes a couple of minutes per slot, or up to 25 minutes
for a slot whose candidates are rejected one after another. When none of them
passes, the slot takes the best one that had a working tunnel, as a provisional
exit. A slot whose provisional exit failed a Cloudflare canary is tried once more,
because a canary site that blocked every server so far is set aside by then. The last lines of the phase count the provisional and the empty slots and
say what to do (see `operations.md`, "Provisional exits").

`--render` stops one phase earlier than a bare run: doctor + deps + render +
diff, nothing applied. It is not read-only — the deps phase apt-installs
packages. `--check` is the read-only one.

## The one interactive step

Proton VPN requires a one-time interactive login (username/password/TOTP)
to mint the SSO refresh token. The bootstrap phase, which runs under
`--confirm`, skips this automatically if a valid session already exists;
otherwise it prompts once, then every subsequent run and rotation is
unattended.
