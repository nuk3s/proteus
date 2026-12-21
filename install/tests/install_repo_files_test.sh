#!/usr/bin/env bash
# install/tests/install_repo_files_test.sh
#
# Two files make `systemctl restart nftables` safe on a proteus box: the
# nftables.service drop-in (no flush on stop, a set refill after every start
# and reload) and the helper it calls. Neither has a template, so the installer
# copies both from etc/ in install_repo_files. If either stops being installed,
# a fresh box silently goes back to Debian's flush-then-reload restart, or runs
# a drop-in whose helper is missing. `install` is stubbed, so nothing here
# touches the host.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
source tests/_assert.sh
source install/lib/common.sh
source install/lib/apply.sh
ROOT=$(pwd)
APPLY=install/lib/apply.sh
INSTALL_SH=install/install.sh

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
printf '#!/usr/bin/env bash\necho "install $*" >> "%s/calls"\nexit 0\n' "$TMP" > "$TMP/bin/install"
chmod +x "$TMP/bin/install"
: > "$TMP/calls"

code_only() { grep -vE '^[[:space:]]*(#|$)' "$1" || true; }
has_call() { grep -qxF -- "$1" "$TMP/calls" && echo yes || echo no; }

( PATH="$TMP/bin:$PATH" install_repo_files ) >/dev/null 2>&1; rc=$?

echo "install_repo_files installs the nftables drop-in and its helper"
assert_eq "$rc" "0" "install_repo_files exits 0"
assert_eq "$(has_call "install -d -o root -g root -m 0755 /etc/systemd/system/nftables.service.d")" yes \
    "creates /etc/systemd/system/nftables.service.d root:root 0755"
assert_eq "$(has_call "install -o root -g root -m 0644 $ROOT/etc/systemd/system/nftables.service.d/proteus.conf /etc/systemd/system/nftables.service.d/proteus.conf")" yes \
    "installs the drop-in root:root 0644"
assert_eq "$(has_call "install -o root -g root -m 0755 $ROOT/etc/proteus/bin/proteus-nft-repopulate.sh /etc/proteus/bin/proteus-nft-repopulate.sh")" yes \
    "installs the helper root:root 0755"
# The drop-in dir must exist before the file lands in it.
dir_line=$(grep -nxF "install -d -o root -g root -m 0755 /etc/systemd/system/nftables.service.d" "$TMP/calls" | head -1 | cut -d: -f1)
file_line=$(grep -nF "/etc/systemd/system/nftables.service.d/proteus.conf" "$TMP/calls" | head -1 | cut -d: -f1)
[[ -n "$dir_line" && -n "$file_line" && "$dir_line" -lt "$file_line" ]] && r=yes || r=no
assert_eq "$r" yes "the directory is created before the drop-in is copied into it"

echo "every file under etc/proteus/bin and every drop-in reaches the box"
n_bin=$(find etc/proteus/bin -maxdepth 1 -type f | wc -l)
assert_eq "$(grep -cE '^install -o root -g root -m 0755 .*/etc/proteus/bin/[^/]+ /etc/proteus/bin/[^/]+$' "$TMP/calls")" "$n_bin" \
    "one install per bin file ($n_bin)"
for f in etc/systemd/system/*.d/*.conf; do
    [[ -f "$f" ]] || continue
    [[ "$(basename "$f")" == proteus-egress-gate.conf ]] && continue   # at --confirm, below
    rel=${f#etc/systemd/system/}
    assert_eq "$(has_call "install -o root -g root -m 0644 $ROOT/$f /etc/systemd/system/$rel")" yes "drop-in $rel installed"
done

# The egress gate keeps the network down without a firewall that drops
# output. Installed during apply, a reverted or abandoned install would leave
# a gate that no ruleset on a fresh box passes, and the next reboot would come
# up with no network. So apply leaves it out, and --confirm installs it.
echo "the egress-gate drop-ins go in at --confirm, not during apply"
for u in networking.service ifup@.service; do
    assert_eq "$(grep -c "/etc/systemd/system/$u.d/proteus-egress-gate.conf" "$TMP/calls")" "0" \
        "install_repo_files leaves out $u.d/proteus-egress-gate.conf"
done
: > "$TMP/calls"
( PATH="$TMP/bin:$PATH" install_egress_gate ) >/dev/null 2>&1; rc=$?
assert_eq "$rc" "0" "install_egress_gate exits 0"
for u in networking.service ifup@.service; do
    assert_eq "$(has_call "install -o root -g root -m 0644 $ROOT/etc/systemd/system/$u.d/proteus-egress-gate.conf /etc/systemd/system/$u.d/proteus-egress-gate.conf")" yes \
        "install_egress_gate installs $u.d/proteus-egress-gate.conf"
done

echo "apply_files runs install_repo_files, and --confirm daemon-reloads before enabling"
assert_eq "$(awk '/^apply_files\(\) \{/,/^\}/' "$APPLY" | code_only /dev/stdin | grep -cxE '[[:space:]]*install_repo_files')" "1" \
    "apply_files calls install_repo_files"
# The drop-in only takes effect once systemd re-reads its unit files. That is
# enable_services' first step, which --confirm and the wizard both run.
body=$(awk '/^enable_services\(\) \{/,/^\}/' "$INSTALL_SH" | code_only /dev/stdin)
gate_ln=$(grep -nE '^[[:space:]]*install_egress_gate' <<<"$body" | head -1 | cut -d: -f1)
reload_ln=$(grep -nE '^[[:space:]]*systemctl daemon-reload$' <<<"$body" | head -1 | cut -d: -f1)
enable_ln=$(grep -nE '^[[:space:]]*systemctl enable' <<<"$body" | head -1 | cut -d: -f1)
assert_eq "${gate_ln:-none}" "none" "enable_services leaves the gate to confirm(), which runs before the login"
assert_eq "$(( ${reload_ln:-99} < ${enable_ln:-0} ? 1 : 0 ))" "1" \
    "systemctl daemon-reload comes before the first systemctl enable"
assert_eq "$(code_only "$INSTALL_SH" | grep -cE '^[[:space:]]+log "== phase: enable =="; enable_services$')" "1" "--confirm runs enable_services"

# The UI daemon serves each file in etc/proteus/ui/ from /etc/proteus/ui/. A
# file the installer does not copy is a 404 on a fresh box, as favicon.svg was.
echo "apply_files installs every file the web UI serves"
for f in etc/proteus/ui/*; do
  [[ -f "$f" ]] || continue
  name=${f#etc/proteus/ui/}
  line="install -o root -g root -m 0644 \"\$REPO_ROOT/etc/proteus/ui/$name\" /etc/proteus/ui/$name"
  assert_eq "$(code_only "$APPLY" | sed 's/^[[:space:]]*//' | grep -cxF -- "$line")" "1" "ui/$name installed"
done

summary
