#!/usr/bin/env bash
# tests/run.sh — Run all *_test.sh and pytest tests, print a summary.
#
# Usage:
#   tests/run.sh            # run everything
#   tests/run.sh scoring    # run only tests/scoring_test.sh
#   TEST_JOBS=1 tests/run.sh   # one file at a time
#
# Exits non-zero if any test fails.
#
# Needs: bash, python3 (+ pytest and python3-cryptography for the *_test.py files;
# without the second one, four of them are skipped), coreutils, curl,
# openssl (UI tests; skipped without it) and envsubst from gettext-base
# (installer render tests; skipped without it). All of these are on the
# gateway after install.sh's deps phase. The publish guard test also needs
# git 2.32+, rsync and tar; install.sh does not install git or rsync, and the
# test is skipped without them.

set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

filter=${1:-}
fail=0
failed=()

# Bash tests. Each file is independent (its own temporary directory and ports),
# so they run TEST_JOBS at a time, and the output is printed in order at the
# end of each. TEST_JOBS=1 runs them one by one.
jobs=${TEST_JOBS:-$(nproc 2>/dev/null || echo 2)}
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || jobs=2
(( jobs > 6 )) && [[ -z "${TEST_JOBS:-}" ]] && jobs=6
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
files=(); names=()
for t in tests/*_test.sh install/tests/*_test.sh; do
    [[ -e "$t" ]] || continue
    name=$(basename "$t" _test.sh)
    [[ "$t" == install/* ]] && name="install/$name"
    if [[ -n "$filter" && "$t" == tests/* && "$name" != *"$filter"* ]]; then continue; fi
    files+=("$t"); names+=("$name")
done
run_one() { bash "$2" > "$out/$1.log" 2>&1; echo $? > "$out/$1.rc"; }
# The longest files start first, so none of them is left running alone at the end.
order=()
for slow in wg_peers_set livecheck rotate_attempts reputation_probe_canary \
            reputation_probe_checks trusted_reconcile_netns marked_egress_guard; do
    for i in "${!names[@]}"; do [[ "${names[$i]}" == "$slow" ]] && order+=("$i"); done
done
for i in "${!names[@]}"; do [[ " ${order[*]} " == *" $i "* ]] || order+=("$i"); done
have_pytest=0
if command -v pytest >/dev/null 2>&1 && compgen -G "tests/*_test.py" >/dev/null; then
    have_pytest=1
    pytest_args=(-q tests/)
    [[ -n "$filter" ]] && pytest_args+=(-k "$filter")
    { pytest "${pytest_args[@]}" > "$out/pytest.log" 2>&1; echo $? > "$out/pytest.rc"; } &
fi
for i in "${order[@]}"; do
    while (( $(jobs -rp | wc -l) >= jobs )); do wait -n || true; done
    run_one "$i" "${files[$i]}" &
done
wait
for i in "${!files[@]}"; do
    echo "=== bash: ${names[$i]} ==="
    cat "$out/$i.log"
    [[ "$(cat "$out/$i.rc" 2>/dev/null)" == 0 ]] || { fail=1; failed+=("${names[$i]}"); }
done

# End-to-end network-namespace simulation of the slot-rebuild leak (about 35s;
# needs user namespaces with a subuid range, overlayfs and the wireguard
# module). Opt-in, because it is slow and kernel-dependent: PROTEUS_SIM=1.
# Exit 77 means the environment cannot run it: a skip, not a failure.
if [[ "${PROTEUS_SIM:-0}" == 1 && ( -z "$filter" || "rebuild_leak_sim" == *"$filter"* ) ]]; then
    echo "=== sim: rebuild_leak_sim ==="
    bash tests/rebuild_leak_sim.sh; rc=$?
    (( rc == 0 || rc == 77 )) || fail=1
fi

# Python tests (started above, next to the shell tests)
if (( have_pytest )); then
    echo "=== pytest ==="
    cat "$out/pytest.log"
    # 5: a filter that matches no Python test.
    rc=$(cat "$out/pytest.rc" 2>/dev/null || echo 1)
    [[ "$rc" == 0 || ( "$rc" == 5 && -n "$filter" ) ]] || { fail=1; failed+=(pytest); }
fi

if (( fail )); then
    echo "FAIL: ${failed[*]}"
    exit 1
fi
echo "PASS"
