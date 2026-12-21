#!/usr/bin/env bash
# tests/ui_http_test.sh
#
# End-to-end checks of the proteus-ui HTTP surface against a real daemon on a
# throwaway port: bodies that are valid JSON but not an object, a torn row in
# the rotation history, the .state/.meta sidecar merge, and the auth gates.
# Every request here must get an HTTP reply — a dropped connection ("000")
# means the handler raised, which is exactly the class of bug this pins.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d); SRV=""
cleanup() { [[ -n "$SRV" ]] && kill "$SRV" 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT

command -v openssl >/dev/null || { echo "  - skipped (no openssl)"; exit 0; }

mkdir -p "$TMP/secrets/tls" "$TMP/state" "$TMP/health" "$TMP/run"
python3 -c "
import sys; sys.path.insert(0,'$ROOT/etc/proteus/bin'); import ui_logic
open('$TMP/secrets/passwd','w').write(ui_logic.hash_passphrase('correct horse battery', iterations=1000)+chr(10))"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=test" -keyout "$TMP/secrets/tls/key.pem" -out "$TMP/secrets/tls/cert.pem" >/dev/null 2>&1

# Fixture data the status endpoint reads.
printf 'INSTANCE=proton-1\nWG_ENDPOINT_IP=192.0.2.10\nUP_TIME=2026-08-01T10:00:00+00:00\n' > "$TMP/state/proton-1.state"
printf 'LOGICAL_NAME=US-TX#97\nEXIT_COUNTRY=US\nEXIT_IP=192.0.2.99\n' > "$TMP/state/proton-1.meta"
printf 'STATUS=ok\nCOMPOSITE_SCORE=81\nSCORE_UPDATED_AT=%s\n' "$(date +%s)" > "$TMP/health/proton-1.state"
printf 'LIVE_EXIT_IP=198.51.100.7\nEGRESS_AT=1754300005\n' > "$TMP/health/proton-1.egress"
# A probation with nothing verified yet, a playability verdict, an exit accepted
# at install, and one device away from home.
mkdir -p "$TMP/run/drain"; now=$(date +%s)
printf 'ID=r1\nSLOT=proton-1\nTRIGGER=manual\nPHASE=probation\nDRAIN_AT=%s\nSINCE=%s\nOUTCOME=promoted\nDEADLINE=%s\nRETURN=on\n' \
  "$((now - 60))" "$((now - 30))" "$((now + 1700))" > "$TMP/run/drain/proton-1.marker"
printf 'PLAYABLE=no\nAT=%s\nSTARTED_AT=%s\n' "$now" "$now" > "$TMP/health/.playability-state.proton-1"
printf 'PROVISIONAL=speed\n' >> "$TMP/state/proton-1.meta"
printf '{"generated_at":%s,"pins":[],"flow_counts":{},"away":{"172.16.1.50":"proton-1"}}' "$now" > "$TMP/run/dispatcher-status.json"
# rotation history: a good row, a torn row (the write raced a reader), a good row
{
  echo '{"ts":1,"slot":"proton-1","old_logical":"A","new_logical":"B","trigger":"scheduled","outcome":"promoted","attempts":1}'
  echo '{"ts":2,"slot":"proton-1","old_logical":"B","new_lo'
  echo '{"ts":3,"slot":"proton-1","old_logical":"B","new_logical":"C","trigger":"manual","outcome":"promoted","attempts":2}'
} > "$TMP/run/rotation-history.jsonl"

# A minimal favicon so the static-asset route can be exercised.
printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#E0883C"/></svg>\n' > "$TMP/favicon.svg"

# A stub systemctl first on PATH. `systemctl is-active` prints the state in
# $TMP/unit-state. For a oneshot unit that still runs it prints "activating"
# and exits 3, like the real one (checked on systemd 258).
mkdir -p "$TMP/bin"
cat > "$TMP/bin/systemctl" <<STUB
#!/usr/bin/env bash
if [[ "\$1" == is-active ]]; then
  cat "$TMP/unit-state"
  [[ "\$(cat "$TMP/unit-state")" == active ]] && exit 0
  exit 3
fi
exit 0
STUB
chmod +x "$TMP/bin/systemctl"
echo inactive > "$TMP/unit-state"

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
PATH="$TMP/bin:$PATH" PROTEUS_UI_SECRETS="$TMP/secrets" PROTEUS_UI_PORT="$PORT" \
  PROTEUS_UI_STATE_DIR="$TMP/state" PROTEUS_UI_HEALTH_DIR="$TMP/health" PROTEUS_UI_RUN_DIR="$TMP/run" \
  PROTEUS_UI_FAVICON="$TMP/favicon.svg" \
  python3 "$ROOT/etc/proteus/bin/proteus-ui" >"$TMP/srv.log" 2>&1 &
SRV=$!
for _ in $(seq 40); do
  curl -sk --max-time 1 -o /dev/null "https://127.0.0.1:$PORT/api/status" && break
  sleep 0.25
done
kill -0 $SRV 2>/dev/null || { echo "  - skipped (daemon did not start)"; sed 's/^/    /' "$TMP/srv.log"; exit 0; }

U="https://127.0.0.1:$PORT"
code() { curl -sk --max-time 10 -o "$TMP/body" -w '%{http_code}' "$@" || echo 000; }
post() { code -X POST -H 'Content-Type: application/json' "$@"; }

echo "a JSON body that is not an object gets a normal reply, not a dropped connection"
assert_eq "$(post -d '[]'      "$U/api/login")" "401" "login body [] -> 401"
assert_eq "$(post -d '"str"'   "$U/api/login")" "401" "login body \"str\" -> 401"
assert_eq "$(post -d '42'      "$U/api/login")" "401" "login body 42 -> 401"
assert_eq "$(post -d 'not json' "$U/api/login")" "401" "login body garbage -> 401"

echo "auth gates"
assert_eq "$(code "$U/api/status")" "401" "status without a token -> 401"
assert_eq "$(code -H 'Authorization: Bearer nope.nope.nope' "$U/api/status")" "401" "status with a forged token -> 401"
assert_eq "$(post -d '{}' "$U/api/knobs")" "401" "knobs without a token -> 401"
assert_eq "$(code "$U/nope")" "404" "unknown path -> 404"

echo "the favicon is a public, correctly-typed static asset"
assert_eq "$(code "$U/favicon.svg")" "200" "favicon fetched without auth -> 200"
curl -sk -D - -o "$TMP/fav-body" "$U/favicon.svg" | grep -qi 'content-type: image/svg+xml' && r=ok || r=fail
assert_eq "$r" ok "favicon Content-Type is image/svg+xml"
grep -q '<svg' "$TMP/fav-body" && r=ok || r=fail
assert_eq "$r" ok "favicon body is the svg"
curl -sk -D - -o /dev/null "$U/" | grep -qi 'img-src .self.' && r=ok || r=fail
assert_eq "$r" ok "root page CSP permits same-origin images (favicon)"
assert_eq "$(post -d '{"passphrase":"correct horse battery"}' "$U/api/login")" "200" "correct passphrase -> 200"
TOKEN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$TMP/body")
[[ -n "$TOKEN" ]] && r=ok || r=fail
assert_eq "$r" ok "login returns a token"
AUTH=(-H "Authorization: Bearer $TOKEN")

echo "an authenticated mutating request with a non-object body is rejected, not crashed"
# The broker socket does not exist here, so a well-formed request yields a
# clean 400 (broker unreachable); a body of [] used to raise before reaching it.
assert_eq "$(post "${AUTH[@]}" -d '[]' "$U/api/knobs")"   "400" "knobs body [] -> 400"
assert_eq "$(post "${AUTH[@]}" -d '[]' "$U/api/action")"  "400" "action body [] -> 400"
assert_eq "$(post "${AUTH[@]}" -d '[]' "$U/api/checks")"  "400" "checks body [] -> 400"
assert_eq "$(post "${AUTH[@]}" -d '[]' "$U/api/canaries")" "400" "canaries body [] -> 400"
assert_eq "$(post "${AUTH[@]}" -d '[]' "$U/api/trusted")"  "400" "trusted body [] -> 400"

echo "plain HTTP gets an answer that names HTTPS"
plain=$(curl -s --max-time 5 "http://127.0.0.1:$PORT/" || true)
assert_eq "$(grep -c 'uses HTTPS' <<<"$plain")" "1" "http:// on the panel's port says to use https://"
assert_eq "$(code "$U/api/status")" "401" "and HTTPS still answers afterwards"

echo "status survives a torn history row and merges the .meta sidecar"
assert_eq "$(code "${AUTH[@]}" "$U/api/status")" "200" "status -> 200 despite a corrupt history line"
python3 - "$TMP/body" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
assert [h["ts"] for h in s["history"]] == [3, 1], s["history"]          # newest first, torn row skipped
slot = s["slots"][0]
assert slot["name"] == "proton-1" and slot["logical"] == "US-TX#97" and slot["exit_ip"] == "192.0.2.99", slot
assert slot["status"] == "ok" and slot["health"]["score"] == "81" and slot["health"]["stale"] is False, slot
assert slot["endpoint_ip"] == "192.0.2.10", slot
assert slot["live_exit_ip"] == "198.51.100.7" and slot["egress_at"] == 1754300005, slot
assert slot["drain"]["phase"] == "probation" and "play" in slot["drain"]["missing"], slot["drain"]
assert slot["playable"] is False and slot["provisional"] == ["speed"], slot
assert s["away"] == {"172.16.1.50": "proton-1"}, s["away"]
print("  ✓ the drain state, the playability verdict, and the away list are served")
print("  ✓ history newest-first with the torn row dropped; slot merges .state + .meta + health")
# The cf ok tier travels with the status: the standard block and the listed canaries agree.
tier = s["standard"]["tier"]
assert tier in ("mandatory", "advisory"), tier
canaries = [c for c in s["checks"]["builtin"] if c.get("canary")]
assert canaries and all(c["tier"] == tier for c in canaries), canaries
assert any(k["key"] == "PROTEUS_CF_TIER" for k in s["knobs"]["schema"]), "knob missing"
print("  ✓ status carries the cf ok tier and lists the canaries at it")
PY

echo "a rotation that is still running shows as rotating and answers 409"
rotating() {
  code "${AUTH[@]}" "$U/api/status" >/dev/null
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["slots"][0]["rotating"])' "$TMP/body"
}
echo activating > "$TMP/unit-state"
assert_eq "$(rotating)" "True" "oneshot unit in state activating -> slot is rotating"
assert_eq "$(post "${AUTH[@]}" -d '{"action":"rotate","slot":"proton-1"}' "$U/api/action")" "409" "rotate while activating -> 409"
echo active > "$TMP/unit-state"
assert_eq "$(rotating)" "True" "unit in state active (exit 0) -> slot is rotating"
echo inactive > "$TMP/unit-state"
assert_eq "$(rotating)" "False" "unit in state inactive -> slot is not rotating"
# The broker socket does not exist here, so a rotate that passes the guard is a clean 400.
assert_eq "$(post "${AUTH[@]}" -d '{"action":"rotate","slot":"proton-1"}' "$U/api/action")" "400" "rotate while inactive passes the guard"

echo "the daemon logged no traceback for any of the above"
grep -q 'Traceback' "$TMP/srv.log" && r=traceback || r=clean
assert_eq "$r" clean "no handler traceback in the daemon log"
kill -0 $SRV 2>/dev/null && r=ok || r=fail
assert_eq "$r" ok "daemon still running"

summary
