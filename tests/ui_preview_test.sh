#!/usr/bin/env bash
# tests/ui_preview_test.sh — the panel preview (scripts/ui-preview.py) starts
# without a gateway and serves the same status fields the real daemon does.
set -euo pipefail
. "$(dirname "$0")/_assert.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP=$(mktemp -d); PID=""
trap '[[ -n "$PID" ]] && kill "$PID" 2>/dev/null; rm -rf "$TMP"' EXIT
python3 "$ROOT/scripts/ui-preview.py" --port 0 > "$TMP/out" 2>&1 & PID=$!
for _ in $(seq 50); do grep -q 'http://' "$TMP/out" && break; sleep 0.1; done
U=$(grep -oE 'http://127\.0\.0\.1:[0-9]+' "$TMP/out" || true)
assert_eq "$([[ -n "$U" ]] && echo up || cat "$TMP/out")" up "the preview starts and listens on loopback"
assert_eq "$(curl -s "$U/" | cmp - "$ROOT/etc/proteus/ui/index.html" && echo same)" same "it serves the real page"
curl -s "$U/api/status" > "$TMP/s.json"
# The keys of status() in the daemon, read from its source.
assert_eq "$(python3 - "$TMP/s.json" "$ROOT/etc/proteus/bin/proteus-ui" <<'PY'
import ast, json, sys
served = set(json.load(open(sys.argv[1])))
fn = next(n for n in ast.parse(open(sys.argv[2]).read()).body
          if isinstance(n, ast.FunctionDef) and n.name == "status")
real = {k.value for k in fn.body[-1].value.keys if k is not None}
print("same" if served == real else sorted(served ^ real))
PY
)" same "its status has the same fields as the daemon's"
curl -s -d '{"action":"rotate","slot":"proton-5"}' "$U/api/action" >/dev/null
assert_eq "$(curl -s "$U/api/status" | python3 -c '
import json, sys
s = json.load(sys.stdin)
d = next(x for x in s["slots"] if x["name"] == "proton-5")["drain"]
print(d["phase"], sorted(set(s["away"].values())))')" "draining ['proton-5']" "a played rotation moves the devices away"
summary
