#!/usr/bin/env python3
"""Serve the web panel with made-up data, for work on the page without a gateway.

    python3 scripts/ui-preview.py            then open http://127.0.0.1:8080
    python3 scripts/ui-preview.py --port N

It needs no root, no Proton account, and no installed files. It listens on this
machine only, asks for no passphrase, and saves nothing. "Rotate now" plays a
short rotation: the exit's devices move away, the new exit is checked, and the
devices return. index.html is read on every request, so a reload shows an edit.
"""
from __future__ import annotations

import argparse
import http.server
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "etc/proteus/bin"))
import ui_logic  # noqa: E402

H = 3600
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; font-src data:; "
       "script-src 'unsafe-inline'; connect-src 'self'")
# name, server, address, latency, jitter, Mbps, loss, score, age, next rotation
EXITS = [
    ("proton-1", "US-NY#118", "198.51.100.24", 27.4, 0.3, 189.2, 0.0, 97, 3 * H, 17 * H),
    ("proton-2", "US-VA#341", "198.51.100.77", 31.8, 0.6, 142.7, 1.7, 95, 9 * H, 20 * H),
    ("proton-3", "US-GA#206", "198.51.100.13", 12.6, 0.6, 88.3, 0.0, 95, 14 * H, 6 * H),
    ("proton-4", "US-NC-ULTRA#25", "198.51.100.59", 24.6, 0.9, 213.8, 0.0, 98, 2400, 27 * H),
    ("proton-5", "US-IL#517", "198.51.100.92", 43.7, 1.2, 96.4, 0.0, 94, 22 * H, 2 * H),
]
DEVICES = {f"172.16.1.{n}": f"proton-{s}" for n, s in (
    (12, 2), (20, 1), (31, 2), (33, 3), (42, 3), (56, 4), (64, 4), (87, 1), (90, 5),
    (101, 1), (115, 5), (140, 3), (203, 2))}
HISTORY = [
    ("proton-4", "US-NY#129", "US-NC-ULTRA#25", "playability", "promoted", 0.7),
    ("proton-1", "US-TX#553", "US-NY#118", "scheduled", "promoted", 3),
    ("proton-5", "US-IL#517", "US-IL#517", "cf-canary", "all-fail", 6),
    ("proton-2", "US-CA#87", "US-VA#341", "scheduled", "promoted", 9),
    ("dns", "US-IL#377", "US-NY#402", "dns-latency", "promoted", 53),
]
CHANGING_S, CHECKING_S = 8, 20      # the length of a played rotation's two phases
rotations: dict[str, float] = {}    # slot -> when "Rotate now" was pressed
paused = False


def iso(age: float) -> str:
    return datetime.fromtimestamp(time.time() - age, timezone.utc).isoformat()


def status() -> dict:
    now = time.time()
    slots, away, where = [], {}, dict(DEVICES)
    for i, (name, server, ip, lat, jit, mbps, loss, score, age, nxt) in enumerate(EXITS):
        run = now - rotations[name] if name in rotations else None
        drain = None
        if run is not None and run < CHANGING_S + CHECKING_S:
            changing = run < CHANGING_S
            drain = {"phase": "draining" if changing else "probation", "trigger": "manual",
                     "outcome": "" if changing else "promoted", "since": int(now - run),
                     "deadline": int(now + 1800), "returns": True,
                     "missing": [] if changing else ["play"]}
            for n, ip_ in enumerate(d for d, s in DEVICES.items() if s == name):
                away[ip_] = name
                where[ip_] = EXITS[(i + 1 + n) % len(EXITS)][0]
        if run is not None and run >= CHANGING_S:
            server, ip, age = "US-NJ#298", "198.51.100.140", run - CHANGING_S
        slots.append(ui_logic.slot_summary(
            name,
            {"LOGICAL_NAME": server, "EXIT_COUNTRY": "US", "EXIT_IP": ip,
             "PHYSICAL_DOMAIN": f"node-{server.split('#')[1]}.example.net",
             "MINTED_AT": iso(age), "UP_TIME": iso(age)},
            {"STATUS": "ok", "COMPOSITE_SCORE": score, "LATENCY_MEDIAN_MS": lat,
             "LATENCY_MAD_MS": jit, "THROUGHPUT_MBPS": mbps, "LOSS_PCT": loss,
             "SCORE_UPDATED_AT": now, "LIVE_EXIT_IP": ip, "EGRESS_AT": int(now) - 60},
            int(now + nxt), bool(drain and drain["phase"] == "draining"), now,
            cf={"CF_CLEAN": "yes", "AT": int(now)},
            playability={} if drain else {"PLAYABLE": "yes"}, drain=drain))
    dns = ui_logic.slot_summary(
        "dns", {"LOGICAL_NAME": "US-NY#402", "EXIT_IP": "198.51.100.8", "UP_TIME": iso(53 * H)},
        {}, None, False, now)
    canaries = ["https://discord.com/", "https://www.digitalocean.com/", "https://www.patreon.com/"]
    return {
        "generated_at": int(now),
        "system": {"paused": paused, "exit_country": "US"},
        "slots": [dns, *slots],
        "history": [{"ts": int(now - h * H), "slot": s, "old_logical": o, "new_logical": n,
                     "trigger": t, "outcome": r, "attempts": 1} for s, o, n, t, r, h in HISTORY],
        "clients": [{"ip": ip, "slot": s, "ttl_s": 9000} for ip, s in where.items()],
        "away": away,
        "knobs": {"values": dict.fromkeys(ui_logic.KNOBS), "schema": ui_logic.knob_schema()},
        "checks": {"builtin": ui_logic.builtin_checks("mandatory", canaries),
                   "custom": [{"url": "https://example.com/", "tier": "advisory",
                               "body": "Example Domain"}],
                   "canaries": canaries},
        "trusted": {"cidrs": [], "tunnel_up": False, "pinned": 0, "handshake_age_s": None},
        "standard": {"size": 3, "attainable": True, "passing_exits_24h": 34, "tier": "mandatory"},
        "canary_stats": [{"host": h, "exits_seen_24h": 13, "pass_rate_24h": p, "quarantined": False}
                         for h, p in (("discord.com", .92), ("www.digitalocean.com", 1.0),
                                      ("www.patreon.com", .77))],
        "pool": {"target": 20, "known_good": 34, "distinct_exits_7d": 33},
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def reply(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self.reply(200, (ROOT / "etc/proteus/ui/index.html").read_bytes(),
                       "text/html; charset=utf-8")
        elif self.path == "/favicon.svg":
            self.reply(200, (ROOT / "etc/proteus/ui/favicon.svg").read_bytes(), "image/svg+xml")
        elif self.path == "/api/status":
            self.reply(200, json.dumps(status()).encode())
        else:
            self.reply(404, b"{}")

    def do_POST(self) -> None:
        global paused
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw or b"{}") if self.path == "/api/action" else {}
        if body.get("action") == "rotate":
            rotations[str(body.get("slot"))] = time.time()
        elif body.get("action") in ("pause", "resume"):
            paused = body["action"] == "pause"
        elif self.path == "/api/udm-peer":
            return self.reply(400, b'{"error": "the preview creates no keys"}')
        self.reply(200, b'{"ok": true, "token": "preview"}')


def main() -> None:
    p = argparse.ArgumentParser(description="Serve the web panel with made-up data.")
    p.add_argument("--port", type=int, default=8080)
    port = p.parse_args().port
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Panel preview on http://127.0.0.1:{srv.server_port} (Ctrl-C stops it)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
