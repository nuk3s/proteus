"""agent_logic.py — message handling for Proton's local agent. Stdlib only,
except ed25519_key_pem, which needs the cryptography package.

Every Proton VPN server runs a "local agent" inside the tunnel at
10.2.0.1:65432. A client opens TLS to it with its VPN certificate as the client
certificate, and the server answers with the session's state: "connected",
"jailed", or "hard-jailed", plus a reason code. A jailed session completes the
WireGuard handshake but forwards nothing to the internet. Proton's Ultra
servers (December 2026) hard-jail a session whose certificate lacks the
account's "vpn-ultra" group (code 86151, "Not allowed to log on this server"),
and they read the certificate only when the client presents it here.

Each message on the wire is a 4-byte big-endian length followed by that many
bytes of JSON, for example {"status-get": {}}.
"""
from __future__ import annotations

import base64
import json
import struct

EXIT_CONNECTED = 0
EXIT_JAILED = 1
EXIT_ERROR = 2

JAILED_STATES = ("jailed", "hard-jailed")

# A frame longer than this is not an agent message, so the reader gives up
# instead of buffering it.
MAX_FRAME = 1 << 20


def encode_frame(obj) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode()
    return struct.pack(">I", len(body)) + body


def split_frames(buf: bytes) -> tuple[list, bytes]:
    """(messages, rest): every complete frame in buf, decoded, and the bytes
    of any incomplete frame that follows. Raises ValueError on a frame longer
    than MAX_FRAME or a body that is not JSON."""
    msgs = []
    while len(buf) >= 4:
        n = struct.unpack(">I", buf[:4])[0]
        if n > MAX_FRAME:
            raise ValueError(f"frame of {n} bytes")
        if len(buf) < 4 + n:
            break
        msgs.append(json.loads(buf[4:4 + n]))
        buf = buf[4 + n:]
    return msgs, buf


def clean(text, limit: int = 120) -> str:
    """Server-supplied text for a log line: no control characters, bounded."""
    s = "".join(ch for ch in str(text) if ch.isprintable())
    return s[:limit]


def parse_status(msg) -> dict | None:
    """The fields of a status message that proteus uses, or None when msg is
    not a status message."""
    if not isinstance(msg, dict) or not isinstance(msg.get("status"), dict):
        return None
    st = msg["status"]
    reason = st.get("reason") if isinstance(st.get("reason"), dict) else {}
    features = st.get("features") if isinstance(st.get("features"), dict) else {}
    code = reason.get("code")
    return {
        "state": clean(st.get("state", ""), 40),
        "code": code if isinstance(code, int) else None,
        "description": clean(reason.get("description", "")),
        "final": bool(reason.get("final", False)),
        "bouncing": clean(features.get("bouncing", ""), 16),
    }


def summarize(status: dict) -> tuple[int, str]:
    """(exit code, one stable log line) for a parsed status. A state that is
    neither connected nor jailed is reported as an error: it is not evidence
    either way, so callers fall back to their own probes."""
    state = status.get("state", "")
    if state == "connected":
        return EXIT_CONNECTED, "state=connected"
    line = f"state={state or '?'}"
    if status.get("code") is not None:
        line += f" code={status['code']}"
    if status.get("final"):
        line += " final"
    if status.get("description"):
        line += f" desc={status['description']}"
    return (EXIT_JAILED if state in JAILED_STATES else EXIT_ERROR), line


def ed25519_key_pem(seed_b64: str) -> bytes:
    """PKCS#8 PEM for the base64 Ed25519 private key that proton-mint stores
    in keys/<slot>.ed25519 (the raw 32-byte seed)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64.strip()))
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
