"""agent_logic: framing, status parsing, exit codes, and key conversion for
Proton's local agent (see etc/proteus/bin/agent_logic.py)."""
import base64
import json
import struct

import pytest

import agent_logic as al


def test_encode_frame_is_length_prefixed_json():
    f = al.encode_frame({"status-get": {}})
    n = struct.unpack(">I", f[:4])[0]
    assert n == len(f) - 4
    assert json.loads(f[4:]) == {"status-get": {}}


def test_split_frames_returns_complete_messages_and_keeps_the_rest():
    a = al.encode_frame({"a": 1})
    b = al.encode_frame({"b": 2})
    msgs, rest = al.split_frames(a + b[:5])
    assert msgs == [{"a": 1}]
    assert rest == b[:5]
    msgs, rest = al.split_frames(rest + b[5:])
    assert msgs == [{"b": 2}] and rest == b""


def test_split_frames_rejects_an_oversized_frame():
    with pytest.raises(ValueError):
        al.split_frames(struct.pack(">I", al.MAX_FRAME + 1) + b"x")


def test_split_frames_rejects_a_body_that_is_not_json():
    with pytest.raises(ValueError):
        al.split_frames(struct.pack(">I", 3) + b"nope")


# A real reply from an Ultra server on 2026-12-19, minus the address fields.
JAILED = {"status": {"state": "hard-jailed",
                     "features": {"netshield-level": 2, "split-tcp": True, "bouncing": "8"},
                     "restrictions": [],
                     "reason": {"final": True, "code": 86151,
                                "description": "Not allowed to log on this server"}}}
CONNECTED = {"status": {"state": "connected", "features": {"bouncing": "6"}, "restrictions": []}}


def test_parse_status_reads_state_reason_and_label():
    st = al.parse_status(JAILED)
    assert st == {"state": "hard-jailed", "code": 86151,
                  "description": "Not allowed to log on this server",
                  "final": True, "bouncing": "8"}


def test_parse_status_ignores_other_messages():
    assert al.parse_status({"features-set": {}}) is None
    assert al.parse_status({"status": "connected"}) is None
    assert al.parse_status([1, 2]) is None


def test_parse_status_tolerates_missing_fields():
    st = al.parse_status({"status": {}})
    assert st["state"] == "" and st["code"] is None and st["final"] is False


def test_summarize_connected_is_exit_0():
    assert al.summarize(al.parse_status(CONNECTED)) == (al.EXIT_CONNECTED, "state=connected")


def test_summarize_hard_jailed_is_exit_1_with_the_reason():
    code, line = al.summarize(al.parse_status(JAILED))
    assert code == al.EXIT_JAILED
    assert line == "state=hard-jailed code=86151 final desc=Not allowed to log on this server"


def test_summarize_soft_jail_is_exit_1():
    code, _ = al.summarize({"state": "jailed", "code": 86110, "final": False, "description": ""})
    assert code == al.EXIT_JAILED


def test_summarize_an_unknown_state_is_an_error_not_a_verdict():
    code, line = al.summarize({"state": "connecting", "code": None, "final": False, "description": ""})
    assert code == al.EXIT_ERROR
    assert line == "state=connecting"


def test_server_text_is_cleaned_for_the_log():
    st = al.parse_status({"status": {"state": "hard-jailed\n",
                                     "reason": {"code": 1, "description": "a\x1b[31mb\nc" + "x" * 500}}})
    assert st["state"] == "hard-jailed"
    assert "\n" not in st["description"] and "\x1b" not in st["description"]
    assert len(st["description"]) <= 120


def test_a_non_integer_code_is_dropped():
    st = al.parse_status({"status": {"state": "jailed", "reason": {"code": "86151; rm -rf"}}})
    assert st["code"] is None


def test_ed25519_key_pem_round_trips_the_stored_seed():
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    seed = bytes(range(32))
    pem = al.ed25519_key_pem(base64.b64encode(seed).decode() + "\n")
    assert pem.startswith(b"-----BEGIN ")  # PKCS#8 PEM; the load below checks the type
    key = serialization.load_pem_private_key(pem, password=None)
    assert isinstance(key, Ed25519PrivateKey)
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    assert raw == seed
