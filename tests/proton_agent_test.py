"""proton-agent end to end, against a fake local agent on 127.0.0.1 that
requires a client certificate, the way Proton's agent does (TLS alert 116,
"certificate required", without one)."""
import base64
import datetime
import json
import socket
import ssl
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

AGENT = Path(__file__).resolve().parent.parent / "etc" / "proteus" / "bin" / "proton-agent"
SLOT = "proton-9"

JAILED = {"status": {"state": "hard-jailed", "features": {"bouncing": "8"},
                     "reason": {"final": True, "code": 86151,
                                "description": "Not allowed to log on this server"}}}
CONNECTED = {"status": {"state": "connected", "features": {"bouncing": "6"}}}


def frame(obj) -> bytes:
    b = json.dumps(obj).encode()
    return struct.pack(">I", len(b)) + b


def self_signed(key, cn, sign_alg):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, sign_alg))


@pytest.fixture
def pki(tmp_path):
    seed = bytes(range(1, 33))
    ckey = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    ccert = self_signed(ckey, "proteus-proton-9", None)
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / f"{SLOT}.cert.pem").write_bytes(ccert.public_bytes(serialization.Encoding.PEM))
    (keys / f"{SLOT}.ed25519").write_text(base64.b64encode(seed).decode() + "\n")
    skey = ec.generate_private_key(ec.SECP256R1())
    scert = self_signed(skey, "agent", hashes.SHA256())
    (tmp_path / "server.pem").write_bytes(scert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "server.key").write_bytes(skey.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return tmp_path, keys


class FakeAgent:
    """One-connection TLS server. mode picks the reply."""

    def __init__(self, tmp, mode):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp / "server.pem", tmp / "server.key")
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(tmp / "keys" / f"{SLOT}.cert.pem")
        self.ctx, self.mode = ctx, mode
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.peer_cn = None
        self.got = b""
        self.t = threading.Thread(target=self.serve, daemon=True)
        self.t.start()

    def serve(self):
        self.sock.settimeout(10)
        try:
            raw, _ = self.sock.accept()
        except OSError:
            return
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as tls:
                cert = tls.getpeercert()
                self.peer_cn = dict(x[0] for x in cert["subject"])["commonName"] if cert else None
                if self.mode == "unsolicited":
                    # Status first, then read the request, as Proton's agent does.
                    # Closing with the request unread would make the kernel send a
                    # reset, which discards the status in the client's buffer.
                    tls.sendall(frame(JAILED))
                    tls.settimeout(5)
                    self.got = tls.recv(4096)
                    return
                if self.mode == "close":
                    return
                tls.settimeout(5)
                self.got = tls.recv(4096)
                if self.mode == "connected":
                    tls.sendall(frame({"hello": 1}) + frame(CONNECTED))
                elif self.mode == "jailed":
                    tls.sendall(frame(JAILED))
                elif self.mode == "garbage":
                    tls.sendall(struct.pack(">I", 4) + b"nope")
                elif self.mode == "silent":
                    tls.recv(4096)  # waits until the client gives up
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.sock.close()


def run_agent(keys, port, timeout="2"):
    r = subprocess.run([sys.executable, str(AGENT), "--slot", SLOT, "--keys-dir", str(keys),
                        "--host", "127.0.0.1", "--port", str(port), "--timeout", timeout,
                        "--domain", "node-test.example.invalid"],
                       capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout.strip(), r.stderr


def test_connected_exits_0_and_presents_the_slot_certificate(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "connected")
    rc, out, err = run_agent(keys, srv.port)
    srv.t.join(5)
    assert (rc, out) == (0, "state=connected"), err
    assert srv.peer_cn == "proteus-proton-9"
    assert json.loads(srv.got[4:]) == {"status-get": {}}


def test_hard_jailed_exits_1_with_the_reason(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "jailed")
    rc, out, _ = run_agent(keys, srv.port)
    assert rc == 1
    assert out == "state=hard-jailed code=86151 final desc=Not allowed to log on this server"


def test_a_status_sent_on_connect_is_the_answer(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "unsolicited")
    rc, out, _ = run_agent(keys, srv.port)
    assert rc == 1 and out.startswith("state=hard-jailed")


def test_a_silent_agent_is_an_error(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "silent")
    rc, out, _ = run_agent(keys, srv.port, timeout="1")
    assert rc == 2 and out.startswith("error:")


def test_an_agent_that_closes_is_an_error(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "close")
    rc, out, _ = run_agent(keys, srv.port)
    assert rc == 2 and out.startswith("error:")


def test_a_reply_that_is_not_json_is_an_error(pki):
    tmp, keys = pki
    srv = FakeAgent(tmp, "garbage")
    rc, out, _ = run_agent(keys, srv.port)
    assert rc == 2 and out.startswith("error:")


def test_no_agent_listening_is_an_error(pki):
    _, keys = pki
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    rc, out, _ = run_agent(keys, port)
    assert (rc, out) == (2, "error: connection refused")


def test_a_missing_certificate_is_an_error_that_names_the_fix(pki):
    _, keys = pki
    (keys / f"{SLOT}.cert.pem").unlink()
    rc, out, _ = run_agent(keys, 9)
    assert rc == 2 and "proton-mint --sync-certs" in out


def test_a_broken_key_is_an_error_not_a_jail(pki):
    _, keys = pki
    (keys / f"{SLOT}.ed25519").write_text("not base64 at all\n")
    rc, out, _ = run_agent(keys, 9)
    assert rc == 2 and out.startswith("error:")


def test_the_private_key_never_lands_in_a_file(pki):
    src = AGENT.read_text()
    assert "memfd_create" in src
    assert "mkstemp" not in src and "NamedTemporaryFile" not in src


def test_a_missing_agent_logic_module_exits_2_not_1(tmp_path):
    # A copy without agent_logic.py beside it: an import fault must read as an
    # error (2), never as "jailed" (1), or rotation would skip-list every server.
    lone = tmp_path / "proton-agent"
    lone.write_text(AGENT.read_text())
    r = subprocess.run([sys.executable, str(lone), "--slot", SLOT, "--keys-dir", str(tmp_path)],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 2
    assert r.stdout.startswith("error: internal: cannot load agent_logic")


def test_a_stalled_tls_handshake_ends_within_the_timeout(pki):
    _, keys = pki
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)  # accepts TCP (backlog) and never answers the handshake
    import time
    t0 = time.monotonic()
    rc, out, _ = run_agent(keys, srv.getsockname()[1], timeout="1")
    elapsed = time.monotonic() - t0
    srv.close()
    assert rc == 2 and out == "error: timeout"
    assert elapsed < 2.5, elapsed  # one --timeout plus interpreter start-up
