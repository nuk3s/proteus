"""proton-mint's certificate wiring: save_cert, the daily check, --sync-certs and
--renew-cert, the renewal memory, and the rule that a failed check never costs
a mint. Proton's library is replaced by stubs, so this runs anywhere."""
import argparse
import asyncio
import base64
import datetime
import importlib.machinery
import importlib.util
import json
import os
import stat
import sys
import time
import types
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

BIN = Path(__file__).resolve().parent.parent / "etc" / "proteus" / "bin"
ISSUER = ed25519.Ed25519PrivateKey.generate()


def pub_pem_of(seed: bytes) -> str:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def make_cert(groups, pub_pem, days=300):
    body = b"".join(b"\x0c" + bytes([len(g)]) + g.encode() for g in groups)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(serialization.load_pem_public_key(pub_pem.encode()))
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.3.6.1.4.1.56809.1.0.0.2"), b"\x30" + bytes([len(body)]) + body),
                critical=False)
            .sign(ISSUER, None).public_bytes(serialization.Encoding.PEM).decode())


class Api:
    """Stands in for the Proton API that rest_api_request reaches."""
    groups = ["vpn-paid", "vpn-ultra"]
    renew_groups = None
    certs = []
    posts = []
    fail_lists = False
    fail_renew = False


async def fake_rest_api_request(session, path, jsondata=None):
    if path == "/vpn/v2":
        return {"VPN": {"Groups": Api.groups}}
    if path.startswith("/vpn/v1/certificate/all"):
        if Api.fail_lists:
            raise RuntimeError("HTTP 503")
        return {"Certificates": Api.certs}
    if path == "/vpn/v1/certificate":
        Api.posts.append(jsondata)
        if Api.fail_renew:
            raise RuntimeError("HTTP 500")
        return {"DeviceName": jsondata["DeviceName"], "SerialNumber": "2",
                "ExpirationTime": int(time.time()) + 365 * 86400,
                "Certificate": make_cert(Api.renew_groups or Api.groups, jsondata["ClientPublicKey"], 365)}
    raise AssertionError(path)


class FakeKeyHandler:
    def __init__(self, seed=None):
        self.seed = seed

    @property
    def ed25519_pk_pem(self):
        return pub_pem_of(self.seed)


def install_stubs(monkeypatch):
    """Stub Proton's library for one test; monkeypatch puts the real modules
    back afterwards, so other tests on a box that has the library see it."""
    def mod(name, **attrs):
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, name, m)
        return m

    class ProtonSSO:
        def __init__(self, *a, **k):
            pass

    class SessionHolder:
        pass

    class ProtonVPNAPI:
        def __init__(self, client_type_metadata=None):
            self._session_holder = types.SimpleNamespace(session=object())

        def is_user_logged_in(self):
            return True

    for n in ("proton", "proton.vpn", "proton.vpn.core", "proton.vpn.session"):
        mod(n)
    mod("proton.sso", ProtonSSO=ProtonSSO)
    mod("proton.vpn.core.api", ProtonVPNAPI=ProtonVPNAPI)
    mod("proton.vpn.core.session_holder", ClientTypeMetadata=lambda **k: k, SessionHolder=SessionHolder)
    mod("proton.vpn.session.servers", ServerFeatureEnum=types.SimpleNamespace(STREAMING=8))
    mod("proton.vpn.session.key_mgr", KeyHandler=FakeKeyHandler)
    mod("proton.vpn.session.utils", rest_api_request=fake_rest_api_request)


@pytest.fixture
def pm(tmp_path, monkeypatch):
    install_stubs(monkeypatch)
    loader = importlib.machinery.SourceFileLoader("proton_mint_under_test", str(BIN / "proton-mint"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    keys = tmp_path / "keys"
    keys.mkdir()
    monkeypatch.setattr(m, "KEYS_DIR", str(keys))
    monkeypatch.setattr(m, "CERT_CHECK_STAMP", str(tmp_path / "proton-certs.checked"))
    monkeypatch.setattr(m, "CERT_HISTORY", str(tmp_path / "proton-certs.json"))
    monkeypatch.delenv("PROTEUS_CERT_CHECK_S", raising=False)
    Api.groups, Api.renew_groups, Api.certs, Api.posts = ["vpn-paid", "vpn-ultra"], None, [], []
    Api.fail_lists = Api.fail_renew = False
    return m


def args(**kw):
    base = dict(list=False, sync_certs=False, renew_cert=False, slot=None)
    base.update(kw)
    return argparse.Namespace(**base)


def add_slot(pm, slot, groups=("vpn-paid",), n=1):
    seed = bytes([n]) * 32
    (Path(pm.KEYS_DIR) / f"{slot}.ed25519").write_text(base64.b64encode(seed).decode() + "\n")
    Api.certs.append({"DeviceName": f"proteus-{slot}", "SerialNumber": "1",
                      "ExpirationTime": int(time.time()) + 300 * 86400,
                      "Certificate": make_cert(groups, pub_pem_of(seed)), "Features": {"NetShieldLevel": 2}})
    return seed


def test_save_cert_is_atomic_private_and_reports_change(pm):
    assert pm.save_cert("proton-1", "PEM") is True
    p = Path(pm.KEYS_DIR) / "proton-1.cert.pem"
    assert p.read_text() == "PEM\n"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert pm.save_cert("proton-1", "PEM\n") is False
    assert [f.name for f in Path(pm.KEYS_DIR).iterdir()] == ["proton-1.cert.pem"]


def test_cert_check_due(pm, monkeypatch):
    add_slot(pm, "proton-1")
    assert pm.cert_check_due("proton-1") is True            # never checked
    Path(pm.CERT_CHECK_STAMP).touch()
    assert pm.cert_check_due("proton-1") is False           # missing file, but checked just now
    old = time.time() - 2 * 3600
    os.utime(pm.CERT_CHECK_STAMP, (old, old))
    assert pm.cert_check_due("proton-1") is True            # missing file, checked 2 h ago
    pm.save_cert("proton-1", "PEM")
    assert pm.cert_check_due("proton-1") is False           # file present, checked 2 h ago
    old = time.time() - 90000
    os.utime(pm.CERT_CHECK_STAMP, (old, old))
    assert pm.cert_check_due("proton-1") is True            # a day ago
    monkeypatch.setenv("PROTEUS_CERT_CHECK_S", "0")
    assert pm.cert_check_due("proton-1") is False           # check turned off
    monkeypatch.setenv("PROTEUS_CERT_CHECK_S", "junk")
    assert pm.cert_check_interval() == pm.DEFAULT_CERT_CHECK_S


def test_sync_certs_saves_and_renews_then_stamps(pm, capsys):
    seed1 = add_slot(pm, "proton-1", ("vpn-paid",), n=1)
    add_slot(pm, "proton-2", ("vpn-paid", "vpn-ultra"), n=2)
    rc = asyncio.run(pm.run(args(sync_certs=True), "6.3.0"))
    assert rc == 0
    assert [p["DeviceName"] for p in Api.posts] == ["proteus-proton-1"]
    assert Api.posts[0]["Renew"] is True and Api.posts[0]["ClientPublicKey"] == pub_pem_of(seed1)
    import cert_logic
    for s in ("proton-1", "proton-2"):
        pem = (Path(pm.KEYS_DIR) / f"{s}.cert.pem").read_text()
        assert cert_logic.cert_groups(pem) == ["vpn-paid", "vpn-ultra"]
    assert Path(pm.CERT_CHECK_STAMP).exists()
    assert capsys.readouterr().out == ""                     # stdout stays clean


def test_sync_certs_exits_3_when_a_slot_has_no_certificate(pm):
    add_slot(pm, "proton-1")
    (Path(pm.KEYS_DIR) / "proton-2.ed25519").write_text(base64.b64encode(b"\x09" * 32).decode() + "\n")
    assert asyncio.run(pm.run(args(sync_certs=True), "6.3.0")) == 3


def test_sync_certs_exits_3_when_a_needed_renewal_fails(pm):
    add_slot(pm, "proton-1", ("vpn-paid",))
    Api.fail_renew = True
    assert asyncio.run(pm.run(args(sync_certs=True), "6.3.0")) == 3


def test_renew_cert_renews_exactly_its_slot(pm):
    add_slot(pm, "proton-1", ("vpn-paid",), n=1)            # stale, but not asked for
    add_slot(pm, "proton-2", ("vpn-paid", "vpn-ultra"), n=2)
    assert asyncio.run(pm.run(args(renew_cert=True, slot="proton-2"), "6.3.0")) == 0
    assert [p["DeviceName"] for p in Api.posts] == ["proteus-proton-2"]


def test_renew_cert_exits_3_when_the_renewal_fails(pm):
    add_slot(pm, "proton-1", ("vpn-paid", "vpn-ultra"))
    Api.fail_renew = True
    assert asyncio.run(pm.run(args(renew_cert=True, slot="proton-1"), "6.3.0")) == 3


def test_renew_cert_needs_a_registered_slot(pm):
    assert asyncio.run(pm.run(args(renew_cert=True, slot="proton-7"), "6.3.0")) == 2
    assert asyncio.run(pm.run(args(renew_cert=True), "6.3.0")) == 2
    assert Api.posts == []


def test_a_renewal_that_did_not_fix_its_reason_is_remembered(pm):
    add_slot(pm, "proton-1", ("vpn-paid",))
    Api.renew_groups = ["vpn-paid"]                          # the renewal does not add the group
    asyncio.run(pm.run(args(sync_certs=True), "6.3.0"))
    h = json.loads(Path(pm.CERT_HISTORY).read_text())
    assert h["proton-1"]["reason"] == "missing group(s) vpn-ultra"
    asyncio.run(pm.run(args(sync_certs=True), "6.3.0"))
    assert len(Api.posts) == 1                               # not repeated the same week


def test_a_failed_daily_check_does_not_stop_the_mint(pm, monkeypatch, capsys):
    add_slot(pm, "proton-1")
    Api.fail_lists = True

    class Stop(Exception):
        pass

    async def server_list():
        raise Stop()  # reaching the server-list fetch means the mint went on

    session = types.SimpleNamespace(fetch_server_list=server_list)
    monkeypatch.setattr(sys.modules["proton.vpn.core.api"].ProtonVPNAPI, "__init__",
                        lambda self, client_type_metadata=None: setattr(
                            self, "_session_holder", types.SimpleNamespace(session=session)))
    rc = asyncio.run(pm.run(args(slot="proton-1", skip_endpoints="", country="US", streaming=True,
                                 ledger=None), "6.3.0"))
    err = capsys.readouterr().err
    assert "certificate check failed" in err
    assert "server list fetch failed" in err                 # the mint carried on
    assert rc == 2
    assert Path(pm.CERT_CHECK_STAMP).exists()                # no retry storm on every mint


def test_renew_cert_exits_3_when_the_new_certificate_cannot_be_saved(pm, monkeypatch):
    add_slot(pm, "proton-1", ("vpn-paid", "vpn-ultra"))

    def broken(slot, pem):
        raise OSError("read-only file system")
    monkeypatch.setattr(pm, "save_cert", broken)
    assert asyncio.run(pm.run(args(renew_cert=True, slot="proton-1"), "6.3.0")) == 3
    assert len(Api.posts) == 1
