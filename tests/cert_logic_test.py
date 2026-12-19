"""cert_logic: reading Proton's groups extension, choosing each slot's
certificate by its key, deciding when to renew, and the sync-and-renew flow
against a fake account (see etc/proteus/bin/cert_logic.py)."""
import asyncio
import datetime

import pytest

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import cert_logic as cl  # noqa: E402

NOW = 1_797_700_000  # 2026-12-19
KEYS = {s: ed25519.Ed25519PrivateKey.generate() for s in ("proton-1", "proton-2", "proton-3")}


def der_seq(strings):
    body = b"".join(b"\x0c" + bytes([len(s)]) + s.encode() for s in strings)
    return b"\x30" + bytes([len(body)]) + body


def make_cert(groups=("vpn-paid",), days=365, with_ext=True, key=None):
    key = key or ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    start = datetime.datetime.fromtimestamp(NOW, datetime.timezone.utc) - datetime.timedelta(days=1)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(start)
         .not_valid_after(datetime.datetime.fromtimestamp(NOW + days * 86400, datetime.timezone.utc)))
    if with_ext:
        b = b.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier(cl.GROUPS_OID), der_seq(groups)), critical=False)
    return b.sign(key, None).public_bytes(serialization.Encoding.PEM).decode()


def pub_pem(slot):
    return KEYS[slot].public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# --- reading certificates ----------------------------------------------------

def test_cert_groups_reads_the_proton_extension():
    assert cl.cert_groups(make_cert(("vpn-paid", "vpn-ultra"))) == ["vpn-paid", "vpn-ultra"]


def test_cert_groups_without_the_extension_is_empty():
    assert cl.cert_groups(make_cert(with_ext=False)) == []


def test_unreadable_input_is_none_not_an_exception():
    for bad in ("not a certificate", None, 42, b"\x00"):
        assert cl.cert_groups(bad) is None
        assert cl.cert_not_after(bad) is None
        assert cl.cert_public_raw(bad) is None
    assert cl.pem_public_raw("nope") is None


def test_der_strings_rejects_malformed_input():
    assert cl.der_strings(b"") is None
    assert cl.der_strings(b"\x04\x02ab") is None          # not a SEQUENCE
    assert cl.der_strings(b"\x30\x05\x0c\x09abc") is None  # element overruns
    assert cl.der_strings(b"\x30\x85\x00") is None          # absurd length form


def test_der_strings_reads_long_form_lengths():
    s = "g" * 200
    body = b"\x0c\x81" + bytes([len(s)]) + s.encode()
    assert cl.der_strings(b"\x30\x81" + bytes([len(body)]) + body) == [s]


def test_cert_not_after():
    assert abs(cl.cert_not_after(make_cert(days=10)) - (NOW + 10 * 86400)) <= 1


def test_public_keys_compare_between_cert_and_pem():
    pem = make_cert(key=KEYS["proton-1"])
    assert cl.cert_public_raw(pem) == cl.pem_public_raw(pub_pem("proton-1"))
    assert cl.cert_public_raw(pem) != cl.pem_public_raw(pub_pem("proton-2"))


# --- choosing and deciding ---------------------------------------------------

def test_newest_by_slot_keeps_the_latest_per_proteus_device():
    dtos = [
        {"DeviceName": "proteus-proton-1", "ExpirationTime": 100, "SerialNumber": "5"},
        {"DeviceName": "proteus-proton-1", "ExpirationTime": 200, "SerialNumber": "6"},
        {"DeviceName": "proteus-proton-1", "ExpirationTime": 200, "SerialNumber": "4"},
        {"DeviceName": "proteus-dns-6", "ExpirationTime": "junk"},
        {"DeviceName": "Router", "ExpirationTime": 999},
        {"DeviceName": "proteus-", "ExpirationTime": 999},
        "junk",
    ]
    best = cl.newest_by_slot(dtos)
    assert set(best) == {"proton-1", "dns-6"}
    assert best["proton-1"]["SerialNumber"] == "6"


def test_renewal_reason_names_the_missing_group():
    assert cl.renewal_reason(["vpn-paid"], ["vpn-paid", "vpn-ultra"], NOW + 300 * 86400, NOW) \
        == "missing group(s) vpn-ultra"


def test_renewal_reason_for_a_certificate_near_expiry():
    assert cl.renewal_reason(["vpn-paid"], ["vpn-paid"], NOW + 5 * 86400, NOW) == "expires in 5 day(s)"


def test_no_renewal_for_a_current_certificate():
    assert cl.renewal_reason(["vpn-paid", "vpn-ultra"], ["vpn-ultra", "vpn-paid"], NOW + 300 * 86400, NOW) is None


def test_an_extra_group_on_the_certificate_needs_no_renewal():
    assert cl.renewal_reason(["vpn-paid", "vpn-old"], ["vpn-paid"], NOW + 300 * 86400, NOW) is None


def test_unknown_groups_skip_the_group_test_but_not_expiry():
    assert cl.renewal_reason(None, ["vpn-ultra"], NOW + 300 * 86400, NOW) is None
    assert cl.renewal_reason(["vpn-paid"], None, NOW + 300 * 86400, NOW) is None
    assert cl.renewal_reason(None, None, NOW + 86400, NOW) == "expires in 1 day(s)"


def test_renew_body_keeps_the_key_and_features():
    b = cl.renew_body("PEM", "proteus-proton-1", {"NetShieldLevel": 1, "SplitTCP": True}, 525600)
    assert b == {"ClientPublicKey": "PEM", "ClientPublicKeyMode": "EC", "Mode": "persistent",
                 "DeviceName": "proteus-proton-1", "Duration": "525600 min",
                 "Features": {"NetShieldLevel": 1, "SplitTCP": True}, "Renew": True}


def test_renew_body_falls_back_to_the_registration_features():
    assert cl.renew_body("PEM", "d", None, 1)["Features"] == cl.DEFAULT_FEATURES


# --- the sync flow -----------------------------------------------------------

class FakeAccount:
    def __init__(self, groups, certs, renew_groups=None, renew_error=None, renew_key=None, renew_days=365):
        self.groups, self.certs = groups, certs
        self.renew_groups = renew_groups
        self.renew_error = renew_error
        self.renew_key = renew_key
        self.renew_days = renew_days
        self.posts = []

    async def request(self, path, body=None):
        if path == "/vpn/v2":
            return {"VPN": {"Groups": self.groups, "Password": "never-read"}}
        if path.startswith("/vpn/v1/certificate/all"):
            return {"Certificates": self.certs}
        if path == "/vpn/v1/certificate" and body is not None:
            self.posts.append(body)
            if self.renew_error:
                raise self.renew_error
            slot = body["DeviceName"][len("proteus-"):]
            return {"DeviceName": body["DeviceName"], "SerialNumber": "999",
                    "ExpirationTime": NOW + self.renew_days * 86400,
                    "Certificate": make_cert(self.renew_groups or self.groups, self.renew_days,
                                             key=self.renew_key or KEYS[slot])}
        raise AssertionError(path)


def run_sync(acct, slots, renew=True, force_slot=None, is_fatal=lambda e: False, history=None,
             save=None, now=NOW):
    saved, logs = {}, []
    res = asyncio.run(cl.sync(
        acct.request, slots=slots, public_key_pem=pub_pem,
        save_cert=save or (lambda s, pem: saved.__setitem__(s, pem)), log=logs.append,
        renew=renew, now=now, duration_min=525600, force_slot=force_slot, is_fatal=is_fatal,
        history=history))
    return res, saved, logs


def dto(slot, groups, serial="1", days=300, features=None, key=None):
    return {"DeviceName": f"proteus-{slot}", "SerialNumber": serial,
            "ExpirationTime": NOW + days * 86400,
            "Certificate": make_cert(groups, days, key=key or KEYS[slot]),
            "Features": features or {"NetShieldLevel": 2, "SplitTCP": True}}


def test_sync_saves_current_certificates_without_renewing():
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid", "vpn-ultra"))])
    res, saved, logs = run_sync(acct, ["proton-1"])
    assert res == {"problems": [], "renewed": [], "renew_failed": [], "skipped": []}
    assert acct.posts == []
    assert cl.cert_groups(saved["proton-1"]) == ["vpn-paid", "vpn-ultra"]
    assert any("proton-1" in m and "current" in m for m in logs)


def test_sync_renews_a_certificate_that_lacks_an_account_group():
    acct = FakeAccount(["vpn-paid", "vpn-ultra"],
                       [dto("proton-1", ("vpn-paid",), serial="7", features={"NetShieldLevel": 1})])
    res, saved, logs = run_sync(acct, ["proton-1"])
    assert res["renewed"] == ["proton-1"] and res["problems"] == []
    post = acct.posts[0]
    assert post["Renew"] is True and post["ClientPublicKey"] == pub_pem("proton-1")
    assert post["DeviceName"] == "proteus-proton-1"
    assert post["Features"] == {"NetShieldLevel": 1}
    assert cl.cert_groups(saved["proton-1"]) == ["vpn-paid", "vpn-ultra"]
    assert any("renewed (missing group(s) vpn-ultra; serial 7 -> 999)" in m for m in logs)


def test_sync_without_renew_renews_only_the_forced_slot():
    acct = FakeAccount(["vpn-paid", "vpn-ultra"],
                       [dto("proton-1", ("vpn-paid",)), dto("proton-2", ("vpn-paid", "vpn-ultra"))])
    res, saved, logs = run_sync(acct, ["proton-1", "proton-2"], renew=False, force_slot="proton-2")
    assert [p["DeviceName"] for p in acct.posts] == ["proteus-proton-2"]
    assert res["renewed"] == ["proton-2"]
    assert cl.cert_groups(saved["proton-1"]) == ["vpn-paid"]
    assert any("proton-1" in m and "needs renewal (missing group(s) vpn-ultra)" in m for m in logs)


def test_a_certificate_for_another_key_is_never_used():
    stray = ed25519.Ed25519PrivateKey.generate()
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",), serial="9", days=400, key=stray),
                                      dto("proton-1", ("vpn-paid",), serial="1", days=300)])
    res, saved, _ = run_sync(acct, ["proton-1"])
    assert res["problems"] == []
    assert cl.cert_public_raw(saved["proton-1"]) == cl.pem_public_raw(pub_pem("proton-1"))
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",), key=stray)])
    res, saved, logs = run_sync(acct, ["proton-1"])
    assert res["problems"] == ["proton-1"] and "proton-1" not in saved
    assert any("no certificate on the account matches keys/proton-1.ed25519" in m for m in logs)


def test_a_renewal_for_the_wrong_key_is_rejected():
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))],
                       renew_key=ed25519.Ed25519PrivateKey.generate())
    res, saved, logs = run_sync(acct, ["proton-1"])
    assert res["renew_failed"] == ["proton-1"] and res["renewed"] == []
    assert cl.cert_groups(saved["proton-1"]) == ["vpn-paid"]   # the old one stays
    assert any("no usable certificate for this key" in m for m in logs)


def test_a_slot_with_no_certificate_on_the_account_is_a_problem():
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",))])
    res, saved, logs = run_sync(acct, ["proton-1", "proton-3"])
    assert res["problems"] == ["proton-3"] and "proton-3" not in saved
    assert any("proton-3: no usable certificate" in m for m in logs)


def test_a_failed_renewal_keeps_the_old_certificate_and_goes_on():
    acct = FakeAccount(["vpn-paid", "vpn-ultra"],
                       [dto("proton-1", ("vpn-paid",)), dto("proton-2", ("vpn-paid",))],
                       renew_error=RuntimeError("HTTP 500"))
    res, saved, logs = run_sync(acct, ["proton-1", "proton-2"])
    assert res["renew_failed"] == ["proton-1", "proton-2"] and set(saved) == {"proton-1", "proton-2"}
    assert any("renewal failed" in m and "HTTP 500" in m for m in logs)


def test_a_fatal_error_is_raised():
    class Retired(Exception):
        pass
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))], renew_error=Retired())
    with pytest.raises(Retired):
        run_sync(acct, ["proton-1"], is_fatal=lambda e: isinstance(e, Retired))


def test_a_fault_in_one_slot_does_not_stop_the_others():
    def save(slot, pem):
        if slot == "proton-1":
            raise OSError("disk full")
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",)), dto("proton-2", ("vpn-paid",))])
    res, _, logs = run_sync(acct, ["proton-1", "proton-2"], save=save)
    assert res["problems"] == ["proton-1"]
    assert any("proton-2" in m and "current" in m for m in logs)


def test_a_renewal_that_does_not_fix_its_reason_is_held_back_for_a_week():
    history = {}
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))],
                       renew_groups=("vpn-paid",))
    _, _, logs = run_sync(acct, ["proton-1"], history=history)
    assert any("still has missing group(s) vpn-ultra" in m for m in logs)
    assert history["proton-1"]["reason"] == "missing group(s) vpn-ultra"
    assert len(acct.posts) == 1
    res, _, logs = run_sync(acct, ["proton-1"], history=history)          # the next day
    assert len(acct.posts) == 1 and res["skipped"] == ["proton-1"]
    assert any("did not fix it, next try after" in m for m in logs)
    run_sync(acct, ["proton-1"], renew=False, force_slot="proton-1", history=history)
    assert len(acct.posts) == 2                                            # forced goes through
    acct.groups = ["vpn-paid", "vpn-ultra", "vpn-new"]
    run_sync(acct, ["proton-1"], history=history)
    assert len(acct.posts) == 3                                            # groups changed


def test_an_expiry_renewal_that_stays_short_is_held_back_too():
    # The reason text carries a day count that changes daily; the hold-back
    # must not depend on it (Proton may cap a renewal at the plan's end).
    history = {}
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",), days=20)], renew_days=20)
    run_sync(acct, ["proton-1"], history=history)
    assert history["proton-1"]["reason"] == "expiry"
    res, _, _ = run_sync(acct, ["proton-1"], history=history, now=NOW + 86400)
    assert len(acct.posts) == 1 and res["skipped"] == ["proton-1"]


def test_a_failed_renewal_is_retried_about_daily_not_on_every_sync():
    history = {}
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))],
                       renew_error=RuntimeError("HTTP 422"))
    run_sync(acct, ["proton-1"], history=history)
    assert history["proton-1"]["failed"] is True
    res, _, logs = run_sync(acct, ["proton-1"], history=history, now=NOW + 3600)
    assert len(acct.posts) == 1 and res["skipped"] == ["proton-1"]
    assert any("the last renewal failed, next try after" in m for m in logs)
    run_sync(acct, ["proton-1"], history=history, now=NOW + 21 * 3600)
    assert len(acct.posts) == 2


def test_a_malformed_history_entry_is_ignored():
    for bad in ({"at": "1797613600", "reason": "missing group(s) vpn-ultra", "groups": ["vpn-paid", "vpn-ultra"]},
                {"at": [1], "reason": "missing group(s) vpn-ultra", "groups": ["vpn-paid", "vpn-ultra"]},
                "junk", None):
        history = {"proton-1": bad}
        acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))])
        res, _, _ = run_sync(acct, ["proton-1"], history=history)
        assert res["renewed"] == ["proton-1"] and res["problems"] == [], bad


def test_a_renewed_certificate_that_cannot_be_saved_is_a_problem():
    def save(slot, pem):
        raise OSError("read-only")
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))])
    res, _, _ = run_sync(acct, ["proton-1"], save=save)
    assert "proton-1" in res["problems"]


def test_a_successful_renewal_clears_its_history():
    history = {"proton-1": {"at": NOW - 9 * 86400, "reason": "missing group(s) vpn-ultra",
                            "groups": ["vpn-paid", "vpn-ultra"]}}
    acct = FakeAccount(["vpn-paid", "vpn-ultra"], [dto("proton-1", ("vpn-paid",))])
    run_sync(acct, ["proton-1"], history=history)
    assert history == {}


def test_the_renewed_certificate_is_checked_for_expiry_too():
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",), days=3)], renew_days=5)
    _, _, logs = run_sync(acct, ["proton-1"])
    assert any("the renewed certificate still has expires in 5 day(s)" in m for m in logs)


def test_unreadable_account_groups_fall_back_to_expiry_only():
    acct = FakeAccount(None, [dto("proton-1", ("vpn-paid",), days=3)])
    _, _, logs = run_sync(acct, ["proton-1"])
    assert len(acct.posts) == 1
    assert any("groups are unreadable" in m for m in logs)
    assert any("expires in" in m for m in logs)


def test_sync_never_logs_the_vpn_password():
    acct = FakeAccount(["vpn-paid"], [dto("proton-1", ("vpn-paid",))])
    _, _, logs = run_sync(acct, ["proton-1"])
    assert not any("never-read" in m for m in logs)
