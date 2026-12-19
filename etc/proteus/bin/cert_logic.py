"""cert_logic.py — keep each slot's Proton VPN certificate current.

Proton writes the account's entitlements into each WireGuard certificate when it
issues it, as X.509 extensions under OID 1.3.6.1.4.1.56809.1. The groups
extension (.0.0.2) lists names such as "vpn-paid" and "vpn-ultra". A
certificate does not change when the account does: the proteus certificates
issued on 2026-08-06 still said "vpn-paid" in December, after the account had
gained "vpn-ultra", and Proton's Ultra servers hard-jailed every session that
presented them (agent code 86151).

So once a day proton-mint compares each slot's certificate with the account,
saves the current certificate for proton-agent, and renews a certificate that
lacks one of the account's groups or expires within RENEW_MIN_LEFT_S. A renewal
keeps the key: it re-sends the registration body with "Renew": true, which is
what the "Extend" action on account.protonvpn.com does, so WireGuard configs and
live tunnels do not change.

The API is reached through an injected coroutine, request(path, body=None), so
this module needs no Proton library and the tests can fake the account.
"""
from __future__ import annotations

import datetime

GROUPS_OID = "1.3.6.1.4.1.56809.1.0.0.2"
RENEW_MIN_LEFT_S = 30 * 86400
# A renewal that succeeded without removing its reason (the new certificate
# still lacks the group, or still expires soon) is not repeated for the same
# reason before this long, unless the account's groups change, because
# otherwise it would repeat every day without end. A renewal that failed
# outright is retried after FAILED_RETRY_S, which is about once a day rather
# than on every mint.
RENEW_RETRY_S = 7 * 86400
FAILED_RETRY_S = 20 * 3600
DEFAULT_FEATURES = {"NetShieldLevel": 2, "RandomNAT": False,
                    "PortForwarding": False, "SplitTCP": True}
STRING_TAGS = (0x0C, 0x13, 0x16, 0x1A, 0x04)  # UTF8, Printable, IA5, Visible, OCTET


def _der_len(b: bytes, i: int) -> tuple[int, int]:
    first = b[i]
    i += 1
    if first < 0x80:
        return first, i
    n = first & 0x7F
    if n == 0 or n > 4 or i + n > len(b):
        raise ValueError("bad DER length")
    return int.from_bytes(b[i:i + n], "big"), i + n


def der_strings(der: bytes) -> list[str] | None:
    """The strings in a DER SEQUENCE of strings, or None when der is not one."""
    try:
        if not der or der[0] != 0x30:
            return None
        n, i = _der_len(der, 1)
        end = i + n
        if end > len(der):
            return None
        out = []
        while i < end:
            tag = der[i]
            ln, j = _der_len(der, i + 1)
            if j + ln > end:
                return None
            if tag in STRING_TAGS:
                out.append(der[j:j + ln].decode("utf-8", "replace"))
            i = j + ln
        return out
    except (IndexError, ValueError):
        return None


def _load(pem):
    from cryptography import x509
    if not isinstance(pem, (str, bytes)):
        raise ValueError("not a PEM string")
    return x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)


def cert_groups(pem) -> list[str] | None:
    """The groups a certificate carries: [] when it has no groups extension,
    None when the certificate or the extension cannot be read."""
    try:
        cert = _load(pem)
        for ext in cert.extensions:
            if ext.oid.dotted_string == GROUPS_OID:
                raw = getattr(ext.value, "value", None)
                return der_strings(raw) if isinstance(raw, bytes) else None
        return []
    except Exception:  # noqa: BLE001 — any unreadable certificate is "unknown"
        return None


def cert_not_after(pem) -> int | None:
    try:
        cert = _load(pem)
        na = getattr(cert, "not_valid_after_utc", None)
        if na is None:  # cryptography < 42
            na = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        return int(na.timestamp())
    except Exception:  # noqa: BLE001
        return None


def _raw_ed25519(pub) -> bytes | None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(pub, Ed25519PublicKey):
        return None
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def cert_public_raw(pem) -> bytes | None:
    """The raw Ed25519 public key a certificate was issued for, or None."""
    try:
        return _raw_ed25519(_load(pem).public_key())
    except Exception:  # noqa: BLE001
        return None


def pem_public_raw(public_key_pem) -> bytes | None:
    """The raw bytes of an Ed25519 public key in PEM, or None."""
    try:
        from cryptography.hazmat.primitives import serialization
        data = public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem
        return _raw_ed25519(serialization.load_pem_public_key(data))
    except Exception:  # noqa: BLE001
        return None


def _newest_key(d):
    def num(v):
        try:
            return int(v or 0)
        except (TypeError, ValueError):
            return 0
    return (num(d.get("ExpirationTime")), num(d.get("SerialNumber")))


def candidates_by_slot(dtos, prefix: str = "proteus-") -> dict:
    """{slot: [certificate DTO, newest first]} for every proteus device
    (DeviceName "proteus-<slot>"). Newest is the latest ExpirationTime, then
    the highest serial."""
    out: dict = {}
    for d in dtos or []:
        if not isinstance(d, dict):
            continue
        name = str(d.get("DeviceName") or "")
        if not name.startswith(prefix) or len(name) == len(prefix):
            continue
        out.setdefault(name[len(prefix):], []).append(d)
    for lst in out.values():
        lst.sort(key=_newest_key, reverse=True)
    return out


def newest_by_slot(dtos, prefix: str = "proteus-") -> dict:
    """{slot: newest certificate DTO} (see candidates_by_slot)."""
    return {s: lst[0] for s, lst in candidates_by_slot(dtos, prefix).items()}


def renewal_reason(groups, account_groups, not_after, now: int,
                   min_left_s: int = RENEW_MIN_LEFT_S) -> str | None:
    """Why a certificate needs renewing, or None. An unreadable groups list
    (None) or an unknown account (None) skips the group test."""
    if isinstance(groups, list) and isinstance(account_groups, list):
        missing = sorted(set(account_groups) - set(groups))
        if missing:
            return "missing group(s) " + ",".join(missing)
    if not_after is not None and not_after - now < min_left_s:
        return f"expires in {max(0, (not_after - now) // 86400)} day(s)"
    return None


def renew_body(public_key_pem: str, device_name: str, features, duration_min: int) -> dict:
    """Return the registration body again, with Renew: true. Features are the
    certificate's own, as Proton's web page sends them on renewal, so a
    renewal keeps NetShield and SplitTCP as they were. Only when the listing
    gives no features does the body carry DEFAULT_FEATURES (NetShield level 2)."""
    return {
        "ClientPublicKey": public_key_pem,
        "ClientPublicKeyMode": "EC",
        "Mode": "persistent",
        "DeviceName": device_name,
        "Duration": f"{duration_min} min",
        "Features": features if isinstance(features, dict) and features else dict(DEFAULT_FEATURES),
        "Renew": True,
    }


def reason_kind(reason: str) -> str:
    """The part of a renewal reason that stays the same from day to day: the
    missing groups, or just "expiry" (the day count changes daily)."""
    return "expiry" if reason.startswith("expires in") else reason


def _held(h, kind: str, account_groups, now: int) -> int | None:
    """When a held-back renewal may run again, or None if it is not held."""
    if not isinstance(h, dict) or h.get("reason") != kind or h.get("groups") != account_groups:
        return None
    at = h.get("at")
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        return None
    until = int(at) + (FAILED_RETRY_S if h.get("failed") else RENEW_RETRY_S)
    return until if now < until else None


def _day(ts) -> str:
    if not ts:
        return "?"
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d")


async def sync(request, *, slots, public_key_pem, save_cert, log, renew: bool, now: int,
               duration_min: int, force_slot: str | None = None,
               min_left_s: int = RENEW_MIN_LEFT_S, prefix: str = "proteus-",
               is_fatal=lambda e: False, history: dict | None = None) -> dict:
    """Save each slot's current certificate and renew where needed.

    request(path, body=None) is a coroutine; public_key_pem(slot) returns the
    slot's Ed25519 public key in PEM; save_cert(slot, pem) writes it. Only a
    certificate issued for the slot's own key counts, so a stray device with
    the same name can never be saved or renewed in its place. With renew false,
    only force_slot is renewed. history ({slot: {"at", "reason", "groups"}}) is
    updated in place; a renewal that succeeded without removing its reason is
    not repeated for RENEW_RETRY_S unless forced or the account's groups change. An
    exception for which is_fatal(e) is true is raised (proton-mint passes its
    retired-app-version test); any other fault costs only its own slot.

    Returns {"problems": [...], "renewed": [...], "renew_failed": [...],
    "skipped": [...]}, which list, in order, the slots left without a usable
    certificate, the slots renewed, the slots whose needed renewal failed, and
    the slots whose renewal was held back."""
    result = {"problems": [], "renewed": [], "renew_failed": [], "skipped": []}
    history = history if history is not None else {}
    info = await request("/vpn/v2")
    vpn = info.get("VPN") if isinstance(info, dict) else None
    account_groups = vpn.get("Groups") if isinstance(vpn, dict) else None
    if not (isinstance(account_groups, list) and all(isinstance(g, str) for g in account_groups)):
        log("certs: the account's groups are unreadable; checking expiry only")
        account_groups = None
    listing = await request("/vpn/v1/certificate/all?Mode=persistent")
    by_slot = candidates_by_slot(listing.get("Certificates", []) if isinstance(listing, dict) else [], prefix)
    for slot in slots:
        try:
            await _sync_slot(slot, request, by_slot.get(slot, []), account_groups, result, history,
                             public_key_pem=public_key_pem, save_cert=save_cert, log=log,
                             renew=renew, forced=(slot == force_slot), now=now,
                             duration_min=duration_min, min_left_s=min_left_s, prefix=prefix,
                             is_fatal=is_fatal)
        except Exception as e:  # noqa: BLE001 — one slot's fault must not stop the rest
            if is_fatal(e):
                raise
            log(f"certs: {slot}: {type(e).__name__}: {e}")
            result["problems"].append(slot)
    return result


async def _sync_slot(slot, request, cands, account_groups, result, history, *, public_key_pem,
                     save_cert, log, renew, forced, now, duration_min, min_left_s, prefix, is_fatal):
    want = pem_public_raw(public_key_pem(slot))
    if want is None:
        log(f"certs: {slot}: cannot read the slot's own public key")
        result["problems"].append(slot)
        return

    def usable(pem):
        return bool(pem) and cert_not_after(pem) is not None and cert_public_raw(pem) == want

    dto = next((d for d in cands if usable(d.get("Certificate"))), None)
    if dto is None:
        if cands:
            log(f"certs: {slot}: no certificate on the account matches keys/{slot}.ed25519")
        else:
            log(f"certs: {slot}: no usable certificate on the account for {prefix}{slot}")
        result["problems"].append(slot)
        return
    pem = dto["Certificate"]
    reason = renewal_reason(cert_groups(pem), account_groups, cert_not_after(pem), now, min_left_s)
    if forced and reason is None:
        reason = "renewal requested"
    status = "current"
    if reason and (renew or forced):
        kind = reason_kind(reason)
        until = None if forced else _held(history.get(slot), kind, account_groups, now)
        if until is not None:
            what = "failed" if history[slot].get("failed") else "did not fix it"
            status = f"needs renewal ({reason}); the last renewal {what}, next try after {_day(until)}"
            result["skipped"].append(slot)
        else:
            body = renew_body(public_key_pem(slot), dto.get("DeviceName") or f"{prefix}{slot}",
                              dto.get("Features"), duration_min)
            try:
                new = await request("/vpn/v1/certificate", body)
            except Exception as e:  # noqa: BLE001
                if is_fatal(e):
                    raise
                log(f"certs: {slot}: renewal failed ({reason}): {e}")
                new = None
            new_pem = new.get("Certificate") if isinstance(new, dict) else None
            if usable(new_pem):
                old_serial = dto.get("SerialNumber")
                pem, dto = new_pem, new
                status = f"renewed ({reason}; serial {old_serial} -> {new.get('SerialNumber')})"
                result["renewed"].append(slot)
                still = renewal_reason(cert_groups(pem), account_groups, cert_not_after(pem), now, min_left_s)
                if still:
                    log(f"certs: {slot}: the renewed certificate still has {still}")
                    history[slot] = {"at": now, "reason": kind, "groups": account_groups}
                else:
                    history.pop(slot, None)
            else:
                if new is not None:
                    log(f"certs: {slot}: the renewal returned no usable certificate for this key ({reason})")
                status = f"renewal failed ({reason})"
                result["renew_failed"].append(slot)
                history[slot] = {"at": now, "reason": kind, "groups": account_groups, "failed": True}
    elif reason:
        status = f"needs renewal ({reason})"
    save_cert(slot, pem)
    groups = cert_groups(pem)
    log(f"certs: {slot}: serial={dto.get('SerialNumber')} expires={_day(cert_not_after(pem))} "
        f"groups={','.join(groups) if groups else '-'} {status}")
