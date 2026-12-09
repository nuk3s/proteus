"""The Proton app version that proton-mint and proton-bootstrap send.

Every Proton API call carries an X-pm-appversion header. proteus sends
"linux-vpn@X.Y.Z", and Proton retires old versions with HTTP 422 / error 5003
("This version of the app is no longer supported"). A pinned version stopped
every mint twice: 4.8.0 on 2026-10-27 and 4.18.8 on 2026-11-19, the second
time for about three days.

X.Y.Z is the version of Proton's API library, python-proton-vpn-api-core,
because that is the number the official Linux app puts in the header. It is
not the version of the app itself (proton-vpn-gtk-app). The two numbers were
both 4.x until the library moved to 5.x and 6.x while the app stayed at 4.x.
proteus followed the app's versions.yml until 2026-12-08. On that day Proton
rejected 5.1.0 and accepted 5.1.2, so the newest app version (4.21.0) was
rejected and no refresh could help.

A retired version can also end the login. When the access token expires, the
Proton library asks /auth/refresh for a new one, Proton answers a retired
version with HTTP 422, and the library treats every 422 from that endpoint
as "log in again" and deletes the stored session. The rotation log then
shows "401 Invalid access token" followed by "not logged in", with no 5003.

The version comes from a cache file, never older than PINNED. On a 5003,
proton-mint reads the newest version from the library's versions.yml, writes
the cache, and retries once (run_with_refresh). The gateway's firewall lets
root in the main namespace reach only the Proton API over HTTPS, so the
fetch runs inside a live slot's namespace, like the warmup probes.

Because the login can be lost before any call answers 5003, a mint also
reads versions.yml at most once a day (daily_check) and moves to a newer
version as soon as the library publishes one. PROTEUS_PROTON_VERSION_CHECK_S
sets the interval in seconds, and 0 turns the check off.

PROTEUS_PROTON_APP_VERSION overrides the starting version, for a test or an
emergency.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time

PINNED = "6.3.0"
CACHE_PATH = "/etc/proteus/state/proton-app-version"
STATE_DIR = "/etc/proteus/state"
VERSIONS_URL = ("https://raw.githubusercontent.com/ProtonVPN/"
                "python-proton-vpn-api-core/stable/versions.yml")
CHECK_STAMP_PATH = "/etc/proteus/state/proton-app-version.checked"
CHECK_INTERVAL_S = 86400
RETIRED_CODE = 5003
EXIT_RETIRED = 5
FETCH_MAX_SLOTS = 2
FETCH_TIMEOUT_S = 15

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_YML_VERSION_RE = re.compile(r"^version:[ \t]*(\S+)[ \t]*$", re.M)
_RETIRED_TEXT_RE = re.compile(r"\[HTTP/\d+, 5003\]")
_SLOT_STATE_RE = re.compile(r"^proton-(\d+)\.state$")


class Retired(Exception):
    """Proton answered 5003: the app version in the header is retired."""


def parse(s):
    """(major, minor, patch) for a plain X.Y.Z string, else None."""
    if not isinstance(s, str):
        return None
    m = _VERSION_RE.match(s.strip())
    return tuple(int(g) for g in m.groups()) if m else None


def newer(a, b) -> bool:
    """True when version a is a valid version above version b."""
    pa, pb = parse(a), parse(b)
    return pa is not None and pb is not None and pa > pb


def latest_in_versions_yml(text: str):
    """The highest plain X.Y.Z among the file's `version:` lines, or None.
    The file lists the newest release first; taking the highest version does
    not depend on that order."""
    best = None
    for raw in _YML_VERSION_RE.findall(text or ""):
        if parse(raw) is not None and (best is None or newer(raw, best)):
            best = raw
    return best


def read_cache(path: str = CACHE_PATH):
    try:
        with open(path, encoding="utf-8") as f:
            s = f.read().strip()
    except OSError:
        return None
    return s if parse(s) is not None else None


def effective(cache_path: str = CACHE_PATH, env=None) -> str:
    """The version to send: a valid override, else the cached version when
    the cache is newer than PINNED, else PINNED."""
    env = os.environ if env is None else env
    override = env.get("PROTEUS_PROTON_APP_VERSION", "")
    if parse(override) is not None:
        return override.strip()
    cached = read_cache(cache_path)
    return cached if cached is not None and newer(cached, PINNED) else PINNED


def write_cache(path: str, version: str) -> None:
    """Replace the cache file in one rename, mode 0644."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".proton-app-version.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(version + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_retired(exc) -> bool:
    """True for Proton's 5003. ProtonAPIError carries the code as body_code;
    the message form "[HTTP/422, 5003] ..." covers a wrapped error."""
    if getattr(exc, "body_code", None) == RETIRED_CODE:
        return True
    return bool(_RETIRED_TEXT_RE.search(str(exc)))


def live_slot_namespaces(state_dir: str = STATE_DIR) -> list:
    """ns-proton-N for each live slot state file, lowest N first. Staging
    copies (proton-N-s) and the DNS tunnel are left out."""
    try:
        names = os.listdir(state_dir)
    except OSError:
        return []
    slots = sorted(int(m.group(1)) for m in map(_SLOT_STATE_RE.match, names) if m)
    return [f"ns-proton-{n}" for n in slots]


def fetch_via_slots(url: str = VERSIONS_URL, state_dir: str = STATE_DIR,
                    runner=subprocess.run, max_slots: int = FETCH_MAX_SLOTS):
    """(text, "ok") from the first live slot whose curl succeeds, or
    (None, reason). Tries at most max_slots slots, so a mint that holds the
    mint lock waits at most max_slots * FETCH_TIMEOUT_S."""
    namespaces = live_slot_namespaces(state_dir)[:max_slots]
    if not namespaces:
        return None, f"no live slot state file in {state_dir}"
    reason = ""
    for ns in namespaces:
        cmd = ["ip", "netns", "exec", ns, "curl", "-fsS", "--proto", "=https",
               "--max-time", "10", "--max-filesize", "2000000", url]
        try:
            r = runner(cmd, capture_output=True, text=True, timeout=FETCH_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            reason = f"curl timed out in {ns}"
            continue
        except OSError as e:
            reason = f"curl could not start in {ns}: {e}"
            continue
        if r.returncode == 0 and r.stdout:
            return r.stdout, "ok"
        err = (r.stderr or "").strip().splitlines()
        reason = f"curl exit {r.returncode} in {ns}: {err[-1] if err else 'no output'}"
    return None, reason


def refresh_status(current: str, fetch=fetch_via_slots, cache_path: str = CACHE_PATH):
    """(status, version, reason), status one of:
      "updated"  versions.yml lists a version above current; the cache holds
                 the new version (or reason says why the cache was not written)
      "current"  versions.yml lists no version above current
      "failed"   the fetch failed, or the file lists no X.Y.Z version
    version is the new version for "updated", the newest listed version for
    "current", and None for "failed"."""
    text, reason = fetch()
    if text is None:
        return "failed", None, reason
    latest = latest_in_versions_yml(text)
    if latest is None:
        return "failed", None, "versions.yml lists no X.Y.Z version"
    if not newer(latest, current):
        return "current", latest, f"versions.yml lists {latest}, not newer than {current}"
    try:
        write_cache(cache_path, latest)
    except OSError as e:
        return "updated", latest, f"ok (cache not written: {e})"
    return "updated", latest, "ok"


def refresh(current: str, fetch=fetch_via_slots, cache_path: str = CACHE_PATH):
    """(new_version, reason) when versions.yml lists a version above
    current, else (None, reason). See refresh_status."""
    status, version, reason = refresh_status(current, fetch, cache_path)
    return (version, reason) if status == "updated" else (None, reason)


def check_interval(env=None) -> int:
    """Return the seconds between two version checks. The value is
    PROTEUS_PROTON_VERSION_CHECK_S when it holds a whole number, and one day
    otherwise. Zero turns the check off."""
    env = os.environ if env is None else env
    raw = str(env.get("PROTEUS_PROTON_VERSION_CHECK_S", "")).strip()
    return int(raw) if raw.isdigit() else CHECK_INTERVAL_S


def _check_due(stamp_path: str, now: float, interval_s: int) -> bool:
    try:
        return now - os.stat(stamp_path).st_mtime >= interval_s
    except OSError:
        return True


def _write_stamp(stamp_path: str, now: float) -> bool:
    try:
        with open(stamp_path, "a", encoding="utf-8"):
            pass
        os.utime(stamp_path, (now, now))
    except OSError:
        return False
    return True


def daily_check(current: str, log, *, now=None, stamp_path: str = CHECK_STAMP_PATH,
                refresh_status_fn=None, env=None) -> str:
    """Return the version a mint should send, which is current or the newer
    version that versions.yml lists. The file is read at most once per interval, and the
    stamp is written before the fetch, so a fetch that fails is not repeated
    on each of a rotation's mints. Without a writable stamp the check does
    not run. An operator override (PROTEUS_PROTON_APP_VERSION) turns the
    check off, and so does an interval of 0."""
    env = os.environ if env is None else env
    interval_s = check_interval(env)
    if interval_s <= 0 or parse(env.get("PROTEUS_PROTON_APP_VERSION", "")) is not None:
        return current
    now = time.time() if now is None else now
    if not _check_due(stamp_path, now, interval_s):
        return current
    if not _write_stamp(stamp_path, now):
        log(f"app version daily check skipped: cannot write {stamp_path}")
        return current
    status, version, reason = (refresh_status_fn or refresh_status)(current)
    if status == "updated":
        log(f"app version {current} -> {version} (daily check of versions.yml, {reason})")
        return version
    if status == "failed":
        log(f"app version daily check failed, keeping {current}: {reason}")
    return current


def run_with_refresh(run_once, version: str, refresh_fn, log) -> int:
    """run_once(version); on Retired, refresh_fn(version) and one more
    run_once with the new version. EXIT_RETIRED when no newer version helps."""
    try:
        return run_once(version)
    except Retired as e:
        log(f"app version {version} retired by Proton ({e}); checking versions.yml")
    new, reason = refresh_fn(version)
    if new is None:
        log(f"app version {version} retired, and versions.yml gave no newer version: {reason}")
        return EXIT_RETIRED
    log(f"app version {version} -> {new} (versions.yml, {reason}); retrying")
    try:
        return run_once(new)
    except Retired as e:
        log(f"app version {new} retired too ({e})")
        return EXIT_RETIRED
