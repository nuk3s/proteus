"""tests/app_version_test.py: the Proton app version that proton-mint and
proton-bootstrap send.

Proton's API rejects a retired app version with HTTP 422 / 5003. A pinned
version stopped every mint twice (4.8.0 on 2026-10-27, 4.18.8 on
2026-11-19). app_version.py keeps the version in a cache file, and on a 5003
reads the newest version from the versions.yml of Proton's API library
(fetched through a live slot, since the gateway's firewall lets root reach
only the Proton API over HTTPS) and retries once. The header carries the
library's version and not the version of the app itself
(proton-vpn-gtk-app). Following the app's versions.yml left the gateway on
4.21.0 on 2026-12-08, when Proton rejected 5.1.0 and accepted 5.1.2.
"""
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

import app_version as av

BIN = Path(__file__).resolve().parent.parent / "etc" / "proteus" / "bin"

# The shape of the real file on 2026-11-22: the versions and dates are real,
# the other fields are placeholders.
VERSIONS_YML = """\
version: 4.19.1
time: 2026/11/06 08:03
author: Example Author
description:
- "i18n: translation update"
---
version: 4.19.0
time: 2026/10/23 05:37
description:
- "feat: settings redesign"
---
version: 4.18.8
time: 2026/10/12 09:34
"""


class FakeAPIError(Exception):
    """Shape of proton.session.exceptions.ProtonAPIError."""

    def __init__(self, http_code, body_code, error):
        self.http_code = http_code
        self.body_code = body_code
        self.error = error
        super().__init__(f"[HTTP/{http_code}, {body_code}] {error}")


RETIRED = FakeAPIError(422, 5003, "This version of the app is no longer supported, "
                                  "please update to continue using the app")


# --- parsing -------------------------------------------------------------

@pytest.mark.parametrize("s,want", [
    ("4.19.1", (4, 19, 1)),
    ("10.0.12", (10, 0, 12)),
    (" 4.19.1\n", (4, 19, 1)),
    ("4.19", None),
    ("4.19.1-beta", None),
    ("v4.19.1", None),
    ("4.19.1.dev2", None),
    ("", None),
    (None, None),
])
def test_parse_accepts_only_plain_x_y_z(s, want):
    assert av.parse(s) == want


def test_newer_compares_numerically():
    assert av.newer("4.19.1", "4.18.8")
    assert av.newer("4.10.0", "4.9.9")
    assert not av.newer("4.19.1", "4.19.1")
    assert not av.newer("4.8.0", "4.19.1")
    assert not av.newer("junk", "4.19.1")


def test_latest_in_versions_yml_takes_the_highest_version():
    assert av.latest_in_versions_yml(VERSIONS_YML) == "4.19.1"
    reordered = "version: 4.18.8\n---\nversion: 4.20.0\n---\nversion: 4.19.1\n"
    assert av.latest_in_versions_yml(reordered) == "4.20.0"


def test_latest_in_versions_yml_skips_malformed_entries():
    text = "version: 5.0.0-rc1\n---\nversion: v9.9.9\n---\nversion: 4.19.0\n"
    assert av.latest_in_versions_yml(text) == "4.19.0"
    assert av.latest_in_versions_yml("<html>rate limited</html>") is None
    assert av.latest_in_versions_yml("") is None


# --- the version source ---------------------------------------------------

def test_the_version_comes_from_the_api_library_not_the_gtk_app():
    assert "/ProtonVPN/python-proton-vpn-api-core/stable/versions.yml" in av.VERSIONS_URL
    assert "gtk-app" not in av.VERSIONS_URL


def test_the_pinned_version_is_above_the_floor_seen_on_2026_12_08():
    # Proton answered 5003 to 5.1.0 and accepted 5.1.2 on that day.
    assert av.newer(av.PINNED, "5.1.1")


# --- cache and the effective version -------------------------------------

def test_effective_is_the_pinned_version_without_a_cache(tmp_path):
    assert av.effective(cache_path=str(tmp_path / "none"), env={}) == av.PINNED


def test_effective_takes_a_newer_cached_version(tmp_path):
    cache = tmp_path / "v"
    cache.write_text("99.0.0\n")
    assert av.effective(cache_path=str(cache), env={}) == "99.0.0"


def test_effective_ignores_an_older_or_broken_cache(tmp_path):
    cache = tmp_path / "v"
    cache.write_text("4.8.0\n")
    assert av.effective(cache_path=str(cache), env={}) == av.PINNED
    cache.write_text("garbage\n")
    assert av.effective(cache_path=str(cache), env={}) == av.PINNED


def test_effective_honours_a_valid_override_even_when_older(tmp_path):
    cache = tmp_path / "v"
    cache.write_text("99.0.0\n")
    env = {"PROTEUS_PROTON_APP_VERSION": "4.8.0"}
    assert av.effective(cache_path=str(cache), env=env) == "4.8.0"
    env = {"PROTEUS_PROTON_APP_VERSION": "not-a-version"}
    assert av.effective(cache_path=str(cache), env=env) == "99.0.0"


def test_write_cache_is_atomic_and_world_readable(tmp_path):
    cache = tmp_path / "v"
    av.write_cache(str(cache), "4.20.0")
    assert cache.read_text() == "4.20.0\n"
    assert stat.S_IMODE(cache.stat().st_mode) == 0o644
    assert [p.name for p in tmp_path.iterdir()] == ["v"]  # no temp file left


# --- the 5003 test -------------------------------------------------------

def test_is_retired_matches_only_5003():
    assert av.is_retired(RETIRED)
    assert av.is_retired(Exception("[HTTP/422, 5003] This version of the app is no longer supported"))
    assert not av.is_retired(FakeAPIError(422, 2001, "Invalid input"))
    assert not av.is_retired(FakeAPIError(401, 401, "Invalid access token"))
    assert not av.is_retired(Exception("No working transports found"))
    assert not av.is_retired(Exception("[HTTP/500, 15003] other"))


# --- refresh -------------------------------------------------------------

def test_refresh_writes_a_newer_upstream_version(tmp_path):
    cache = tmp_path / "v"
    new, reason = av.refresh("4.18.8", fetch=lambda: (VERSIONS_YML, "ok"), cache_path=str(cache))
    assert (new, reason) == ("4.19.1", "ok")
    assert cache.read_text() == "4.19.1\n"


def test_refresh_refuses_a_version_that_is_not_newer(tmp_path):
    cache = tmp_path / "v"
    new, reason = av.refresh("4.19.1", fetch=lambda: (VERSIONS_YML, "ok"), cache_path=str(cache))
    assert new is None
    assert "4.19.1" in reason and "not newer" in reason
    assert not cache.exists()


def test_refresh_reports_a_failed_fetch_or_an_unreadable_file(tmp_path):
    cache = tmp_path / "v"
    new, reason = av.refresh("4.18.8", fetch=lambda: (None, "curl exit 6 in ns-proton-1"),
                             cache_path=str(cache))
    assert new is None and "curl exit 6" in reason
    new, reason = av.refresh("4.18.8", fetch=lambda: ("<html/>", "ok"), cache_path=str(cache))
    assert new is None and "no X.Y.Z version" in reason
    assert not cache.exists()


def test_refresh_still_returns_the_version_when_the_cache_cannot_be_written(tmp_path):
    cache = tmp_path / "missing-dir" / "v"
    new, reason = av.refresh("4.18.8", fetch=lambda: (VERSIONS_YML, "ok"), cache_path=str(cache))
    assert new == "4.19.1"
    assert "cache not written" in reason


def test_refresh_status_tells_a_current_cache_from_a_failed_fetch(tmp_path):
    cache = tmp_path / "v"
    fetched = lambda: (VERSIONS_YML, "ok")  # noqa: E731
    assert av.refresh_status("4.18.8", fetch=fetched, cache_path=str(cache))[:2] == ("updated", "4.19.1")
    assert av.refresh_status("4.19.1", fetch=fetched, cache_path=str(cache))[:2] == ("current", "4.19.1")
    # A page without a version (an error page, a format change) is a failure,
    # even though the reason also starts with "versions.yml lists".
    status, version, reason = av.refresh_status("4.18.8", fetch=lambda: ("<html/>", "ok"),
                                                cache_path=str(cache))
    assert (status, version) == ("failed", None) and reason.startswith("versions.yml lists")
    assert av.refresh_status("4.18.8", fetch=lambda: (None, "curl exit 6"),
                             cache_path=str(cache))[:2] == ("failed", None)


# --- fetch through a live slot -------------------------------------------

def write_states(d, names):
    for n in names:
        (d / f"{n}.state").write_text(f"INSTANCE={n}\nNS=ns-{n}\nWG_ENDPOINT_IP=192.0.2.1\n")


def test_live_slot_namespaces_lists_proton_n_in_order(tmp_path):
    write_states(tmp_path, ["proton-10", "proton-2", "proton-1-s", "dns-6", "proton-1"])
    (tmp_path / "exit-ledger.jsonl").write_text("{}\n")
    assert av.live_slot_namespaces(str(tmp_path)) == ["ns-proton-1", "ns-proton-2", "ns-proton-10"]


def test_fetch_via_slots_runs_curl_inside_a_slot_namespace(tmp_path):
    write_states(tmp_path, ["proton-1", "proton-2"])
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=VERSIONS_YML, stderr="")

    text, reason = av.fetch_via_slots("https://example.com/versions.yml", str(tmp_path), runner=runner)
    assert (text, reason) == (VERSIONS_YML, "ok")
    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:4] == ["ip", "netns", "exec", "ns-proton-1"]
    assert cmd[4] == "curl" and cmd[-1] == "https://example.com/versions.yml"
    assert "--max-time" in cmd and "=https" in cmd


def test_fetch_via_slots_tries_the_next_slot_then_gives_up(tmp_path):
    write_states(tmp_path, ["proton-1", "proton-2", "proton-3"])
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd[3])
        if kw.get("timeout") is None:
            raise AssertionError("runner needs a timeout")
        return subprocess.CompletedProcess(cmd, 6, stdout="", stderr="curl: (6) Could not resolve host")

    text, reason = av.fetch_via_slots("https://example.com/v", str(tmp_path), runner=runner)
    assert text is None
    assert calls == ["ns-proton-1", "ns-proton-2"]  # at most two slots
    assert "ns-proton-2" in reason and "Could not resolve host" in reason


def test_fetch_via_slots_without_a_live_slot(tmp_path):
    text, reason = av.fetch_via_slots("https://example.com/v", str(tmp_path),
                                      runner=lambda *a, **k: pytest.fail("no slot, no curl"))
    assert text is None and "no live slot" in reason


def test_fetch_via_slots_survives_a_runner_timeout(tmp_path):
    write_states(tmp_path, ["proton-1"])

    def runner(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    text, reason = av.fetch_via_slots("https://example.com/v", str(tmp_path), runner=runner)
    assert text is None and "timed out" in reason


# --- the retry around one proton-mint run --------------------------------

def test_run_with_refresh_retries_once_with_the_new_version():
    seen, log = [], []

    def run_once(v):
        seen.append(v)
        if v == "4.18.8":
            raise av.Retired(str(RETIRED))
        return 0

    rc = av.run_with_refresh(run_once, "4.18.8", lambda cur: ("4.19.1", "ok"), log.append)
    assert rc == 0
    assert seen == ["4.18.8", "4.19.1"]
    assert any("4.18.8 -> 4.19.1" in m for m in log)


def test_run_with_refresh_gives_up_when_no_newer_version_exists():
    log = []

    def run_once(v):
        raise av.Retired(str(RETIRED))

    rc = av.run_with_refresh(run_once, "4.19.1",
                             lambda cur: (None, "versions.yml lists 4.19.1, not newer than 4.19.1"),
                             log.append)
    assert rc == av.EXIT_RETIRED
    assert any("retired" in m and "not newer" in m for m in log)


def test_run_with_refresh_does_not_loop_when_the_new_version_is_retired_too():
    seen, log = [], []

    def run_once(v):
        seen.append(v)
        raise av.Retired(str(RETIRED))

    rc = av.run_with_refresh(run_once, "4.18.8", lambda cur: ("4.19.1", "ok"), log.append)
    assert rc == av.EXIT_RETIRED
    assert seen == ["4.18.8", "4.19.1"]


def test_run_with_refresh_passes_other_results_through():
    rc = av.run_with_refresh(lambda v: 2, "4.19.1",
                             lambda cur: pytest.fail("no refresh without a 5003"), lambda m: None)
    assert rc == 2


# --- the daily check -------------------------------------------------------
# A retired version can delete the login before any call answers 5003 (the
# Proton library clears the session on a 422 from /auth/refresh), so a mint
# also reads versions.yml once a day and moves to a newer version early.

def _status(status, version, reason="ok"):
    return lambda current: (status, version, reason)


def test_daily_check_runs_when_no_stamp_exists_and_takes_the_newer_version(tmp_path):
    stamp, log = tmp_path / "checked", []
    v = av.daily_check("6.3.0", log.append, now=1000, stamp_path=str(stamp),
                       refresh_status_fn=_status("updated", "6.4.0"), env={})
    assert v == "6.4.0"
    assert stamp.exists()
    assert any("6.3.0 -> 6.4.0" in m and "daily check" in m for m in log)


def test_daily_check_is_skipped_inside_the_interval(tmp_path):
    stamp = tmp_path / "checked"
    stamp.write_text("")
    os.utime(stamp, (1000, 1000))
    v = av.daily_check("6.3.0", lambda m: None, now=1000 + 86399, stamp_path=str(stamp),
                       refresh_status_fn=lambda cur: pytest.fail("checked too early"), env={})
    assert v == "6.3.0"


def test_daily_check_runs_again_after_the_interval(tmp_path):
    stamp, calls = tmp_path / "checked", []
    stamp.write_text("")
    os.utime(stamp, (1000, 1000))

    def status(current):
        calls.append(current)
        return "current", "6.3.0", "versions.yml lists 6.3.0, not newer than 6.3.0"

    v = av.daily_check("6.3.0", lambda m: None, now=1000 + 86400, stamp_path=str(stamp),
                       refresh_status_fn=status, env={})
    assert (v, calls) == ("6.3.0", ["6.3.0"])
    assert int(stamp.stat().st_mtime) == 1000 + 86400


def test_daily_check_keeps_the_version_and_waits_a_day_when_the_fetch_fails(tmp_path):
    # The stamp is written before the fetch: a rotation mints up to 14 times,
    # and each failed fetch can take 30 seconds.
    stamp, log = tmp_path / "checked", []
    v = av.daily_check("6.3.0", log.append, now=5000, stamp_path=str(stamp),
                       refresh_status_fn=_status("failed", None, "curl exit 6 in ns-proton-1"),
                       env={})
    assert v == "6.3.0"
    assert int(stamp.stat().st_mtime) == 5000
    assert any("curl exit 6" in m for m in log)


def test_daily_check_is_skipped_when_the_stamp_cannot_be_written(tmp_path):
    stamp = tmp_path / "no-such-dir" / "checked"
    v = av.daily_check("6.3.0", lambda m: None, now=5000, stamp_path=str(stamp),
                       refresh_status_fn=lambda cur: pytest.fail("checked without a stamp"),
                       env={})
    assert v == "6.3.0"


def test_daily_check_is_off_with_an_override_or_a_zero_interval(tmp_path):
    stamp = tmp_path / "checked"
    never = lambda cur: pytest.fail("checked while off")
    assert av.daily_check("6.3.0", lambda m: None, now=5000, stamp_path=str(stamp),
                          refresh_status_fn=never,
                          env={"PROTEUS_PROTON_APP_VERSION": "6.3.0"}) == "6.3.0"
    assert av.daily_check("6.3.0", lambda m: None, now=5000, stamp_path=str(stamp),
                          refresh_status_fn=never,
                          env={"PROTEUS_PROTON_VERSION_CHECK_S": "0"}) == "6.3.0"
    assert not stamp.exists()


def test_check_interval_reads_the_env_and_falls_back_to_a_day():
    assert av.check_interval({}) == 86400
    assert av.check_interval({"PROTEUS_PROTON_VERSION_CHECK_S": "3600"}) == 3600
    assert av.check_interval({"PROTEUS_PROTON_VERSION_CHECK_S": "junk"}) == 86400
    assert av.check_interval({"PROTEUS_PROTON_VERSION_CHECK_S": "-5"}) == 86400


def test_proton_mint_runs_the_daily_check_before_a_mint_only():
    src = (BIN / "proton-mint").read_text()
    assert "app_version.daily_check(" in src
    # --list, --refresh-app-version and the certificate modes (--sync-certs,
    # --renew-cert, which also take --slot) must not trigger it.
    assert re.search(r"if args\.slot and not \(args\.list or args\.fit or args\.sync_certs or args\.renew_cert\):\n"
                     r"\s+version = app_version\.daily_check\(", src)


# --- the two scripts use the module --------------------------------------

@pytest.mark.parametrize("script", ["proton-mint", "proton-bootstrap"])
def test_scripts_take_the_version_from_app_version(script):
    src = (BIN / script).read_text()
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    assert re.search(r"^import app_version$", code, re.M), f"{script} imports app_version"
    assert not re.search(r"linux-vpn@\d", code), f"{script} still pins a version in the header"
    assert not re.search(r'version="\d', code), f"{script} still pins a version in the metadata"
    assert 'f"linux-vpn@{meta.version}"' in code, f"{script} builds the header from the metadata"


def test_proton_mint_turns_a_5003_into_retired_at_every_api_call():
    src = (BIN / "proton-mint").read_text()
    # fetch_server_list, the device list, the persistent register, the
    # certificate sync's request wrapper, and the two calls of the fit check (the
    # account and the server list) are the six API call sites; each except block
    # re-raises a 5003 as Retired.
    assert src.count("raise app_version.Retired(") == 6
    assert "run_with_refresh(" in src
    assert "--refresh-app-version" in src
    # The manual refresh takes the exit code from refresh_status, never from
    # the wording of a reason.
    assert "app_version.refresh_status(" in src
    assert 'startswith("versions.yml lists")' not in src
