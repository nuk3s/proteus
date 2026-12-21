"""Tests for etc/proteus/bin/dispatcher_logic.py — pure logic only."""
from pathlib import Path
import pytest

import dispatcher_logic
from dispatcher_logic import load_instances


def test_load_instances_filters_to_proton_slots(tmp_path: Path) -> None:
    """Only proton-N slots participate; dns-6 etc. are excluded."""
    (tmp_path / "proton-1.state").write_text("INSTANCE=proton-1\nFWMARK=0x1\n")
    (tmp_path / "proton-2.state").write_text("INSTANCE=proton-2\nFWMARK=0x2\n")
    (tmp_path / "dns-6.state").write_text("INSTANCE=dns-6\nFWMARK=0x6\n")

    out = load_instances(str(tmp_path))
    names = sorted(n for n, _ in out)
    assert names == ["proton-1", "proton-2"]


def test_load_instances_skips_files_missing_keys(tmp_path: Path) -> None:
    (tmp_path / "proton-1.state").write_text("INSTANCE=proton-1\n")  # no FWMARK
    (tmp_path / "proton-2.state").write_text("INSTANCE=proton-2\nFWMARK=0x2\n")
    out = load_instances(str(tmp_path))
    assert out == [("proton-2", 0x2)]


def test_load_instances_handles_empty_dir(tmp_path: Path) -> None:
    assert load_instances(str(tmp_path)) == []


import time
from dispatcher_logic import load_slot_score, pick_by_score, SCORE_FRESH_SECONDS


def _write_state(p: Path, status: str, score: float, updated_at: int) -> None:
    p.write_text(
        f"STATUS={status}\nCOMPOSITE_SCORE={score}\nSCORE_UPDATED_AT={updated_at}\n"
    )


def test_load_slot_score_parses_state_file(tmp_path: Path) -> None:
    p = tmp_path / "proton-1.state"
    _write_state(p, "ok", 92.3, 1746810000)
    s = load_slot_score(str(p))
    assert s.status == "ok"
    assert s.score == pytest.approx(92.3)
    assert s.updated_at == 1746810000


def test_load_slot_score_missing_file_returns_none(tmp_path: Path) -> None:
    assert load_slot_score(str(tmp_path / "nope.state")) is None


def test_load_slot_score_missing_keys_returns_none(tmp_path: Path) -> None:
    p = tmp_path / "proton-1.state"
    p.write_text("STATUS=ok\n")  # no SCORE_UPDATED_AT
    assert load_slot_score(str(p)) is None


def test_pick_by_score_chooses_highest_fresh(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok",  60.0, now)
    _write_state(tmp_path / "proton-2.state", "ok",  90.0, now)
    _write_state(tmp_path / "proton-3.state", "ok",  75.0, now)

    instances = [("proton-1", 0x1), ("proton-2", 0x2), ("proton-3", 0x3)]
    chosen = pick_by_score(instances, str(tmp_path), now=now)
    assert chosen == ("proton-2", 0x2)


def test_pick_by_score_excludes_degraded(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "degraded", -940.0, now)
    _write_state(tmp_path / "proton-2.state", "ok",         50.0, now)
    instances = [("proton-1", 0x1), ("proton-2", 0x2)]
    assert pick_by_score(instances, str(tmp_path), now=now) == ("proton-2", 0x2)


def test_pick_by_score_excludes_stale(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 100.0, now - SCORE_FRESH_SECONDS - 5)
    _write_state(tmp_path / "proton-2.state", "ok",  50.0, now)
    instances = [("proton-1", 0x1), ("proton-2", 0x2)]
    # proton-1 is stale -> proton-2 wins despite lower score
    assert pick_by_score(instances, str(tmp_path), now=now) == ("proton-2", 0x2)


def test_pick_by_score_returns_none_when_no_fresh_scores(tmp_path: Path) -> None:
    """Caller should fall back to random when this returns None."""
    instances = [("proton-1", 0x1), ("proton-2", 0x2)]
    # No state files written.
    assert pick_by_score(instances, str(tmp_path), now=int(time.time())) is None


def test_pick_by_score_empty_instances_returns_none(tmp_path: Path) -> None:
    assert pick_by_score([], str(tmp_path), now=int(time.time())) is None


from dispatcher_logic import degraded_marks


def test_degraded_marks_collects_only_degraded(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "degraded", -940.0, now)
    _write_state(tmp_path / "proton-2.state", "ok",         50.0, now)
    _write_state(tmp_path / "proton-3.state", "degraded", -960.0, now)

    instances = [("proton-1", 0x1), ("proton-2", 0x2), ("proton-3", 0x3)]
    assert degraded_marks(instances, str(tmp_path)) == {0x1, 0x3}


def test_degraded_marks_missing_state_treated_as_ok(tmp_path: Path) -> None:
    """A slot whose state file doesn't exist is treated as not-degraded
    (consistent with _is_healthy in dispatcher.py)."""
    instances = [("proton-1", 0x1)]
    assert degraded_marks(instances, str(tmp_path)) == set()


def test_degraded_marks_empty_instances(tmp_path: Path) -> None:
    assert degraded_marks([], str(tmp_path)) == set()


from dispatcher_logic import parse_source_pin_elements


def test_parse_source_pin_elements_empty() -> None:
    assert parse_source_pin_elements([]) == []
    assert parse_source_pin_elements(None) == []


def test_parse_source_pin_elements_bare_types() -> None:
    """nft -j without timeout produces [[ip, mark]] elements."""
    elems = [["172.16.1.10", 1], ["172.16.1.20", 2]]
    assert parse_source_pin_elements(elems) == [
        ("172.16.1.10", 1), ("172.16.1.20", 2)
    ]


def test_parse_source_pin_elements_wrapped_key() -> None:
    """nft -j WITH 'flags timeout' wraps the key in {'elem': {'val':..., 'expires':...}}."""
    elems = [[{"elem": {"val": "172.16.1.254", "expires": 21202}}, 1]]
    assert parse_source_pin_elements(elems) == [("172.16.1.254", 1)]


def test_parse_source_pin_elements_wrapped_value() -> None:
    """A wrapped value (rare but possible if the value-side has an attribute)."""
    elems = [["172.16.1.30", {"val": 3}]]
    assert parse_source_pin_elements(elems) == [("172.16.1.30", 3)]


def test_parse_source_pin_elements_both_wrapped() -> None:
    elems = [[
        {"elem": {"val": "172.16.1.40", "expires": 5000}},
        {"val": 5}
    ]]
    assert parse_source_pin_elements(elems) == [("172.16.1.40", 5)]


def test_parse_source_pin_elements_mixed() -> None:
    elems = [
        ["172.16.1.10", 1],
        [{"elem": {"val": "172.16.1.20", "expires": 100}}, 2],
    ]
    assert parse_source_pin_elements(elems) == [
        ("172.16.1.10", 1), ("172.16.1.20", 2)
    ]


def test_parse_source_pin_elements_skips_malformed() -> None:
    """Bad entries are skipped, not raised."""
    elems = [
        [],                                        # too short
        ["172.16.1.10"],                           # missing value
        ["172.16.1.10", 1],                        # ok
        ["not-an-ip", "not-a-mark"],               # int() raises -> skip
        [{"weird": "shape"}, 2],                   # unrecognised dict -> skip
        [["nested", "list"], 3],                   # non-str/non-dict key -> skip
    ]
    assert parse_source_pin_elements(elems) == [("172.16.1.10", 1)]


from dispatcher_logic import pick_distributed, is_pinnable_source


def test_pick_distributed_first_client_gets_best(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 121.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 85.0, now)
    _write_state(tmp_path / "proton-3.state", "ok", 81.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2), ("proton-3", 0x3)]
    # No pins yet -> all equally loaded -> highest score wins.
    assert pick_distributed(insts, str(tmp_path), {}, now=now) == ("proton-1", 0x1)


def test_pick_distributed_spreads_to_least_loaded(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 121.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 85.0, now)
    _write_state(tmp_path / "proton-3.state", "ok", 81.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2), ("proton-3", 0x3)]
    # proton-1 already has a client -> next goes to least-loaded eligible,
    # tie-broken by higher score -> proton-2, then proton-3.
    assert pick_distributed(insts, str(tmp_path), {0x1: 1}, now=now) == ("proton-2", 0x2)
    assert pick_distributed(insts, str(tmp_path), {0x1: 1, 0x2: 1}, now=now) == ("proton-3", 0x3)


def test_pick_distributed_excludes_weak_slot_outside_band(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 121.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 70.0, now)  # 121-70 = 51 > 40 band
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    # Even with proton-1 loaded and proton-2 idle, proton-2 "sucks" (outside the
    # band) so it's not used -> stays on proton-1.
    assert pick_distributed(insts, str(tmp_path), {0x1: 5}, now=now) == ("proton-1", 0x1)


def test_pick_distributed_excludes_degraded_and_stale(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "degraded", -940.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 100.0, now - SCORE_FRESH_SECONDS - 5)
    _write_state(tmp_path / "proton-3.state", "ok", 90.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2), ("proton-3", 0x3)]
    assert pick_distributed(insts, str(tmp_path), {}, now=now) == ("proton-3", 0x3)


def test_pick_distributed_none_when_no_fresh(tmp_path: Path) -> None:
    assert pick_distributed([("proton-1", 0x1)], str(tmp_path), {}, now=int(time.time())) is None


def test_score_floor_default_is_70() -> None:
    assert dispatcher_logic.SCORE_FLOOR == 70.0


def test_pick_distributed_floor_excludes_slot_below_70(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 90.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 65.0, now)  # inside the 40 band
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    # proton-2 is idle and inside the band, but below the floor -> proton-1.
    assert pick_distributed(insts, str(tmp_path), {0x1: 5}, now=now) == ("proton-1", 0x1)


def test_pick_distributed_floor_is_inclusive(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 90.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 70.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    assert pick_distributed(insts, str(tmp_path), {0x1: 5}, now=now) == ("proton-2", 0x2)


def test_pick_distributed_floor_falls_back_when_no_slot_reaches_it(tmp_path: Path) -> None:
    # A WAN problem lowers every slot at once. A weak exit beats none, so the
    # band and the load decide as before.
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 65.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 60.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    assert pick_distributed(insts, str(tmp_path), {0x1: 5}, now=now) == ("proton-2", 0x2)
    assert pick_distributed(insts, str(tmp_path), {}, now=now) == ("proton-1", 0x1)


def test_pick_distributed_floor_zero_turns_it_off(tmp_path: Path) -> None:
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 90.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 65.0, now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    assert pick_distributed(insts, str(tmp_path), {0x1: 5}, now=now,
                            score_floor=0.0) == ("proton-2", 0x2)


def test_pick_distributed_cf_ok_comes_before_the_floor(tmp_path: Path, monkeypatch) -> None:
    # A flagged exit above the floor still loses to a cf-ok exit below it: the
    # floor only ranks the slots that the cf rule leaves.
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", True)
    now = int(time.time())
    _write_state(tmp_path / "proton-1.state", "ok", 95.0, now)
    _write_state(tmp_path / "proton-2.state", "ok", 65.0, now)
    _cf(tmp_path / ".cf-state.proton-1", "no", now, "discord.com")
    _cf(tmp_path / ".cf-state.proton-2", "yes", now)
    insts = [("proton-1", 0x1), ("proton-2", 0x2)]
    assert pick_distributed(insts, str(tmp_path), {}, now=now) == ("proton-2", 0x2)


def test_is_pinnable_source() -> None:
    assert is_pinnable_source("172.16.1.132") is True
    assert is_pinnable_source("172.16.1.1") is True
    assert is_pinnable_source("0.0.0.0") is False
    assert is_pinnable_source("255.255.255.255") is False
    assert is_pinnable_source("172.16.1.0") is False     # network address
    assert is_pinnable_source("172.16.1.255") is False   # broadcast address
    assert is_pinnable_source("10.0.0.5") is False        # off-VLAN (mgmt)
    assert is_pinnable_source("not-an-ip") is False


def test_status_snapshot():
    from dispatcher_logic import build_status_snapshot
    pins = {"10.0.0.23": ("proton-1", 1754300100.0)}   # src -> (slot, expiry)
    counters = {"proton-1": 41, "proton-2": 7}
    snap = build_status_snapshot(pins, counters, now=1754300000.0)
    assert snap["pins"] == [{"ip": "10.0.0.23", "slot": "proton-1", "ttl_s": 100}]
    assert snap["flow_counts"] == {"proton-1": 41, "proton-2": 7}
    assert snap["away"] == {}
    away = build_status_snapshot({}, {}, 1.0, {"10.0.0.7": "proton-2"})
    assert away["away"] == {"10.0.0.7": "proton-2"}
    expired = build_status_snapshot({"10.0.0.9": ("proton-1", 100.0)}, {}, now=200.0)
    assert expired["pins"] == []


from dispatcher_logic import parse_source_pin_elements_with_ttl


def test_parse_source_pin_elements_with_ttl_wrapped_key() -> None:
    """nft -j on a timeout-flagged map wraps the key with a remaining-seconds
    'expires' field (verified live: insert with timeout 30s -> expires: 29,
    5s later -> expires: 24 — it counts down, it is not an absolute epoch)."""
    elems = [[{"elem": {"val": "172.16.1.254", "expires": 21202}}, 1]]
    assert parse_source_pin_elements_with_ttl(elems) == [("172.16.1.254", 1, 21202)]


def test_parse_source_pin_elements_with_ttl_bare_has_no_ttl() -> None:
    """Bare [ip, mark] entries (no timeout info in the JSON) yield ttl=None —
    caller must treat this as 'unknown', not guess an expiry."""
    elems = [["172.16.1.10", 1]]
    assert parse_source_pin_elements_with_ttl(elems) == [("172.16.1.10", 1, None)]


def test_parse_source_pin_elements_with_ttl_empty() -> None:
    assert parse_source_pin_elements_with_ttl([]) == []
    assert parse_source_pin_elements_with_ttl(None) == []


def test_parse_source_pin_elements_with_ttl_skips_malformed() -> None:
    elems = [
        [],
        ["172.16.1.10"],
        ["172.16.1.10", 1],
        ["not-an-ip", "not-a-mark"],
    ]
    assert parse_source_pin_elements_with_ttl(elems) == [("172.16.1.10", 1, None)]


# --- playability-biased pinning ------------------------------------------------
def _mk_slot(tmp_path, name, score, *, playable=None, at=None, now=1000):
    (tmp_path / f"{name}.state").write_text(
        f"STATUS=ok\nCOMPOSITE_SCORE={score}\nSCORE_UPDATED_AT={now}\n")
    if playable is not None:
        (tmp_path / f".playability-state.{name}").write_text(
            f"PLAYABLE={playable}\nAT={at if at is not None else now}\n")


def test_new_pins_avoid_a_known_unplayable_slot(tmp_path):
    # Equal scores and equal load: the only thing separating them is streaming.
    _mk_slot(tmp_path, "proton-1", 100, playable="no")
    _mk_slot(tmp_path, "proton-2", 100, playable="yes")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {}, now=1000)
    assert got == ("proton-2", 2)


def test_unplayable_slot_still_wins_if_it_is_the_only_one(tmp_path):
    # Stranding a client is worse than handing it a slot that can't stream.
    _mk_slot(tmp_path, "proton-1", 100, playable="no")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1)], str(tmp_path), {}, now=1000)
    assert got == ("proton-1", 1)


def test_all_unplayable_falls_back_to_the_full_set(tmp_path):
    # Every slot gated: keep normal least-loaded behaviour rather than None.
    _mk_slot(tmp_path, "proton-1", 100, playable="no")
    _mk_slot(tmp_path, "proton-2", 100, playable="no")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {2: 5}, now=1000)
    assert got == ("proton-1", 1)          # least-loaded still decides


def test_playability_does_not_override_load_spreading_among_playable(tmp_path):
    _mk_slot(tmp_path, "proton-1", 100, playable="yes")
    _mk_slot(tmp_path, "proton-2", 100, playable="yes")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {1: 9}, now=1000)
    assert got == ("proton-2", 2)


def test_stale_unplayable_verdict_is_ignored(tmp_path):
    # A verdict older than the freshness window says nothing about the exit now.
    _mk_slot(tmp_path, "proton-1", 100, playable="no",
             at=1000 - dispatcher_logic.PLAYABILITY_FRESH_SECONDS - 1)
    _mk_slot(tmp_path, "proton-2", 100, playable="yes")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {2: 9}, now=1000)
    assert got == ("proton-1", 1)          # stale "no" ignored -> least-loaded wins


def test_unknown_playability_is_treated_as_playable(tmp_path):
    # No file at all (never checked, or just rotated) must not exclude a slot.
    _mk_slot(tmp_path, "proton-1", 100)
    _mk_slot(tmp_path, "proton-2", 100, playable="no")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {}, now=1000)
    assert got == ("proton-1", 1)


def test_is_playable_survives_garbage(tmp_path):
    for body in ("", "junk", "PLAYABLE=no\nAT=notanumber\n", "PLAYABLE=maybe\n"):
        (tmp_path / ".playability-state.proton-9").write_text(body)
        assert dispatcher_logic.is_playable(str(tmp_path), "proton-9", 1000) is True
    assert dispatcher_logic.is_playable(str(tmp_path), "proton-absent", 1000) is True


def test_prefer_playable_can_be_disabled(tmp_path):
    _mk_slot(tmp_path, "proton-1", 100, playable="no")
    _mk_slot(tmp_path, "proton-2", 100, playable="yes")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {2: 9},
        now=1000, prefer_playable=False)
    assert got == ("proton-1", 1)


def test_degraded_still_excluded_regardless_of_playability(tmp_path):
    (tmp_path / "proton-1.state").write_text(
        "STATUS=degraded\nCOMPOSITE_SCORE=100\nSCORE_UPDATED_AT=1000\n")
    (tmp_path / ".playability-state.proton-1").write_text("PLAYABLE=yes\nAT=1000\n")
    _mk_slot(tmp_path, "proton-2", 50, playable="no")
    got = dispatcher_logic.pick_distributed(
        [("proton-1", 1), ("proton-2", 2)], str(tmp_path), {}, now=1000)
    assert got == ("proton-2", 2)          # degraded loses even to a gated slot


# --- Cloudflare verdict --------------------------------------------------------
from dispatcher_logic import is_cf_clean, pick_distributed, prefer_cf_clean


def _cf(p: Path, clean: str, at: int, failing: str = "") -> None:
    p.write_text(f"CF_CLEAN={clean}\nAT={at}\nFAILING={failing}\n")


def _pl(p: Path, playable: str, at: int) -> None:
    p.write_text(f"PLAYABLE={playable}\nAT={at}\n")


def test_is_cf_clean_unknown_is_clean_and_a_flag_holds_at_any_age(tmp_path: Path) -> None:
    now = 1_800_000_000
    assert is_cf_clean(str(tmp_path), "proton-1")                            # no file
    (tmp_path / ".cf-state.proton-1").write_text("garbage\n")
    assert is_cf_clean(str(tmp_path), "proton-1")                            # malformed
    _cf(tmp_path / ".cf-state.proton-1", "no", now - 30 * 86400, "discord.com")
    assert not is_cf_clean(str(tmp_path), "proton-1")                        # old "no" still holds
    (tmp_path / ".cf-state.proton-1").write_text("CF_CLEAN=no\nAT=abc\n")
    assert not is_cf_clean(str(tmp_path), "proton-1")                        # bad timestamp: still a flag
    _cf(tmp_path / ".cf-state.proton-1", "yes", now - 60)
    assert is_cf_clean(str(tmp_path), "proton-1")


def test_prefer_cf_clean_returns_the_clean_subset_or_everything(tmp_path: Path) -> None:
    now = 1_800_000_000
    cands = [("proton-1", 1), ("proton-2", 2), ("proton-3", 3)]
    _cf(tmp_path / ".cf-state.proton-1", "no", now, "discord.com")
    _cf(tmp_path / ".cf-state.proton-2", "yes", now)
    # proton-3 has no verdict yet: eligible
    assert prefer_cf_clean(cands, str(tmp_path)) == [("proton-2", 2), ("proton-3", 3)]
    _cf(tmp_path / ".cf-state.proton-2", "no", now, "discord.com")
    _cf(tmp_path / ".cf-state.proton-3", "no", now, "discord.com")
    assert prefer_cf_clean(cands, str(tmp_path)) == cands                    # none clean: all
    assert prefer_cf_clean([], str(tmp_path)) == []


def test_pick_cf_filter_applies_even_without_the_playability_preference(tmp_path: Path) -> None:
    now = 1_800_000_000
    inst = _three_equal_slots(tmp_path, now)
    _cf(tmp_path / ".cf-state.proton-1", "no", now - 10, "discord.com")
    _cf(tmp_path / ".cf-state.proton-2", "no", now - 10, "discord.com")
    got = pick_distributed(inst, str(tmp_path), {3: 5, 1: 0, 2: 0}, now=now, prefer_playable=False)
    assert got == ("proton-3", 3)


def _three_equal_slots(tmp_path: Path, now: int):
    for n in ("proton-1", "proton-2", "proton-3"):
        _write_state(tmp_path / f"{n}.state", "ok", 80.0, now)
    return [("proton-1", 1), ("proton-2", 2), ("proton-3", 3)]


def test_pick_prefers_clean_and_playable_then_clean_then_playable(tmp_path: Path) -> None:
    now = 1_800_000_000
    inst = _three_equal_slots(tmp_path, now)
    # 1: challenged + playable, 2: clean + gated, 3: clean + playable
    _cf(tmp_path / ".cf-state.proton-1", "no", now - 10, "discord.com")
    _pl(tmp_path / ".playability-state.proton-2", "no", now - 10)
    assert pick_distributed(inst, str(tmp_path), {}, now=now) == ("proton-3", 3)
    # drop slot 3: clean beats playable
    inst2 = inst[:2]
    assert pick_distributed(inst2, str(tmp_path), {}, now=now) == ("proton-2", 2)
    # only challenged-but-playable and challenged-and-gated: playable wins
    _cf(tmp_path / ".cf-state.proton-2", "no", now - 10, "discord.com")
    assert pick_distributed(inst2, str(tmp_path), {}, now=now) == ("proton-1", 1)


def test_pick_keeps_full_set_when_every_slot_is_challenged_and_gated(tmp_path: Path) -> None:
    now = 1_800_000_000
    inst = _three_equal_slots(tmp_path, now)
    for n in ("proton-1", "proton-2", "proton-3"):
        _cf(tmp_path / f".cf-state.{n}", "no", now - 10, "discord.com")
        _pl(tmp_path / f".playability-state.{n}", "no", now - 10)
    assert pick_distributed(inst, str(tmp_path), {2: 0, 1: 5, 3: 5}, now=now) == ("proton-2", 2)


def test_pick_cf_filter_only_narrows_within_scored_slots(tmp_path: Path) -> None:
    now = 1_800_000_000
    inst = _three_equal_slots(tmp_path, now)
    _write_state(tmp_path / "proton-3.state", "degraded", 99.0, now)      # degraded stays out
    _cf(tmp_path / ".cf-state.proton-1", "no", now - 10, "discord.com")
    assert pick_distributed(inst, str(tmp_path), {}, now=now) == ("proton-2", 2)


def test_prefer_cf_clean_keeps_flagged_candidates_when_cf_ok_is_not_required(
        tmp_path: Path, monkeypatch) -> None:
    now = 1_800_000_000
    cands = [("proton-1", 1), ("proton-2", 2), ("proton-3", 3)]
    _cf(tmp_path / ".cf-state.proton-1", "no", now, "discord.com")
    _cf(tmp_path / ".cf-state.proton-2", "yes", now)
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", False)
    got = prefer_cf_clean(cands, str(tmp_path))
    assert got == cands                                   # the flagged slot stays
    assert got is not cands                               # a copy, not the input


def test_pick_can_choose_a_flagged_slot_when_cf_ok_is_not_required(
        tmp_path: Path, monkeypatch) -> None:
    now = 1_800_000_000
    inst = _three_equal_slots(tmp_path, now)
    _cf(tmp_path / ".cf-state.proton-1", "no", now - 10, "discord.com")
    loads = {1: 0, 2: 5, 3: 5}                            # proton-1 is least loaded
    assert pick_distributed(inst, str(tmp_path), loads, now=now) == ("proton-2", 2)
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", False)
    assert pick_distributed(inst, str(tmp_path), loads, now=now) == ("proton-1", 1)


def test_cf_required_one_rule() -> None:
    # Same rule as checklib.sh (${PROTEUS_CF_TIER:-mandatory}): unset or empty is mandatory.
    for value, want in [(None, True), ("", True), ("mandatory", True), ("advisory", False), ("bogus", False)]:
        assert dispatcher_logic.cf_required(value) is want, value


# --- pinning trusted sources -------------------------------------------------
def test_is_pinnable_source_accepts_a_sequence_of_ranges() -> None:
    cidrs = ["172.16.1.0/24", "192.168.7.0/24", "10.99.99.0/30"]
    assert is_pinnable_source("172.16.1.50", cidrs)
    assert is_pinnable_source("192.168.7.9", cidrs)
    assert is_pinnable_source("10.99.99.2", cidrs)
    assert not is_pinnable_source("10.44.0.1", cidrs)
    assert not is_pinnable_source("0.0.0.0", cidrs)
    assert not is_pinnable_source("not-an-ip", cidrs)


def test_is_pinnable_source_still_takes_a_bare_string() -> None:
    """Existing callers and tests pass one CIDR; that must keep working."""
    assert is_pinnable_source("172.16.1.50", "172.16.1.0/24")
    assert not is_pinnable_source("192.168.7.9", "172.16.1.0/24")


def test_is_pinnable_source_rejects_network_and_broadcast_per_range() -> None:
    cidrs = ["172.16.1.0/24", "192.168.7.0/24"]
    for junk in ("172.16.1.0", "172.16.1.255", "192.168.7.0", "192.168.7.255"):
        assert not is_pinnable_source(junk, cidrs), junk


def test_is_pinnable_source_handles_a_single_host_range() -> None:
    """A /32 is how one infra host is trusted without trusting its subnet. Its
    only address is both network and broadcast, so the junk-address guard must
    not swallow it."""
    assert is_pinnable_source("172.20.0.150", ["172.20.0.150/32"])
    assert not is_pinnable_source("172.20.0.151", ["172.20.0.150/32"])
    assert is_pinnable_source("10.99.99.2", ["10.99.99.2/31"])


def test_is_pinnable_source_skips_malformed_ranges_without_failing_the_rest() -> None:
    assert is_pinnable_source("192.168.7.9", ["not-a-cidr", "192.168.7.0/24"])


# --- recognising the masqueraded tunnel source -------------------------------
from dispatcher_logic import is_udm_tunnel_source


def test_is_udm_tunnel_source_matches_every_address_in_the_subnet() -> None:
    """Both tunnel endpoints count. The UDM's own .2 is what production sees,
    but nothing about the rule depends on which end sent the packet: any source
    inside the tunnel is a source the router already rewrote."""
    for ip in ("10.99.99.1", "10.99.99.2"):
        assert is_udm_tunnel_source(ip, "10.99.99.0/30"), ip


def test_is_udm_tunnel_source_rejects_client_vlan_and_trusted_hosts() -> None:
    """The client VLAN keeps per-source pinning; only tunnel traffic loses it.

    A trusted host's own address is included deliberately: if a future router
    stops masquerading, those packets arrive with real per-host sources and
    should be pinned normally rather than caught by this predicate."""
    for ip in ("172.16.1.50", "192.168.7.9", "8.8.8.8"):
        assert not is_udm_tunnel_source(ip, "10.99.99.0/30"), ip


def test_is_udm_tunnel_source_is_false_without_a_usable_tunnel_cidr() -> None:
    """dispatcher.UDM_TUNNEL_CIDR is None when the env value failed validation,
    and a malformed literal must not raise on the packet path — an exception in
    handle() aborts before the packet is verdicted."""
    assert not is_udm_tunnel_source("10.99.99.2", None)
    assert not is_udm_tunnel_source("10.99.99.2", "")
    assert not is_udm_tunnel_source("10.99.99.2", "not-a-cidr")
    assert not is_udm_tunnel_source("not-an-ip", "10.99.99.0/30")


def test_is_udm_tunnel_source_follows_a_relocated_tunnel() -> None:
    """PROTEUS_UDM_TUNNEL_CIDR is site-settable, so the check reads the
    configured subnet rather than a baked-in 10.99.99.0/30."""
    assert is_udm_tunnel_source("10.98.98.2", "10.98.98.0/30")
    assert not is_udm_tunnel_source("10.99.99.2", "10.98.98.0/30")


# --- the janitor's drain of stopped or removed slots --------------------------

from dispatcher_logic import (  # noqa: E402
    LIVE_SLOT_MARKS, load_state_files, unclaimed_slot_marks,
)


def test_load_state_files_keeps_every_instance(tmp_path: Path) -> None:
    """The drain needs to know which marks are claimed by ANY tunnel that is
    up, not only by the slots the dispatcher hands out."""
    (tmp_path / "proton-1.state").write_text("INSTANCE=proton-1\nFWMARK=0x1\n")
    (tmp_path / "proton-1-s.state").write_text("INSTANCE=proton-1-s\nFWMARK=0x65\n")
    (tmp_path / "dns-6.state").write_text("INSTANCE=dns-6\nFWMARK=0x6\n")
    (tmp_path / "broken.state").write_text("INSTANCE=broken\n")
    assert sorted(load_state_files(str(tmp_path))) == [
        ("dns-6", 0x6), ("proton-1", 0x1), ("proton-1-s", 0x65)]
    assert load_instances(str(tmp_path)) == [("proton-1", 0x1)]


def test_a_broken_state_file_warns_once_not_every_janitor_pass(
        tmp_path: Path, caplog) -> None:
    """The janitor re-reads every state file (dns-6 and staging copies too)
    once a minute. A file that stays broken warns once; it warns again when
    its problem changes, or when it breaks again after a good read."""
    import logging
    caplog.set_level(logging.WARNING, logger="dispatcher")
    bad = tmp_path / "dns-6.state"
    (tmp_path / "proton-1.state").write_text("INSTANCE=proton-1\nFWMARK=0x1\n")

    def warnings() -> list[str]:
        out = [r.getMessage() for r in caplog.records]
        caplog.clear()
        return out

    bad.write_text("INSTANCE=dns-6\nFWMARK=zz\n")
    for _ in range(3):
        assert load_state_files(str(tmp_path)) == [("proton-1", 0x1)]
    assert warnings() == [f"bad FWMARK in {bad}: 'zz'"]

    bad.write_text("INSTANCE=dns-6\nFWMARK=0xq\n")
    load_state_files(str(tmp_path))
    load_state_files(str(tmp_path))
    assert warnings() == [f"bad FWMARK in {bad}: '0xq'"], "a new problem warns"

    bad.write_text("INSTANCE=dns-6\nFWMARK=0x6\n")
    load_state_files(str(tmp_path))
    bad.write_text("INSTANCE=dns-6\nFWMARK=0xq\n")
    load_state_files(str(tmp_path))
    assert warnings() == [f"bad FWMARK in {bad}: '0xq'"], \
        "broken again after a good read warns again"

    bad.unlink()
    bad.mkdir()                                 # open() fails: IsADirectoryError
    load_state_files(str(tmp_path))
    load_state_files(str(tmp_path))
    msgs = warnings()
    assert len(msgs) == 1 and msgs[0].startswith(f"could not read {bad}: "), msgs


def test_unclaimed_slot_marks_are_live_slot_marks_nothing_claims() -> None:
    entries = [("proton-1", 0x1), ("proton-2", 0x2), ("dns-6", 0x6),
               ("proton-1-s", 0x65), ("custom-7", 0x7)]
    out = unclaimed_slot_marks(entries)
    assert 0x3 in out                       # a stopped proton-3
    assert {0x1, 0x2} & out == set()        # live slots
    assert 0x6 not in out and 0x7 not in out, \
        "a mark claimed by a non-slot tunnel's state file is not a slot's"
    assert out <= LIVE_SLOT_MARKS
    assert LIVE_SLOT_MARKS == frozenset(range(1, 100))
    for never in (0x0, 0x65, 0xc7, 0x100, 0x1234):
        assert never not in out, hex(never)


def test_unclaimed_slot_marks_leaves_out_the_excluded_dns_mark() -> None:
    """The DNS tunnel's index sits inside the slot range; while it is down no
    state file claims it, so the caller excludes it by value."""
    out = unclaimed_slot_marks([("proton-1", 0x1)], exclude=[0x63])
    assert 0x63 not in out and 0x62 in out


def test_unclaimed_slot_marks_is_none_without_a_live_slot() -> None:
    """The empty-list guard: a read listing no live slot (a state dir caught
    mid-rewrite, or every file unreadable) must not make every mark drainable."""
    assert unclaimed_slot_marks([]) is None
    assert unclaimed_slot_marks([("dns-6", 0x6), ("proton-1-s", 0x65)]) is None


# --- reading back the mark of an element that clashed ------------------------

from dispatcher_logic import parse_get_element_mark  # noqa: E402

# `nft get element` output, captured from nft 1.1.3 in a scratch netns.
_GET_PIN = """table inet filter {
\tmap source_pin {
\t\ttype ipv4_addr : mark
\t\tsize 256
\t\ttimeout 6h
\t\telements = { 172.16.1.50 timeout 30s expires 29s997ms : 0x0000002a }
\t}
}
"""
_GET_DEST = """table inet filter {
\tmap vpn_dispatch {
\t\ttype ipv4_addr : mark
\t\ttimeout 12h
\t\telements = { 203.0.113.10 expires 11h59m59s997ms : 0x00000001 }
\t}
}
"""


def test_parse_get_element_mark_reads_nft_1_1_3_output() -> None:
    assert parse_get_element_mark(_GET_PIN, "172.16.1.50") == 0x2a
    assert parse_get_element_mark(_GET_DEST, "203.0.113.10") == 0x1
    assert parse_get_element_mark(
        "elements = { 203.0.113.10 : 0x00000003 }", "203.0.113.10") == 0x3
    assert parse_get_element_mark(
        "elements = { 203.0.113.10 : 7 }", "203.0.113.10") == 7


def test_parse_get_element_mark_refuses_anything_else() -> None:
    assert parse_get_element_mark(_GET_PIN, "172.16.1.5") is None, \
        "a key that is a prefix of the listed one is a different host"
    assert parse_get_element_mark(_GET_PIN, "172.16.1.51") is None
    assert parse_get_element_mark("", "172.16.1.50") is None
    assert parse_get_element_mark(None, "172.16.1.50") is None
    assert parse_get_element_mark("elements = { 172.16.1.50 : }", "172.16.1.50") is None


# --- graceful rotation: drain, probation, and return ---------------------------
# See architecture.md, "Drain, probation, and return during a rotation". Every
# file but the JSON ledger is KEY=value text. These tests write the files by
# hand; operations.md, "Drain, probation, and return", lists each one and its
# writer.
from dispatcher_logic import (
    DrainMarker, load_drain_view, drain_phase, excluded_slots,
    prefer_not_excluded, exit_epoch, has_good_target, drain_sweep_marks,
    load_checks_enabled, probation_verdict, load_ledger,
    DRAIN_HARD_MAX_S, PROBATION_WARM_S, PROBATION_MIN_LAT_SAMPLES,
)

NOW = 1_800_000_000


def _kv(path: Path, **fields) -> None:
    path.write_text("".join(f"{k}={v}\n" for k, v in fields.items()))


def _marker(drain: Path, slot: str, *, id="inv-1", phase="draining",
            drain_at=NOW - 60, since="", outcome="", deadline=None,
            ret="on", trigger="schedule") -> None:
    drain.mkdir(exist_ok=True)
    if deadline is None:
        deadline = drain_at + 2820 if phase == "draining" else int(since) + 1800
    _kv(drain / f"{slot}.marker", ID=id, SLOT=slot, TRIGGER=trigger,
        PHASE=phase, DRAIN_AT=drain_at, SINCE=since, OUTCOME=outcome,
        DEADLINE=deadline, RETURN=ret)


def _dm(**over) -> DrainMarker:
    base = dict(id="inv-1", slot="proton-1", trigger="schedule",
                phase="draining", drain_at=NOW - 60, since=None, outcome="",
                deadline=NOW - 60 + 2820, return_on=True)
    base.update(over)
    return DrainMarker(**base)


def test_load_drain_view_skips_malformed_and_done_markers(tmp_path: Path) -> None:
    drain = tmp_path / "drain"
    assert load_drain_view(str(drain)) == {}, "a missing directory is no drain"
    _marker(drain, "proton-1", id="a")                                   # open
    _marker(drain, "proton-2", id="b", phase="probation", since=NOW - 30,
            outcome="promoted")
    _kv(drain / "proton-2.done", ID="b", RESULT="verified", AT=NOW)      # closed
    _marker(drain, "proton-3", id="c-new")
    _kv(drain / "proton-3.done", ID="c-old", RESULT="expired", AT=NOW)   # an older rotation's
    (drain / "proton-4.marker").write_text("garbage\n")                   # no ID
    _marker(drain, "proton-5", id="e")
    (drain / "proton-5.marker").write_text(
        (drain / "proton-5.marker").read_text().replace(f"DRAIN_AT={NOW - 60}",
                                                        "DRAIN_AT=soon"))
    (drain / "proton-6.marker").mkdir()                                   # unreadable
    _marker(drain, "proton-7", id="g")
    (drain / "proton-7.marker").write_text(
        (drain / "proton-7.marker").read_text().replace("SLOT=proton-7",
                                                        "SLOT=proton-8"))
    (drain / ".proton-9.marker.tmp").write_text("ID=x\n")                 # a writer's temp file

    view = load_drain_view(str(drain))
    assert sorted(view) == ["proton-1", "proton-3"]
    m = view["proton-1"]
    assert (m.id, m.slot, m.phase, m.drain_at, m.since, m.outcome, m.return_on) == \
        ("a", "proton-1", "draining", NOW - 60, None, "", True)
    assert view["proton-3"].id == "c-new"


def test_drain_phase_table() -> None:
    cases = [
        (_dm(), "draining"),
        (_dm(phase="probation", since=NOW - 5, outcome="promoted",
             deadline=NOW - 5 + 1800), "probation"),
        (_dm(phase="probation", since=NOW - 5, outcome="all-fail",
             deadline=NOW + 1), "probation"),
        (_dm(deadline=NOW), "expired"),
        (_dm(phase="probation", since=NOW - 1800, outcome="killed",
             deadline=NOW - 1), "expired"),
        (_dm(drain_at=NOW + 300, deadline=NOW + 600), "draining"),
        (_dm(drain_at=NOW + 301, deadline=NOW + 600), "invalid"),    # clock stepped back
        (_dm(phase="probation", since=NOW + 301, outcome="promoted",
             deadline=NOW + 900), "invalid"),
        (_dm(deadline=NOW + DRAIN_HARD_MAX_S), "draining"),
        (_dm(deadline=NOW + DRAIN_HARD_MAX_S + 1), "invalid"),
        (_dm(phase="rebuilding"), "invalid"),
        (_dm(phase="probation", since=NOW, outcome="maybe",
             deadline=NOW + 60), "invalid"),
        (_dm(phase="probation", since=None, outcome="promoted",
             deadline=NOW + 60), "invalid"),                         # SINCE unparsed
        (_dm(drain_at=None), "invalid"),
        (_dm(deadline=None), "invalid"),
    ]
    for marker, want in cases:
        assert drain_phase(marker, NOW) == want, marker


def test_excluded_slots_names_only_draining_and_probation(tmp_path: Path) -> None:
    view = {
        "proton-1": _dm(slot="proton-1"),
        "proton-2": _dm(slot="proton-2", phase="probation", since=NOW - 5,
                        outcome="promoted", deadline=NOW + 60),
        "proton-3": _dm(slot="proton-3", deadline=NOW - 1),
        "proton-4": _dm(slot="proton-4", drain_at=NOW + 3000, deadline=NOW + 3500),
    }
    assert excluded_slots(view, NOW) == {"proton-1": "draining",
                                         "proton-2": "probation"}


def test_prefer_not_excluded_tiers_live_then_probation_then_all() -> None:
    cands = [("proton-1", 1), ("proton-2", 2), ("proton-3", 3)]
    assert prefer_not_excluded(cands, {}) == cands
    assert prefer_not_excluded(cands, {"proton-1": "draining"}) == cands[1:]
    assert prefer_not_excluded(
        cands, {"proton-1": "draining", "proton-2": "probation",
                "proton-3": "draining"}) == [("proton-2", 2)]
    every = {"proton-1": "draining", "proton-2": "draining", "proton-3": "draining"}
    assert prefer_not_excluded(cands, every) == cands, "any exit beats none"
    assert prefer_not_excluded([], every) == []


def test_prefer_not_excluded_skips_a_tier_with_no_usable_slot() -> None:
    """A degraded exit passes no traffic, so a tier that holds only degraded
    slots is no better than no tier at all. The next tier is tried, and
    failing that the full list goes on to pick_distributed, which then picks
    the healthy excluded slot instead of a dead one."""
    cands = [("proton-1", 1), ("proton-2", 2), ("proton-3", 3)]
    dead = {"proton-2", "proton-3"}
    usable = lambda name: name not in dead  # noqa: E731
    assert prefer_not_excluded(cands, {"proton-1": "draining"}, usable) == cands, \
        "the live slots are all dead: the healthy draining slot stays in"
    assert prefer_not_excluded(
        cands, {"proton-1": "draining", "proton-2": "probation",
                "proton-3": "probation"}, usable) == cands, \
        "the probation slots are dead too"
    assert prefer_not_excluded(
        cands, {"proton-1": "probation", "proton-2": "draining"}, usable) \
        == [("proton-1", 1)], "a dead live slot loses to a usable probation slot"
    dead = {"proton-1"}
    assert prefer_not_excluded(
        cands, {"proton-1": "probation", "proton-2": "draining",
                "proton-3": "draining"}, usable) == cands, \
        "a dead probation slot loses to the healthy draining ones"
    dead = {"proton-2"}
    assert prefer_not_excluded(cands, {"proton-1": "draining"}, usable) \
        == cands[1:], "one usable slot keeps the tier, dead members and all"
    assert prefer_not_excluded(cands, {"proton-1": "draining"},
                               lambda name: False) == cands


def test_exit_epoch_reads_the_epoch_or_zero(tmp_path: Path) -> None:
    assert exit_epoch(str(tmp_path), "proton-1") == 0
    _kv(tmp_path / ".exit-epoch.proton-1", EPOCH=NOW)
    assert exit_epoch(str(tmp_path), "proton-1") == NOW
    _kv(tmp_path / ".exit-epoch.proton-1", EPOCH="later")
    assert exit_epoch(str(tmp_path), "proton-1") == 0


def _score(health: Path, name: str, score=90.0, *, status="ok", at=NOW, **extra) -> None:
    _kv(health / f"{name}.state", STATUS=status, COMPOSITE_SCORE=score,
        SCORE_UPDATED_AT=at, **extra)


_TWO = [("proton-1", 1), ("proton-2", 2)]
_DRAIN_1 = {"proton-1": "draining"}


def test_has_good_target_needs_fresh_score_cf_ok_and_playable(tmp_path: Path) -> None:
    h = str(tmp_path)
    _score(tmp_path, "proton-1")
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW), "proton-2 has no score yet"
    _score(tmp_path, "proton-2")
    assert has_good_target(_TWO, _DRAIN_1, h, NOW)
    assert not has_good_target(_TWO, {**_DRAIN_1, "proton-2": "probation"}, h, NOW), \
        "an excluded slot is no target"
    _score(tmp_path, "proton-2", at=NOW - SCORE_FRESH_SECONDS - 1)
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW), "stale score"
    _score(tmp_path, "proton-2", status="degraded")
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW), "degraded"
    _score(tmp_path, "proton-2")
    _cf(tmp_path / ".cf-state.proton-2", "no", NOW - 10, "discord.com")
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW), "Cloudflare flagged it"
    _cf(tmp_path / ".cf-state.proton-2", "yes", NOW - 10)
    _pl(tmp_path / ".playability-state.proton-2", "no", NOW - 10)
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW), "cannot stream"
    _pl(tmp_path / ".playability-state.proton-2", "yes", NOW - 10)
    assert has_good_target(_TWO, _DRAIN_1, h, NOW)


def test_drain_sweep_marks_empty_without_a_good_target(tmp_path: Path) -> None:
    h = str(tmp_path)
    three = _TWO + [("proton-3", 3)]
    _score(tmp_path, "proton-1")
    _score(tmp_path, "proton-2")
    _score(tmp_path, "proton-3")
    excl = {"proton-1": "draining", "proton-3": "probation"}
    assert drain_sweep_marks(three, excl, h, NOW) == {1, 3}
    assert drain_sweep_marks(three, {}, h, NOW) == set()
    _pl(tmp_path / ".playability-state.proton-2", "no", NOW - 10)
    assert drain_sweep_marks(three, excl, h, NOW) == set()


def test_good_target_ignores_cf_in_advisory(tmp_path: Path, monkeypatch) -> None:
    h = str(tmp_path)
    _score(tmp_path, "proton-1")
    _score(tmp_path, "proton-2")
    _cf(tmp_path / ".cf-state.proton-2", "no", NOW - 10, "discord.com")
    assert not has_good_target(_TWO, _DRAIN_1, h, NOW)
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", False)
    assert has_good_target(_TWO, _DRAIN_1, h, NOW)
    assert drain_sweep_marks(_TWO, _DRAIN_1, h, NOW) == {1}


def test_load_checks_enabled_defaults_to_requiring_both(tmp_path: Path) -> None:
    h = str(tmp_path)
    assert load_checks_enabled(h) == {"playability": True, "livecheck": True}
    _kv(tmp_path / ".checks-enabled", PLAYABILITY="off", LIVECHECK="on")
    assert load_checks_enabled(h) == {"playability": False, "livecheck": True}
    _kv(tmp_path / ".checks-enabled", PLAYABILITY="on", LIVECHECK="off")
    assert load_checks_enabled(h) == {"playability": True, "livecheck": False}
    (tmp_path / ".checks-enabled").write_text("junk\n")
    assert load_checks_enabled(h) == {"playability": True, "livecheck": True}


SINCE = NOW - 100


def _probation(outcome="promoted", since=SINCE, **over) -> DrainMarker:
    return _dm(phase="probation", since=since, outcome=outcome,
               deadline=since + 1800, **over)


def _good_exit(health: Path, name="proton-1", since=SINCE, *, other=True) -> None:
    """Every file a verified exit has, written as slot-warmup.sh, rotate-slot.sh,
    and the gate write them. `other` adds a live proton-2 above the floor, which
    makes the score floor a hard requirement."""
    _score(health, name, 90.0, at=NOW - 2, OK_SINCE=since + 5,
           LAST_PASS_AT=NOW - 2, LAT_SAMPLES=3, EXIT_EPOCH=since)
    _kv(health / f".exit-epoch.{name}", EPOCH=since)
    _kv(health / f".playability-state.{name}", PLAYABLE="yes", AT=NOW - 10,
        STARTED_AT=since + 10, EXIT_IP="198.51.100.7")
    _kv(health / f".cf-state.{name}", CF_CLEAN="yes", AT=since + 1, FAILING="")
    _kv(health / ".checks-enabled", PLAYABILITY="on", LIVECHECK="on")
    if other:
        _score(health, "proton-2", 90.0, at=NOW - 2)


def _verdict(health: Path, marker=None, excluded=None):
    marker = marker or _probation()
    excluded = {"proton-1": "probation"} if excluded is None else excluded
    return probation_verdict(str(health), marker, NOW, _TWO, excluded)


def _edit_state(health: Path, name="proton-1", **fields) -> None:
    p = health / f"{name}.state"
    kv = dict(line.split("=", 1) for line in p.read_text().splitlines())
    kv.update({k: str(v) for k, v in fields.items()})
    _kv(p, **kv)


def test_probation_verdict_needs_warm_score_play_and_cf(tmp_path: Path) -> None:
    _good_exit(tmp_path)
    assert _verdict(tmp_path) == (True, [])

    knockouts = [
        (lambda: _edit_state(tmp_path, STATUS="degraded"), ["warm"]),
        (lambda: _edit_state(tmp_path, OK_SINCE=""), ["warm"]),
        # Not yet PROBATION_WARM_S of passes since the exit took over.
        (lambda: _edit_state(tmp_path, OK_SINCE=NOW - PROBATION_WARM_S + 1), ["warm"]),
        (lambda: _edit_state(tmp_path, SCORE_UPDATED_AT=NOW - SCORE_FRESH_SECONDS - 1),
         ["warm"]),
        (lambda: _edit_state(tmp_path, COMPOSITE_SCORE=40.0), ["score"]),
        (lambda: _pl(tmp_path / ".playability-state.proton-1", "no", NOW - 10), ["play"]),
        (lambda: (tmp_path / ".playability-state.proton-1").unlink(), ["play"]),
        (lambda: _cf(tmp_path / ".cf-state.proton-1", "no", NOW - 10, "discord.com"),
         ["cf"]),
        (lambda: (tmp_path / ".cf-state.proton-1").unlink(), ["cf"]),
    ]
    for knock, want in knockouts:
        _good_exit(tmp_path)
        knock()
        assert _verdict(tmp_path) == (False, want), want

    for f in tmp_path.iterdir():
        f.unlink()
    assert _verdict(tmp_path) == (False, ["warm", "score", "play", "cf"]), \
        "an exit nothing has looked at yet is missing everything"


def test_probation_verdict_rejects_playability_started_before_since(tmp_path: Path) -> None:
    _good_exit(tmp_path)
    _kv(tmp_path / ".playability-state.proton-1", PLAYABLE="yes", AT=NOW - 10,
        STARTED_AT=SINCE - 1, EXIT_IP="198.51.100.7")
    assert _verdict(tmp_path) == (False, ["play"]), "the fetch began on the old exit"
    _kv(tmp_path / ".playability-state.proton-1", PLAYABLE="yes", AT=NOW - 10)
    assert _verdict(tmp_path) == (False, ["play"]), "a verdict without STARTED_AT"
    _kv(tmp_path / ".playability-state.proton-1", PLAYABLE="yes", AT=NOW - 10,
        STARTED_AT=SINCE)
    assert _verdict(tmp_path) == (True, [])


def test_probation_verdict_rejects_cf_verdict_older_than_the_exit_epoch(tmp_path: Path) -> None:
    _good_exit(tmp_path)
    _cf(tmp_path / ".cf-state.proton-1", "yes", SINCE - 1)
    assert _verdict(tmp_path) == (False, ["cf"]), "the old exit's verdict"
    (tmp_path / ".cf-state.proton-1").write_text("CF_CLEAN=yes\nAT=abc\n")
    assert _verdict(tmp_path) == (False, ["cf"])
    # all-fail kept the old exit: its own, older, verdict still describes it.
    old_epoch = SINCE - 5000
    _good_exit(tmp_path)
    _kv(tmp_path / ".exit-epoch.proton-1", EPOCH=old_epoch)
    _edit_state(tmp_path, EXIT_EPOCH=old_epoch)
    _cf(tmp_path / ".cf-state.proton-1", "yes", SINCE - 3000)
    assert _verdict(tmp_path, _probation("all-fail")) == (True, [])
    _cf(tmp_path / ".cf-state.proton-1", "yes", old_epoch - 1)
    assert _verdict(tmp_path, _probation("all-fail")) == (False, ["cf"])


def test_probation_verdict_promoted_needs_matching_exit_epoch_and_two_samples(
        tmp_path: Path) -> None:
    assert PROBATION_MIN_LAT_SAMPLES == 2
    _good_exit(tmp_path)
    _edit_state(tmp_path, EXIT_EPOCH=SINCE - 50)
    assert _verdict(tmp_path) == (False, ["warm"]), "history of the previous exit"
    _edit_state(tmp_path, EXIT_EPOCH="")
    assert _verdict(tmp_path) == (False, ["warm"])
    assert _verdict(tmp_path, _probation("all-fail")) == (True, []), \
        "all-fail and killed judge whichever exit is there"
    _good_exit(tmp_path)
    _edit_state(tmp_path, LAT_SAMPLES=1)
    assert _verdict(tmp_path) == (False, ["warm"])
    _edit_state(tmp_path, LAT_SAMPLES=2)
    assert _verdict(tmp_path) == (True, [])


def test_probation_verdict_counts_warm_from_since_when_ok_since_is_older(
        tmp_path: Path) -> None:
    """all-fail and killed keep the old exit, whose run of good passes can
    have begun hours before the rotation ended. The warm run is counted from
    SINCE, so a pass from before the rotation ended proves nothing."""
    for outcome in ("all-fail", "killed"):
        _good_exit(tmp_path)
        _edit_state(tmp_path, OK_SINCE=SINCE - 5000, LAST_PASS_AT=SINCE - 3)
        assert _verdict(tmp_path, _probation(outcome)) == (False, ["warm"]), \
            f"{outcome}: no pass at all since the rotation ended"
        _edit_state(tmp_path, LAST_PASS_AT=SINCE + PROBATION_WARM_S - 1)
        assert _verdict(tmp_path, _probation(outcome)) == (False, ["warm"]), \
            f"{outcome}: one second short of PROBATION_WARM_S"
        _edit_state(tmp_path, LAST_PASS_AT=SINCE + PROBATION_WARM_S)
        assert _verdict(tmp_path, _probation(outcome)) == (True, []), outcome


def test_probation_verdict_waives_disabled_checks_and_requires_all_without_the_file(
        tmp_path: Path, monkeypatch) -> None:
    _good_exit(tmp_path)
    (tmp_path / ".playability-state.proton-1").unlink()
    _cf(tmp_path / ".cf-state.proton-1", "yes", SINCE - 1)
    assert _verdict(tmp_path) == (False, ["play", "cf"])
    (tmp_path / ".checks-enabled").unlink()
    assert _verdict(tmp_path) == (False, ["play", "cf"]), "no file requires both"

    _kv(tmp_path / ".checks-enabled", PLAYABILITY="off", LIVECHECK="off")
    assert _verdict(tmp_path) == (True, []), \
        "play waived; cf relaxes to an older clean verdict"
    (tmp_path / ".cf-state.proton-1").unlink()
    assert _verdict(tmp_path) == (True, []), "with LIVECHECK=off, no verdict is clean"
    _cf(tmp_path / ".cf-state.proton-1", "no", NOW - 10, "discord.com")
    assert _verdict(tmp_path) == (False, ["cf"]), "a flag still holds"

    _kv(tmp_path / ".checks-enabled", PLAYABILITY="on", LIVECHECK="on")
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", False)
    _pl(tmp_path / ".playability-state.proton-1", "yes", NOW - 10)
    (tmp_path / ".playability-state.proton-1").write_text(
        f"PLAYABLE=yes\nAT={NOW - 10}\nSTARTED_AT={SINCE + 1}\n")
    assert _verdict(tmp_path) == (True, []), "advisory tier: cf is not judged"


def test_score_floor_is_soft_when_no_live_slot_reaches_it(tmp_path: Path) -> None:
    _good_exit(tmp_path)
    _edit_state(tmp_path, COMPOSITE_SCORE=50.0)
    assert _verdict(tmp_path) == (False, ["score"])
    _score(tmp_path, "proton-2", 60.0, at=NOW - 2)
    assert _verdict(tmp_path) == (True, []), "a WAN problem lowered every slot"
    _score(tmp_path, "proton-2", 90.0, at=NOW - SCORE_FRESH_SECONDS - 1)
    assert _verdict(tmp_path) == (True, []), "a stale score proves nothing"
    _score(tmp_path, "proton-2", 90.0, at=NOW - 2, status="degraded")
    assert _verdict(tmp_path) == (True, [])
    _score(tmp_path, "proton-2", 90.0, at=NOW - 2)
    assert _verdict(tmp_path, excluded={"proton-1": "probation",
                                        "proton-2": "draining"}) == (True, []), \
        "an excluded slot's score does not count"
    assert _verdict(tmp_path) == (False, ["score"])


def test_load_ledger_returns_rows_or_nothing(tmp_path: Path) -> None:
    p = tmp_path / "drain-ledger.json"
    assert load_ledger(str(p)) == {}
    p.write_text('{"172.16.1.50": {"home": 1, "at": 1800000000}}')
    assert load_ledger(str(p)) == {"172.16.1.50": {"home": 1, "at": NOW}}
    for bad in ("not json", "[]", '{"172.16.1.50": 3}'):
        p.write_text(bad)
        assert load_ledger(str(p)) == {}, bad
    p.write_text('{"172.16.1.50": {"home": 1, "at": 1}, '
                 '"bogus": {"home": 2, "at": 1}, '
                 '"172.16.1.51": {"home": "x", "at": 1}}')
    assert load_ledger(str(p)) == {"172.16.1.50": {"home": 1, "at": 1}}, \
        "a bad row is dropped, the good ones kept"
