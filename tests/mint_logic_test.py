"""Tests for etc/proteus/bin/mint_logic.py — ledger-aware server choice."""
from __future__ import annotations
import random
from types import SimpleNamespace as NS

import ledger
import mint_logic

NOW = 1_800_000_000
H = ["discord.com"]
DAY = 86400


def cand(entry_ip, name="L", load=10):
    return (NS(name=name, load=load), NS(entry_ip=entry_ip))


def rec(ts, entry_ip, source="gate", verdict="pass", canaries=None, checks=None):
    r = {"ts": ts, "exit_ip": "9." + entry_ip, "entry_ip": entry_ip, "source": source,
         "verdict": verdict, "canaries": canaries if canaries is not None else {"discord.com": "clean"}}
    if checks is not None:
        r["checks"] = checks
    return r


class FixedRng:
    """random() returns `r`; choice() returns the first element (deterministic)."""
    def __init__(self, r=0.9):
        self.r = r
    def random(self):
        return self.r
    def choice(self, seq):
        return seq[0]


def pick(cands, records, **kw):
    log = []
    kw.setdefault("rng", FixedRng())
    out = mint_logic.choose(cands, records=records, hosts=H, now=NOW, log=log.append, **kw)
    return (out[1].entry_ip if out else None), log


def test_slash24():
    assert mint_logic.slash24("10.1.2.3") == "10.1.2"


# The entry_ip values below are deliberately RFC 1918 stand-ins, not real
# provider addresses: the public-mirror gate rejects real VPN entry/exit
# ranges, and these are just distinct identifiers for filter behavior.
def test_candidate_servers_filters():
    streaming = "STREAMING"
    logicals = [
        NS(enabled=True, exit_country="US", tier=0, features={streaming}, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.201.0.1"),
                             NS(enabled=False, x25519_pk="k", entry_ip="10.201.0.2"),
                             NS(enabled=True, x25519_pk="", entry_ip="10.201.0.3")]),
        NS(enabled=True, exit_country="CH", tier=0, features={streaming}, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.202.0.2")]),
        NS(enabled=True, exit_country="US", tier=2, features={streaming}, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.203.0.3")]),
        NS(enabled=True, exit_country="US", tier=0, features=set(), load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.204.0.4")]),
        NS(enabled=True, exit_country="US", tier=0, features={streaming}, load=90,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.205.0.5")]),
        NS(enabled=False, exit_country="US", tier=0, features={streaming}, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.206.0.6")]),
    ]
    out = mint_logic.candidate_servers(logicals, "us", True, 1, streaming)
    assert [p.entry_ip for _, p in out] == ["10.201.0.1"]
    out = mint_logic.candidate_servers(logicals, "US", False, 1, streaming)
    assert [p.entry_ip for _, p in out] == ["10.201.0.1", "10.204.0.4"]


def test_empty_ledger_draws_from_unknown_and_honours_exclusions():
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, _ = pick(c, [], attempt=1, sibling_entries={"10.0.0.1"})
    assert ip == "10.0.0.2"
    ip, _ = pick(c, [], attempt=1, sibling_entries={"10.0.0.1", "10.0.0.2"})
    assert ip is None


def test_exploration_forced_below_target_on_odd_attempts():
    recs = [rec(NOW - 100, "10.0.0.1")]                       # e1 known-good
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, _ = pick(c, recs, attempt=1, pool_target=20)          # pool 1 < 20 -> explore
    assert ip == "10.0.0.2"
    ip, _ = pick(c, recs, attempt=2, pool_target=20)          # even -> known-good
    assert ip == "10.0.0.1"


def test_exploration_probabilistic_at_target():
    recs = [rec(NOW - 100, "10.0.0.1")]
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, _ = pick(c, recs, attempt=1, pool_target=1, explore_p=0.5, rng=FixedRng(0.9))
    assert ip == "10.0.0.1"                                    # 0.9 >= 0.5: no exploration
    ip, _ = pick(c, recs, attempt=1, pool_target=1, explore_p=0.5, rng=FixedRng(0.1))
    assert ip == "10.0.0.2"                                    # 0.1 < 0.5: explore


def test_reuse_floor_sets_aside_recent_promotions_then_relaxes():
    recs = [rec(NOW - 100, "10.0.0.1"), rec(NOW - 100, "10.0.0.2"),
            rec(NOW - 3600, "10.0.0.1", source="promote"),
            rec(NOW - 10 * DAY, "10.0.0.2", source="promote")]
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, log = pick(c, recs, attempt=2, reuse_min_s=7 * DAY)
    assert ip == "10.0.0.2" and log == []
    recs2 = recs + [rec(NOW - 2 * DAY, "10.0.0.2", source="promote")]
    ip, log = pick(c, recs2, attempt=2, reuse_min_s=7 * DAY)
    assert ip == "10.0.0.2"                                    # least recently promoted of the two
    assert any("reuse floor relaxed" in m for m in log)


def test_never_promoted_beats_least_recently_promoted():
    recs = [rec(NOW - 100, "10.0.0.1"), rec(NOW - 100, "10.0.0.2"),
            rec(NOW - 30 * DAY, "10.0.0.1", source="promote")]
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, _ = pick(c, recs, attempt=2)
    assert ip == "10.0.0.2"


def test_slash24_preference_against_siblings():
    c = [cand("10.0.1.5"), cand("10.0.2.5")]
    ip, _ = pick(c, [], attempt=1, sibling_entries={"10.0.1.9"})
    assert ip == "10.0.2.5"


def test_load_never_enters_the_draw():
    c = [cand("10.0.0.1", load=80), cand("10.0.0.2", load=1)]
    ip, _ = pick(c, [], attempt=1)
    assert ip == "10.0.0.1"                                    # first equal candidate, not the lightest


def test_recent_fail_is_last_resort_and_logged():
    recs = [rec(NOW - 100, "10.0.0.1", verdict="fail",
                canaries={"discord.com": "challenge"})]
    c = [cand("10.0.0.1")]
    ip, log = pick(c, recs, attempt=1)
    assert ip == "10.0.0.1"
    assert any("recent-fail" in m for m in log)
    c2 = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, log = pick(c2, recs, attempt=1)
    assert ip == "10.0.0.2" and log == []


def test_stale_failure_counts_as_unknown_again():
    recs = [rec(NOW - 3 * DAY, "10.0.0.1", verdict="fail", canaries={"discord.com": "challenge"})]
    c = [cand("10.0.0.1")]
    ip, log = pick(c, recs, attempt=1)
    assert ip == "10.0.0.1" and log == []


def test_seeded_random_is_deterministic():
    import random
    c = [cand(f"10.0.0.{i}") for i in range(1, 9)]
    a = mint_logic.choose(c, records=[], hosts=H, now=NOW, attempt=1, rng=random.Random(7))
    b = mint_logic.choose(c, records=[], hosts=H, now=NOW, attempt=1, rng=random.Random(7))
    assert a[1].entry_ip == b[1].entry_ip


def test_uniformity_over_ties():
    import random
    c = [cand(f"10.0.0.{i}") for i in range(1, 9)]
    rng = random.Random(0)
    counts = {p.entry_ip: 0 for _, p in c}
    for _ in range(400):
        out = mint_logic.choose(c, records=[], hosts=H, now=NOW, attempt=1, rng=rng)
        counts[out[1].entry_ip] += 1
    assert all(n >= 20 for n in counts.values())


def test_never_seen_beats_old_failure():
    recs = [rec(NOW - 3 * DAY, "10.0.0.1", verdict="fail", canaries={"discord.com": "challenge"})]
    c = [cand("10.0.0.1"), cand("10.0.0.2")]
    ip, _ = pick(c, recs, attempt=1)
    assert ip == "10.0.0.2"                                        # never-seen beats stale failure


# RFC 1918 stand-ins again (see above): these are not the real Quad9/Google
# resolvers, just distinct placeholder identifiers.
def test_candidate_servers_handles_none_country_and_none_features():
    streaming = "STREAMING"
    logicals = [
        NS(enabled=True, exit_country=None, tier=0, features={streaming}, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.207.0.7")]),
        NS(enabled=True, exit_country="US", tier=0, features=None, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.208.0.8")]),
        NS(enabled=True, exit_country="US", tier=0, features=None, load=10,
           physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip="10.209.0.9")]),
    ]
    out = mint_logic.candidate_servers(logicals, "US", True, 1, streaming)
    assert out == []                                               # None country never matches; None features has none
    out = mint_logic.candidate_servers(logicals, "US", False, 1, streaming)
    assert [p.entry_ip for _, p in out] == ["10.208.0.8", "10.209.0.9"]   # streaming not required, None features fine


# From here down, the "provider range" literals (10.50, 10.60, 10.70, 10.90,
# 10.100/... etc.) are deliberate RFC 1918 stand-ins for real VPN entry/exit
# ranges. The publish gate rejects real provider addresses, and restoring
# realistic-looking values here would leak which ranges the gateway uses.
def test_banned_range_is_never_drawn_while_another_candidate_exists():
    # The banned candidate is the known-good, best-ranked one: only the /16 ban
    # keeps it out of the draw, on an exploring attempt and on an exploiting one.
    recs = [rec(NOW - 100, "10.50.1.1")]
    c = [cand("10.50.1.1"), cand("10.60.1.1")]
    for attempt in (1, 2):
        ip, log = pick(c, recs, attempt=attempt, banned_prefixes={"10.50"})
        assert ip == "10.60.1.1" and log == []


def test_a_recent_failure_still_beats_a_banned_range():
    recs = [rec(NOW - 100, "10.60.1.1", verdict="fail", canaries={"discord.com": "challenge"})]
    c = [cand("10.50.1.1"), cand("10.60.1.1")]
    ip, log = pick(c, recs, attempt=1, banned_prefixes={"10.50"})
    assert ip == "10.60.1.1"
    assert any("recent-fail" in m for m in log)


def test_banned_range_is_the_last_resort_and_logged():
    c = [cand("10.50.1.1"), cand("10.50.9.9")]
    ip, log = pick(c, [], attempt=1, banned_prefixes={"10.50"})
    assert ip == "10.50.1.1"
    assert any("asn-banned" in m for m in log)


def test_the_ban_check_uses_slash16(monkeypatch):
    assert mint_logic.slash16("10.50.1.1") == "10.50"
    seen = []

    def spy(ip):
        seen.append(ip)
        return ledger.slash16(ip)

    monkeypatch.setattr(mint_logic, "slash16", spy)
    c = [cand("10.50.1.1"), cand("10.60.1.1")]
    ip, _ = pick(c, [], attempt=1, banned_prefixes={"10.50"})
    assert ip == "10.60.1.1" and "10.50.1.1" in seen


def test_a_proven_entry_range_wins_among_unknown_candidates():
    # Neither candidate has a record of its own: the only thing separating them
    # is that some other server in 10.70 has already produced a passing exit.
    recs = [rec(NOW - DAY, "10.70.9.9")]
    c = [cand("10.90.1.1"), cand("10.70.5.5")]
    ip, log = pick(c, recs, attempt=1, good_prefixes={"10.70"})
    assert ip == "10.70.5.5" and log == []
    # Without the hint FixedRng.choice takes the first candidate, so the
    # preference is doing the work rather than the candidate order.
    ip, _ = pick(c, recs, attempt=1)
    assert ip == "10.90.1.1"


def test_a_proven_range_does_not_rescue_a_banned_one():
    c = [cand("10.50.1.1"), cand("10.60.1.1")]
    ip, log = pick(c, [], attempt=1, banned_prefixes={"10.50"}, good_prefixes={"10.50"})
    assert ip == "10.60.1.1" and log == []
    # And with nothing else to draw, it is still the asn-banned tier.
    ip, log = pick([cand("10.50.1.1")], [], attempt=1,
                   banned_prefixes={"10.50"}, good_prefixes={"10.50"})
    assert ip == "10.50.1.1"
    assert any("asn-banned" in m for m in log)


def test_promotion_age_still_beats_a_proven_range():
    # The proven-range candidate was promoted inside the window; the other was
    # never promoted at all, so it goes first and the range never overrides that.
    recs = [rec(NOW - 30 * DAY, "10.70.5.5", source="promote")]
    c = [cand("10.90.1.1"), cand("10.70.5.5")]
    ip, _ = pick(c, recs, attempt=1, good_prefixes={"10.70"}, reuse_min_s=0)
    assert ip == "10.90.1.1"


def test_proven_slash24_is_exempt_from_a_slash16_ban():
    # 10.100.221.x got a 1005 (bans 10.100/16) but 10.100.217.x has passed.
    c = [cand("10.100.217.216"), cand("10.100.221.9"), cand("10.0.0.1")]
    ip, log = pick(c, [], attempt=1, banned_prefixes={"10.100"}, good_prefixes24={"10.100.217"})
    assert ip == "10.100.217.216"          # proven /24 ranks first (key 0), not banned
    ip, log = pick([cand("10.100.221.9"), cand("10.0.0.1")], [], attempt=1,
                   banned_prefixes={"10.100"}, good_prefixes24={"10.100.217"})
    assert ip == "10.0.0.1"                # the unproven /24 in the banned /16 stays last
    ip, log = pick([cand("10.100.221.9")], [], attempt=1, banned_prefixes={"10.100"})
    assert ip == "10.100.221.9" and any("asn-banned" in m for m in log)


def test_rank_prefers_proven_slash24_over_proven_slash16():
    c = [cand("10.70.1.1"), cand("10.70.251.130")]
    ip, _ = pick(c, [], attempt=1, good_prefixes={"10.70"}, good_prefixes24={"10.70.251"})
    assert ip == "10.70.251.130"


# cf_mint_inputs: the tier decides the canary standard and which 1005s ban a
# range. q.invalid challenged two distinct exits and passed none, so with a
# quarantine threshold of 2 it is quarantined. 10.120/16 has a canary 1005 and
# 10.110/16 a 1005 from the operator's own check.
def _tier_records():
    return [
        rec(NOW - 100, "10.0.0.1", canaries={"discord.com": "clean", "q.invalid": "challenge"}),
        rec(NOW - 100, "10.0.0.2", canaries={"discord.com": "clean", "q.invalid": "challenge"}),
        rec(NOW - 100, "10.120.5.6", source="live", verdict="fail",
            canaries={"discord.com": "block-1005"}),
        rec(NOW - 100, "10.110.3.4", verdict="fail", checks={"custom:x.invalid": "block-1005"}),
    ]


def test_cf_mint_inputs_mandatory_uses_active_canaries_and_canary_bans():
    hosts, banned = mint_logic.cf_mint_inputs(_tier_records(), ["discord.com", "q.invalid"],
                                              NOW, 2, "mandatory")
    assert hosts == ["discord.com"]
    assert banned == {"10.110", "10.120"}


def test_cf_mint_inputs_advisory_has_no_standard_and_only_check_bans():
    hosts, banned = mint_logic.cf_mint_inputs(_tier_records(), ["discord.com", "q.invalid"],
                                              NOW, 2, "advisory")
    assert hosts == []
    assert banned == {"10.110"}


def test_cf_mint_inputs_empty_tier_is_mandatory():
    hosts, banned = mint_logic.cf_mint_inputs(_tier_records(), ["discord.com", "q.invalid"],
                                              NOW, 2, "")
    assert hosts == ["discord.com"] and banned == {"10.110", "10.120"}


def test_cf_mint_inputs_any_other_tier_is_advisory():
    hosts, banned = mint_logic.cf_mint_inputs(_tier_records(), ["discord.com"], NOW, 2, "bogus")
    assert hosts == [] and banned == {"10.110"}


# --- endpoints that gave no working tunnel ----------------------------------
# A missing handshake, or a handshake that carries no traffic, is not a
# verdict, so it leaves no ledger record and the draw would return the same
# dead server again: on 2026-12-03 one endpoint took 59 of 119 staging
# attempts. rotate-slot.sh passes the recent failures.

def test_without_skipped_drops_the_listed_endpoints():
    log = []
    # Two logical servers share the entry IP 10.1.0.2.
    c = [cand("10.1.0.1"), cand("10.1.0.2", "A"), cand("10.1.0.2", "B"), cand("10.1.0.3")]
    out = mint_logic.without_skipped(c, ["10.1.0.2", "10.9.9.9"], log.append)
    assert [p.entry_ip for _, p in out] == ["10.1.0.1", "10.1.0.3"]
    assert any("skipping 2 candidate(s) on 1 endpoint(s)" in m for m in log)


def test_without_skipped_is_silent_when_nothing_matches():
    log = []
    c = [cand("10.1.0.1")]
    assert mint_logic.without_skipped(c, [], log.append) == c
    assert mint_logic.without_skipped(c, ["10.9.9.9"], log.append) == c
    assert log == []


def test_without_skipped_keeps_every_candidate_when_the_list_would_empty_them():
    log = []
    c = [cand("10.1.0.1"), cand("10.1.0.2")]
    out = mint_logic.without_skipped(c, ["10.1.0.1", "10.1.0.2"], log.append)
    assert out == c
    assert any("ignoring" in m for m in log)


def test_proton_mint_applies_the_skip_list_to_the_candidates():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "etc/proteus/bin/proton-mint").read_text()
    assert '"--skip-endpoints"' in src
    assert "mint_logic.without_skipped(" in src


# --- nearest city first, Ultra first within it -------------------------------
# Proton's Score grows with the distance from the API caller and with load.
# The API caller is the address Proton sees, so the best-scored city is the one
# nearest that address. Within one city the score follows
# load, so ranking single servers by it would funnel every rotation onto the
# emptiest few. The draw ranks cities by median score instead and keeps its own
# rules inside each city. Ultra servers (feature bit 64) go first within a city
# but never pull the draw to a farther one.

def ccand(entry_ip, city, score, ultra=False, name=None):
    logical = NS(name=name or city, load=10, city=city, score=score,
                 data={"Features": 64 + 8 if ultra else 8})
    return (logical, NS(entry_ip=entry_ip))


def ips(seq):
    return [p.entry_ip for _, p in seq]


def test_proximity_bands_order_cities_by_median_score():
    # Near's mean (1.87) is worse than Mid's, but its median (1.6) is better:
    # one busy server does not push a city back.
    c = [ccand("10.3.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 3.0),
         ccand("10.1.0.3", "Near", 1.6), ccand("10.2.0.1", "Mid", 1.8)]
    bands = mint_logic.proximity_bands(c)
    assert [ips(b.members) for b in bands] == [["10.1.0.1", "10.1.0.2", "10.1.0.3"], ["10.2.0.1"], ["10.3.0.1"]]
    assert [(b.city, b.rank) for b in bands] == [("Near", 1), ("Mid", 2), ("Far", 3)]
    assert bands[0].median == 1.6


def test_a_logical_with_several_physicals_counts_once_in_the_median():
    busy = NS(name="Near#1", load=80, city="Near", score=5.0, data={"Features": 8})
    c = [(busy, NS(entry_ip="10.1.0.1")), (busy, NS(entry_ip="10.1.0.2")), (busy, NS(entry_ip="10.1.0.3")),
         ccand("10.1.0.9", "Near", 1.0), ccand("10.1.0.8", "Near", 1.1), ccand("10.2.0.1", "Mid", 2.0)]
    assert [b.city for b in mint_logic.proximity_bands(c)] == ["Near", "Mid"]


def test_ultra_servers_come_first_within_a_city_only():
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 1.2, ultra=True),
         ccand("10.2.0.1", "Mid", 1.8, ultra=True), ccand("10.2.0.2", "Mid", 1.8)]
    bands = mint_logic.proximity_bands(c)
    assert [ips(b.members) for b in bands] == [["10.1.0.2"], ["10.1.0.1"], ["10.2.0.1"], ["10.2.0.2"]]
    assert [(b.city, b.ultra, b.rank) for b in bands] == [
        ("Near", True, 1), ("Near", False, 1), ("Mid", True, 2), ("Mid", False, 2)]


def test_is_ultra_reads_the_raw_feature_bitmap():
    # The API library's ServerFeatureEnum stops at IPV6 (16), so its parsed
    # `features` drops bit 64; the raw bitmap is the only reliable signal.
    assert mint_logic.is_ultra(NS(data={"Features": 92}))
    assert not mint_logic.is_ultra(NS(data={"Features": 28}))
    assert not mint_logic.is_ultra(NS(data={}))
    assert not mint_logic.is_ultra(NS(data={"Features": "x"}))
    assert not mint_logic.is_ultra(NS(name="US-FL-ULTRA#1"))


def test_candidates_without_city_or_score_form_one_band():
    c = [cand("10.1.0.1"), cand("10.1.0.2")]
    bands = mint_logic.proximity_bands(c)
    assert len(bands) == 1 and bands[0].members == c and bands[0].city == ""


def test_a_city_without_scores_comes_last():
    c = [ccand("10.9.0.1", "Unscored", None), ccand("10.2.0.1", "Mid", 2.0)]
    assert [b.city for b in mint_logic.proximity_bands(c)] == ["Mid", "Unscored"]


def test_the_nearest_city_beats_a_proven_exit_farther_away():
    c = [ccand("10.3.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0)]
    recs = [rec(NOW - DAY, "10.3.0.1")]
    for attempt in (1, 2, 5):
        ip, log = pick(c, recs, attempt=attempt)
        assert ip == "10.1.0.1"
    assert any("drawing in Near, city 1 of 2 by Proton score (median 1.00)" in m for m in log)


def test_an_ultra_server_beats_a_proven_regular_one_in_the_same_city():
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 1.0, ultra=True)]
    ip, log = pick(c, [rec(NOW - DAY, "10.1.0.1")], attempt=2)
    assert ip == "10.1.0.2"
    assert any("drawing in Near (Ultra)" in m for m in log)


def test_a_regular_server_nearby_beats_an_ultra_server_farther_away():
    c = [ccand("10.2.0.1", "Mid", 1.8, ultra=True), ccand("10.1.0.1", "Near", 1.0)]
    ip, _ = pick(c, [], attempt=2)
    assert ip == "10.1.0.1"


def test_a_city_with_only_recent_failures_yields_to_the_next_city():
    fail = {"discord.com": "challenge"}
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.2.0.1", "Mid", 1.8)]
    ip, log = pick(c, [rec(NOW - 100, "10.1.0.1", verdict="fail", canaries=fail)], attempt=2)
    assert ip == "10.2.0.1"
    assert any("drawing in Mid, city 2 of 2" in m for m in log)


# When every candidate is a recent failure or in a banned range, the draw falls
# back to recent-fail. Distance applies there too, but only to a server whose
# last failure is at least RECENT_FAIL_COOL_S old: otherwise the draw would
# return the nearest city's few failing servers on every attempt.
FAIL = {"discord.com": "challenge"}
HOUR = 3600


def test_a_cooled_failure_nearby_goes_before_older_failures_farther_away():
    c = [ccand("10.2.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0)]
    recs = [rec(NOW - 20 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL),
            rec(NOW - 7 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL)]
    ip, log = pick(c, recs, attempt=2)
    assert ip == "10.1.0.1"
    assert any("recent-fail" in m for m in log)
    assert any("drawing in Near, city 1 of 2" in m for m in log)


def test_a_fresh_failure_nearby_yields_to_a_cooled_one_farther_away():
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.2.0.1", "Far", 1.9)]
    recs = [rec(NOW - 1 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL),
            rec(NOW - 7 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL)]
    ip, _ = pick(c, recs, attempt=2)
    assert ip == "10.2.0.1"


def test_with_only_fresh_failures_the_oldest_goes_first_wherever_it_is():
    c = [ccand("10.1.0.1", "Near", 1.0, ultra=True), ccand("10.1.0.2", "Near", 1.0, ultra=True),
         ccand("10.2.0.1", "Far", 1.9)]
    recs = [rec(NOW - 1 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL),
            rec(NOW - 2 * HOUR, "10.1.0.2", verdict="fail", canaries=FAIL),
            rec(NOW - 3 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL)]
    ip, log = pick(c, recs, attempt=2)
    assert ip == "10.2.0.1"
    assert any("drawing in Far" in m for m in log)


def test_early_attempts_retry_a_cooled_failure_nearby_before_a_proven_exit_farther_away():
    # If every proven exit came before any failure, a rotation could take a
    # proven exit far away while a nearby server waited. The first
    # NEAR_FIRST_ATTEMPTS attempts therefore give each city's cooled failures a turn before the next city; later
    # attempts take the nearest proven exit anywhere, so a degraded slot is
    # repaired after at most that many near tries.
    c = [ccand("10.2.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0)]
    recs = [rec(NOW - DAY, "10.2.0.1"), rec(NOW - 7 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL)]
    assert mint_logic.NEAR_FIRST_ATTEMPTS == 3
    for attempt in (1, 2, 3):
        ip, log = pick(c, recs, attempt=attempt)
        assert ip == "10.1.0.1", attempt
        assert any("drawing from recent-fail past its 6h cool-off (attempt %d, near first)" % attempt in m
                   for m in log)
    for attempt in (4, 5):
        ip, _ = pick(c, recs, attempt=attempt)
        assert ip == "10.2.0.1", attempt


def test_early_attempts_still_skip_a_fresh_failure_nearby():
    c = [ccand("10.2.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0)]
    recs = [rec(NOW - DAY, "10.2.0.1"), rec(NOW - 1 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL)]
    ip, _ = pick(c, recs, attempt=1)
    assert ip == "10.2.0.1"


def test_the_near_first_attempts_are_a_parameter():
    c = [ccand("10.2.0.1", "Far", 1.9), ccand("10.1.0.1", "Near", 1.0)]
    recs = [rec(NOW - DAY, "10.2.0.1"), rec(NOW - 7 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL)]
    ip, _ = pick(c, recs, attempt=1, near_first=0)
    assert ip == "10.2.0.1"


def test_the_cool_off_is_a_parameter():
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.2.0.1", "Far", 1.9)]
    recs = [rec(NOW - 1 * HOUR, "10.1.0.1", verdict="fail", canaries=FAIL),
            rec(NOW - 3 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL)]
    assert mint_logic.RECENT_FAIL_COOL_S == 6 * HOUR
    ip, _ = pick(c, recs, attempt=2, cool_s=HOUR)
    assert ip == "10.1.0.1"


def test_a_banned_range_nearby_yields_to_the_next_city():
    c = [ccand("10.50.1.1", "Near", 1.0), ccand("10.60.1.1", "Mid", 1.8)]
    ip, _ = pick(c, [], attempt=2, banned_prefixes={"10.50"})
    assert ip == "10.60.1.1"


def test_siblings_nearby_leave_the_rest_of_the_city_first():
    # Without the city order the sibling /24 rule would send this draw to Mid.
    c = [ccand("10.2.0.1", "Mid", 1.8), ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 1.0)]
    ip, _ = pick(c, [], attempt=2, sibling_entries=["10.1.0.1"])
    assert ip == "10.1.0.2"


def test_nearest_pick_draws_from_the_first_band_only():
    c = [ccand("10.2.0.1", "Mid", 1.8), ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 1.2)]
    seen = {mint_logic.nearest_pick(c, rng=random.Random(s))[1].entry_ip for s in range(40)}
    assert seen == {"10.1.0.1", "10.1.0.2"}
    assert mint_logic.nearest_pick([], rng=random.Random(1)) is None


def test_nearest_pick_prefers_ultra_and_honours_exclusions():
    c = [ccand("10.1.0.1", "Near", 1.0), ccand("10.1.0.2", "Near", 1.0, ultra=True),
         ccand("10.1.0.3", "Near", 1.0, ultra=True)]
    log = []
    out = mint_logic.nearest_pick(c, exclude=["10.1.0.2"], rng=FixedRng(), log=log.append)
    assert out[1].entry_ip == "10.1.0.3"
    assert any("drawing in Near (Ultra)" in m for m in log)
    # An exclusion that would leave nothing is ignored, as the skip list is.
    only = [ccand("10.1.0.1", "Near", 1.0)]
    assert mint_logic.nearest_pick(only, exclude=["10.1.0.1"], rng=FixedRng())[1].entry_ip == "10.1.0.1"


def test_proton_mint_uses_the_nearest_pick_without_a_ledger():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "etc/proteus/bin/proton-mint").read_text()
    assert "mint_logic.nearest_pick(" in src
    assert "def pick_server" not in src


# --- the streaming flag as a preference ----------------------------------------
# Many countries have only a few servers with the streaming flag. Below the pool
# target the other servers become candidates too, behind every flagged one.

STREAM = "STREAMING"


def slog(entry_ip, flagged, city="Near", score=1.0, country="CH", features=0, tier=2, load=10):
    """A server-list entry. `features` adds bits to the raw bitmap."""
    return NS(enabled=True, exit_country=country, tier=tier, load=load, city=city, score=score,
              name=f"{country}#{entry_ip}", features={STREAM} if flagged else set(),
              data={"Features": features | (8 if flagged else 0)},
              physical_servers=[NS(enabled=True, x25519_pk="k", entry_ip=entry_ip)])


def test_enough_flagged_servers_leave_the_candidates_unchanged():
    logicals = [slog(f"10.1.0.{i}", True) for i in range(1, 4)] + [slog("10.2.0.1", False)]
    log = []
    cands, prefer = mint_logic.streaming_candidates(logicals, "CH", 2, STREAM, 3, log.append)
    assert cands == mint_logic.candidate_servers(logicals, "CH", True, 2, STREAM)
    assert prefer is None and log == []


def test_too_few_flagged_servers_widen_the_candidates_and_say_so_once():
    logicals = [slog("10.2.0.1", False), slog("10.1.0.1", True), slog("10.3.0.1", True, country="US")]
    log = []
    cands, prefer = mint_logic.streaming_candidates(logicals, "ch", 2, STREAM, 3, log.append)
    assert ips(cands) == ["10.2.0.1", "10.1.0.1"]
    assert [prefer(l) for l, _ in cands] == [False, True]
    assert len(log) == 1 and "1 usable server(s) in CH" in log[0] and "pool target is 3" in log[0]


def test_the_target_counts_entry_ips_not_logical_servers():
    logicals = [slog("10.1.0.1", True), slog("10.1.0.1", True), slog("10.2.0.1", False)]
    cands, prefer = mint_logic.streaming_candidates(logicals, "CH", 2, STREAM, 2)
    assert len(cands) == 3 and prefer is not None


def test_nothing_to_widen_to_changes_nothing():
    log = []
    cands, prefer = mint_logic.streaming_candidates([slog("10.1.0.1", True)], "CH", 2, STREAM, 20, log.append)
    assert ips(cands) == ["10.1.0.1"] and prefer is None and log == []


def test_widening_leaves_out_secure_core_and_tor_servers():
    logicals = [slog("10.1.0.1", True), slog("10.2.0.1", False, features=1),
                slog("10.2.0.2", False, features=2), slog("10.2.0.3", False, features=4)]
    cands, _ = mint_logic.streaming_candidates(logicals, "CH", 2, STREAM, 20)
    assert ips(cands) == ["10.1.0.1", "10.2.0.3"]


def test_a_zero_target_still_widens_when_no_server_is_flagged():
    cands, _ = mint_logic.streaming_candidates([slog("10.2.0.1", False)], "CH", 2, STREAM, 0)
    assert ips(cands) == ["10.2.0.1"]


def widened(*logicals):
    return mint_logic.streaming_candidates(logicals, "CH", 2, STREAM, 20)


def test_every_flagged_server_goes_before_a_nearer_unflagged_one():
    cands, prefer = widened(slog("10.1.0.1", False, "Near", 1.0, features=64), slog("10.2.0.1", True, "Far", 3.0),
                            slog("10.1.0.2", False, "Near", 1.0), slog("10.3.0.1", True, "Mid", 2.0))
    assert [(b.city, b.ultra, b.preferred, b.rank) for b in mint_logic.proximity_bands(cands, prefer)] == [
        ("Mid", False, True, 1), ("Far", False, True, 2), ("Near", True, False, 1), ("Near", False, False, 1)]
    # Untried flagged servers go before a proven unflagged one on every attempt.
    recs = [rec(NOW - 100, "10.1.0.2")]
    for attempt in (1, 2, 5):
        ip, log = pick(cands, recs, attempt=attempt, prefer=prefer)
        assert ip == "10.3.0.1", attempt
        assert any("drawing in Mid, city 1 of 2" in m for m in log)
    # With both flagged servers held by siblings, the unflagged ones are drawn, Ultra first.
    ip, log = pick(cands, [], attempt=2, prefer=prefer, sibling_entries=["10.2.0.1", "10.3.0.1"])
    assert ip == "10.1.0.1"
    assert any("without the streaming flag" in m for m in log)


def test_the_cool_off_and_the_near_first_attempts_hold_inside_the_flag_order():
    cands, prefer = widened(slog("10.1.0.1", False), slog("10.2.0.1", True))
    cooled = [rec(NOW - 7 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL)]
    assert pick(cands, cooled, attempt=1, prefer=prefer)[0] == "10.2.0.1"
    assert pick(cands, cooled, attempt=4, prefer=prefer)[0] == "10.1.0.1"
    fresh = [rec(NOW - 1 * HOUR, "10.2.0.1", verdict="fail", canaries=FAIL)]
    assert pick(cands, fresh, attempt=1, prefer=prefer)[0] == "10.1.0.1"


def test_nearest_pick_prefers_the_flag_too():
    cands, prefer = widened(slog("10.1.0.1", False, "Near", 1.0), slog("10.2.0.1", True, "Far", 3.0))
    assert mint_logic.nearest_pick(cands, rng=FixedRng(), prefer=prefer)[1].entry_ip == "10.2.0.1"
    assert mint_logic.nearest_pick(cands, exclude=["10.2.0.1"], rng=FixedRng(),
                                   prefer=prefer)[1].entry_ip == "10.1.0.1"


# --- the fit check ---------------------------------------------------------------

def test_fit_facts_count_entry_ips_and_name_the_cities():
    logicals = [slog("10.1.0.1", True, "Zurich"), slog("10.1.0.1", False, "Zurich"),
                slog("10.2.0.1", False, "Geneva"), slog("10.2.0.2", False, "Geneva", features=2),
                slog("10.2.0.3", False, None), slog("10.3.0.1", True, "Dallas", country="US")]
    assert mint_logic.fit_facts(logicals, "ch", 2, STREAM) == [
        ("country", "CH"), ("servers", "3"), ("servers_streaming", "1"), ("cities", "Geneva,Zurich")]


def test_fit_facts_list_the_usable_countries_when_the_chosen_one_has_none():
    logicals = [slog("10.3.0.1", True, "Dallas", country="US"), slog("10.4.0.1", False, "Paris", country="FR"),
                slog("10.5.0.1", False, "Oslo", country="NO", tier=3)]
    facts = dict(mint_logic.fit_facts(logicals, "CH", 2, STREAM))
    assert facts["servers"] == "0" and facts["countries"] == "FR,US"


def test_fit_values_cannot_start_a_new_line():
    facts = dict(mint_logic.fit_facts([slog("10.1.0.1", True, "Zur\nservers=99,x")], "CH", 2, STREAM))
    assert facts["cities"] == "Zur servers 99 x"
