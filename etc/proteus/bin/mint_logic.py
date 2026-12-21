"""mint_logic.py — ledger-aware server choice for proton-mint. Stdlib only.

Candidates are (logical, physical) pairs; this module reads physical.entry_ip
and nothing else, so tests can use SimpleNamespace objects. The ledger is
keyed on the Proton ENTRY IP here (what mint knows before connecting); the
gate records both entry and exit IPs, and a physical server's exit IP is
stable, so entry identity is a faithful proxy.

Why the draw looks the way it does (design 2026-09-03, "wide distribution"):
ranking by load funnels every rotation onto the same few low-load servers, so
load is a filter only; exploration on odd attempts keeps the known-good pool
growing until it reaches target; a reuse floor stops the fleet re-drawing an
exit it held this week; least-recently-promoted first spreads promotions
across the pool; among candidates the ledger knows nothing about, a /16 that has
already produced a passing exit goes first; a /24 not held by a sibling slot wins
ties. A /16 that answered a Cloudflare 1005 is drawn last whatever its own history
says: that error bans an ASN, not an IP, so its neighbours are no better than it is.

Distance comes before all of that. Proton's Score for a server grows with its
distance from the API caller and with its load. So the draw ranks cities by the
median score of their servers, splits each city into a band of Ultra servers
(feature bit 64) and a band of the rest, and works through its rules one band at
a time, best-scored city first. A failure whose last failure is at least
RECENT_FAIL_COOL_S old is retried by distance too: on a rotation's first
NEAR_FIRST_ATTEMPTS attempts it comes right after its own band's known-good and
untried exits, and on later attempts after every band's, so a degraded slot
still reaches a proven exit. Fresher failures and banned ranges keep the
oldest-failure-first order, which spreads retries over the fleet instead of
returning the nearest city's few failing servers on every attempt. Within one
city the score follows load, so it is not used to rank single servers, for the
same reason load is not.

The streaming flag comes before even the distance, but only as a preference. A
country with enough flagged servers draws from those alone. Below the pool
target the other servers become candidates too (streaming_candidates), and every
band of flagged servers then goes before every band of the rest.
"""
from __future__ import annotations

import random
import statistics
import sys
from typing import NamedTuple

import ledger


def slash24(ip: str) -> str:
    return ".".join(ip.split(".")[:3])


# One definition of "the range Cloudflare banned" for the ledger and the draw.
slash16 = ledger.slash16


def cf_mint_inputs(records, canary_hosts, now: int, quarantine_min_exits: int,
                   tier: str) -> tuple[list, set]:
    """(hosts, banned) for choose(): the canary standard and the entry /16s that
    a Cloudflare 1005 banned. Any tier other than "mandatory" is advisory, the
    same rule checklib.sh applies. In advisory the canaries are recorded and
    shown, and they must not steer which exits get minted. So the standard is
    empty, which makes ledger.pool keep every exit whose verdict passed. Only
    the operator's own checks can raise a ban, because a canary's 1005 is a
    canary verdict too."""
    if (tier or "mandatory") != "mandatory":
        return [], ledger.banned_prefixes(records, now, canaries=False)
    hosts = ledger.active_hosts(records, list(canary_hosts), now, quarantine_min_exits)
    return hosts, ledger.banned_prefixes(records, now)


def candidate_servers(logicals, country: str, require_streaming: bool, user_tier: int,
                      streaming_feature) -> list:
    """Every enabled physical of every logical that matches country, tier,
    streaming flag and load <= 85. Order preserved from the server list."""
    out = []
    for logical in logicals:
        if not logical.enabled:
            continue
        if logical.exit_country is None or logical.exit_country.upper() != country.upper():
            continue
        if logical.tier > user_tier:
            continue
        if require_streaming and streaming_feature not in (logical.features or set()):
            continue
        if logical.load is not None and logical.load > 85:
            continue
        for p in logical.physical_servers:
            if p.enabled and p.x25519_pk and p.entry_ip:
                out.append((logical, p))
    return out


def _entry_ips(candidates) -> set:
    return {p.entry_ip for _, p in candidates}


def streaming_candidates(logicals, country: str, user_tier: int, streaming_feature,
                         pool_target: int, log=None) -> tuple:
    """(candidates, prefer) for a draw that wants servers with Proton's streaming
    flag. When the flagged servers offer at least pool_target entry IPs, they are
    the only candidates and prefer is None. With fewer, the country's other
    servers become candidates too, and prefer is a function that tells whether a
    logical server carries the flag; choose() and nearest_pick() draw every
    server it accepts first. Without this, a country with few flagged servers
    could leave a gateway without enough exits to draw from. Secure Core and Tor
    servers stay out: the first add a second hop, and sites block the exits of
    the second."""
    log = log or (lambda m: None)
    flagged = candidate_servers(logicals, country, True, user_tier, streaming_feature)
    have = len(_entry_ips(flagged))
    if have >= max(1, pool_target):
        return flagged, None

    def prefer(logical) -> bool:
        return streaming_feature in (logical.features or set())

    wide = [c for c in candidate_servers(logicals, country, False, user_tier, streaming_feature)
            if prefer(c[0]) or not _features(c[0]) & SPECIAL_FEATURE_BITS]
    if len(wide) == len(flagged):
        return flagged, None
    log(f"mint: only {have} usable server(s) in {country.upper()} carry the streaming flag, and the "
        f"pool target is {pool_target}; servers without the flag are candidates too, after the flagged ones")
    return wide, prefer


def _plain(value) -> str:
    """A third-party name reduced to one KEY=value line's worth of characters."""
    return " ".join("".join(ch if ch.isprintable() and ch not in ",=" else " " for ch in str(value)).split())


def fit_facts(logicals, country: str, user_tier: int, streaming_feature) -> list:
    """(key, value) pairs that say what the country offers this account, for
    proton-mint --fit: the number of usable entry IPs, how many of them carry
    the streaming flag, and the cities. When there is none, the countries that do
    have a usable server follow."""
    def usable(cc):
        # A target above any count, so the servers without the flag are included.
        return streaming_candidates(logicals, cc, user_tier, streaming_feature, sys.maxsize)[0]

    cands = usable(country)
    flagged = candidate_servers(logicals, country, True, user_tier, streaming_feature)
    cities = {_plain(getattr(logical, "city", None) or "") for logical, _ in cands} - {""}
    facts = [("country", country.upper()), ("servers", str(len(_entry_ips(cands)))),
             ("servers_streaming", str(len(_entry_ips(flagged)))), ("cities", ",".join(sorted(cities)))]
    if not cands:
        codes = {logical.exit_country.upper() for logical in logicals if logical.exit_country}
        facts.append(("countries", ",".join(sorted(_plain(cc) for cc in codes if usable(cc)))))
    return facts


def without_skipped(candidates, skip_entries, log=None) -> list:
    """candidates minus those whose entry IP gave no working tunnel recently:
    no handshake, or a handshake that carried no traffic. Neither failure is
    a verdict about the exit, so neither leaves a ledger record, and nothing
    else stops the draw from returning the same dead server on every attempt. rotate-slot.sh keeps the list and passes
    it in. When the list would remove every candidate it is ignored, because
    a failure that broad is more likely on the gateway's side."""
    log = log or (lambda m: None)
    skip = set(skip_entries)
    kept = [c for c in candidates if c[1].entry_ip not in skip]
    dropped = len(candidates) - len(kept)
    if not dropped:
        return candidates
    if not kept:
        log("mint: every candidate gave no working tunnel recently; ignoring the skip list")
        return candidates
    # Several logical servers can share one entry IP, so the two counts differ.
    endpoints = len({c[1].entry_ip for c in candidates} & skip)
    log(f"mint: skipping {dropped} candidate(s) on {endpoints} endpoint(s) "
        "that gave no working tunnel recently")
    return kept


# Proton's feature bitmap marks an Ultra server with 64 (the bit was "Partner"
# before). The API library's ServerFeatureEnum stops at IPV6 (16), and its
# parsed `features` drops the bits it does not know, so read the raw bitmap.
ULTRA_FEATURE_BIT = 64

# A recently failed server is drawn by distance only once its last failure is
# this old. Before that it waits in the oldest-failure-first order, so no
# server is retried more often than this just for being near.
RECENT_FAIL_COOL_S = 6 * 3600

# On a rotation's first attempts a cooled failure in a near city goes before a
# proven exit in a farther one; from this attempt on, proven exits anywhere
# come first, so a degraded slot is repaired after at most this many near tries.
NEAR_FIRST_ATTEMPTS = 3


# Secure Core (1) and Tor (2) servers: never drawn in place of a flagged server.
SPECIAL_FEATURE_BITS = 1 | 2


def _features(logical) -> int:
    data = getattr(logical, "data", None)
    try:
        return int((data or {}).get("Features", 0))
    except (AttributeError, TypeError, ValueError):
        return 0


def is_ultra(logical) -> bool:
    return bool(_features(logical) & ULTRA_FEATURE_BIT)


class Band(NamedTuple):
    city: str        # "" when the server list names no city
    ultra: bool
    rank: int        # the city's place by median score, 1 = nearest
    median: float    # inf when no server in the city has a score
    members: list
    preferred: bool = True   # False only for servers without the streaming flag in a widened draw


def _median_score(group) -> float:
    # One logical server can appear once per physical server; count it once.
    seen, scores = set(), []
    for logical, _ in group:
        if id(logical) in seen:
            continue
        seen.add(id(logical))
        score = getattr(logical, "score", None)
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            scores.append(score)
    return statistics.median(scores) if scores else float("inf")


def proximity_bands(candidates, prefer=None) -> list:
    """Candidates grouped by city, the best (lowest) median Score first, each
    city split into its Ultra servers and then the rest. The median, not the
    mean, so a few busy servers do not push a near city back. Cities
    without any score come last, in name order, and candidates without a city
    are grouped as if they shared one. With `prefer`, a function on the logical
    server, every band of accepted servers comes before every band of the rest,
    and each of the two groups ranks its own cities."""
    if prefer is not None:
        rest = [c for c in candidates if not prefer(c[0])]
        return (proximity_bands([c for c in candidates if prefer(c[0])])
                + [b._replace(preferred=False) for b in proximity_bands(rest)])
    cities = {}
    for c in candidates:
        cities.setdefault(getattr(c[0], "city", None) or "", []).append(c)
    ranked = sorted(((_median_score(g), city, g) for city, g in cities.items()),
                    key=lambda t: (t[0], t[1]))
    bands = []
    for rank, (median, city, group) in enumerate(ranked, 1):
        ultra = [c for c in group if is_ultra(c[0])]
        rest = [c for c in group if not is_ultra(c[0])]
        for flag, members in ((True, ultra), (False, rest)):
            if members:
                bands.append(Band(city, flag, rank, median, members))
    return bands


def _log_band(band: Band, bands: list, log) -> None:
    if band.city:
        cities = len({b.city for b in bands if b.preferred == band.preferred})
        kind = " (Ultra)" if band.ultra else ""
        flag = "" if band.preferred else ", among servers without the streaming flag"
        log(f"mint: drawing in {band.city}{kind}, city {band.rank} of {cities} "
            f"by Proton score (median {band.median:.2f}){flag}")


def nearest_pick(candidates, exclude=(), rng=None, log=None, prefer=None):
    """The draw without a ledger (the DNS tunnel, or an empty or unreadable ledger): a
    random server from the first band, which is the nearest city's Ultra
    servers when it has any. `exclude` drops entry IPs, the tunnel's current
    one among them, unless that would leave nothing. `prefer` is the one from
    streaming_candidates."""
    rng = rng if rng is not None else random
    log = log or (lambda m: None)
    skip = set(exclude)
    cands = [c for c in candidates if c[1].entry_ip not in skip] or list(candidates)
    if not cands:
        return None
    bands = proximity_bands(cands, prefer)
    _log_band(bands[0], bands, log)
    return rng.choice(bands[0].members)


def _draw(tier, promoted, failed, now, reuse_min_s, sib24, rng, log, good16=frozenset(),
          good24=frozenset()):
    if not tier:
        return None
    fresh = [c for c in tier if now - promoted.get(c[1].entry_ip, 0) >= reuse_min_s]
    if not fresh:
        log("mint: reuse floor relaxed (every eligible exit was promoted within the window)")
        fresh = list(tier)
    # Rank by (promotion age, failure age, proven range): never-promoted-and-
    # never-failed first, then never-promoted-but-failed-long-ago, then by
    # promotion age. The third key only ever separates candidates the first two
    # tied on — among servers with no history at all, one in a /16 that has
    # already produced a passing exit is the better guess.
    def rank(c):
        ip = c[1].entry_ip
        rng_key = 0 if slash24(ip) in good24 else (1 if slash16(ip) in good16 else 2)
        return (promoted.get(ip, 0), failed.get(ip, 0), rng_key)
    fresh.sort(key=rank)
    oldest = rank(fresh[0])
    equals = [c for c in fresh if rank(c) == oldest]
    pref = [c for c in equals if slash24(c[1].entry_ip) not in sib24] or equals
    return rng.choice(pref)


def choose(candidates, *, records, hosts, now: int, attempt: int, sibling_entries=(),
           banned_prefixes=(), good_prefixes=(), good_prefixes24=(), pool_target: int = 20,
           explore_p: float = 0.5,
           reuse_min_s: int = 604800, ttl_s: int = ledger.DEFAULT_TTL_S,
           cool_s: int = RECENT_FAIL_COOL_S, near_first: int = NEAR_FIRST_ATTEMPTS,
           rng=None, log=None, prefer=None):
    """Pick (logical, physical) or None. `hosts` is the active canary standard.
    `banned_prefixes` is the set of /16s a Cloudflare 1005 has condemned (see
    ledger.banned_prefixes): every server in one of those ranges is set aside,
    whatever its own history says, because the ban is against the ASN and not
    against the IP. `good_prefixes` (ledger.good_prefixes) is the other side of
    the same coin, and is only a tie-break: among candidates with no history of
    their own, one in a range that has produced a passing exit goes first. It
    never promotes a candidate over an older-untried one, and it never rescues a
    banned range. `prefer` (streaming_candidates) puts every band of flagged
    servers before the bands of the others."""
    rng = rng if rng is not None else random
    log = log or (lambda m: None)
    excluded = set(sibling_entries)
    cands = [c for c in candidates if c[1].entry_ip not in excluded]
    if not cands:
        return None
    banned = set(banned_prefixes)
    good16 = set(good_prefixes) - banned
    # A proven /24 beats a banned /16: hosting ranges mix servers that exit
    # directly (banned) with servers that exit through Proton's own range
    # (passing), and a subnet that already produced a pass is not condemned by
    # its neighbours.
    good24 = set(good_prefixes24)

    def is_banned(c):
        ip = c[1].entry_ip
        return slash16(ip) in banned and slash24(ip) not in good24

    asn_banned = [c for c in cands if is_banned(c)]
    cands = [c for c in cands if not is_banned(c)]
    good = ledger.pool(records, hosts, now, ttl_s=ttl_s, key="entry_ip")
    bad = ledger.recent_fail_keys(records, hosts, now, key="entry_ip")
    promoted = ledger.last_promoted(records, key="entry_ip")
    failed = ledger.last_failed(records, hosts, key="entry_ip")
    known = [c for c in cands if c[1].entry_ip in good]
    recent_fail = [c for c in cands if c[1].entry_ip in bad]
    unknown = [c for c in cands if c[1].entry_ip not in good and c[1].entry_ip not in bad]
    explore = attempt % 2 == 1 and (len(good) < pool_target or rng.random() < explore_p)
    tiers = [("unknown", unknown), ("known-good", known)] if explore else [("known-good", known), ("unknown", unknown)]
    # Known-good and untried exits go nearest band first. A failure whose last
    # failure is at least cool_s old follows its own band's eligible exits on
    # the first near_first attempts, and every band's on later attempts. The
    # fresher failures and the banned ranges come last, in _draw's own order,
    # oldest failure first wherever it is.
    bands = proximity_bands(cands + asn_banned, prefer)
    band_of = {id(c): i for i, b in enumerate(bands) for c in b.members}

    def per_band(tier):
        split = [[] for _ in bands]
        for c in tier:
            split[band_of[id(c)]].append(c)
        return split

    split = [per_band(tier) for _, tier in tiers]
    cooled = [c for c in recent_fail if now - failed.get(c[1].entry_ip, 0) >= cool_s]
    fresh = [c for c in recent_fail if now - failed.get(c[1].entry_ip, 0) < cool_s]
    cooled_split = per_band(cooled)
    passes = []
    if attempt <= near_first:
        for i in range(len(bands)):
            passes += [(name, sp[i]) for (name, _), sp in zip(tiers, split)]
            passes.append(("near-retry", cooled_split[i]))
    else:
        passes = [(name, sp[i]) for i in range(len(bands)) for (name, _), sp in zip(tiers, split)]
        passes += [("recent-fail", tier) for tier in cooled_split]
    passes += [("recent-fail", fresh), ("asn-banned", asn_banned)]
    sib24 = {slash24(e) for e in excluded}
    for name, tier in passes:
        pick = _draw(tier, promoted, failed, now, reuse_min_s, sib24, rng, log, good16, good24)
        if pick is not None:
            if name == "near-retry":
                log(f"mint: nothing eligible this near; drawing from recent-fail past its "
                    f"{cool_s // 3600}h cool-off (attempt {attempt}, near first)")
            elif name == "recent-fail":
                log("mint: every eligible exit failed within 24h; drawing from recent-fail")
            elif name == "asn-banned":
                log("mint: every eligible exit is in a 1005-banned range; drawing from asn-banned")
            _log_band(bands[band_of[id(pick)]], bands, log)
            return pick
    return None
