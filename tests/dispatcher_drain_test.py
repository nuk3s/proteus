"""Tests for the dispatcher's map upkeep in etc/proteus/bin/dispatcher.py:

- the janitor drains the pins of a slot that has stopped or been removed,
  and nothing else;
- a new entry that clashes with one already in a map (nft keeps the old mark)
  is verdicted with the mark the map holds, not the one just picked;
- a rotating slot is drained gracefully: new clients avoid it, its entries
  move to a slot that fails no check, and its hosts return once the new exit
  is verified (architecture.md, "Drain, probation, and return during a rotation").

nft itself is replaced by FakeNft below, a stand-in for the four commands the
dispatcher runs, answering the way nft 1.1.3 does (checked in a scratch
netns). That keeps the dispatcher's own subprocess and parsing code in the
test. The one test that needs the real nft runs it in `unshare -rn`.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import textwrap
import types
from pathlib import Path

import pytest

_BIN = Path(__file__).resolve().parent.parent / "etc" / "proteus" / "bin"
if str(_BIN) not in sys.path:
    sys.path.insert(0, str(_BIN))


def _stub_native_modules() -> None:
    try:
        import netfilterqueue  # noqa: F401
    except ImportError:
        sys.modules["netfilterqueue"] = types.SimpleNamespace(NetfilterQueue=object)
    try:
        from scapy.layers.inet import IP  # noqa: F401
    except ImportError:
        scapy = types.ModuleType("scapy")
        layers = types.ModuleType("scapy.layers")
        inet = types.ModuleType("scapy.layers.inet")
        inet.IP = object
        sys.modules["scapy"], sys.modules["scapy.layers"] = scapy, layers
        sys.modules["scapy.layers.inet"] = inet


_stub_native_modules()
import dispatcher  # noqa: E402


class FakeNft:
    """nft add/get/delete element and -j list map, for the two dispatch maps.

    A key already present with a different mark fails `add` with "File
    exists" and keeps the old mark; the same mark again succeeds. The clash
    tests depend on exactly that, so the fake models it."""

    def __init__(self, source_pin=(), vpn_dispatch=()) -> None:
        self.maps = {"source_pin": dict(source_pin),
                     "vpn_dispatch": dict(vpn_dispatch)}
        self.calls: list[list[str]] = []

    def run(self, argv, capture_output=True, text=True, timeout=None):
        self.calls.append(list(argv))
        ok = lambda out="": subprocess.CompletedProcess(argv, 0, out, "")  # noqa: E731
        err = lambda msg: subprocess.CompletedProcess(  # noqa: E731
            argv, 1, "", f"Error: Could not process rule: {msg}\n")
        if argv[:3] == ["nft", "-j", "list"]:
            name = argv[-1]
            elem = [[{"elem": {"val": k, "expires": 3600}}, m]
                    for k, m in self.maps[name].items()]
            return ok(json.dumps({"nftables": [
                {"metainfo": {"version": "1.1.3"}},
                {"map": {"family": "inet", "name": name, "table": "filter",
                         "type": "ipv4_addr", "map": "mark", "elem": elem}}]}))
        verb, name, spec = argv[1], argv[5], argv[6]
        m = re.fullmatch(r"\{ (\S+)(?: timeout \d+s)?(?: : 0x([0-9a-f]+))? \}", spec)
        assert m, f"unexpected element spec {spec!r}"
        key, mark = m.group(1), m.group(2)
        entries = self.maps[name]
        if verb == "add":
            mark = int(mark, 16)
            if key in entries and entries[key] != mark:
                return err("File exists")
            entries[key] = mark
            return ok()
        if key not in entries:
            return err("No such file or directory")
        if verb == "get":
            return ok(f"table inet filter {{\n\tmap {name} {{\n\t\ttype ipv4_addr : mark\n"
                      f"\t\telements = {{ {key} expires 59m59s : 0x{entries[key]:08x} }}\n"
                      f"\t}}\n}}\n")
        if verb == "delete":
            del entries[key]
            return ok()
        raise AssertionError(f"unexpected nft call {argv}")

    def verbs(self, verb: str) -> list[list[str]]:
        return [c for c in self.calls if c[1] == verb]


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A state dir, a health dir and a FakeNft wired into the dispatcher."""
    state = tmp_path / "state"
    health = tmp_path / "health"
    state.mkdir()
    health.mkdir()
    monkeypatch.setattr(dispatcher, "STATE_DIR", str(state))
    monkeypatch.setattr(dispatcher, "HEALTH_DIR", str(health))
    monkeypatch.setattr(dispatcher, "write_snapshot", lambda snap: None)
    # The drain files live in tmp too, so no test reads the host's /run.
    monkeypatch.setattr(dispatcher, "DRAIN_DIR", str(tmp_path / "drain"))
    monkeypatch.setattr(dispatcher, "LEDGER_PATH", str(tmp_path / "drain-ledger.json"))
    nft = FakeNft()
    monkeypatch.setattr(dispatcher, "subprocess", types.SimpleNamespace(
        run=nft.run, TimeoutExpired=subprocess.TimeoutExpired))
    b = types.SimpleNamespace(state=state, health=health, nft=nft)

    def up(name: str, mark: int) -> None:
        (state / f"{name}.state").write_text(f"INSTANCE={name}\nFWMARK=0x{mark:x}\n")

    def down(name: str) -> None:
        (state / f"{name}.state").unlink()

    b.up, b.down = up, down
    return b


# --- draining the pins of a stopped or removed slot --------------------------

def test_a_stopped_slot_is_drained_on_the_second_pass_not_the_first(box) -> None:
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"].update({"172.16.1.50": 0x1, "172.16.1.51": 0x2})
    box.nft.maps["vpn_dispatch"].update({"203.0.113.10": 0x1, "203.0.113.11": 0x2})
    d = dispatcher.Dispatcher()
    d.janitor_once()                            # both slots up: the baseline pass

    box.down("proton-1")                        # vpnns-down.sh deleted its state file
    d.request_reload()                          # ... and sent the SIGHUP
    d.janitor_once()
    assert d._instances == [("proton-2", 0x2)], "stops picking the slot at once"
    assert box.nft.maps["source_pin"] == {"172.16.1.50": 0x1, "172.16.1.51": 0x2}, \
        "one pass without a state file proves nothing (a restart looks the same)"

    d.janitor_once()
    assert box.nft.maps["source_pin"] == {"172.16.1.51": 0x2}
    assert box.nft.maps["vpn_dispatch"] == {"203.0.113.11": 0x2}, \
        "trusted destinations on the stopped slot go too"


def test_a_restart_between_passes_drains_nothing(box) -> None:
    """`systemctl restart proteus-proton@proton-1`: a pass may catch the slot
    with no state file, but the next one finds it back."""
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    d = dispatcher.Dispatcher()
    d.janitor_once()
    box.down("proton-1")
    d.janitor_once()                            # landed mid-restart
    box.up("proton-1", 0x1)
    d.janitor_once()
    d.janitor_once()
    assert box.nft.maps["source_pin"] == {"172.16.1.50": 0x1}
    assert box.nft.verbs("delete") == []


def test_a_slot_that_comes_back_without_a_sighup_is_picked_up(box) -> None:
    """vpnns-up.sh's SIGHUP went missing. The list (reloaded mid-restart)
    would lack the slot until some later rotation; the janitor's own re-read
    puts it back."""
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    d = dispatcher.Dispatcher()
    box.down("proton-1")
    d.request_reload()
    d.pick()                                    # a new flow applies the SIGHUP mid-restart
    assert d._instances == [("proton-2", 0x2)]
    box.up("proton-1", 0x1)                     # back, and nobody signals
    d.janitor_once()
    assert d._instances == [("proton-1", 0x1), ("proton-2", 0x2)]


def test_a_one_slot_restart_is_picked_up_by_the_next_flow(box, monkeypatch) -> None:
    """`systemctl restart proteus-proton@proton-1` on a one-slot box, with
    vpnns-up.sh's SIGHUP lost. vpnns-down.sh's SIGHUP empties the list, and
    every new flow is dropped until something reloads it. The next flow after
    the slot is back must find it, not wait up to JANITOR_INTERVAL for the
    janitor. (EMPTY_REREAD_S stands in for the seconds vpnns-up.sh takes.)"""
    monkeypatch.setattr(dispatcher, "EMPTY_REREAD_S", 0.0)
    box.up("proton-1", 0x1)
    d = dispatcher.Dispatcher()
    d.janitor_once()
    box.down("proton-1")                        # ExecStop: vpnns-down.sh ...
    d.request_reload()                          # ... and its SIGHUP
    assert d.pick() is None                     # a flow while the slot is down
    box.up("proton-1", 0x1)                     # ExecStart, no SIGHUP arrives
    assert d.pick() == ("proton-1", 0x1)


def test_restarting_every_slot_is_picked_up_by_the_next_flow(box, monkeypatch) -> None:
    monkeypatch.setattr(dispatcher, "EMPTY_REREAD_S", 0.0)
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    d = dispatcher.Dispatcher()
    box.down("proton-1")
    d.request_reload()
    box.down("proton-2")
    d.request_reload()
    assert d.pick() is None
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    assert d.pick() is not None
    assert d._instances == [("proton-1", 0x1), ("proton-2", 0x2)]


def test_an_empty_list_is_re_read_at_most_once_per_interval(box, monkeypatch) -> None:
    """Every new flow reaches pick() while the list is empty, so the re-read
    is rate-limited, and only happens when the list is empty."""
    reads = []
    real = dispatcher.load_state_files
    monkeypatch.setattr(dispatcher, "load_state_files",
                        lambda path: reads.append(path) or real(path))
    monkeypatch.setattr(dispatcher, "EMPTY_REREAD_S", 3600.0)
    d = dispatcher.Dispatcher()                 # no slot yet: an empty list
    box.up("proton-1", 0x1)
    for _ in range(5):
        assert d.pick() is None, "read at start-up, not again within the interval"
    assert reads == []

    monkeypatch.setattr(dispatcher, "EMPTY_REREAD_S", 0.0)
    assert d.pick() == ("proton-1", 0x1)
    assert len(reads) == 1, "one re-read, once the interval has passed"
    for _ in range(5):
        d.pick()
    assert len(reads) == 1, "a list with a slot in it is not re-read per flow"


def test_an_empty_read_drains_nothing_and_restarts_the_count(box) -> None:
    """The empty-list guard. Two empty reads in a row are still not two
    passes of evidence against any one slot, and a pass after an empty read
    starts the count again."""
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"].update({"172.16.1.50": 0x1, "172.16.1.51": 0x2})
    d = dispatcher.Dispatcher()
    d.janitor_once()
    box.down("proton-1")
    box.down("proton-2")
    d.janitor_once()
    d.janitor_once()
    assert len(box.nft.maps["source_pin"]) == 2
    assert d._instances == [("proton-1", 0x1), ("proton-2", 0x2)], \
        "the janitor's own re-read does not adopt an empty list"

    box.up("proton-2", 0x2)                     # proton-1 stays gone
    d.janitor_once()                            # first pass with a usable read
    assert len(box.nft.maps["source_pin"]) == 2
    d.janitor_once()
    assert box.nft.maps["source_pin"] == {"172.16.1.51": 0x2}


def test_an_explicit_sighup_still_adopts_an_empty_list(box) -> None:
    """Unchanged: with every slot stopped, a SIGHUP empties the list and new
    flows are dropped rather than sent into a sentinel."""
    box.up("proton-1", 0x1)
    d = dispatcher.Dispatcher()
    box.down("proton-1")
    d.request_reload()
    d.janitor_once()
    assert d._instances == []


def test_marks_that_are_not_live_slot_marks_are_never_drained(box, monkeypatch) -> None:
    """Only the live slots' own marks can be drained. Everything else in the
    maps was not written by the dispatcher: the DNS tunnel's mark (claimed by
    its state file, or excluded by value when it is down), a staging copy's,
    another tunnel's that has a state file, zero, or a value added by hand."""
    monkeypatch.setattr(dispatcher, "_NOT_SLOT_MARKS", frozenset({0x6}))
    box.up("proton-1", 0x1)
    box.up("dns-6", 0x6)
    box.up("custom-7", 0x7)
    box.up("proton-1-s", 0x65)
    keep = {"172.16.1.60": 0x6, "172.16.1.61": 0x7, "172.16.1.62": 0x65,
            "172.16.1.63": 0x0, "172.16.1.64": 0x1234, "172.16.1.65": 0x1}
    box.nft.maps["source_pin"].update(keep)
    box.nft.maps["vpn_dispatch"].update(keep)
    d = dispatcher.Dispatcher()
    for _ in range(3):
        d.janitor_once()
    assert box.nft.maps["source_pin"] == keep
    box.down("dns-6")                           # a rotate-dns.sh swap that failed
    box.down("proton-1-s")                      # the rotation finished
    for _ in range(3):
        d.janitor_once()
    assert box.nft.maps["source_pin"] == keep
    assert box.nft.maps["vpn_dispatch"] == keep


def test_a_removed_slot_is_drained_after_a_dispatcher_restart(box) -> None:
    """The maps outlive the dispatcher. A slot removed while it was down
    (or just before it restarted) is not in anything the new process ever
    loaded, and its pins must still go."""
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"].update({"172.16.1.50": 0x5, "172.16.1.51": 0x2})
    d = dispatcher.Dispatcher()
    d.janitor_once()
    d.janitor_once()
    assert box.nft.maps["source_pin"] == {"172.16.1.51": 0x2}


def test_the_drain_frees_the_cached_load(box, monkeypatch) -> None:
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"].update({"172.16.1.50": 0x1, "172.16.1.51": 0x2})
    d = dispatcher.Dispatcher()
    assert d._load_counts("source_pin") == {0x1: 1, 0x2: 1}
    d.janitor_once()
    box.down("proton-1")
    d.janitor_once()
    d.janitor_once()
    assert d._load_counts("source_pin") == {0x2: 1}


def test_the_drain_is_logged_with_the_marks(box, caplog) -> None:
    import logging
    caplog.set_level(logging.INFO, logger="dispatcher")
    box.up("proton-2", 0x2)
    box.nft.maps["source_pin"]["172.16.1.50"] = 0x3
    d = dispatcher.Dispatcher()
    d.janitor_once()
    d.janitor_once()
    msgs = [r.getMessage() for r in caplog.records]
    assert any("stopped or removed" in m and "0x3" in m for m in msgs), msgs
    assert not any("172.16.1.50" in m for m in msgs if "evicted" in m), \
        "client addresses stay at DEBUG"


# --- a map-key clash follows the entry already there --------------------------

class _FakeIP:
    def __init__(self, payload: bytes) -> None:
        self.src, _, self.dst = payload.decode().partition(">")


class _FakePacket:
    def __init__(self, src: str, dst: str) -> None:
        self._payload = f"{src}>{dst}".encode()
        self.mark: int | None = None
        self.verdict: str | None = None

    def get_payload(self) -> bytes:
        return self._payload

    def set_mark(self, mark: int) -> None:
        self.mark = mark

    def accept(self) -> None:
        self.verdict = "accept"

    def drop(self) -> None:
        self.verdict = "drop"


@pytest.fixture
def one_slot(box, monkeypatch):
    """Two slots, but only proton-2 has a fresh score, so every pick is 0x2;
    the maps may already hold 0x1 for a key (another flow won the race)."""
    import time
    monkeypatch.setattr(dispatcher, "IP", _FakeIP)
    monkeypatch.setattr(dispatcher, "CLIENT_VLAN", "172.16.1.0/24")
    monkeypatch.setattr(dispatcher, "UDM_TUNNEL_CIDR", "10.99.99.0/30")
    monkeypatch.setattr(dispatcher, "_TRUSTED_LOAD_ENABLED", False)
    box.up("proton-1", 0x1)
    box.up("proton-2", 0x2)
    (box.health / "proton-2.state").write_text(
        f"STATUS=ok\nCOMPOSITE_SCORE=100\nSCORE_UPDATED_AT={int(time.time())}\n")
    d = dispatcher.Dispatcher()
    assert d.pick() == ("proton-2", 0x2)
    box.d = d

    def dispatch(src: str, dst: str) -> _FakePacket:
        pkt = _FakePacket(src, dst)
        d.handle(pkt)
        assert pkt.verdict == "accept"
        return pkt
    box.dispatch = dispatch
    return box


def test_a_pin_clash_verdicts_the_pinned_mark(one_slot) -> None:
    """A new client's second connection, queued before its first one's pin
    landed: the host keeps the exit it already has."""
    b = one_slot
    b.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    before = b.d._load_counts("source_pin")
    pkt = b.dispatch("172.16.1.50", "203.0.113.10")
    assert pkt.mark == 0x1, "verdicted the picked 0x2 while the pin says 0x1"
    assert b.nft.maps["source_pin"]["172.16.1.50"] == 0x1
    assert b.nft.maps["vpn_dispatch"]["203.0.113.10"] == 0x1, \
        "the destination entry is written with the mark the flow really takes"
    assert b.d._load_counts("source_pin") == before, "a clash adds no entry"
    assert b.d._load_counts("vpn_dispatch") == {0x1: 1}
    assert b.d.flow_counts_snapshot() == {"proton-1": 1}


def test_a_destination_clash_verdicts_the_mapped_mark_for_a_tunnel_source(one_slot) -> None:
    """Trusted traffic dispatches per destination, so that entry decides."""
    b = one_slot
    b.nft.maps["vpn_dispatch"]["203.0.113.10"] = 0x1
    before = b.d._load_counts("vpn_dispatch")
    pkt = b.dispatch("10.99.99.2", "203.0.113.10")
    assert pkt.mark == 0x1
    assert b.nft.maps["vpn_dispatch"] == {"203.0.113.10": 0x1}
    assert b.nft.maps["source_pin"] == {}
    assert b.d._load_counts("vpn_dispatch") == before, "a clash adds no entry"


def test_a_destination_clash_does_not_override_a_new_pin(one_slot) -> None:
    """For a pinned host the pin decides: the ruleset reads @source_pin first,
    so the host's later flows to this destination follow the pin, not the
    destination entry some other source left."""
    b = one_slot
    b.nft.maps["vpn_dispatch"]["203.0.113.10"] = 0x1
    pkt = b.dispatch("172.16.1.50", "203.0.113.10")
    assert pkt.mark == 0x2
    assert b.nft.maps["source_pin"] == {"172.16.1.50": 0x2}


def test_an_unpinnable_source_follows_the_destination_entry(one_slot) -> None:
    b = one_slot
    b.nft.maps["vpn_dispatch"]["203.0.113.10"] = 0x1
    pkt = b.dispatch("192.0.2.9", "203.0.113.10")
    assert pkt.mark == 0x1


def test_an_unreadable_clash_falls_back_to_the_pick(one_slot, monkeypatch) -> None:
    """If the entry vanished (TTL, eviction) between the add and the read, or
    nft's output cannot be parsed, the flow still goes somewhere live."""
    b = one_slot
    b.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    monkeypatch.setattr(dispatcher, "parse_get_element_mark", lambda text, key: None)
    pkt = b.dispatch("172.16.1.50", "203.0.113.10")
    assert pkt.mark == 0x2
    assert b.d.flow_counts_snapshot() == {"proton-2": 1}


def test_no_clash_no_extra_nft_call(one_slot) -> None:
    """The read is on the clash path only; a plain new flow costs what it did."""
    b = one_slot
    pkt = b.dispatch("172.16.1.50", "203.0.113.10")
    assert pkt.mark == 0x2
    assert b.nft.verbs("get") == []
    assert b.d._load_counts("source_pin") == {0x2: 1}


def test_elem_add_reports_a_clash_and_elem_get_reads_it(box) -> None:
    box.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    assert dispatcher._nft_source_pin_insert("172.16.1.50", 0x1) == dispatcher.INSERT_ADDED
    assert dispatcher._nft_source_pin_insert("172.16.1.50", 0x2) == dispatcher.INSERT_CLASH
    assert dispatcher._nft_map_elem_get("source_pin", "172.16.1.50") == 0x1
    assert dispatcher._nft_map_elem_get("source_pin", "172.16.1.99") is None
    assert dispatcher._nft_map_insert("203.0.113.10", 0x2) == dispatcher.INSERT_ADDED
    assert dispatcher._nft_map_insert("203.0.113.10", 0x3) == dispatcher.INSERT_CLASH


# --- the same clash against the real nft, in a throwaway network namespace ---

_REAL_NFT = textwrap.dedent("""
    import subprocess, sys, types
    sys.path.insert(0, sys.argv[1])
    sys.modules.setdefault("netfilterqueue", types.SimpleNamespace(NetfilterQueue=object))
    for name in ("scapy", "scapy.layers", "scapy.layers.inet"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["scapy.layers.inet"].IP = object
    import dispatcher as D

    def nft(*a):
        subprocess.run(["nft", *a], check=True)
    nft("add", "table", "inet", "filter")
    nft("add", "map", "inet", "filter", "vpn_dispatch",
        "{ type ipv4_addr : mark; flags timeout; timeout 12h; }")
    nft("add", "map", "inet", "filter", "source_pin",
        "{ type ipv4_addr : mark; flags timeout; timeout 6h; size 256; }")
    print("add1", D._nft_source_pin_insert("172.16.1.50", 0x1))
    print("add2", D._nft_source_pin_insert("172.16.1.50", 0x2))
    print("get", D._nft_map_elem_get("source_pin", "172.16.1.50"))
    print("dadd1", D._nft_map_insert("203.0.113.10", 0x1))
    print("dsame", D._nft_map_insert("203.0.113.10", 0x1))
    print("dadd2", D._nft_map_insert("203.0.113.10", 0x2))
    print("dget", D._nft_map_elem_get("vpn_dispatch", "203.0.113.10"))
    print("missing", D._nft_map_elem_get("vpn_dispatch", "203.0.113.11"))
""")


def test_clash_against_the_real_nft():
    if shutil.which("nft") is None or shutil.which("unshare") is None:
        pytest.skip("needs nft and unshare")
    if subprocess.run(["unshare", "-rn", "nft", "list", "ruleset"],
                      capture_output=True).returncode != 0:
        pytest.skip("unprivileged user+net namespaces (unshare -rn) not available")
    r = subprocess.run(["unshare", "-rn", sys.executable, "-c", _REAL_NFT, str(_BIN)],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
    got = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
    assert got == {"add1": "added", "add2": "clash", "get": "1",
                   "dadd1": "added", "dsame": "added", "dadd2": "clash",
                   "dget": "1", "missing": "None"}, r.stdout + r.stderr


# --- graceful rotation: drain, probation, and return --------------------------
# The rotation unit writes DRAIN_DIR/<slot>.marker, slot-warmup.sh the health
# files, and the dispatcher owns <slot>.done and the ledger. These tests write
# the other components' files by hand, in the formats
# drainlib.sh, rotate-slot.sh, and slot-warmup.sh use.

import errno
import logging
import os
import tempfile
import time

import dispatcher_logic  # noqa: E402


def _kv(path: Path, **fields) -> None:
    path.write_text("".join(f"{k}={v}\n" for k, v in fields.items()))


def _read_kv(path: Path) -> dict:
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


@pytest.fixture
def gw(box, monkeypatch):
    """Three live slots with fresh, equal scores and no check files (unknown
    counts as passing), handle() wired to fake packets, and helpers that write
    the drain files."""
    monkeypatch.setattr(dispatcher, "IP", _FakeIP)
    monkeypatch.setattr(dispatcher, "CLIENT_VLAN", "172.16.1.0/24")
    monkeypatch.setattr(dispatcher, "UDM_TUNNEL_CIDR", "10.99.99.0/30")
    monkeypatch.setattr(dispatcher, "_TRUSTED_LOAD_ENABLED", False)
    monkeypatch.setattr(dispatcher_logic, "CF_REQUIRED", True)
    b = box
    b.drain = Path(dispatcher.DRAIN_DIR)
    b.ledger = Path(dispatcher.LEDGER_PATH)
    b.now = int(time.time())
    for i in (1, 2, 3):
        b.up(f"proton-{i}", i)

    def score(name, value=90.0, **extra):
        _kv(b.health / f"{name}.state", STATUS=extra.pop("STATUS", "ok"),
            COMPOSITE_SCORE=value, SCORE_UPDATED_AT=b.now, **extra)

    def marker(slot, phase="draining", *, id="inv-1", since="", outcome="",
               deadline=None, ret="on", drain_at=None):
        b.drain.mkdir(exist_ok=True)
        drain_at = b.now - 200 if drain_at is None else drain_at
        if deadline is None:
            deadline = drain_at + 2820 if phase == "draining" else int(since) + 1800
        _kv(b.drain / f"{slot}.marker", ID=id, SLOT=slot, TRIGGER="schedule",
            PHASE=phase, DRAIN_AT=drain_at, SINCE=since, OUTCOME=outcome,
            DEADLINE=deadline, RETURN=ret)

    def verified_exit(name, since):
        """Everything probation_verdict wants for a promoted exit."""
        score(name, 90.0, OK_SINCE=since + 5, LAST_PASS_AT=b.now - 1,
              LAT_SAMPLES=3, EXIT_EPOCH=since)
        _kv(b.health / f".exit-epoch.{name}", EPOCH=since)
        _kv(b.health / f".playability-state.{name}", PLAYABLE="yes",
            AT=b.now - 5, STARTED_AT=since + 10, EXIT_IP="198.51.100.7")
        _kv(b.health / f".cf-state.{name}", CF_CLEAN="yes", AT=since + 1)
        _kv(b.health / ".checks-enabled", PLAYABILITY="on", LIVECHECK="on")

    def ledger(rows=None):
        if rows is not None:
            b.ledger.write_text(json.dumps(rows))
        return json.loads(b.ledger.read_text()) if b.ledger.exists() else {}

    def dispatch(src, dst):
        pkt = _FakePacket(src, dst)
        b.d.handle(pkt)
        assert pkt.verdict == "accept"
        return pkt

    for i in (1, 2, 3):
        score(f"proton-{i}")
    b.score, b.marker, b.verified_exit = score, marker, verified_exit
    b.read_ledger, b.dispatch = ledger, dispatch
    b.new = lambda: setattr(b, "d", dispatcher.Dispatcher()) or b.d
    b.new()
    return b


def test_a_draining_slot_takes_no_new_pins_or_tunnel_destinations(gw) -> None:
    gw.marker("proton-1")
    for i in range(10, 30):
        pkt = gw.dispatch(f"172.16.1.{i}", f"203.0.113.{i}")
        assert pkt.mark in (0x2, 0x3)
        pkt = gw.dispatch("10.99.99.2", f"198.51.100.{i}")
        assert pkt.mark in (0x2, 0x3)
    assert 0x1 not in gw.nft.maps["source_pin"].values()
    assert 0x1 not in gw.nft.maps["vpn_dispatch"].values()


def test_a_marker_written_after_a_pick_is_seen_by_the_next_one(gw) -> None:
    gw.score("proton-2", 50.0)
    gw.score("proton-3", 50.0)
    assert gw.d.pick() == ("proton-1", 0x1)
    gw.marker("proton-1")
    assert gw.d.pick() != ("proton-1", 0x1)


def test_the_drain_view_is_re_read_only_when_the_directory_changes(gw, monkeypatch) -> None:
    reads = []
    real = dispatcher.load_drain_markers
    monkeypatch.setattr(dispatcher, "load_drain_markers",
                        lambda path: reads.append(path) or real(path))
    gw.marker("proton-1")
    old = time.time() - 60
    os.utime(gw.drain, (old, old))                       # changed a minute ago
    for _ in range(5):
        assert gw.d.pick() != ("proton-1", 0x1)
    assert len(reads) == 1, "one read, then the cached view"
    gw.marker("proton-2", id="inv-2")                    # renamed in: the mtime moves
    gw.d.pick()
    gw.d.pick()
    assert len(reads) == 3, "a change less than a second old is not cached"
    os.utime(gw.drain, (old + 1, old + 1))
    gw.d.pick()
    gw.d.pick()
    assert len(reads) == 4


def test_a_missing_drain_dir_costs_no_read_and_no_nft_call(gw, monkeypatch) -> None:
    monkeypatch.setattr(dispatcher, "load_drain_markers",
                        lambda path: pytest.fail("read a directory that is not there"))
    assert not gw.drain.exists()
    assert gw.d.pick() is not None
    gw.nft.calls.clear()                                 # pick()'s own load read
    gw.d._drain_step()
    assert gw.nft.calls == []


def test_every_slot_excluded_still_dispatches(gw) -> None:
    for i in (1, 2, 3):
        gw.marker(f"proton-{i}")
    pkt = gw.dispatch("172.16.1.10", "203.0.113.10")
    assert pkt.mark in (0x1, 0x2, 0x3), "an exit about to be rebuilt beats none"
    gw.marker("proton-2", "probation", since=gw.now - 30, outcome="promoted")
    for i in range(11, 20):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.10").mark == 0x2, \
            "an unverified new exit beats one about to be rebuilt"
    gw.d._drain_step()
    assert gw.nft.verbs("delete") == [], "nothing to sweep to, so nothing is swept"
    assert gw.read_ledger() == {}


def test_a_dead_slot_never_outranks_a_healthy_draining_one(gw) -> None:
    """A degraded exit passes no traffic. When every slot that is not draining
    is degraded, live or in probation after an all-fail rotation, new clients
    go to the healthy draining slot, as they did before drains existed."""
    gw.marker("proton-1")
    gw.score("proton-2", 10.0, STATUS="degraded")
    gw.score("proton-3", 10.0, STATUS="degraded")
    for i in range(10, 20):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.10").mark == 0x1, \
            "live but degraded"
        assert gw.dispatch("10.99.99.2", f"198.51.100.{i}").mark == 0x1
    gw.marker("proton-2", "probation", id="inv-2", since=gw.now - 30, outcome="all-fail")
    gw.marker("proton-3", "probation", id="inv-3", since=gw.now - 30, outcome="all-fail")
    for i in range(20, 30):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.10").mark == 0x1, \
            "in probation and degraded"


def test_a_dead_probation_slot_loses_to_healthy_draining_ones(gw) -> None:
    gw.marker("proton-1", "probation", since=gw.now - 30, outcome="killed")
    gw.score("proton-1", 10.0, STATUS="degraded")
    gw.marker("proton-2", id="inv-2")
    gw.marker("proton-3", id="inv-3")
    for i in range(10, 20):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.10").mark in (0x2, 0x3)


def test_a_slot_failing_only_a_check_still_beats_a_draining_one(gw) -> None:
    """New clients avoid a rotating slot whenever another
    slot can carry traffic, even one flagged unplayable."""
    gw.marker("proton-1")
    _kv(gw.health / ".playability-state.proton-2", PLAYABLE="no", AT=gw.now - 10)
    gw.score("proton-3", 10.0, STATUS="degraded")
    for i in range(10, 20):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.10").mark == 0x2


def _loaded_maps(gw) -> None:
    gw.nft.maps["source_pin"].update(
        {"172.16.1.50": 0x1, "172.16.1.51": 0x1, "172.16.1.52": 0x2})
    gw.nft.maps["vpn_dispatch"].update(
        {"203.0.113.10": 0x1, "203.0.113.11": 0x1, "203.0.113.12": 0x3})


def test_sweep_deletes_destinations_before_pins_for_the_excluded_mark_only(gw) -> None:
    _loaded_maps(gw)
    gw.marker("proton-1")
    gw.nft.calls.clear()
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.52": 0x2}
    assert gw.nft.maps["vpn_dispatch"] == {"203.0.113.12": 0x3}
    seq = [("list", c[-1]) if c[1] == "-j" else (c[1], c[-2]) for c in gw.nft.calls]
    assert seq == [("list", "vpn_dispatch"),
                   ("delete", "vpn_dispatch"), ("delete", "vpn_dispatch"),
                   ("list", "source_pin"),
                   ("delete", "source_pin"), ("delete", "source_pin")], seq


def test_sweep_skips_the_pins_when_the_destinations_cannot_be_listed(gw, monkeypatch) -> None:
    """Pins go after destinations because the ruleset reads @source_pin
    first: a host whose pin went while a destination entry stayed would keep
    reaching that destination through the draining slot."""
    _loaded_maps(gw)
    gw.marker("proton-1")
    monkeypatch.setattr(dispatcher, "_nft_list_vpn_dispatch", lambda: None)
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"]["172.16.1.50"] == 0x1
    assert gw.nft.verbs("delete") == []


def test_sweep_records_pinned_hosts_and_not_destinations(gw, caplog) -> None:
    caplog.set_level(logging.INFO, logger="dispatcher")
    _loaded_maps(gw)
    gw.marker("proton-1")
    gw.d._drain_step()
    rows = gw.read_ledger()
    assert sorted(rows) == ["172.16.1.50", "172.16.1.51"]
    assert all(r["home"] == 0x1 and abs(r["at"] - gw.now) < 60 for r in rows.values())
    assert os.stat(gw.ledger).st_mode & 0o777 == 0o600
    msgs = [r.getMessage() for r in caplog.records]
    assert any("moved 4 map entries off excluded slot(s) proton-1" in m for m in msgs), msgs
    assert not any("172.16.1.5" in m or "203.0.113." in m for m in msgs), \
        "addresses stay at DEBUG"


def test_a_host_moved_twice_keeps_its_first_home(gw) -> None:
    gw.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    gw.marker("proton-1")
    gw.d._drain_step()
    assert gw.read_ledger()["172.16.1.50"]["home"] == 0x1
    # proton-1 is promoted but not verified yet; the host was re-picked onto
    # proton-2, which now starts its own rotation.
    gw.marker("proton-1", "probation", since=gw.now - 30, outcome="promoted")
    gw.nft.maps["source_pin"]["172.16.1.50"] = 0x2
    gw.marker("proton-2", id="inv-2")
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {}, "swept off proton-2 as well"
    assert gw.read_ledger()["172.16.1.50"]["home"] == 0x1
    # proton-1 is verified in the same step in which proton-2 is still being
    # swept. The return runs first, so the host goes home; a sweep first would
    # delete its pin on proton-2, and the return would then find no pin and
    # drop the row.
    gw.nft.maps["source_pin"]["172.16.1.50"] = 0x2
    gw.verified_exit("proton-1", gw.now - 30)
    gw.nft.calls.clear()
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x1}, "home again"
    assert gw.read_ledger() == {}
    seq = [c[1] if c[1] != "-j" else f"list {c[-1]}" for c in gw.nft.calls]
    assert seq[:3] == ["list source_pin", "delete", "add"], seq
    assert "list vpn_dispatch" in seq[3:], "the sweep follows the return"


def test_return_off_records_nothing(gw) -> None:
    _loaded_maps(gw)
    gw.marker("proton-1", ret="off")
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.52": 0x2}, "still swept"
    assert gw.read_ledger() == {}


def test_no_sweep_when_the_only_other_slots_are_flagged_unplayable_or_degraded(gw) -> None:
    _loaded_maps(gw)
    gw.marker("proton-1")
    _kv(gw.health / ".playability-state.proton-2", PLAYABLE="no", AT=gw.now - 10)
    _kv(gw.health / ".cf-state.proton-3", CF_CLEAN="no", AT=gw.now - 10, FAILING="x")
    gw.d._drain_step()
    gw.score("proton-2", STATUS="degraded")
    gw.d._drain_step()
    gw.score("proton-2")
    gw.d._drain_step()                                   # still unplayable
    (gw.health / ".playability-state.proton-2").unlink()
    _kv(gw.health / "proton-2.state", STATUS="ok", COMPOSITE_SCORE=90,
        SCORE_UPDATED_AT=gw.now - 3600)                  # stale score
    gw.d._drain_step()
    assert gw.nft.verbs("delete") == []
    assert gw.read_ledger() == {}
    for i in range(10, 20):
        assert gw.dispatch(f"172.16.1.{i}", "203.0.113.99").mark != 0x1, \
            "new clients still avoid the rotating slot"


def _probation_with_hosts_away(gw, since):
    gw.marker("proton-1", "probation", id="inv-7", since=since, outcome="promoted")
    gw.nft.maps["source_pin"].update({"172.16.1.50": 0x2, "172.16.1.51": 0x3})
    gw.read_ledger({"172.16.1.50": {"home": 1, "at": gw.now - 300},
                    "172.16.1.51": {"home": 1, "at": gw.now - 300}})
    gw.new()


def test_verified_probation_writes_done_and_repins_hosts_home(gw, caplog) -> None:
    caplog.set_level(logging.INFO, logger="dispatcher")
    since = gw.now - 100
    _probation_with_hosts_away(gw, since)
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x2, "172.16.1.51": 0x3}, \
        "not verified yet: the hosts stay where they are"
    assert not (gw.drain / "proton-1.done").exists()
    assert sorted(gw.read_ledger()) == ["172.16.1.50", "172.16.1.51"]

    gw.verified_exit("proton-1", since)
    before = gw.d._load_counts("source_pin")
    gw.d._drain_step()
    done = _read_kv(gw.drain / "proton-1.done")
    assert done["ID"] == "inv-7" and done["RESULT"] == "verified"
    assert abs(int(done["AT"]) - gw.now) < 60
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x1, "172.16.1.51": 0x1}
    assert gw.read_ledger() == {}
    after = gw.d._load_counts("source_pin")
    assert after.get(0x1, 0) == before.get(0x1, 0) + 2
    assert after.get(0x2, 0) == before.get(0x2, 0) - 1
    msgs = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("proton-1 verified ") and "after promoted; new clients resume" in m
               for m in msgs), msgs
    assert any("janitor: returned 2 host(s) to proton-1" in m for m in msgs), msgs
    assert not any("172.16.1.5" in m for m in msgs)
    assert gw.d.pick() is not None


def test_expired_probation_writes_done_drops_rows_and_moves_nobody(gw, caplog) -> None:
    caplog.set_level(logging.INFO, logger="dispatcher")
    since = gw.now - 2000
    _probation_with_hosts_away(gw, since)                # DEADLINE = since + 1800 < now
    gw.d._drain_step()
    done = _read_kv(gw.drain / "proton-1.done")
    assert done["ID"] == "inv-7" and done["RESULT"] == "expired"
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x2, "172.16.1.51": 0x3}
    assert gw.read_ledger() == {}
    warns = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("proton-1" in m and "expired" in m and "warm" in m for m in warns), warns


def test_expired_drain_writes_done_and_frees_the_slot(gw, caplog) -> None:
    """A rotation killed by SIGKILL or the start timeout, with ExecStopPost
    missing or failed, leaves its marker at PHASE=draining until DEADLINE."""
    caplog.set_level(logging.INFO, logger="dispatcher")
    gw.marker("proton-1", id="inv-9", drain_at=gw.now - 3000)  # DEADLINE = now - 180
    gw.marker("proton-3", id="inv-3")                          # a second excluded slot
    gw.nft.maps["source_pin"].update({"172.16.1.50": 0x2, "172.16.1.52": 0x3})
    gw.read_ledger({"172.16.1.50": {"home": 1, "at": gw.now - 300}})
    gw.new()
    gw.d._drain_step()
    done = _read_kv(gw.drain / "proton-1.done")
    assert done["ID"] == "inv-9" and done["RESULT"] == "expired"
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x2}, \
        "nobody is moved back to proton-1, and proton-3 is still swept"
    assert sorted(gw.read_ledger()) == ["172.16.1.52"], \
        "proton-1's row is dropped; proton-3's host is recorded"
    warns = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("proton-1" in m and "drain expired" in m for m in warns), warns
    gw.score("proton-2", 50.0)
    assert gw.d.pick() == ("proton-1", 0x1), "new clients may use it again"


def test_a_removed_marker_drops_its_rows(gw) -> None:
    since = gw.now - 100
    _probation_with_hosts_away(gw, since)
    gw.d._drain_step()
    assert len(gw.read_ledger()) == 2
    (gw.drain / "proton-1.marker").unlink()              # the operator's manual override
    gw.verified_exit("proton-1", since)
    gw.d._drain_step()
    assert gw.read_ledger() == {}
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x2, "172.16.1.51": 0x3}


def test_stale_rows_and_rows_for_a_gone_slot_are_dropped(gw) -> None:
    gw.marker("proton-1", "probation", id="inv-7", since=gw.now - 100, outcome="promoted")
    gw.read_ledger({"172.16.1.50": {"home": 1, "at": gw.now - dispatcher.PIN_TTL_S - 1},
                    "172.16.1.51": {"home": 9, "at": gw.now},
                    "172.16.1.52": {"home": 1, "at": gw.now}})
    gw.new()
    gw.d._drain_step()
    assert sorted(gw.read_ledger()) == ["172.16.1.52"]


def test_return_skips_a_host_with_no_pin_or_already_home(gw) -> None:
    since = gw.now - 100
    gw.marker("proton-1", "probation", id="inv-7", since=since, outcome="promoted")
    gw.nft.maps["source_pin"].update({"172.16.1.51": 0x1, "172.16.1.52": 0x2})
    gw.read_ledger({ip: {"home": 1, "at": gw.now - 60}
                    for ip in ("172.16.1.50", "172.16.1.51", "172.16.1.52")})
    gw.new()
    gw.verified_exit("proton-1", since)
    gw.nft.calls.clear()
    gw.d._drain_step()
    touched = [c[-1] for c in gw.nft.calls if c[1] in ("add", "delete")]
    assert touched == ["{ 172.16.1.52 }",
                       "{ 172.16.1.52 timeout %ds : 0x1 }" % dispatcher.PIN_TTL_S], touched
    assert [c for c in gw.nft.calls if c[1] == "-j"] == \
        [["nft", "-j", "list", "map", "inet", "filter", "source_pin"]], \
        "source_pin is read once per step"
    assert gw.nft.maps["source_pin"] == {"172.16.1.51": 0x1, "172.16.1.52": 0x1}
    assert gw.read_ledger() == {}


def test_a_failed_listing_keeps_the_rows_for_the_next_step(gw, monkeypatch) -> None:
    since = gw.now - 100
    _probation_with_hosts_away(gw, since)
    gw.verified_exit("proton-1", since)
    real = dispatcher._nft_list_source_pin
    monkeypatch.setattr(dispatcher, "_nft_list_source_pin", lambda: None)
    gw.d._drain_step()
    assert len(gw.read_ledger()) == 2
    monkeypatch.setattr(dispatcher, "_nft_list_source_pin", real)
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x1, "172.16.1.51": 0x1}
    assert gw.read_ledger() == {}


def test_a_new_dispatcher_resumes_from_marker_done_and_ledger(gw) -> None:
    gw.nft.maps["source_pin"].update({"172.16.1.50": 0x1, "172.16.1.51": 0x2})
    gw.marker("proton-1", id="inv-7")
    gw.d._drain_step()                                   # swept, row written
    since = gw.now - 100
    gw.marker("proton-1", "probation", id="inv-7", since=since, outcome="promoted")
    gw.nft.maps["source_pin"]["172.16.1.50"] = 0x3      # re-picked meanwhile
    gw.verified_exit("proton-1", since)

    gw.new()                                             # systemctl restart
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.50": 0x1, "172.16.1.51": 0x2}
    assert _read_kv(gw.drain / "proton-1.done")["RESULT"] == "verified"
    gw.nft.calls.clear()
    gw.new()
    gw.d._drain_step()
    assert gw.nft.calls == [], "a closed marker and an empty ledger need no nft call"
    assert _read_kv(gw.drain / "proton-1.done")["ID"] == "inv-7"


def test_done_with_an_old_id_does_not_close_a_new_marker(gw) -> None:
    gw.drain.mkdir()
    _kv(gw.drain / "proton-1.done", ID="inv-old", RESULT="verified", AT=gw.now - 900)
    gw.marker("proton-1", id="inv-new")
    gw.read_ledger({"172.16.1.60": {"home": 1, "at": gw.now - 900}})
    gw.new()
    gw.nft.maps["source_pin"].update({"172.16.1.50": 0x1, "172.16.1.60": 0x2})
    gw.score("proton-2", 50.0)
    gw.score("proton-3", 50.0)
    assert gw.d.pick() != ("proton-1", 0x1), "still excluded"
    gw.d._drain_step()
    assert gw.nft.maps["source_pin"] == {"172.16.1.60": 0x2}, \
        "swept, and the old row is not returned"
    assert sorted(gw.read_ledger()) == ["172.16.1.50", "172.16.1.60"]
    assert _read_kv(gw.drain / "proton-1.done")["ID"] == "inv-old"


def test_drain_step_between_passes_does_not_run_the_gone_drain(gw, monkeypatch) -> None:
    passes, steps = [], []
    real_marks, real_step = gw.d._drainable_marks, gw.d._drain_step
    monkeypatch.setattr(gw.d, "_drainable_marks",
                        lambda entries: passes.append(1) or real_marks(entries))
    monkeypatch.setattr(gw.d, "_drain_step",
                        lambda *a, **k: steps.append(1) or real_step(*a, **k))
    gw.d.janitor_tick(1000.0)
    assert (len(passes), len(steps)) == (1, 1), "the first tick is a full pass"
    gw.d.janitor_tick(1001.0)
    assert (len(passes), len(steps)) == (1, 1), "nothing changed, nothing open"

    gw.nft.maps["source_pin"]["172.16.1.50"] = 0x1
    gw.marker("proton-1")                               # the rotation starts
    gw.d.janitor_tick(1002.0)
    assert (len(passes), len(steps)) == (1, 2), "a directory change runs a step at once"
    assert gw.nft.maps["source_pin"] == {}
    gw.d.janitor_tick(1003.0)
    assert len(steps) == 2, "an open marker waits DRAIN_TICK_S"
    gw.d.janitor_tick(1002.0 + dispatcher.DRAIN_TICK_S)
    assert (len(passes), len(steps)) == (1, 3)

    gw.d.janitor_tick(1000.0 + dispatcher.JANITOR_INTERVAL - 1)
    assert len(passes) == 1, "the gone drain keeps its JANITOR_INTERVAL spacing"
    gw.d.janitor_tick(1000.0 + dispatcher.JANITOR_INTERVAL + 1)
    assert len(passes) == 2


def test_the_drain_steps_own_writes_are_no_news(gw, monkeypatch) -> None:
    """A .done write that fails, as on a full /run, still moves DRAIN_DIR's
    mtime: mkstemp creates the temporary file and the cleanup unlinks it.
    That must not count as a change, or the step and its warnings repeat at
    every one-second tick instead of every DRAIN_TICK_S."""
    steps = []
    real_step = gw.d._drain_step
    monkeypatch.setattr(gw.d, "_drain_step",
                        lambda *a, **k: steps.append(1) or real_step(*a, **k))
    gw.d.janitor_tick(1000.0)
    gw.marker("proton-1", "probation", id="inv-7", since=gw.now - 2000,
              outcome="promoted")                       # expired probation
    bump = iter(range(1, 1000))

    def full_disk(path, text, mode):
        directory = os.path.dirname(path)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".x.")
        os.close(fd)
        os.unlink(tmp)
        # A distinct mtime even on a coarse filesystem clock.
        t = os.stat(directory).st_mtime_ns + next(bump) * 10_000_000
        os.utime(directory, ns=(t, t))
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(dispatcher, "_atomic_write", full_disk)
    gw.d.janitor_tick(1001.0)
    assert len(steps) == 2, "the new marker is a change"
    for t in (1002.0, 1003.0, 1004.0):
        gw.d.janitor_tick(t)
    assert len(steps) == 2, "the step's own failed write is not a change"
    gw.d.janitor_tick(1001.0 + dispatcher.DRAIN_TICK_S)
    assert len(steps) == 3, "the open marker is retried every DRAIN_TICK_S"
    gw.d.janitor_tick(1000.0 + dispatcher.JANITOR_INTERVAL + 1)
    gw.d.janitor_tick(1000.0 + dispatcher.JANITOR_INTERVAL + 2)
    assert len(steps) == 4, "nor is the full pass's"


def test_janitor_once_runs_the_drain_step_before_eviction(gw, monkeypatch) -> None:
    order = []
    monkeypatch.setattr(gw.d, "_drain_step", lambda *a, **k: order.append("drain"))
    monkeypatch.setattr(gw.d, "_evict_pins", lambda *a, **k: order.append("evict"))
    gw.d.janitor_once()
    assert order == ["drain", "evict"]


def test_a_failing_drain_step_does_not_stop_the_janitor_pass(gw, monkeypatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("drain step broke")
    monkeypatch.setattr(gw.d, "_drain_step", boom)
    evicted = []
    monkeypatch.setattr(gw.d, "_evict_pins", lambda *a, **k: evicted.append(1))
    gw.d.janitor_once()
    assert evicted == [1]


def test_a_broken_drain_view_never_stops_dispatch(gw, monkeypatch) -> None:
    gw.marker("proton-1")
    def boom(*a, **k):
        raise RuntimeError("view broke")
    monkeypatch.setattr(dispatcher, "excluded_slots", boom)
    assert gw.d.pick() is not None


def test_sweep_frees_the_cached_load(gw) -> None:
    _loaded_maps(gw)
    assert gw.d._load_counts("source_pin") == {0x1: 2, 0x2: 1}
    assert gw.d._load_counts("vpn_dispatch") == {0x1: 2, 0x3: 1}
    gw.marker("proton-1")
    gw.d._drain_step()
    assert gw.d._load_counts("source_pin") == {0x2: 1}
    assert gw.d._load_counts("vpn_dispatch") == {0x3: 1}


def test_a_drain_step_publishes_the_moves_at_once(gw, monkeypatch) -> None:
    """The web UI shows a moved host on its new slot and names its home, so the
    snapshot cannot wait for the next full pass."""
    snaps = []
    monkeypatch.setattr(dispatcher, "write_snapshot", snaps.append)
    monkeypatch.setattr(dispatcher, "_nft_list_source_pin_with_ttl", lambda: [])
    _loaded_maps(gw)
    gw.d._next_pass = 1e12
    gw.d._drain_seen = None
    gw.marker("proton-1")
    gw.d.janitor_tick(1.0)
    assert snaps, "published by the drain step, not by a full pass"
    assert snaps[-1]["away"] == {"172.16.1.50": "proton-1", "172.16.1.51": "proton-1"}
