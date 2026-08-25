"""Metagraph normalization across both bittensor API generations.

The chain itself is not reachable in CI, so these drive the parsing layer with
the exact shapes each SDK version produces.
"""

from __future__ import annotations

import ipaddress

import pytest

from mockvalidator.chain import (
    ChainError,
    NeuronRow,
    ValidatorStatus,
    _decode_axon,
    _rows_from_object,
    _rows_from_raw,
    check_validator_status,
    fetch_neurons,
    miners_from_metagraph,
)

HK_A = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
HK_B = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"


def ip_int(dotted: str) -> int:
    return int(ipaddress.IPv4Address(dotted))


# --------------------------------------------------------------------------- #
# Axon decoding
# --------------------------------------------------------------------------- #
def test_decode_axon_bittensor_11_integer_form():
    assert _decode_axon({"ip": ip_int("203.0.113.7"), "port": 8091, "ip_type": 4}) == (
        "203.0.113.7",
        8091,
    )


def test_decode_axon_ipv6():
    raw = int(ipaddress.IPv6Address("2001:db8::1"))
    assert _decode_axon({"ip": raw, "port": 9000, "ip_type": 6}) == ("2001:db8::1", 9000)


def test_decode_axon_unserved_is_empty():
    assert _decode_axon({"ip": 0, "port": 0, "ip_type": 4}) == ("", 0)
    assert _decode_axon(None) == ("", 0)


def test_decode_axon_legacy_object_form():
    class Axon:
        ip = "198.51.100.4"
        port = 8091

    assert _decode_axon(Axon()) == ("198.51.100.4", 8091)


def test_decode_axon_legacy_object_with_integer_ip():
    class Axon:
        ip = ip_int("198.51.100.4")
        port = 8091

    assert _decode_axon(Axon()) == ("198.51.100.4", 8091)


# --------------------------------------------------------------------------- #
# bittensor 11 raw columns
# --------------------------------------------------------------------------- #
def raw_graph() -> dict:
    return {
        "hotkeys": [HK_A, HK_B],
        "axons": [
            {"ip": ip_int("203.0.113.7"), "port": 8091, "ip_type": 4},
            {"ip": 0, "port": 0, "ip_type": 4},
        ],
        "validator_permit": [True, False],
        "total_stake": [7_500_000_000, 0],  # rao
    }


def test_rows_from_raw():
    rows = _rows_from_raw(raw_graph())
    assert [row.uid for row in rows] == [0, 1]
    assert rows[0].hotkey == HK_A
    assert rows[0].ip == "203.0.113.7" and rows[0].port == 8091
    assert rows[0].validator_permit is True
    assert rows[0].stake == pytest.approx(7.5)  # rao converted to TAO
    assert rows[1].is_serving() is False


def test_rows_from_raw_tolerates_short_columns():
    graph = {"hotkeys": [HK_A, HK_B], "axons": [], "validator_permit": []}
    rows = _rows_from_raw(graph)
    assert len(rows) == 2
    assert rows[0].validator_permit is None
    assert rows[0].ip == ""


def test_rows_from_raw_empty():
    assert _rows_from_raw({"hotkeys": []}) == []


# --------------------------------------------------------------------------- #
# bittensor <= 10 objects
# --------------------------------------------------------------------------- #
class LegacyAxon:
    def __init__(self, ip, port):
        self.ip, self.port = ip, port


class LegacyMetagraph:
    def __init__(self):
        self.hotkeys = [HK_A, HK_B]
        self.axons = [
            LegacyAxon("203.0.113.7", 8091),
            LegacyAxon("0.0.0.0", 0),
        ]
        self.validator_permit = [True, False]
        self.S = [12.5, 0.0]


def test_rows_from_object():
    rows = _rows_from_object(LegacyMetagraph())
    assert rows[0].hotkey == HK_A
    assert rows[0].ip == "203.0.113.7"
    assert rows[0].validator_permit is True
    assert rows[0].stake == pytest.approx(12.5)  # already TAO, not rao
    assert rows[1].is_serving() is False


# --------------------------------------------------------------------------- #
# API selection
# --------------------------------------------------------------------------- #
class LegacySubtensor:
    def metagraph(self, netuid):
        return LegacyMetagraph()


class ModernSubtensor:
    def read(self, name, **params):
        assert name == "metagraph" and params == {"netuid": 5}
        return raw_graph()


class BrokenLegacySubtensor:
    """bittensor 11 in practice: the old attribute is simply gone."""

    def read(self, name, **params):
        return raw_graph()


class HopelessSubtensor:
    pass


def test_fetch_prefers_the_legacy_api_when_present():
    assert len(fetch_neurons(LegacySubtensor(), 5)) == 2


def test_fetch_falls_back_to_the_read_registry():
    rows = fetch_neurons(ModernSubtensor(), 5)
    assert rows[0].hotkey == HK_A


def test_fetch_uses_read_when_metagraph_is_absent():
    assert len(fetch_neurons(BrokenLegacySubtensor(), 5)) == 2


def test_fetch_reports_what_it_tried():
    with pytest.raises(ChainError, match="no supported metagraph API"):
        fetch_neurons(HopelessSubtensor(), 5)


# --------------------------------------------------------------------------- #
# Preflight and discovery
# --------------------------------------------------------------------------- #
def test_status_summary_for_a_permitted_hotkey():
    status = ValidatorStatus(
        hotkey=HK_A, netuid=5, registered=True, uid=3,
        validator_permit=True, stake=100.0,
    )
    assert status.likely_accepted is True
    assert "validator_permit=YES" in status.summary()


def test_status_summary_without_a_permit_names_the_consequence():
    status = ValidatorStatus(
        hotkey=HK_A, netuid=5, registered=True, uid=3, validator_permit=False
    )
    assert status.likely_accepted is False
    assert "403" in status.summary()


def test_status_summary_when_unregistered():
    status = ValidatorStatus(hotkey=HK_A, netuid=5, registered=False)
    assert "NOT registered" in status.summary()
    assert status.likely_accepted is False


def test_check_validator_status_never_raises(monkeypatch):
    """A chain outage must degrade to a note, not abort the run."""
    import mockvalidator.chain as chain

    def boom(*args, **kwargs):
        raise ChainError("chain is down")

    monkeypatch.setattr(chain, "load_neurons", boom)
    status = check_validator_status(HK_A, 5)
    assert status.error == "chain is down"
    assert "lookup failed" in status.summary()
    assert status.likely_accepted is False


def test_miners_from_metagraph_skips_unserved(monkeypatch):
    import mockvalidator.chain as chain

    monkeypatch.setattr(
        chain, "load_neurons", lambda *a, **k: _rows_from_raw(raw_graph())
    )
    miners = miners_from_metagraph(5)
    assert [miner.hotkey for miner in miners] == [HK_A]
    assert miners[0].solve_url == "http://203.0.113.7:8091/solve"


def test_miners_from_metagraph_excludes_our_own_hotkey(monkeypatch):
    import mockvalidator.chain as chain

    monkeypatch.setattr(
        chain, "load_neurons", lambda *a, **k: _rows_from_raw(raw_graph())
    )
    with pytest.raises(ChainError, match="no miners serving"):
        miners_from_metagraph(5, exclude_hotkey=HK_A)


def test_resolve_missing_hotkeys(monkeypatch):
    import mockvalidator.chain as chain
    from mockvalidator.miners import Miner

    monkeypatch.setattr(
        chain, "load_neurons", lambda *a, **k: _rows_from_raw(raw_graph())
    )
    miners = [
        Miner(hotkey="", ip="203.0.113.7", port=8091),
        Miner(hotkey="", ip="10.0.0.1", port=1),
    ]
    notes = chain.resolve_missing_hotkeys(miners, 5)
    assert miners[0].hotkey == HK_A
    assert miners[0].uid == 0
    assert miners[1].hotkey == ""
    assert "no metagraph axon" in notes[1]


def test_neuron_row_serving_rules():
    assert NeuronRow(uid=0, hotkey=HK_A, ip="1.2.3.4", port=8091).is_serving()
    assert not NeuronRow(uid=0, hotkey=HK_A, ip="0.0.0.0", port=8091).is_serving()
    assert not NeuronRow(uid=0, hotkey=HK_A, ip="1.2.3.4", port=0).is_serving()
