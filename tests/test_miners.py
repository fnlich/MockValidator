"""Miner-list parsing across every supported shape."""

from __future__ import annotations

import pytest

from mockvalidator.miners import (
    Miner,
    MinerListError,
    load_miners,
    parse_miners,
    select_miners,
)

HK_A = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
HK_B = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"


def test_json_array():
    miners = parse_miners(
        f'[{{"uid":3,"hotkey":"{HK_A}","ip":"1.2.3.4","port":8091}}]'
    )
    assert len(miners) == 1
    assert miners[0].uid == 3
    assert miners[0].solve_url == "http://1.2.3.4:8091/solve"
    assert miners[0].health_url == "http://1.2.3.4:8091/health"
    assert miners[0].endpoint == "1.2.3.4:8091"
    assert not miners[0].warnings


def test_json_object_wrapper():
    miners = parse_miners(
        f'{{"miners":[{{"hotkey":"{HK_A}","ip":"1.2.3.4","port":1}}]}}'
    )
    assert len(miners) == 1


def test_single_object():
    miners = parse_miners(f'{{"hotkey":"{HK_A}","ip":"1.2.3.4","port":1}}')
    assert len(miners) == 1


def test_jsonl():
    text = (
        f'{{"uid":1,"hotkey":"{HK_A}","ip":"1.1.1.1","port":80}}\n'
        f'{{"uid":2,"hotkey":"{HK_B}","ip":"2.2.2.2","port":81}}\n'
    )
    assert [m.uid for m in parse_miners(text)] == [1, 2]


def test_csv():
    text = f"uid,hotkey,ip,port\n3,{HK_A},1.2.3.4,8091\n7,{HK_B},5.6.7.8,9000\n"
    miners = parse_miners(text)
    assert [m.port for m in miners] == [8091, 9000]


def test_tsv():
    text = f"uid\thotkey\tip\tport\n3\t{HK_A}\t1.2.3.4\t8091\n"
    assert parse_miners(text)[0].port == 8091


def test_plain_text_variants():
    text = (
        f"# comment\n"
        f"3 {HK_A} 1.2.3.4 8091\n"
        f"{HK_B} 5.6.7.8:9000\n"
    )
    miners = parse_miners(text)
    assert miners[0].uid == 3 and miners[0].port == 8091
    assert miners[1].uid is None and miners[1].port == 9000


def test_url_field_replaces_ip_and_port():
    miners = parse_miners(f'[{{"hotkey":"{HK_A}","url":"http://9.9.9.9:7000"}}]')
    assert miners[0].ip == "9.9.9.9"
    assert miners[0].port == 7000
    assert miners[0].solve_url == "http://9.9.9.9:7000/solve"


def test_url_without_scheme_is_accepted():
    miners = parse_miners(f'[{{"hotkey":"{HK_A}","url":"9.9.9.9:7000"}}]')
    assert miners[0].solve_url == "http://9.9.9.9:7000/solve"


def test_ipv6_is_bracketed():
    miner = Miner(hotkey=HK_A, ip="2001:db8::1", port=8091)
    assert miner.solve_url == "http://[2001:db8::1]:8091/solve"


def test_missing_hotkey_is_an_error():
    with pytest.raises(MinerListError, match="no hotkey"):
        parse_miners('[{"ip":"1.2.3.4","port":8091}]')


def test_missing_hotkey_allowed_when_resolving():
    miners = parse_miners(
        '[{"ip":"1.2.3.4","port":8091}]', allow_missing_hotkey=True
    )
    assert miners[0].hotkey == ""


def test_non_ss58_hotkey_warns_but_loads():
    miners = parse_miners('[{"hotkey":"not-an-address","ip":"1.2.3.4","port":1}]')
    assert miners[0].warnings and "ss58" in miners[0].warnings[0]


def test_missing_address_is_an_error():
    with pytest.raises(MinerListError, match="no ip"):
        parse_miners(f'[{{"hotkey":"{HK_A}"}}]')


def test_out_of_range_port_is_an_error():
    with pytest.raises(MinerListError, match="out of range"):
        parse_miners(f'[{{"hotkey":"{HK_A}","ip":"1.2.3.4","port":70000}}]')


def test_empty_file_is_an_error():
    with pytest.raises(MinerListError, match="empty"):
        parse_miners("   ")


def test_invalid_json_is_an_error():
    with pytest.raises(MinerListError, match="invalid JSON"):
        parse_miners('[{"hotkey": ]')


def test_exact_duplicates_are_dropped():
    entry = f'{{"hotkey":"{HK_A}","ip":"1.2.3.4","port":8091}}'
    assert len(parse_miners(f"[{entry},{entry}]")) == 1


def test_same_hotkey_at_two_endpoints_warns_and_keeps_both():
    miners = parse_miners(
        f'[{{"hotkey":"{HK_A}","ip":"1.1.1.1","port":1}},'
        f'{{"hotkey":"{HK_A}","ip":"2.2.2.2","port":2}}]'
    )
    assert len(miners) == 2
    assert any(m.warnings for m in miners)


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #
def sample() -> list[Miner]:
    return [
        Miner(hotkey=HK_A, ip="1.1.1.1", port=80, uid=1),
        Miner(hotkey=HK_B, ip="2.2.2.2", port=81, uid=2),
        Miner(hotkey="5HGjWAeFDfFCWPsjFQdVV2Msvz2XtMktvgocEZcCj68kUMaw",
              ip="0.0.0.0", port=0, uid=3),
    ]


def test_nonserving_axons_are_skipped_by_default():
    selected, skipped = select_miners(sample())
    assert [m.uid for m in selected] == [1, 2]
    assert skipped[0][0].uid == 3 and "not serving" in skipped[0][1]


def test_include_nonserving():
    selected, _ = select_miners(sample(), include_nonserving=True)
    assert len(selected) == 3


def test_uid_filter():
    selected, skipped = select_miners(sample(), uids=[2])
    assert [m.uid for m in selected] == [2]
    assert len(skipped) == 2


def test_hotkey_filter():
    selected, _ = select_miners(sample(), hotkeys=[HK_A])
    assert [m.uid for m in selected] == [1]


def test_limit_records_what_it_dropped():
    selected, skipped = select_miners(sample(), limit=1)
    assert len(selected) == 1
    assert any("--limit" in reason for _m, reason in skipped)


def test_unresolved_hotkey_is_never_queried():
    """Signing for an empty recipient would earn a 401 from every miner."""
    miners = [Miner(hotkey="", ip="1.1.1.1", port=80, uid=9)]
    selected, skipped = select_miners(miners)
    assert selected == []
    assert "hotkey unknown" in skipped[0][1]


def test_load_miners_reads_the_shipped_sample():
    miners = load_miners("miners/miners.sample.json")
    assert len(miners) == 4
    assert all(m.hotkey for m in miners)
    assert not any(m.warnings for m in miners)


def test_load_miners_reads_every_example_format():
    for path, expected in (
        ("examples/miners.sample.csv", 3),
        ("examples/miners.sample.txt", 3),
        ("examples/miners.sample.jsonl", 2),
    ):
        assert len(load_miners(path)) == expected, path


def test_missing_file_is_an_error():
    with pytest.raises(MinerListError, match="not found"):
        load_miners("miners/does-not-exist.json")


def test_directory_gets_a_useful_error():
    with pytest.raises(MinerListError, match="is a directory"):
        load_miners("miners")
