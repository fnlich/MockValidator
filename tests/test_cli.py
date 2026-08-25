"""CLI argument handling, key selection, dry run, and exit codes."""

from __future__ import annotations

import json

import pytest

from mockvalidator.cli import (
    EXIT_CONFIG_ERROR,
    EXIT_OK,
    build_config,
    build_parser,
    main,
    resolve_identity,
)
from mockvalidator.protocol import crypto_available
from mockvalidator.wallet import WalletError

pytestmark = pytest.mark.skipif(
    not crypto_available(), reason="no sr25519 stack installed"
)

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"


def parse(argv: list[str]):
    return build_parser().parse_args(argv)


# --------------------------------------------------------------------------- #
# Key selection
# --------------------------------------------------------------------------- #
def test_uri_key_loads():
    identity = resolve_identity(parse(["--uri", "//Alice"]))
    assert identity.ss58_address == ALICE
    assert "INSECURE" in identity.source


def test_no_key_is_a_clear_error():
    with pytest.raises(WalletError, match="no signing key"):
        resolve_identity(parse([]))


def test_two_key_sources_is_an_error():
    with pytest.raises(WalletError, match="pick one signing key source"):
        resolve_identity(parse(["--uri", "//Alice", "--mnemonic-env", "X"]))


def test_mnemonic_env(monkeypatch):
    from bittensor_wallet import Keypair

    mnemonic = Keypair.generate_mnemonic()
    monkeypatch.setenv("MV_TEST_MNEMONIC", mnemonic)
    identity = resolve_identity(parse(["--mnemonic-env", "MV_TEST_MNEMONIC"]))
    assert identity.ss58_address == Keypair.create_from_mnemonic(mnemonic).ss58_address


def test_empty_mnemonic_env_is_an_error(monkeypatch):
    monkeypatch.delenv("MV_TEST_MISSING", raising=False)
    with pytest.raises(WalletError, match="empty or unset"):
        resolve_identity(parse(["--mnemonic-env", "MV_TEST_MISSING"]))


def test_hotkey_file_round_trip(tmp_path):
    from bittensor_wallet import Keypair

    keypair = Keypair.create_from_uri("//Bob")
    path = tmp_path / "hotkey"
    path.write_text(
        json.dumps(
            {
                "secretPhrase": None,
                "secretSeed": "0x" + bytes(32).hex(),
                "ss58Address": keypair.ss58_address,
            }
        ),
        encoding="utf-8",
    )
    # The declared address does not match the seed -- that must be caught.
    with pytest.raises(WalletError, match="key mismatch"):
        resolve_identity(parse(["--hotkey-file", str(path)]))


def test_hotkey_file_without_a_secret_is_an_error(tmp_path):
    path = tmp_path / "hotkey"
    path.write_text(json.dumps({"ss58Address": ALICE}), encoding="utf-8")
    with pytest.raises(WalletError, match="no signing secret"):
        resolve_identity(parse(["--hotkey-file", str(path)]))


def test_encrypted_hotkey_file_gets_an_actionable_error(tmp_path):
    path = tmp_path / "hotkey"
    path.write_bytes(b"$NACLsomethingencrypted")
    with pytest.raises(WalletError, match="encrypted hotkey"):
        resolve_identity(parse(["--hotkey-file", str(path)]))


def test_missing_wallet_names_the_btcli_command(tmp_path):
    from mockvalidator.wallet import load_from_wallet

    with pytest.raises(WalletError, match="btcli wallet new_hotkey"):
        load_from_wallet("nope", "default", str(tmp_path))


def test_btcli_style_flags_are_accepted():
    args = parse(["--wallet.name", "vali", "--wallet.hotkey", "hk"])
    assert args.wallet_name == "vali"
    assert args.wallet_hotkey == "hk"


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
def test_defaults_match_the_production_validator():
    config = build_config(parse([]))
    assert config.deadline_s == 300.0
    assert config.dispatch_concurrency == 256
    assert config.send_concurrency == 32
    assert config.max_response_bytes == 128_000
    assert config.problem_id_mode == "derived"
    assert config.attempts == 1
    assert config.verify_responses is True


def test_no_public_examples_wins_over_max():
    config = build_config(parse(["--no-public-examples", "--max-public-examples", "5"]))
    assert config.max_public_examples == 0


def test_no_verify_disables_response_checks():
    assert build_config(parse(["--no-verify"])).verify_responses is False


def test_concurrency_is_floored_at_one():
    config = build_config(parse(["--dispatch-concurrency", "0", "--send-concurrency", "-3"]))
    assert config.dispatch_concurrency == 1
    assert config.send_concurrency == 1


# --------------------------------------------------------------------------- #
# Dry run
# --------------------------------------------------------------------------- #
def test_dry_run_shows_the_request_and_sends_nothing(capsys):
    code = main(
        [
            "--uri", "//Alice",
            "--miners", "miners/miners.sample.json",
            "--problems", "problems",
            "--problem-id", "two-sum-indices",
            "--dry-run",
        ]
    )
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert "POST http://" in out
    assert "/solve" in out
    assert "Epistula-Request-Signature" in out
    assert "Epistula-Signed-For" in out
    assert '"entrypoint":"two_sum_indices"' in out
    assert "4 miner(s)" in out
    # The hidden-test field must not appear anywhere in the outgoing body.
    assert '"tests"' not in out


def test_dry_run_reports_the_real_id_mode(capsys):
    main(
        [
            "--uri", "//Alice",
            "--miners", "miners/miners.sample.json",
            "--problems", "problems",
            "--problem-id", "two-sum-indices",
            "--problem-id-mode", "real",
            "--dry-run",
        ]
    )
    assert '"problem_id":"two-sum-indices"' in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# Error paths
# --------------------------------------------------------------------------- #
def test_missing_miner_file_exits_with_a_config_error(capsys):
    code = main(["--uri", "//Alice", "--miners", "nope.json", "--problems", "problems"])
    assert code == EXIT_CONFIG_ERROR
    assert "not found" in capsys.readouterr().err


def test_missing_problem_path_exits_with_a_config_error(capsys):
    code = main(
        ["--uri", "//Alice", "--miners", "miners/miners.sample.json", "--problems", "nope"]
    )
    assert code == EXIT_CONFIG_ERROR
    assert "not found" in capsys.readouterr().err


def test_no_key_exits_with_a_config_error(capsys):
    assert main(["--miners", "miners/miners.sample.json"]) == EXIT_CONFIG_ERROR
    assert "no signing key" in capsys.readouterr().err


def test_filtering_every_miner_out_is_a_config_error(capsys):
    code = main(
        [
            "--uri", "//Alice",
            "--miners", "miners/miners.sample.json",
            "--problems", "problems",
            "--miner-uid", "9999",
        ]
    )
    assert code == EXIT_CONFIG_ERROR
    assert "no miners left" in capsys.readouterr().err


def test_help_lists_the_exit_codes(capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--help"])
    out = capsys.readouterr().out
    assert "exit codes:" in out
    assert "no miner returned a solution" in out
