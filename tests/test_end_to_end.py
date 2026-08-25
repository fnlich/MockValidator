"""Full integration: the real CLI against a real stub miner over a real socket.

The ASGI tests bypass HTTP framing entirely. This one goes through uvicorn, so
it also covers the streaming request body, the explicit Content-Length, and the
report files the run produces.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest

from mockvalidator.protocol import crypto_available

from conftest import stub_args

pytestmark = pytest.mark.skipif(
    not crypto_available(), reason="no sr25519 stack installed"
)

MINER_HOTKEY_URI = "//Dave"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class LiveMiner:
    """Runs the stub miner under uvicorn on a real port for the test's duration."""

    def __init__(self, **overrides):
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
        from stub_miner import build_app

        self.port = free_port()
        self.args = stub_args(port=self.port, **overrides)
        self.app = build_app(self.args)
        self._server = None
        self._thread = None

    def __enter__(self):
        import uvicorn

        config = uvicorn.Config(
            self.app, host="127.0.0.1", port=self.port, log_level="error"
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if getattr(self._server, "started", False):
                return self
            time.sleep(0.02)
        raise RuntimeError("stub miner did not start")

    def __exit__(self, *exc):
        self._server.should_exit = True
        self._thread.join(timeout=10)


def miners_file(tmp_path: Path, port: int) -> Path:
    from bittensor_wallet import Keypair

    path = tmp_path / "miners.json"
    path.write_text(
        json.dumps(
            [
                {
                    "uid": 0,
                    "hotkey": Keypair.create_from_uri(MINER_HOTKEY_URI).ss58_address,
                    "ip": "127.0.0.1",
                    "port": port,
                }
            ]
        ),
        encoding="utf-8",
    )
    return path


def run_cli(argv: list[str]) -> int:
    from mockvalidator.cli import main

    return main(argv)


def latest_run(out_dir: Path) -> Path:
    runs = sorted(out_dir.iterdir())
    assert runs, f"no run directory under {out_dir}"
    return runs[-1]


def test_full_run_over_a_real_socket(tmp_path):
    out = tmp_path / "results"
    with LiveMiner() as live:
        code = run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--out", str(out),
                "--deadline", "20",
                "--quiet",
            ]
        )

    assert code == 0
    # Three problems reached the miner, each with a distinct derived wire id.
    assert len(live.app.state.received) == 3
    wire_ids = {entry["problem_id"] for entry in live.app.state.received}
    assert len(wire_ids) == 3
    assert {entry["language"] for entry in live.app.state.received} == {"python", "rust"}

    run_dir = latest_run(out)
    report = (run_dir / "report.txt").read_text(encoding="utf-8")
    assert "two-sum-indices" in report
    assert "token-bucket-replay" in report
    assert "200 OK" in report
    assert "All 3 requests returned a solution." in report

    records = [
        json.loads(line)
        for line in (run_dir / "results.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(records) == 3
    assert all(record["outcome"] == "ok" for record in records)
    assert all(record["signature_verified"] is True for record in records)
    assert all(record["http_status"] == 200 for record in records)
    assert all(record["code"] for record in records)

    assert (run_dir / "summary.csv").is_file()
    metadata = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert metadata["totals"]["answered"] == 3
    assert metadata["totals"]["requests"] == 3

    # Raw bodies and extracted source are saved per problem.
    saved = sorted((run_dir / "responses").rglob("*"))
    names = {path.name for path in saved if path.is_file()}
    assert any(name.endswith(".py") for name in names)
    assert any(name.endswith(".rs") for name in names)
    assert any(name.endswith(".json") for name in names)


def test_permit_rejection_is_reported_and_diagnosed(tmp_path):
    """The 403 path a real netuid-5 miner takes for an unpermitted hotkey."""
    out = tmp_path / "results"
    with LiveMiner(require_permit=True, allow=[]) as live:
        code = run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--problem-id", "two-sum-indices",
                "--out", str(out),
                "--quiet",
            ]
        )

    assert code == 3  # ran, but nothing answered
    report = (latest_run(out) / "report.txt").read_text(encoding="utf-8")
    assert "403" in report
    assert "unauthorized signer" in report
    assert "MINER_REQUIRE_VALIDATOR_PERMIT" in report


def test_unreachable_miner_is_reported(tmp_path):
    """A closed port must read as NO-CONNECT, not as a crash."""
    out = tmp_path / "results"
    code = run_cli(
        [
            "--uri", "//Alice",
            "--miners", str(miners_file(tmp_path, free_port())),
            "--problems", "problems",
            "--problem-id", "two-sum-indices",
            "--out", str(out),
            "--connect-timeout", "3",
            "--quiet",
        ]
    )
    assert code == 3
    report = (latest_run(out) / "report.txt").read_text(encoding="utf-8")
    assert "NO-CONNECT" in report
    assert "never reached a miner" in report


def test_real_id_mode_sends_the_true_problem_id(tmp_path):
    out = tmp_path / "results"
    with LiveMiner() as live:
        code = run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--problem-id", "two-sum-indices",
                "--problem-id-mode", "real",
                "--out", str(out),
                "--quiet",
            ]
        )
    assert code == 0
    assert live.app.state.received[0]["problem_id"] == "two-sum-indices"


def test_no_public_examples_flag(tmp_path):
    out = tmp_path / "results"
    with LiveMiner() as live:
        run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--problem-id", "two-sum-indices",
                "--no-public-examples",
                "--out", str(out),
                "--quiet",
            ]
        )
    assert live.app.state.received[0]["public_examples"] == []


def test_slow_miner_times_out_past_deadline_plus_grace(tmp_path):
    """We wait deadline_s + --wire-grace, matching the production validator.

    A miner that answers a little late is therefore still counted; this one
    blows through both budgets.
    """
    out = tmp_path / "results"
    with LiveMiner(delay=6.0) as live:
        code = run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--problem-id", "two-sum-indices",
                "--deadline", "1",
                "--wire-grace", "1",
                "--out", str(out),
                "--quiet",
            ]
        )
    assert code == 3
    record = json.loads(
        (latest_run(out) / "results.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    assert record["outcome"] == "timeout"


def test_reply_inside_the_grace_window_still_counts(tmp_path):
    """The grace exists so a reply landing just past deadline_s is not lost."""
    out = tmp_path / "results"
    with LiveMiner(delay=2.0) as live:
        code = run_cli(
            [
                "--uri", "//Alice",
                "--miners", str(miners_file(tmp_path, live.port)),
                "--problems", "problems",
                "--problem-id", "two-sum-indices",
                "--deadline", "1",
                "--wire-grace", "8",
                "--out", str(out),
                "--quiet",
            ]
        )
    assert code == 0
    record = json.loads(
        (latest_run(out) / "results.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    assert record["outcome"] == "ok"
    assert record["latency_s"] > 1.0
