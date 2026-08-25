"""Shared fixtures: a real in-process miner reachable over ASGI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mockvalidator.dispatch import DispatchConfig  # noqa: E402
from mockvalidator.miners import Miner  # noqa: E402
from mockvalidator.problems import Problem  # noqa: E402
from mockvalidator.protocol import TestCase  # noqa: E402

MINER_URI = "//Dave"
VALIDATOR_URI = "//Alice"


def stub_args(**overrides) -> argparse.Namespace:
    """Default stub-miner options, overridable per test."""
    defaults = dict(
        uri=MINER_URI,
        host="127.0.0.1",
        port=8091,
        max_request_bytes=1_000_000,
        require_permit=False,
        allow=[],
        fail_with=None,
        delay=0.0,
        unsigned=False,
        wrong_signer=False,
        wrong_problem_id=False,
        garbage=False,
        oversize=None,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


@pytest.fixture
def keypairs():
    from bittensor_wallet import Keypair

    return {
        "validator": Keypair.create_from_uri(VALIDATOR_URI),
        "miner": Keypair.create_from_uri(MINER_URI),
    }


@pytest.fixture
def problem() -> Problem:
    return Problem(
        problem_id="sum-two",
        language="python",
        statement="Implement add(a, b) returning a + b.",
        entrypoint="add",
        public_examples=[TestCase(args=[1, 2], expected=3)],
        source="<test>",
    )


@pytest.fixture
def miner(keypairs) -> Miner:
    return Miner(hotkey=keypairs["miner"].ss58_address, ip="miner.test", port=80, uid=4)


@pytest.fixture
def config() -> DispatchConfig:
    return DispatchConfig(deadline_s=10.0, dispatch_concurrency=4, send_concurrency=4)


def make_app_and_client(args: argparse.Namespace):
    """An in-process stub miner plus a client wired to it."""
    import httpx

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    from stub_miner import build_app

    app = build_app(args)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://miner.test",
        timeout=30.0,
    )
    return app, client


def make_client(args: argparse.Namespace):
    """An httpx client wired straight to an in-process stub miner."""
    return make_app_and_client(args)[1]
