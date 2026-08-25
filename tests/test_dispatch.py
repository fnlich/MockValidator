"""End-to-end transport tests against the real stub miner over ASGI.

These exercise the actual signing path, the actual verification path, and every
rejection a live miner can produce -- without a socket.
"""

from __future__ import annotations

import pytest

from mockvalidator.dispatch import (
    DispatchConfig,
    Outcome,
    SendGate,
    derive_request_id,
    dispatch_problem,
    solve_miner,
    wire_problem_id,
)
from mockvalidator.miners import Miner
from mockvalidator.protocol import crypto_available

from conftest import make_app_and_client, make_client, stub_args

pytestmark = pytest.mark.skipif(
    not crypto_available(), reason="no sr25519 stack installed"
)


async def query(miner, problem, keypairs, config, **stub_overrides):
    """Run one signed exchange against a stub miner configured per test."""
    async with make_client(stub_args(**stub_overrides)) as client:
        return await solve_miner(
            client=client,
            miner=miner,
            problem=problem,
            keypair=keypairs["validator"],
            validator_hotkey=keypairs["validator"].ss58_address,
            config=config,
            gate=SendGate(config.send_concurrency),
        )


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #
async def test_signed_roundtrip(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config)
    assert result.outcome == Outcome.OK
    assert result.http_status == 200
    assert result.signature_verified is True
    assert result.signed_by_matches_miner is True
    assert result.problem_id_echo_ok is True
    assert "def solve" in result.code
    assert result.response_signed_for == keypairs["validator"].ss58_address
    assert result.request_bytes > 0
    assert result.response_bytes > 0
    assert result.latency_ms > 0
    assert result.ok


async def test_hidden_tests_never_cross_the_wire(miner, problem, keypairs, config):
    """The miner only ever sees public examples -- asserted on what it received."""
    app, client = make_app_and_client(stub_args())
    async with client:
        result = await solve_miner(
            client=client,
            miner=miner,
            problem=problem,
            keypair=keypairs["validator"],
            validator_hotkey=keypairs["validator"].ss58_address,
            config=config,
            gate=SendGate(4),
        )

    assert result.outcome == Outcome.OK
    assert len(app.state.received) == 1
    sent = app.state.received[0]
    assert set(sent) == {
        "problem_id", "language", "statement", "entrypoint",
        "public_examples", "deadline_s", "prompt_variant",
    }
    assert "tests" not in sent
    assert sent["public_examples"] == [{"args": [1, 2], "kwargs": {}, "expected": 3}]
    assert sent["deadline_s"] == config.deadline_s


# --------------------------------------------------------------------------- #
# Authorization and authentication
# --------------------------------------------------------------------------- #
async def test_permit_policy_rejects_an_unlisted_signer(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config, require_permit=True, allow=[])
    assert result.outcome == Outcome.HTTP_ERROR
    assert result.http_status == 403
    assert result.miner_error == "unauthorized signer"
    assert not result.ok


async def test_permit_policy_admits_an_allowed_signer(miner, problem, keypairs, config):
    result = await query(
        miner, problem, keypairs, config,
        require_permit=True, allow=[keypairs["validator"].ss58_address],
    )
    assert result.outcome == Outcome.OK


async def test_wrong_recipient_hotkey_is_a_401(problem, keypairs, config):
    """Signing for the wrong miner is rejected however good the signature is."""
    from bittensor_wallet import Keypair

    wrong = Miner(
        hotkey=Keypair.create_from_uri("//Bob").ss58_address,
        ip="miner.test",
        port=80,
        uid=1,
    )
    result = await query(wrong, problem, keypairs, config)
    assert result.http_status == 401
    assert result.miner_error == "invalid signature"
    assert result.signed_age_s is not None and result.signed_age_s < 8.0


async def test_replayed_uuid_is_a_409(miner, problem, keypairs, config):
    """The nonce cache rejects a captured request replayed inside its window."""
    from mockvalidator.protocol import sign_message

    body = problem.to_task_request(
        wire_problem_id="p", deadline_s=config.deadline_s
    ).model_dump_json().encode("utf-8")
    headers = sign_message(keypairs["validator"], body, signed_for=miner.hotkey)
    headers["Content-Type"] = "application/json"

    async with make_client(stub_args()) as client:
        first = await client.post(miner.solve_url, content=body, headers=headers)
        second = await client.post(miner.solve_url, content=body, headers=headers)

    assert first.status_code == 200
    assert second.status_code == 409
    assert second.json()["error"] == "replayed request"


# --------------------------------------------------------------------------- #
# Response validation
# --------------------------------------------------------------------------- #
async def test_unsigned_response_is_recorded_but_flagged(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config, unsigned=True)
    assert result.outcome == Outcome.OK_UNVERIFIED
    assert result.signature_verified is False
    assert "no Epistula headers" in result.signature_detail
    # The code is still captured -- a validator would drop it, we keep it.
    assert result.code


async def test_response_signed_by_the_wrong_key_is_flagged(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config, wrong_signer=True)
    assert result.outcome == Outcome.OK_UNVERIFIED
    assert result.signature_verified is False
    assert result.signed_by_matches_miner is False
    assert "expected the miner hotkey" in result.signature_detail


async def test_mismatched_problem_id_is_rejected(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config, wrong_problem_id=True)
    assert result.outcome == Outcome.ID_MISMATCH
    assert result.problem_id_echo_ok is False
    assert not result.ok


async def test_non_payload_body_is_rejected(miner, problem, keypairs, config):
    result = await query(miner, problem, keypairs, config, garbage=True)
    assert result.outcome == Outcome.INVALID_PAYLOAD
    assert "not a SolutionPayload" in result.error


async def test_oversized_response_is_refused(miner, problem, keypairs, config):
    small = DispatchConfig(
        deadline_s=10.0, send_concurrency=4, max_response_bytes=256
    )
    result = await query(miner, problem, keypairs, small, oversize=4096)
    assert result.outcome == Outcome.OVERSIZE
    assert "byte cap" in result.error


async def test_verification_can_be_disabled(miner, problem, keypairs):
    relaxed = DispatchConfig(deadline_s=10.0, send_concurrency=4, verify_responses=False)
    result = await query(miner, problem, keypairs, relaxed, unsigned=True)
    assert result.outcome == Outcome.OK
    assert result.signature_verified is None


# --------------------------------------------------------------------------- #
# Retries
# --------------------------------------------------------------------------- #
async def test_server_errors_are_retried(miner, problem, keypairs):
    retrying = DispatchConfig(
        deadline_s=10.0, send_concurrency=4, attempts=3, retry_backoff_s=0.0
    )
    result = await query(miner, problem, keypairs, retrying, fail_with=500)
    assert result.http_status == 500
    assert len(result.attempts) == 3


async def test_client_errors_are_not_retried_by_default(miner, problem, keypairs):
    """Retrying a 403 just spends someone else's rate limit."""
    retrying = DispatchConfig(
        deadline_s=10.0, send_concurrency=4, attempts=3, retry_backoff_s=0.0
    )
    result = await query(miner, problem, keypairs, retrying, fail_with=403)
    assert result.http_status == 403
    assert len(result.attempts) == 1


async def test_retry_on_error_retries_a_403(miner, problem, keypairs):
    retrying = DispatchConfig(
        deadline_s=10.0, send_concurrency=4, attempts=2,
        retry_on="error", retry_backoff_s=0.0,
    )
    result = await query(miner, problem, keypairs, retrying, fail_with=403)
    assert len(result.attempts) == 2


# --------------------------------------------------------------------------- #
# Fan-out
# --------------------------------------------------------------------------- #
async def test_fan_out_preserves_miner_order(problem, keypairs, config):
    """Results come back in list order so two runs diff cleanly."""
    from bittensor_wallet import Keypair

    dave = Keypair.create_from_uri("//Dave").ss58_address
    miners = [
        Miner(hotkey=dave, ip="miner.test", port=80, uid=uid) for uid in (5, 1, 9)
    ]
    async with make_client(stub_args()) as client:
        results = await dispatch_problem(
            client=client,
            miners=miners,
            problem=problem,
            keypair=keypairs["validator"],
            validator_hotkey=keypairs["validator"].ss58_address,
            config=config,
        )
    assert [result.uid for result in results] == [5, 1, 9]
    assert all(result.outcome == Outcome.OK for result in results)


async def test_each_miner_gets_a_distinct_wire_id(problem, keypairs, config):
    """Derived ids are per-(challenge, uid, hotkey), so bodies differ per miner."""
    from bittensor_wallet import Keypair

    dave = Keypair.create_from_uri("//Dave").ss58_address
    miners = [Miner(hotkey=dave, ip="miner.test", port=80, uid=uid) for uid in (1, 2)]
    async with make_client(stub_args()) as client:
        results = await dispatch_problem(
            client=client,
            miners=miners,
            problem=problem,
            keypair=keypairs["validator"],
            validator_hotkey=keypairs["validator"].ss58_address,
            config=config,
        )
    assert results[0].wire_problem_id != results[1].wire_problem_id
    assert all(result.outcome == Outcome.OK for result in results)


# --------------------------------------------------------------------------- #
# Request-id derivation
# --------------------------------------------------------------------------- #
def test_derive_request_id_matches_upstream():
    """Pinned against the subnet's own derivation, byte for byte."""
    import hashlib

    expected = hashlib.sha256(
        b"rlvr-challenge-v1\x00chal-1\x004\x00hotkey-x"
    ).hexdigest()
    assert derive_request_id("chal-1", 4, "hotkey-x") == expected


def test_derive_request_id_is_deterministic_and_per_miner():
    assert derive_request_id("c", 1, "hk") == derive_request_id("c", 1, "hk")
    assert derive_request_id("c", 1, "hk") != derive_request_id("c", 2, "hk")
    assert derive_request_id("c", 1, "hk") != derive_request_id("c", 1, "hk2")


def test_wire_problem_id_modes(problem, miner):
    assert wire_problem_id(problem, miner, "real") == problem.problem_id
    assert wire_problem_id(problem, miner, "derived") == derive_request_id(
        problem.problem_id, miner.uid, miner.hotkey
    )
    first = wire_problem_id(problem, miner, "uuid")
    assert first != wire_problem_id(problem, miner, "uuid")
    assert len(first) == 32


# --------------------------------------------------------------------------- #
# Send gate
# --------------------------------------------------------------------------- #
async def test_send_gate_releases_slots():
    gate = SendGate(1)
    permit = await gate.acquire()
    permit.release()
    permit.release()  # idempotent; a double release must not over-fill the gate
    second = await gate.acquire()
    second.release()


def test_send_gate_rejects_bad_capacity():
    for bad in (0, -1, True):
        with pytest.raises(ValueError):
            SendGate(bad)
