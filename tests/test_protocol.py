"""Signing and verification: the part a real miner checks first."""

from __future__ import annotations

import time

import pytest

from mockvalidator.protocol import (
    NonceCache,
    SolutionPayload,
    TaskRequest,
    TestCase as WireTestCase,
    crypto_available,
    looks_like_ss58,
    sign_message,
    verify_signature,
)

pytestmark = pytest.mark.skipif(
    not crypto_available(), reason="no sr25519 stack installed"
)


def keypair(uri: str):
    from bittensor_wallet import Keypair

    return Keypair.create_from_uri(uri)


class WalletLike:
    """Mimics a bittensor Wallet: has .hotkey but no .sign of its own."""

    def __init__(self, inner):
        self.hotkey = inner


def test_sign_verify_roundtrip():
    alice = keypair("//Alice")
    body = b'{"problem_id":"p1"}'
    headers = sign_message(alice, body, signed_for="miner-hk")
    assert headers["Epistula-Signed-By"] == alice.ss58_address
    assert headers["Epistula-Version"] == "2"
    assert headers["Epistula-Request-Signature"].startswith("0x")
    assert verify_signature(headers, body, expected_signed_for="miner-hk") is True


def test_tampered_body_fails():
    headers = sign_message(keypair("//Bob"), b"original")
    assert verify_signature(headers, b"tampered") is False


def test_wallet_like_signs_with_real_crypto():
    """A Wallet must sign via its hotkey, not silently drop to HMAC."""
    charlie = keypair("//Charlie")
    body = b"payload"
    headers = sign_message(WalletLike(charlie), body, signed_for="rcpt")
    assert headers["Epistula-Signed-By"] == charlie.ss58_address
    # An HMAC signature would not verify against the real ss58 key.
    assert verify_signature(headers, body, expected_signed_for="rcpt") is True


def test_claimed_signer_must_match():
    alice, bob = keypair("//Alice"), keypair("//Bob")
    headers = sign_message(alice, b"x")
    headers["Epistula-Signed-By"] = bob.ss58_address
    assert verify_signature(headers, b"x") is False


def test_recipient_binding_is_enforced():
    """A request signed for miner A is worthless when verified by miner B."""
    headers = sign_message(keypair("//Alice"), b"x", signed_for="miner-A")
    assert verify_signature(headers, b"x", expected_signed_for="miner-A") is True
    assert verify_signature(headers, b"x", expected_signed_for="miner-B") is False


def test_stale_signature_is_rejected():
    now = round(time.time() * 1000)
    headers = sign_message(keypair("//Alice"), b"x", timestamp_ms=now - 20_000)
    assert verify_signature(headers, b"x", now_ms=now) is False
    assert verify_signature(headers, b"x", now_ms=now, allowed_delta_ms=30_000) is True


def test_future_signature_is_rejected():
    """Clock skew in the other direction fails too."""
    now = round(time.time() * 1000)
    headers = sign_message(keypair("//Alice"), b"x", timestamp_ms=now + 20_000)
    assert verify_signature(headers, b"x", now_ms=now) is False


def test_missing_headers_fail_closed():
    """Every header the signature covers is mandatory.

    Epistula-Signed-For is the exception: it defaults to the empty string, so
    dropping it is indistinguishable from signing for nobody -- which is exactly
    what happened here. The next test covers the case where it carried a value.
    """
    headers = sign_message(keypair("//Alice"), b"x")
    for name in list(headers):
        if name == "Epistula-Signed-For":
            continue
        broken = dict(headers)
        del broken[name]
        assert verify_signature(broken, b"x") is False, f"{name} was not required"


def test_dropping_a_populated_signed_for_breaks_verification():
    headers = sign_message(keypair("//Alice"), b"x", signed_for="miner-A")
    del headers["Epistula-Signed-For"]
    assert verify_signature(headers, b"x") is False


def test_hmac_downgrade_is_refused():
    """An attacker must not force the cheap path by claiming an ss58 signer."""
    from mockvalidator.protocol import _hmac_sign, signing_message, body_hash

    alice = keypair("//Alice")
    body = b"x"
    headers = sign_message(alice, body)
    message = signing_message(
        body_hash(body),
        headers["Epistula-Uuid"],
        int(headers["Epistula-Timestamp"]),
        "",
    )
    headers["Epistula-Request-Signature"] = _hmac_sign(alice.ss58_address, message)
    assert verify_signature(headers, body) is False


def test_looks_like_ss58():
    assert looks_like_ss58(keypair("//Alice").ss58_address)
    assert not looks_like_ss58("0xdeadbeef")
    assert not looks_like_ss58("short")
    assert not looks_like_ss58("0O")  # base58 excludes 0 and O


# --------------------------------------------------------------------------- #
# Wire models
# --------------------------------------------------------------------------- #
def test_task_request_hides_hidden_tests():
    """Only public_examples may cross the wire."""
    task = TaskRequest(
        problem_id="p1",
        language="python",
        statement="do a thing",
        entrypoint="solve",
        public_examples=[WireTestCase(args=[1], expected=2)],
    )
    payload = task.model_dump_json()
    assert '"tests"' not in payload
    assert '"public_examples":[{"args":[1],"kwargs":{},"expected":2}]' in payload


def test_task_request_rejects_bad_entrypoint():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        TaskRequest(
            problem_id="p", language="python", statement="s", entrypoint="9bad"
        )


def test_test_case_drops_unknown_keys():
    """cases.json carries a 'name' label that must not reach the wire."""
    case = WireTestCase.model_validate({"args": [1], "expected": 2, "name": "label"})
    assert "name" not in case.model_dump_json()


def test_solution_payload_rejects_extra_fields():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        SolutionPayload.model_validate(
            {"problem_id": "p", "code": "x", "surprise": 1}
        )


# --------------------------------------------------------------------------- #
# Replay defense
# --------------------------------------------------------------------------- #
def test_nonce_cache_rejects_replays():
    cache = NonceCache(window_ms=1000)
    assert cache.check_and_add("uuid-1", now_ms=0) is True
    assert cache.check_and_add("uuid-1", now_ms=0) is False


def test_nonce_cache_forgets_after_the_window():
    cache = NonceCache(window_ms=1000)
    assert cache.check_and_add("uuid-1", now_ms=0) is True
    assert cache.check_and_add("uuid-1", now_ms=5000) is True


def test_nonce_cache_fails_closed_when_full():
    cache = NonceCache(window_ms=1000, max_entries=1)
    assert cache.check_and_add("a", now_ms=0) is True
    assert cache.check_and_add("b", now_ms=0) is False
