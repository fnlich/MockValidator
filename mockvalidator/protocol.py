"""Hone/RLVR wire protocol: task models + Epistula-v2 request signing.

This is a byte-faithful reimplementation of the subnet's validator<->miner
contract. Anything a real miner checks, this module reproduces exactly:

* ``TaskRequest``     -- validator -> miner, serialized with pydantic's compact
  JSON. Field order is part of the contract only insofar as the *exact bytes we
  send* are the bytes we hash; miners re-hash the body they received, so any
  serialization is fine as long as we sign what we transmit. We keep the
  upstream field order anyway so captured traffic diffs cleanly.
* ``SolutionPayload`` -- miner -> validator, the candidate solution.

Signing follows Epistula v2 (BitMind SN34 layout), which the subnet adopted:

    Epistula-Version            -> "2"
    Epistula-Timestamp          -> ms since epoch
    Epistula-Uuid               -> per-request nonce
    Epistula-Signed-By          -> signer hotkey (ss58)
    Epistula-Signed-For         -> recipient hotkey (the miner's ss58)
    Epistula-Request-Signature  -> "0x" + hex(sr25519 sign over
                                   "{sha256(body)}.{uuid}.{timestamp}.{signed_for}")

Two details are load-bearing and easy to get wrong:

1. The signature covers the *hex digest string*, not the raw body. The message
   is a plain ``str``; ``Keypair.sign`` UTF-8 encodes it.
2. ``Epistula-Signed-For`` must be the target miner's hotkey. A miner verifies
   with ``expected_signed_for=<its own hotkey>`` and answers 401 otherwise, so a
   request signed for miner A is worthless when sent to miner B.

Verification is fail-closed in the same way upstream is: a signer that looks
like a real ss58 address is only ever checked with real sr25519 crypto. The
HMAC path exists solely so the protocol round-trips in environments with no
substrate stack (opaque, non-ss58 signer ids), and is refused outright when the
crypto stack is present.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections import OrderedDict
from typing import Any, Literal, Mapping, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

# --------------------------------------------------------------------------- #
# Guarded crypto import.
#
# Modern bittensor (>=8) ships the Rust-backed `bittensor_wallet` Keypair and no
# longer depends on `substrateinterface`. Try every known provider; all expose
# the same Keypair(ss58_address=...).verify() API.
# --------------------------------------------------------------------------- #
_Keypair = None  # type: ignore[assignment]
for _provider in ("bittensor_wallet", "substrateinterface", "bittensor"):
    try:
        _Keypair = getattr(__import__(_provider), "Keypair")
        break
    except Exception:  # noqa: BLE001 - any import failure -> try the next
        _Keypair = None  # type: ignore[assignment]
_HAVE_CRYPTO = _Keypair is not None

EPISTULA_VERSION = "2"
PROMPT_VARIANT_SPACE = 2**31

#: Miners accept a signature only inside this window (upstream default). We use
#: it to decide when a signature has aged out before it ever hit the wire.
DEFAULT_ALLOWED_DELTA_MS = 8000

#: The six headers a miner reads off a response. Kept in one place so the
#: dispatcher and the stub miner cannot drift apart.
EPISTULA_HEADERS = (
    "Epistula-Version",
    "Epistula-Timestamp",
    "Epistula-Uuid",
    "Epistula-Signed-By",
    "Epistula-Signed-For",
    "Epistula-Request-Signature",
)

_FALLBACK_NAMESPACE = b"rlvr-epistula-fallback-v1"


# --------------------------------------------------------------------------- #
# Wire models
# --------------------------------------------------------------------------- #
class TestCase(BaseModel):
    """One public example: call ``entrypoint(*args, **kwargs)`` -> ``expected``.

    Extra keys (e.g. the ``name`` label used in the upstream ``cases.json``
    fixtures) are ignored rather than rejected, and are dropped on the wire --
    exactly how a real validator forwards them.
    """

    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    expected: Any = None


class TaskRequest(BaseModel):
    """Validator -> miner. Exactly what a solver is allowed to see.

    Hidden evaluation cases are deliberately absent; only ``public_examples``
    ship. The constraints mirror upstream so we reject a malformed problem here
    instead of collecting a fleet of HTTP 400s.
    """

    model_config = ConfigDict(extra="forbid")

    problem_id: str = Field(min_length=1, max_length=256)
    language: Literal["python", "rust"]
    statement: str = Field(min_length=1, max_length=500_000)
    entrypoint: str = Field(
        min_length=1,
        max_length=256,
        pattern=r"^[A-Za-z_][A-Za-z0-9_]*$",
    )
    public_examples: list[TestCase] = Field(default_factory=list, max_length=1000)
    deadline_s: float = Field(default=60.0, gt=0.0, le=3600.0)
    prompt_variant: int = Field(default=0, ge=0, le=PROMPT_VARIANT_SPACE - 1)


class SolutionPayload(BaseModel):
    """Miner -> validator. The candidate solution to a ``TaskRequest``."""

    model_config = ConfigDict(extra="forbid")

    problem_id: str = Field(min_length=1, max_length=256)
    code: str
    raw_response: str = ""


# --------------------------------------------------------------------------- #
# Signing helpers
# --------------------------------------------------------------------------- #
def body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def signing_message(digest: str, uuid: str, timestamp: int, signed_for: str) -> str:
    """The exact string that gets signed. Order and dots are part of the wire."""
    return f"{digest}.{uuid}.{timestamp}.{signed_for}"


def _hmac_key(signed_by: str) -> bytes:
    return hashlib.sha256(_FALLBACK_NAMESPACE + signed_by.encode("utf-8")).digest()


def _hmac_sign(signed_by: str, message: str) -> str:
    digest = hmac.new(_hmac_key(signed_by), message.encode("utf-8"), hashlib.sha256)
    return "0x" + digest.hexdigest()


def keypair_address(hotkey: Any) -> str:
    """Best-effort address extraction from a Keypair, wallet, or plain string."""
    if hotkey is None:
        return ""
    if isinstance(hotkey, str):
        return hotkey
    inner = getattr(hotkey, "hotkey", None)
    if inner is not None and inner is not hotkey:
        return keypair_address(inner)
    addr = getattr(hotkey, "ss58_address", None)
    if addr:
        return str(addr)
    return str(hotkey)


def sign_message(
    hotkey: Any,
    body: bytes,
    signed_for: Optional[str] = None,
    *,
    timestamp_ms: Optional[int] = None,
) -> dict[str, str]:
    """Produce Epistula headers for ``body``.

    Args:
        hotkey: a ``Keypair`` (live), a wallet-like object exposing ``.hotkey``,
            or a plain string id (HMAC fallback only).
        body: the raw request bytes being signed.
        signed_for: recipient hotkey. For a miner request this is mandatory in
            practice -- see the module docstring.
        timestamp_ms: override the clock. Tests only.

    Signing is deliberately cheap and done as late as possible: the timestamp
    starts aging the moment this returns.
    """
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes")

    timestamp = timestamp_ms if timestamp_ms is not None else round(time.time() * 1000)
    uuid = str(uuid4())
    digest = body_hash(bytes(body))
    signed_for = signed_for or ""
    signed_by = keypair_address(hotkey)
    message = signing_message(digest, uuid, timestamp, signed_for)

    # A wallet is not itself a signer -- its `.hotkey` Keypair is. Unwrap so a
    # wallet uses real crypto instead of silently dropping to HMAC (which a live
    # peer rejects, since Signed-By would be a real ss58).
    signer = hotkey
    inner = getattr(signer, "hotkey", None)
    if inner is not None and inner is not signer and hasattr(inner, "sign"):
        signer = inner

    if _HAVE_CRYPTO and not isinstance(signer, str) and hasattr(signer, "sign"):
        signature = "0x" + signer.sign(message).hex()
    else:
        signature = _hmac_sign(signed_by, message)

    return {
        "Epistula-Version": EPISTULA_VERSION,
        "Epistula-Timestamp": str(timestamp),
        "Epistula-Uuid": uuid,
        "Epistula-Signed-By": signed_by,
        "Epistula-Signed-For": signed_for,
        "Epistula-Request-Signature": signature,
    }


def verify_signature(
    headers: Mapping[str, str],
    body: bytes,
    *,
    allowed_delta_ms: int = DEFAULT_ALLOWED_DELTA_MS,
    now_ms: Optional[int] = None,
    expected_signed_for: Optional[str] = None,
) -> bool:
    """Verify Epistula headers against ``body``. See module docstring."""
    if not isinstance(body, (bytes, bytearray)):
        return False
    try:
        version = headers["Epistula-Version"]
        signature = headers["Epistula-Request-Signature"]
        timestamp = int(headers["Epistula-Timestamp"])
        uuid = headers["Epistula-Uuid"]
        signed_by = headers["Epistula-Signed-By"]
    except (KeyError, TypeError, ValueError):
        return False

    signed_for = headers.get("Epistula-Signed-For", "") or ""
    if (
        version != EPISTULA_VERSION
        or not isinstance(signature, str)
        or not isinstance(signed_by, str)
        or not signed_by
        or not isinstance(uuid, str)
        or not uuid
        or allowed_delta_ms < 0
    ):
        return False

    if expected_signed_for and signed_for != expected_signed_for:
        return False

    now = now_ms if now_ms is not None else round(time.time() * 1000)
    if timestamp + allowed_delta_ms < now:
        return False
    if timestamp - allowed_delta_ms > now:
        return False

    message = signing_message(body_hash(bytes(body)), uuid, timestamp, signed_for)

    # A real-looking ss58 signer MUST be checked with real crypto. Never let a
    # peer downgrade to the HMAC path by claiming an ss58 Signed-By.
    if looks_like_ss58(signed_by):
        if not (_HAVE_CRYPTO and signature.startswith("0x")):
            return False
        try:
            keypair = _Keypair(ss58_address=signed_by)  # type: ignore[call-arg,misc]
            return bool(keypair.verify(message, bytes.fromhex(signature[2:])))
        except Exception:  # noqa: BLE001 - fail closed, never fall back to HMAC
            return False

    if _HAVE_CRYPTO:
        return False
    return hmac.compare_digest(_hmac_sign(signed_by, message), signature)


def looks_like_ss58(value: str) -> bool:
    """Heuristic: ss58 addresses are base58, ~46-49 chars, no '0x' prefix."""
    alphabet = frozenset(
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    )
    return (
        isinstance(value, str)
        and 46 <= len(value) <= 49
        and not value.startswith("0x")
        and all(char in alphabet for char in value)
    )


def crypto_available() -> bool:
    """True if a real substrate/bittensor signing stack is importable."""
    return _HAVE_CRYPTO


# --------------------------------------------------------------------------- #
# Replay defense (used by the local stub miner, not by the validator itself)
# --------------------------------------------------------------------------- #
class NonceCache:
    """Bounded, time-windowed cache of seen Epistula-Uuids.

    A signature stays valid for ``window_ms`` of clock skew -- exactly the window
    in which a captured request would still pass the timestamp check -- so each
    uuid is remembered for that long. Thread-safe.
    """

    def __init__(self, window_ms: int = DEFAULT_ALLOWED_DELTA_MS, max_entries: int = 100_000):
        self.window_ms = max(0, int(window_ms))
        self.max_entries = max(1, int(max_entries))
        self._seen: "OrderedDict[str, int]" = OrderedDict()
        self._lock = threading.Lock()

    def _prune(self, now_ms: int) -> None:
        cutoff = now_ms - self.window_ms
        while self._seen:
            _uuid, ts = next(iter(self._seen.items()))
            if ts < cutoff:
                self._seen.popitem(last=False)
            else:
                break

    def check_and_add(self, uuid: str, now_ms: Optional[int] = None) -> bool:
        """Record a fresh UUID, rejecting replays and capacity saturation."""
        if not isinstance(uuid, str) or not uuid:
            return False
        now = now_ms if now_ms is not None else round(time.time() * 1000)
        with self._lock:
            self._prune(now)
            if uuid in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                return False
            self._seen[uuid] = now
            return True
