"""Signed fan-out of one problem to a pool of miners.

Faithful to the real validator's transport, including the parts that exist for
non-obvious reasons:

**Signatures age.** A miner accepts a signature only within +/-8s of its own
clock. If you sign 200 requests up front and the connection pool drains them
over a minute, the tail arrives stale and every one of those miners answers 401
for no reason you can see from the outside. So signing happens *after* a
short-lived send slot is acquired, and the slot is released as soon as the body
reaches the transport -- never held for the miner's think time, which can be
minutes. A request whose body cannot reach the wire within
``SEND_START_BUDGET_S`` is abandoned rather than sent with a doomed signature.

**Each miner gets its own body.** The wire ``problem_id`` is derived per
(challenge, uid, hotkey), so the bytes -- and therefore the signature -- differ
per miner. There is no shared pre-signed payload to reuse.

**Everything is recorded, nothing is discarded.** A real validator drops an
unverifiable response and moves on. This tool keeps it and says exactly which
check failed, because "why did this miner not answer" is the entire question.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional
from uuid import uuid4

import httpx

from .miners import Miner
from .problems import Problem
from .protocol import (
    DEFAULT_ALLOWED_DELTA_MS,
    EPISTULA_HEADERS,
    SolutionPayload,
    TaskRequest,
    sign_message,
    verify_signature,
)

#: How long a signed request may wait for the transport before we give up on it.
#: Upstream uses 6s against an 8s validity window, leaving 2s of margin.
SEND_START_BUDGET_S = 6.0

#: Bytes of a non-200 body we keep for the report.
ERROR_BODY_LIMIT = 2048


class Outcome:
    """Result categories. Ordered roughly best -> worst for report grouping."""

    OK = "ok"
    OK_UNVERIFIED = "ok_unverified"
    ID_MISMATCH = "id_mismatch"
    INVALID_PAYLOAD = "invalid_payload"
    OVERSIZE = "oversize"
    HTTP_ERROR = "http_error"
    TIMEOUT = "timeout"
    TRANSPORT_ERROR = "transport_error"
    SEND_STALLED = "send_stalled"
    DISPATCH_ERROR = "dispatch_error"

    #: Outcomes where the miner produced a usable solution payload.
    SUCCESSFUL = frozenset({OK, OK_UNVERIFIED})


@dataclass
class Attempt:
    """One HTTP exchange. There is more than one only when --attempts > 1."""

    number: int
    outcome: str
    http_status: Optional[int] = None
    latency_ms: float = 0.0
    error: str = ""


@dataclass
class MinerResult:
    """Everything observed for one (problem, miner) pair."""

    problem_id: str
    wire_problem_id: str
    uid: Optional[int]
    hotkey: str
    endpoint: str
    url: str

    outcome: str = Outcome.DISPATCH_ERROR
    http_status: Optional[int] = None
    latency_ms: float = 0.0
    started_at: float = 0.0
    finished_at: float = 0.0

    request_bytes: int = 0
    response_bytes: int = 0

    # Response authentication, split into individual checks so a failure is
    # diagnosable instead of just "invalid".
    signature_verified: Optional[bool] = None
    signature_detail: str = ""
    response_signed_by: str = ""
    response_signed_for: str = ""
    signed_by_matches_miner: Optional[bool] = None
    problem_id_echo_ok: Optional[bool] = None

    # Payload.
    code: str = ""
    raw_response: str = ""
    response_body: str = ""

    # Failure detail.
    error: str = ""
    miner_error: str = ""
    #: For 401s: how long the signature had been alive when it was rejected.
    #: A value comfortably under 8s points at a clock-skew or identity problem
    #: rather than a slow network.
    signed_age_s: Optional[float] = None

    attempts: list[Attempt] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.outcome in Outcome.SUCCESSFUL

    @property
    def code_bytes(self) -> int:
        return len(self.code.encode("utf-8"))

    @property
    def latency_s(self) -> float:
        return self.latency_ms / 1000.0

    def short_hotkey(self, width: int = 18) -> str:
        if len(self.hotkey) <= width:
            return self.hotkey
        keep = max(4, width // 2)
        return f"{self.hotkey[:keep]}..{self.hotkey[-(width - keep - 2):]}"

    def label_for_code(self) -> str:
        """Short identifier used as a heading above a returned solution."""
        uid = f"uid={self.uid}" if self.uid is not None else "uid=?"
        return f"{uid} {self.hotkey[:12]}.. @ {self.endpoint}"

    def status_text(self) -> str:
        """Short status for the report's STATUS column."""
        if self.outcome in Outcome.SUCCESSFUL:
            return "200 OK"
        if self.http_status is not None:
            return str(self.http_status)
        return {
            Outcome.TIMEOUT: "TIMEOUT",
            Outcome.TRANSPORT_ERROR: "NO-CONNECT",
            Outcome.SEND_STALLED: "SEND-STALL",
            Outcome.OVERSIZE: "OVERSIZE",
            Outcome.INVALID_PAYLOAD: "BAD-BODY",
            Outcome.ID_MISMATCH: "ID-MISMATCH",
        }.get(self.outcome, "ERROR")

    def to_dict(self) -> dict[str, Any]:
        return {
            "problem_id": self.problem_id,
            "wire_problem_id": self.wire_problem_id,
            "uid": self.uid,
            "hotkey": self.hotkey,
            "endpoint": self.endpoint,
            "url": self.url,
            "outcome": self.outcome,
            "http_status": self.http_status,
            "latency_ms": round(self.latency_ms, 3),
            "latency_s": round(self.latency_s, 3),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "signature_verified": self.signature_verified,
            "signature_detail": self.signature_detail,
            "response_signed_by": self.response_signed_by,
            "response_signed_for": self.response_signed_for,
            "signed_by_matches_miner": self.signed_by_matches_miner,
            "problem_id_echo_ok": self.problem_id_echo_ok,
            "signed_age_s": self.signed_age_s,
            "code": self.code,
            "code_bytes": self.code_bytes,
            "raw_response": self.raw_response,
            "error": self.error,
            "miner_error": self.miner_error,
            "attempts": [
                {
                    "number": attempt.number,
                    "outcome": attempt.outcome,
                    "http_status": attempt.http_status,
                    "latency_ms": round(attempt.latency_ms, 3),
                    "error": attempt.error,
                }
                for attempt in self.attempts
            ],
        }


@dataclass
class DispatchConfig:
    """Knobs that shape a run. Defaults mirror the production validator."""

    deadline_s: float = 300.0
    dispatch_concurrency: int = 256
    send_concurrency: int = 32
    connect_timeout_s: float = 10.0
    wire_grace_s: float = 10.0
    max_response_bytes: int = 128_000
    max_public_examples: Optional[int] = None
    problem_id_mode: str = "derived"  # derived | uuid | real
    attempts: int = 1
    retry_on: str = "transport"  # transport | error
    retry_backoff_s: float = 2.0
    verify_responses: bool = True
    allowed_delta_ms: int = DEFAULT_ALLOWED_DELTA_MS


# --------------------------------------------------------------------------- #
# Send gating
# --------------------------------------------------------------------------- #
class _SendPermit:
    """One idempotently releasable slot from a :class:`SendGate`."""

    def __init__(self, semaphore: asyncio.BoundedSemaphore):
        self._semaphore = semaphore
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._semaphore.release()


class SendGate:
    """Bounds how many signatures may be waiting to reach the transport."""

    def __init__(self, capacity: int):
        if isinstance(capacity, bool) or int(capacity) != capacity or capacity < 1:
            raise ValueError("send gate capacity must be a positive integer")
        self._semaphore = asyncio.BoundedSemaphore(int(capacity))

    async def acquire(self) -> _SendPermit:
        await self._semaphore.acquire()
        return _SendPermit(self._semaphore)


# --------------------------------------------------------------------------- #
# Request id derivation
# --------------------------------------------------------------------------- #
def derive_request_id(challenge_id: str, uid: int, hotkey: str) -> str:
    """The subnet's per-miner request id: sha256 over challenge, uid, hotkey.

    Byte-identical to the upstream derivation so captured traffic matches.
    """
    material = f"rlvr-challenge-v1\0{challenge_id}\0{int(uid)}\0{hotkey}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def wire_problem_id(problem: Problem, miner: Miner, mode: str) -> str:
    """Pick the ``problem_id`` a given miner sees.

    ``derived`` reproduces the real validator: a per-miner opaque id, so miners
    cannot collude on a shared identifier or recognise a repeated problem.
    ``real`` sends the true id, which makes correlating your own miner's logs
    trivial but is not what production looks like.
    """
    if mode == "real":
        return problem.problem_id
    if mode == "uuid":
        return uuid4().hex
    return derive_request_id(problem.problem_id, miner.uid or 0, miner.hotkey)


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
async def _read_bounded(response: httpx.Response, limit: int) -> Optional[bytes]:
    """Read up to ``limit`` bytes, then fail closed. Mirrors the validator cap."""
    declared = response.headers.get("content-length")
    if declared:
        try:
            if int(declared) < 0 or int(declared) > limit:
                return None
        except ValueError:
            return None
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body.extend(chunk)
        if len(body) > limit:
            return None
    return bytes(body)


def _describe_transport_error(exc: Exception) -> tuple[str, str]:
    """Map an httpx exception to (outcome, human-readable reason).

    Cancellation is deliberately absent: CancelledError is a BaseException, so
    it escapes the caller's ``except Exception`` and the send-stall path sets
    its own outcome.
    """
    if isinstance(exc, httpx.ConnectTimeout):
        return Outcome.TRANSPORT_ERROR, "connect timeout (no TCP handshake)"
    if isinstance(exc, httpx.ReadTimeout):
        return Outcome.TIMEOUT, "read timeout (connected, but no reply in time)"
    if isinstance(exc, httpx.WriteTimeout):
        return Outcome.TIMEOUT, "write timeout (could not send the request body)"
    if isinstance(exc, httpx.PoolTimeout):
        return Outcome.TRANSPORT_ERROR, "pool timeout (no free connection slot)"
    if isinstance(exc, httpx.TimeoutException):
        return Outcome.TIMEOUT, f"timeout: {type(exc).__name__}"
    if isinstance(exc, httpx.ConnectError):
        return Outcome.TRANSPORT_ERROR, f"connect error: {exc}"
    if isinstance(exc, httpx.RemoteProtocolError):
        return Outcome.TRANSPORT_ERROR, f"protocol error: {exc}"
    if isinstance(exc, httpx.TransportError):
        return Outcome.TRANSPORT_ERROR, f"{type(exc).__name__}: {exc}"
    return Outcome.DISPATCH_ERROR, f"{type(exc).__name__}: {exc}"


def _extract_miner_error(body: bytes) -> str:
    """Pull ``{"error": "..."}`` out of a miner's rejection body."""
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return body.decode("utf-8", errors="replace")[:ERROR_BODY_LIMIT].strip()
    if isinstance(data, dict):
        for key in ("error", "detail", "message"):
            if key in data:
                return str(data[key])[:ERROR_BODY_LIMIT]
    return json.dumps(data)[:ERROR_BODY_LIMIT]


# --------------------------------------------------------------------------- #
# Single exchange
# --------------------------------------------------------------------------- #
async def _solve_once(
    *,
    client: httpx.AsyncClient,
    miner: Miner,
    keypair: Any,
    validator_hotkey: str,
    body: bytes,
    task: TaskRequest,
    config: DispatchConfig,
    gate: SendGate,
    result: MinerResult,
) -> None:
    """Run one signed POST /solve and fill ``result`` in place."""
    permit = await gate.acquire()
    body_consumed = asyncio.Event()
    started = time.monotonic()

    async def body_stream():
        try:
            yield body
            body_consumed.set()
        finally:
            # The body is on the wire. Miner think time must not keep this
            # short-lived slot -- that is what would serialize the fan-out.
            permit.release()

    # Sign only once send capacity exists, and bind it to this miner.
    try:
        headers = sign_message(keypair, body, signed_for=miner.hotkey)
    except Exception as exc:  # noqa: BLE001
        permit.release()
        result.outcome = Outcome.DISPATCH_ERROR
        result.error = f"signing failed: {type(exc).__name__}: {exc}"
        result.latency_ms = (time.monotonic() - started) * 1000.0
        return

    signed_at = time.monotonic()
    headers["Content-Type"] = "application/json"
    # Without an explicit length, an async iterator body switches HTTP framing
    # to chunked; be conservative and keep it identical to production.
    headers["Content-Length"] = str(len(body))

    async def exchange() -> None:
        try:
            async with client.stream(
                "POST",
                miner.solve_url,
                content=body_stream(),
                headers=headers,
                # Slack past the miner's own deadline so a reply finishing right
                # at the deadline is not dropped on the wire.
                timeout=httpx.Timeout(
                    task.deadline_s + config.wire_grace_s,
                    connect=config.connect_timeout_s,
                ),
            ) as response:
                result.http_status = response.status_code

                if response.status_code != 200:
                    if response.status_code == 401:
                        result.signed_age_s = time.monotonic() - signed_at
                    error_body = await _read_bounded(response, ERROR_BODY_LIMIT)
                    result.miner_error = (
                        _extract_miner_error(error_body)
                        if error_body is not None
                        else "<oversized error body>"
                    )
                    result.outcome = Outcome.HTTP_ERROR
                    result.error = f"HTTP {response.status_code}: {result.miner_error}"
                    return

                raw = await _read_bounded(response, max(1, config.max_response_bytes))
                if raw is None:
                    result.outcome = Outcome.OVERSIZE
                    result.error = (
                        f"response exceeds the {config.max_response_bytes} byte cap "
                        "a validator will accept"
                    )
                    return
                result.response_bytes = len(raw)
                result.response_body = raw.decode("utf-8", errors="replace")

                response_headers = {
                    name: response.headers.get(name, "") for name in EPISTULA_HEADERS
                }

            # --- authenticate the response -------------------------------- #
            result.response_signed_by = response_headers["Epistula-Signed-By"]
            result.response_signed_for = response_headers["Epistula-Signed-For"]
            result.signed_by_matches_miner = (
                result.response_signed_by == miner.hotkey
            )

            if config.verify_responses:
                if not any(response_headers.values()):
                    result.signature_verified = False
                    result.signature_detail = "response carried no Epistula headers"
                elif not result.signed_by_matches_miner:
                    result.signature_verified = False
                    result.signature_detail = (
                        f"signed by {result.response_signed_by or '<none>'}, "
                        f"expected the miner hotkey {miner.hotkey}"
                    )
                elif verify_signature(
                    response_headers,
                    raw,
                    expected_signed_for=validator_hotkey,
                    allowed_delta_ms=config.allowed_delta_ms,
                ):
                    result.signature_verified = True
                    result.signature_detail = "sr25519 verified, bound to this validator"
                else:
                    result.signature_verified = False
                    result.signature_detail = (
                        "signature did not verify (bad signature, wrong "
                        "Signed-For, or timestamp outside the "
                        f"{config.allowed_delta_ms}ms window)"
                    )

            # --- parse the payload ---------------------------------------- #
            try:
                payload = SolutionPayload.model_validate_json(raw)
            except Exception as exc:  # noqa: BLE001
                result.outcome = Outcome.INVALID_PAYLOAD
                result.error = f"200 but body is not a SolutionPayload: {exc}"
                return

            result.code = payload.code
            result.raw_response = payload.raw_response
            result.problem_id_echo_ok = payload.problem_id == task.problem_id

            if not result.problem_id_echo_ok:
                result.outcome = Outcome.ID_MISMATCH
                result.error = (
                    f"miner echoed problem_id {payload.problem_id!r}, "
                    f"expected {task.problem_id!r}"
                )
                return

            result.outcome = (
                Outcome.OK
                if (result.signature_verified is not False)
                else Outcome.OK_UNVERIFIED
            )

        except Exception as exc:  # noqa: BLE001 - an unreachable miner scores zero
            outcome, reason = _describe_transport_error(exc)
            result.outcome = outcome
            result.error = reason

    exchange_task = asyncio.create_task(exchange())
    consumed_task = asyncio.create_task(body_consumed.wait())
    try:
        done, _pending = await asyncio.wait(
            {exchange_task, consumed_task},
            timeout=SEND_START_BUDGET_S,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if exchange_task in done or consumed_task in done:
            await exchange_task
        else:
            # The signature is already ~6s old against an 8s window. Sending now
            # would earn a 401 that means nothing about the miner.
            exchange_task.cancel()
            await asyncio.gather(exchange_task, return_exceptions=True)
            result.outcome = Outcome.SEND_STALLED
            result.error = (
                "request body did not reach the transport within "
                f"{SEND_START_BUDGET_S}s of signing; abandoned before the "
                "signature went stale"
            )
    finally:
        consumed_task.cancel()
        if not exchange_task.done():
            exchange_task.cancel()
        await asyncio.gather(consumed_task, exchange_task, return_exceptions=True)
        permit.release()
        result.latency_ms = (time.monotonic() - started) * 1000.0


def _should_retry(result: MinerResult, config: DispatchConfig) -> bool:
    if config.retry_on == "error":
        return not result.ok
    # Default: only retry things that are plausibly transient. A 403 will be a
    # 403 again, and retrying it just spends someone else's rate limit.
    return result.outcome in (
        Outcome.TRANSPORT_ERROR,
        Outcome.TIMEOUT,
        Outcome.SEND_STALLED,
    ) or (result.http_status is not None and result.http_status >= 500)


async def solve_miner(
    *,
    client: httpx.AsyncClient,
    miner: Miner,
    problem: Problem,
    keypair: Any,
    validator_hotkey: str,
    config: DispatchConfig,
    gate: SendGate,
) -> MinerResult:
    """Query one miner, honouring the retry policy."""
    wire_id = wire_problem_id(problem, miner, config.problem_id_mode)
    task = problem.to_task_request(
        wire_problem_id=wire_id,
        deadline_s=config.deadline_s,
        max_public_examples=config.max_public_examples,
    )
    body = task.model_dump_json().encode("utf-8")

    started_at = time.time()
    result = MinerResult(
        problem_id=problem.problem_id,
        wire_problem_id=wire_id,
        uid=miner.uid,
        hotkey=miner.hotkey,
        endpoint=miner.endpoint,
        url=miner.url,
        request_bytes=len(body),
        started_at=started_at,
    )

    total = max(1, config.attempts)
    for number in range(1, total + 1):
        attempt_result = MinerResult(
            problem_id=result.problem_id,
            wire_problem_id=wire_id,
            uid=miner.uid,
            hotkey=miner.hotkey,
            endpoint=miner.endpoint,
            url=miner.url,
            request_bytes=len(body),
            started_at=time.time(),
        )
        await _solve_once(
            client=client,
            miner=miner,
            keypair=keypair,
            validator_hotkey=validator_hotkey,
            body=body,
            task=task,
            config=config,
            gate=gate,
            result=attempt_result,
        )
        attempt_result.attempts = list(result.attempts)
        attempt_result.attempts.append(
            Attempt(
                number=number,
                outcome=attempt_result.outcome,
                http_status=attempt_result.http_status,
                latency_ms=attempt_result.latency_ms,
                error=attempt_result.error,
            )
        )
        result = attempt_result

        if result.ok or number == total or not _should_retry(result, config):
            break
        await asyncio.sleep(config.retry_backoff_s * number)

    # `latency_ms` is the winning attempt's own round trip; started_at/finished_at
    # bracket the whole effort, retries and backoff included.
    result.started_at = started_at
    result.finished_at = time.time()
    return result


async def dispatch_problem(
    *,
    client: httpx.AsyncClient,
    miners: list[Miner],
    problem: Problem,
    keypair: Any,
    validator_hotkey: str,
    config: DispatchConfig,
    gate: Optional[SendGate] = None,
    on_result: Optional[Callable[[MinerResult], Awaitable[None] | None]] = None,
) -> list[MinerResult]:
    """Fan one problem out to every miner and gather the results.

    Results come back in miner-list order regardless of completion order, so two
    runs of the same list produce diffable reports.
    """
    send_gate = gate or SendGate(config.send_concurrency)
    limiter = asyncio.Semaphore(max(1, config.dispatch_concurrency))

    async def one(miner: Miner) -> MinerResult:
        async with limiter:
            result = await solve_miner(
                client=client,
                miner=miner,
                problem=problem,
                keypair=keypair,
                validator_hotkey=validator_hotkey,
                config=config,
                gate=send_gate,
            )
        if on_result is not None:
            outcome = on_result(result)
            if asyncio.iscoroutine(outcome):
                await outcome
        return result

    return list(await asyncio.gather(*(one(miner) for miner in miners)))


def build_http_client(
    config: DispatchConfig, *, trust_env: bool = False
) -> httpx.AsyncClient:
    """An HTTP client sized for the fan-out.

    The connection pool must be at least as wide as the dispatch concurrency;
    otherwise requests queue in the pool *after* being signed and age out --
    which is the same stale-signature 401 the send gate exists to prevent.

    ``trust_env`` is off by default on purpose: miners are plain HTTP on raw
    IPs, and an inherited HTTPS_PROXY would quietly route every request through
    a proxy that cannot reach them.
    """
    connections = max(config.dispatch_concurrency, config.send_concurrency) + 8
    return httpx.AsyncClient(
        limits=httpx.Limits(
            max_connections=connections,
            max_keepalive_connections=min(connections, 64),
        ),
        timeout=httpx.Timeout(
            config.deadline_s + config.wire_grace_s,
            connect=config.connect_timeout_s,
        ),
        follow_redirects=False,
        trust_env=trust_env,
    )
