# The validator ↔ miner wire contract

Reference for what MockValidator sends and what it accepts back, and why each
piece is shaped the way it is. This mirrors the Hone / RLVR subnet's
`rlvr/protocol.py` and `rlvr/neurons/live.py`; where behaviour is reproduced
byte for byte, it says so.

---

## 1. The request

```
POST http://<axon-ip>:<axon-port>/solve
```

### Body

The JSON serialization of `TaskRequest`:

| Field | Type | Notes |
|---|---|---|
| `problem_id` | `str`, 1–256 | **Not your problem id.** See §3. |
| `language` | `"python"` \| `"rust"` | Nothing else is accepted |
| `statement` | `str`, 1–500 000 | The natural-language task |
| `entrypoint` | `str`, 1–256 | Must match `^[A-Za-z_][A-Za-z0-9_]*$`. Rust programs use `main` |
| `public_examples` | `TestCase[]`, ≤1000 | `{args, kwargs, expected}`. May be empty |
| `deadline_s` | `float`, 0 < x ≤ 3600 | What the miner is told it has |
| `prompt_variant` | `int`, 0 ≤ x < 2³¹ | Opaque; forwarded unchanged |

Hidden evaluation cases do not exist on this side of the wire. A `TestCase`
ignores unknown keys, so the `name` labels in `cases.json` are dropped before
serialization — they never reach the miner.

MockValidator validates every problem against these constraints at startup, so
a bad problem is a local error rather than a fleet of HTTP 400s.

### Headers

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |
| `Content-Length` | Set explicitly — see §4 |
| `Epistula-Version` | `2` |
| `Epistula-Timestamp` | Milliseconds since the Unix epoch |
| `Epistula-Uuid` | A fresh UUID4 per request (the replay nonce) |
| `Epistula-Signed-By` | Your validator hotkey, ss58 |
| `Epistula-Signed-For` | **The target miner's hotkey, ss58** |
| `Epistula-Request-Signature` | `0x` + hex sr25519 signature |

The signature covers this exact string:

```
{sha256_hex(body)}.{uuid}.{timestamp}.{signed_for}
```

Note it signs the **hex digest string**, not the raw body, and the message is a
plain `str` that `Keypair.sign` UTF-8 encodes. Getting either wrong produces a
signature that is structurally valid and universally rejected.

`Epistula-Signed-For` is the field people get wrong. A miner verifies with
`expected_signed_for=<its own hotkey>`, so a request signed for miner A is
worth nothing at miner B — hence the miner list requires hotkeys, and hence
each miner's request must be signed separately.

---

## 2. The response

`200` with a `SolutionPayload`:

```json
{"problem_id": "<echoed verbatim>", "code": "<extracted source>", "raw_response": "<full model output>"}
```

carrying the same six `Epistula-*` headers, now with `Signed-By` = the miner's
hotkey and `Signed-For` = your hotkey.

A validator accepts the response only if **all** of these hold:

1. `Epistula-Signed-By` equals the hotkey it addressed;
2. the signature verifies, is bound to the validator, and the timestamp is
   within the window;
3. `problem_id` echoes the request's exactly;
4. the body is within the byte cap (128 000 by default).

MockValidator checks all four and records each independently
(`signed_by_matches_miner`, `signature_verified`, `problem_id_echo_ok`,
`response_bytes`), so a failure names the specific check rather than collapsing
to "invalid". Unlike a validator, it keeps the payload either way — an
unattributable answer is still evidence.

### Rejection codes

| Code | Miner's body | Meaning |
|---|---|---|
| `400` | `invalid task request` | Body didn't parse as a `TaskRequest` |
| `401` | `invalid signature` | Bad signature, wrong `Signed-For`, or timestamp outside the window |
| `403` | `unauthorized signer` | Caller isn't a permitted validator (see §5) |
| `409` | `replayed request` | That `Epistula-Uuid` was already used |
| `413` | `request body too large` | Over `MINER_MAX_REQUEST_BYTES` (1 MB default) |
| `504` | `solve deadline exceeded` | The miner's own solve ran past `deadline_s` |

---

## 3. Per-miner request ids

The wire `problem_id` is derived, not your id:

```python
sha256(f"rlvr-challenge-v1\0{challenge_id}\0{uid}\0{hotkey}".encode()).hexdigest()
```

Byte-identical to the subnet's own derivation and pinned by a test. Because uid
and hotkey are inputs, **every miner receives different body bytes and a
different signature** — there is no shared pre-signed payload. It also means a
miner cannot recognise a problem it has seen or match ids with another miner.

`--problem-id-mode` picks the behaviour:

| Mode | Wire id | Use for |
|---|---|---|
| `derived` (default) | The hash above | Reproducing production exactly |
| `uuid` | A fresh UUID4 hex per request | Opaque ids without the uid dependency |
| `real` | Your actual problem id | Correlating against your own miner's logs |

The mapping is always printed in the report and stored in `results.jsonl`.

---

## 4. Timing, and why the transport is shaped this way

**The 8-second window.** A miner accepts a signature only within ±8s of its own
clock, and remembers each `Epistula-Uuid` for that long. Both facts drive the
design:

- *Sign late.* Signing happens only after a send slot is acquired, never in a
  batch up front. Signing 200 requests and letting the connection pool drain
  them over a minute means the tail arrives stale — 401s that say nothing about
  the miners.
- *Release early.* The slot is released the moment the body reaches the
  transport, not when the miner replies. Miner think time can be minutes;
  holding a send slot for it would serialize the whole fan-out.
- *Give up rather than send stale.* If the body can't reach the transport
  within 6s of signing, the request is abandoned (`SEND-STALL`) with 2s of the
  window still unspent.
- *Size the pool.* The connection pool is always at least as wide as
  `--dispatch-concurrency`. A pool narrower than the fan-out queues requests
  *after* signing, which is the same stale-signature failure by another route.

**Explicit `Content-Length`.** The body is handed to httpx as an async
iterator (so we can tell when it reached the wire). Without an explicit length
httpx switches to chunked transfer encoding; setting it keeps framing identical
to production.

**The grace period.** The miner is told `deadline_s`, but the transport waits
`deadline_s + wire_grace` (10s default) so a reply finishing right at the
deadline isn't cut off mid-flight. Upstream does the same.

**Clock skew is your problem.** Nothing compensates for it. If `timedatectl`
shows more than a few seconds of drift, every request will 401.

---

## 5. Authorization

Signature validity gets you past `401`. `403` is a separate, later check.

The reference miner's policy:

```python
uid = metagraph.hotkeys.index(signed_by)          # unregistered -> 403
if MINER_MIN_STAKE > 0 and metagraph.S[uid] < MINER_MIN_STAKE:  # -> 403
if MINER_REQUIRE_VALIDATOR_PERMIT and not metagraph.validator_permit[uid]:  # -> 403
```

Defaults are `MINER_REQUIRE_VALIDATOR_PERMIT=true` and `MINER_MIN_STAKE=0`. So
on netuid 5 a hotkey needs to be **registered and hold a validator permit**.
A fresh wallet is rejected before the problem is read.

`--check-registration` answers this from the metagraph before you send
anything, and the report's diagnosis names it when 403s show up.

---

## 6. Deliberate differences from a real validator

| Real validator | MockValidator |
|---|---|
| Leases challenges from the private problem server | Reads problems from your disk |
| Commits responses, then reveals hidden tests | No commit, no hidden tests |
| Grades code in a Docker sandbox | Never executes anything |
| Computes rewards and sets weights on chain | Never writes to the chain |
| Discards responses that fail verification | Keeps them, flagged, with the failed check named |
| Dispatches to a rotating half-pool | Sends to every miner you list |

The wire protocol itself — request shape, signing, verification, timing,
request-id derivation — is reproduced faithfully. Everything downstream of
"what did the miner say" is out of scope.
