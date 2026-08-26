# MockValidator

A standalone probe that speaks the Hone / RLVR validator wire protocol
(Bittensor **netuid 5**). It reads problems from disk, sends each one to every
miner in a list as a signed `POST /solve`, and writes down exactly what came
back — status, returned solution, latency, signature verification, and the
reason for every failure.

It is a **diagnostic tool, not a validator**. It never leases challenges from
the problem server, never runs miner code, never scores anyone, and never
touches the chain except to answer optional read-only questions.

```
 UID   HOTKEY               ENDPOINT                STATUS      TIME      SIG  CODE     NOTE
 0     5DAAnrj7VHTznn2AWBe… 203.0.113.4:8091        200 OK      4.21s     OK   1832B    -
 12    5HGjWAeFDfFCWPsjFQd… 203.0.113.9:8091        403         0.08s     -    -        unauthorized signer
 19    5CiPPseXPECbkjWCa6M… 198.51.100.7:9000       200 OK      6.03s     BAD  1104B    unverified: no Epistula headers
 31    5FLSigC9HGRKVhB9FiE… 198.51.100.90:8091      NO-CONNECT  3.00s     -    -        connect error
```

---

## Read this before pointing it at netuid 5

The reference miner ships with `MINER_REQUIRE_VALIDATOR_PERMIT=true`. On every
request it looks the caller's hotkey up in the netuid-5 metagraph and requires
that the hotkey is **registered** and holds a **validator permit** (and meets
`MINER_MIN_STAKE`). A brand-new wallet satisfies none of that, so real miners
will answer:

```
HTTP 403 {"error":"unauthorized signer"}
```

before they even parse your problem. That is not a bug in this tool, and no
amount of correct signing gets around it. Your options:

| Situation | What happens |
|---|---|
| Registered validator hotkey with a permit | Requests are accepted |
| Registered, no permit | `403` from default-configured miners |
| Unregistered (a fresh wallet) | `403` from default-configured miners |
| Your own test miner | Set `MINER_REQUIRE_VALIDATOR_PERMIT=false` and any hotkey works |

Check before you send anything:

```bash
mockvalidator --wallet.name myvali --wallet.hotkey default \
  --netuid 5 --check-registration --dry-run
```

The 403s are still worth collecting — they prove your address list is live and
your transport works. The report says so explicitly rather than leaving you to
guess.

---

## Install

Needs Linux or macOS and Python 3.10+ (3.12 recommended). `btcli` is not
required, but if you already have it, MockValidator reads the same wallets.

```bash
git clone <this repo> MockValidator
cd MockValidator
./setup.sh --all          # core + chain + stub-miner/test extras
```

`./setup.sh` alone installs just the core (sign, send, report). Extras:

| Flag | Adds | Needed for |
|---|---|---|
| *(none)* | `httpx`, `pydantic`, `bittensor-wallet` | signing and sending |
| `--chain` | `bittensor` | `--check-registration`, `--from-metagraph`, `--resolve-hotkeys` |
| `--dev` | `fastapi`, `uvicorn`, `pytest` | the stub miner and the test suite |
| `--all` | both | everything |

Chain reads work on both bittensor API generations — the `Subtensor.metagraph()`
of bittensor ≤10 and the read registry of bittensor 11, which moved axons to an
integer-encoded form. You do not need to care which one you have.

Everything below assumes `.venv/bin/mockvalidator`; add `.venv/bin` to your
`PATH` or activate the venv to drop the prefix.

---

## Quickstart: prove it works before touching the network

Terminal 1 — a protocol-accurate miner on localhost:

```bash
.venv/bin/python tools/stub_miner.py --uri //Dave --port 8091
```

Terminal 2:

```bash
.venv/bin/mockvalidator --uri //Alice --miners miners/local.json --problems problems
```

You should see three problems answered, signatures verified, and a report path.
Once that works, the only things that change for real miners are the wallet and
the miner list.

---

## Real use

```bash
.venv/bin/mockvalidator \
  --wallet.name myvali --wallet.hotkey default \
  --netuid 5 --check-registration \
  --miners miners/miners.json \
  --problems problems \
  --deadline 300 \
  --out results
```

Output lands in `results/<run-id>/`:

| File | Contents |
|---|---|
| `report.txt` | The human-readable report: per-problem tables, full failure details, returned code, diagnosis |
| `results.jsonl` | One JSON record per (problem, miner) with every field recorded |
| `summary.csv` | Flat table for a spreadsheet |
| `run.json` | Run metadata, settings, and totals |
| `responses/<problem>/<uid>-<hotkey>.json` | The raw signed response body, byte for byte |
| `responses/<problem>/<uid>-<hotkey>.py\|.rs` | Just the extracted solution source |

Exit codes: `0` at least one miner answered · `1` configuration error, nothing
sent · `2` interrupted (partial results still written) · `3` ran but nobody
answered.

---

## Inputs

### The miner list

**The hotkey is mandatory.** It goes into the `Epistula-Signed-For` header, and
a miner verifies that the request was signed *for it specifically* — a request
signed for miner A is rejected with `401` by miner B, however valid the
signature. An address alone is not enough.

`miners/miners.sample.json` is the canonical shape; copy it to
`miners/miners.json` (gitignored) and edit:

```json
[
  {"uid": 3,  "hotkey": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty", "ip": "203.0.113.11", "port": 8091},
  {"uid": 7,  "hotkey": "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y", "ip": "203.0.113.24", "port": 8091},
  {"uid": 19, "hotkey": "5CiPPseXPECbkjWCa6MnjNokrgYjMqmKndv2rSnekmSK2DjL", "url": "http://198.51.100.90:8091"}
]
```

The format is detected from content, not extension. JSON array, JSONL, CSV/TSV,
`{"miners": [...]}`, or plain text all work — see `examples/`:

```
# uid  hotkey                                             ip             port
3      5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty   203.0.113.11   8091
5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y  198.51.100.7:9000
```

`uid` is optional and cosmetic. `url` may replace `ip`/`port`. Miners
advertising `0.0.0.0` or port `0` are **not serving** and are skipped (the real
validator skips them too); `--include-nonserving` overrides. Every skipped
miner is listed in the report, so the counts always add up.

Don't have the hotkeys? Either pull the whole list from the chain:

```bash
mockvalidator --from-metagraph --netuid 5 ...          # needs --chain extra
```

or list `ip`/`port` only and let the tool match them against the metagraph:

```bash
mockvalidator --miners miners/addresses.txt --resolve-hotkeys --netuid 5 ...
```

### Problems

Drop each problem in its own directory under `problems/`, in the same layout
the subnet's own examples use:

```
problems/
  two-sum-indices/
    PROBLEM.md      <- the statement the solver sees
    cases.json      <- {"language", "entrypoint", "cases": [...]}
```

```json
{
  "language": "python",
  "entrypoint": "two_sum_indices",
  "cases": [
    {"name": "first pair wins", "args": [[2, 7, 11, 15], 9], "kwargs": {}, "expected": [0, 1]}
  ]
}
```

The directory name is the problem id. `cases` become the request's
`public_examples` — the only examples a validator ever forwards. `name` labels
are for your report and are stripped before the request goes out.

Three ready-made problems ship in `problems/` (two Python, one Rust). Flat
`.json` / `.jsonl` files work too, with the statement inline — see
`examples/problems.sample.jsonl`.

Every problem is validated against the wire contract **at startup**: statement
length, entrypoint pattern, language, example count. A malformed problem is a
startup error, not a fleet of HTTP 400s.

### The signing key

Only the hotkey ever signs. The coldkey is never read and never needs to be
present.

```bash
--wallet.name myvali --wallet.hotkey default   # a btcli wallet (the normal path)
--hotkey-file ~/.bittensor/wallets/v/hotkeys/default
--mnemonic-env HOTKEY_MNEMONIC                 # stays out of argv and shell history
--uri //Alice                                  # dev key — testing only, publicly known
```

`--wallet-name` / `--wallet.name` are both accepted, so btcli habits carry over.

---

## What actually goes on the wire

```
POST http://<ip>:<port>/solve
Content-Type: application/json
Epistula-Version: 2
Epistula-Timestamp: 1750000000123          # ms since epoch
Epistula-Uuid: 6f1e...                     # one-shot nonce
Epistula-Signed-By: <your validator hotkey ss58>
Epistula-Signed-For: <this miner's hotkey ss58>
Epistula-Request-Signature: 0x<sr25519 over "{sha256(body)}.{uuid}.{timestamp}.{signed_for}">

{"problem_id":"…","language":"python","statement":"…","entrypoint":"…",
 "public_examples":[…],"deadline_s":300.0,"prompt_variant":0}
```

The miner replies `200` with a `SolutionPayload`
(`{"problem_id","code","raw_response"}`) signed the same way, with
`Signed-By` = the miner and `Signed-For` = you.

Three details worth knowing:

**The `problem_id` on the wire is not your problem id.** The real validator
derives an opaque per-miner id, `sha256("rlvr-challenge-v1\0<id>\0<uid>\0<hotkey>")`,
so miners can't recognise a repeat or collude on a shared identifier. This tool
reproduces that byte for byte (`--problem-id-mode derived`, the default). Each
miner therefore receives *different bytes* and a different signature. Use
`--problem-id-mode real` to send the true id when you want to grep your own
miner's logs. The report always prints the mapping.

**Signatures expire in 8 seconds.** Sign 200 requests up front and the tail
arrives stale, earning 401s that say nothing about the miners. So signing
happens only after a short-lived send slot is free, and the slot is released as
soon as the body reaches the transport — never held for the miner's think time,
which can be minutes. A request that can't reach the wire within 6s of signing
is abandoned rather than sent with a doomed signature (`SEND-STALL`).

**Miners get a grace period.** They're told `deadline_s`, but the transport
waits `deadline_s + --wire-grace` (default 10s) so a reply landing right on the
deadline isn't dropped mid-flight. Same as production.

Full detail in [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

---

## Reading the report

The `SIG` column is the response's signature check, and it is independent of
the HTTP status:

| SIG | Meaning |
|---|---|
| `OK` | sr25519 verified, signed by that miner's hotkey, bound to you |
| `BAD` | 200, but unsigned / wrong signer / bad signature / stale timestamp — **a production validator discards these** |
| `-` | Nothing to verify (the request failed), or `--no-verify` |

Outcomes:

| Outcome | Meaning |
|---|---|
| `ok` | Solution returned and authenticated |
| `ok_unverified` | Solution returned, signature did not verify |
| `id_mismatch` | Echoed a `problem_id` that doesn't match the request |
| `invalid_payload` | 200 with a body that isn't a `SolutionPayload` |
| `oversize` | Response past the byte cap a validator accepts |
| `http_error` | Non-200 (`miner said:` carries the miner's own words) |
| `timeout` | Connected, no reply inside the deadline |
| `transport_error` | Never connected — refused, DNS, or filtered |
| `send_stalled` | Abandoned before sending; the signature would have been stale |

Under each problem table, a **details** block spells out every failure in full
(the table's NOTE column is truncated to stay scannable). At the end, a
**diagnosis** section turns failure patterns into the specific thing to fix.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `403 unauthorized signer` | Hotkey not registered, or has no validator permit | Use a permitted validator hotkey; on your own miners set `MINER_REQUIRE_VALIDATOR_PERMIT=false` |
| `401 invalid signature` | Wrong miner hotkey in your list, clock >8s off UTC, or the wrong signing key | Verify the hotkey; run `timedatectl` (the report prints how old the signature was when rejected — well under 8s means the clock is fine) |
| `409 replayed request` | The same request reached the miner twice | Check for duplicate miner-list rows |
| `413` | Request body over the miner's 1 MB cap | Shorten the statement or use `--max-public-examples` |
| `504 solve deadline exceeded` | The miner's own model call ran long | Raise `--deadline` |
| `NO-CONNECT` on *some* miners | Stale axon address, or that port isn't open from this host | `curl -m 5 http://<ip>:<port>/health` |
| `NO-CONNECT` on **every** miner | Almost always your own egress, not the pool | See *Network requirements* below |
| `TIMEOUT` | Slow or wedged miner | Raise `--deadline`; not a config problem |
| `SEND-STALL` | Fan-out wider than the connection pool can start | Lower `--send-concurrency` / `--dispatch-concurrency` |
| `SIG BAD` everywhere | Miner isn't signing, or is signing with a hotkey different from the one you listed | Compare `response_signed_by` in `results.jsonl` against your list |

Proxies are ignored by default (`trust_env=False`): miners are plain HTTP on
raw IPs, and an inherited `HTTPS_PROXY` silently breaks every request. Pass
`--trust-env` if you genuinely need one.

### Network requirements

Miners serve plain HTTP on **high ports** — on netuid 5 they currently span
roughly 8010–15301, and none are on 80 or 443. The host you run this from needs
outbound TCP to those ports.

This matters more than it sounds, because a blocked egress is indistinguishable
from a dead pool: every miner returns `NO-CONNECT` and it looks like nobody is
home. Corporate networks, cloud egress rules, and CI sandboxes commonly allow
only 80/443 and will produce exactly that. The report calls this out when
*every* request fails and none succeed, but you can check directly:

```bash
python3 -c "import socket; socket.create_connection(('<miner-ip>', <port>), timeout=5)"
```

If that hangs while the miner is up, your address list is fine and the network
is the problem. A proxy is not a workaround: HTTPS proxies generally refuse to
relay plain HTTP to arbitrary ports.

---

## Options worth knowing

```
--dry-run                 Resolve everything and print the exact signed request. Sends nothing.
--problem-id-mode         derived (default, real-validator behaviour) | uuid | real
--deadline 300            deadline_s sent to the miner
--wire-grace 10           extra seconds to wait past the deadline before giving up
--attempts 1              Attempts per miner per problem
--retry-on transport      Retry only connect/timeout/5xx (default), or `error` for any non-200
--limit N                 Query at most N miners
--miner-uid / --miner-hotkey   Query only these (repeatable)
--problem-id / --language      Run only these problems (repeatable)
--max-public-examples N   Trim examples; --no-public-examples sends none
--no-verify               Skip response signature verification
--code-preview-chars 800  Inline this much of each solution in report.txt (0 disables)
--no-save-bodies          Skip the responses/ directory
--quiet                   Only the final summary
```

`mockvalidator --help` has the rest.

Start with `--dry-run` and `--limit 1` against a real pool. The dry run prints
the literal bytes and headers, so you can confirm the hotkey and the payload
before spending anyone's rate limit.

---

## Testing

```bash
.venv/bin/python -m pytest -q
```

170 tests: signing and verification against real sr25519 keys, every miner-list
and problem format, all rejection paths, metagraph parsing for both bittensor
API generations, report rendering and diagnosis, and full CLI runs against a
live stub miner over a real socket.

`tools/stub_miner.py` performs exactly the checks a real miner performs and can
inject any failure mode, so you can see how each one renders without waiting
for a misbehaving miner:

```bash
python tools/stub_miner.py --require-permit          # 403 like a real netuid-5 miner
python tools/stub_miner.py --unsigned                # 200 with no signature
python tools/stub_miner.py --wrong-signer            # signed by the wrong key
python tools/stub_miner.py --wrong-problem-id        # echoes a mismatched id
python tools/stub_miner.py --delay 400               # blows the deadline
python tools/stub_miner.py --fail-with 500           # always errors
```

---

## What this deliberately does not do

- **Grade solutions.** Nothing miners return is executed. Running untrusted code
  needs the sandbox a real validator has; correctness is out of scope here.
- **Set weights or touch consensus.** No writes to the chain, ever.
- **Lease challenges.** Problems come from your disk, not the problem server.
