#!/usr/bin/env python3
"""A local, protocol-accurate Hone/RLVR miner for testing the mock validator.

It performs exactly the checks a real miner performs, in the same order:

    401  signature invalid, or not signed for this miner
    409  Epistula-Uuid already seen (replay)
    403  signer not authorized  (only when --require-permit is set)
    400  body is not a valid TaskRequest
    413  body larger than --max-request-bytes
    200  signed SolutionPayload echoing the request's problem_id

Fault injection lets you see how the report renders each failure mode without
needing a misbehaving miner on the network:

    --fail-with 403        always reject with this status
    --delay 12             sleep before answering (exercises deadlines)
    --unsigned             answer 200 but do not sign the response
    --wrong-signer         sign with a different key than the advertised hotkey
    --wrong-problem-id     echo a problem_id that does not match the request
    --garbage              answer 200 with a body that is not a SolutionPayload
    --oversize N           pad the response past the validator's byte cap

Run:
    python tools/stub_miner.py --uri //Dave --port 8091
    # then, in another shell:
    python -m mockvalidator --uri //Alice --miners miners/local.json \
        --problems problems --no-check-registration
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mockvalidator.protocol import (  # noqa: E402
    NonceCache,
    SolutionPayload,
    TaskRequest,
    sign_message,
    verify_signature,
)

# Imported at module level on purpose. This file uses postponed annotation
# evaluation, and FastAPI resolves a handler's annotations against the *module*
# globals -- a function-local `Request` import leaves it unresolvable, and
# FastAPI silently demotes `request: Request` to a query parameter, answering
# 422 to every call.
try:
    from fastapi import FastAPI, Request, Response
except ImportError:  # pragma: no cover - reported properly in build_app
    FastAPI = Request = Response = None  # type: ignore[assignment]

SAMPLE_PYTHON = '''def solve(*args, **kwargs):
    """Stub solution produced by tools/stub_miner.py."""
    return None
'''

SAMPLE_RUST = """fn main() {
    // Stub solution produced by tools/stub_miner.py.
}
"""


def build_app(args: argparse.Namespace):
    if FastAPI is None:
        raise SystemExit(
            "the stub miner needs FastAPI:  pip install 'fastapi' 'uvicorn'\n"
            "(or ./setup.sh --dev)"
        )

    from bittensor_wallet import Keypair

    keypair = Keypair.create_from_uri(args.uri)
    other = Keypair.create_from_uri(args.uri + "Other")
    nonces = NonceCache(window_ms=8000)
    app = FastAPI(title="mockvalidator-stub-miner")
    state = {"requests": 0, "accepted": 0}
    app.state.hotkey = keypair.ss58_address
    #: Raw TaskRequest bodies this miner accepted, oldest first. Lets a test
    #: assert on what actually crossed the wire rather than on what was built.
    app.state.received = []

    async def read_bounded(request: Request) -> Optional[bytes]:
        limit = args.max_request_bytes
        try:
            declared = int(request.headers.get("content-length", "0") or 0)
        except ValueError:
            return None
        if declared < 0 or declared > limit:
            return None
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > limit:
                return None
        return bytes(body)

    def json_response(status: int, payload: dict) -> Response:
        return Response(
            content=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            status_code=status,
            media_type="application/json",
        )

    @app.post("/solve")
    async def solve(request: Request) -> Response:
        state["requests"] += 1

        body = await read_bounded(request)
        if body is None:
            return json_response(413, {"error": "request body too large"})

        if args.fail_with:
            return json_response(
                args.fail_with, {"error": f"injected failure {args.fail_with}"}
            )

        if not verify_signature(
            request.headers, body, expected_signed_for=keypair.ss58_address
        ):
            return json_response(401, {"error": "invalid signature"})

        if not nonces.check_and_add(request.headers.get("Epistula-Uuid", "")):
            return json_response(409, {"error": "replayed request"})

        signed_by = request.headers.get("Epistula-Signed-By", "")
        if args.require_permit and signed_by not in args.allow:
            return json_response(403, {"error": "unauthorized signer"})

        try:
            task = TaskRequest.model_validate_json(body)
        except Exception:  # noqa: BLE001
            return json_response(400, {"error": "invalid task request"})

        if args.delay:
            await asyncio.sleep(args.delay)

        state["accepted"] += 1
        app.state.received.append(json.loads(body))
        print(
            f"[stub-miner] solve  : problem_id={task.problem_id[:16]}.. "
            f"lang={task.language} entrypoint={task.entrypoint} "
            f"examples={len(task.public_examples)} from={signed_by[:12]}.."
        )

        if args.garbage:
            return Response(
                b'{"not":"a solution payload"}', media_type="application/json"
            )

        code = SAMPLE_RUST if task.language == "rust" else SAMPLE_PYTHON
        if args.oversize:
            code += "\n# " + "x" * args.oversize

        payload = SolutionPayload(
            problem_id="mismatched-on-purpose" if args.wrong_problem_id else task.problem_id,
            code=code,
            raw_response=f"```\n{code}```",
        )
        response_body = payload.model_dump_json().encode("utf-8")
        response = Response(response_body, media_type="application/json")
        if not args.unsigned:
            response.headers.update(
                sign_message(
                    other if args.wrong_signer else keypair,
                    response_body,
                    signed_for=signed_by,
                )
            )
        return response

    @app.get("/health")
    async def health() -> dict:
        return {
            "status": "ok",
            "hotkey": keypair.ss58_address,
            "requests": state["requests"],
            "accepted": state["accepted"],
        }

    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--uri", default="//Dave", help="dev key for this miner. default: %(default)s")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--max-request-bytes", type=int, default=1_000_000)
    parser.add_argument("--require-permit", action="store_true",
                        help="reject signers not listed in --allow (simulates the "
                             "MINER_REQUIRE_VALIDATOR_PERMIT policy)")
    parser.add_argument("--allow", action="append", default=[],
                        metavar="SS58", help="hotkey allowed through --require-permit")
    parser.add_argument("--fail-with", type=int, help="always answer this status code")
    parser.add_argument("--delay", type=float, default=0.0, help="seconds to stall before answering")
    parser.add_argument("--unsigned", action="store_true", help="answer 200 without signing")
    parser.add_argument("--wrong-signer", action="store_true", help="sign with the wrong key")
    parser.add_argument("--wrong-problem-id", action="store_true", help="echo a mismatched id")
    parser.add_argument("--garbage", action="store_true", help="answer 200 with a non-payload body")
    parser.add_argument("--oversize", type=int, help="pad the response by N bytes")
    args = parser.parse_args()

    import uvicorn

    app = build_app(args)
    print(f"[stub-miner] hotkey  : {app.state.hotkey}")
    print(f"[stub-miner] listen  : http://{args.host}:{args.port}")
    print(
        "[stub-miner] permit  : "
        + ("required" if args.require_permit else "not required")
    )
    if args.fail_with:
        print(f"[stub-miner] INJECT  : always answering {args.fail_with}")

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
