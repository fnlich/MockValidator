"""Command-line entry point for the mock validator."""

from __future__ import annotations

import argparse
import asyncio
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__
from .dispatch import (
    DispatchConfig,
    MinerResult,
    SendGate,
    build_http_client,
    dispatch_problem,
)
from .miners import Miner, MinerListError, load_miners, select_miners
from .problems import Problem, ProblemError, load_problems, select_problems
from .protocol import crypto_available, sign_message
from .report import RunContext, human_duration, write_outputs
from .wallet import (
    DEFAULT_WALLET_PATH,
    SigningIdentity,
    WalletError,
    load_from_hotkey_file,
    load_from_mnemonic_env,
    load_from_uri,
    load_from_wallet,
)

EXIT_OK = 0
EXIT_CONFIG_ERROR = 1
EXIT_INTERRUPTED = 2
EXIT_NO_ANSWERS = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mockvalidator",
        description=(
            "Send signed POST /solve requests to Hone/RLVR miners and write a "
            "report of what each one returned."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit codes:\n"
            "  0  ran, at least one miner returned a solution\n"
            "  1  configuration error, nothing was sent\n"
            "  2  interrupted (partial results are still written)\n"
            "  3  ran, but no miner returned a solution\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"mockvalidator {__version__}")

    inputs = parser.add_argument_group("inputs")
    inputs.add_argument("--miners", default="miners/miners.json",
                        help="miner list file (json/jsonl/csv/txt). default: %(default)s")
    inputs.add_argument("--problems", default="problems",
                        help="problem directory or file. default: %(default)s")
    inputs.add_argument("--out", default="results",
                        help="directory for run output. default: %(default)s")

    key = parser.add_argument_group(
        "signing key (pick one; only the hotkey ever signs)"
    )
    key.add_argument("--wallet.name", "--wallet-name", dest="wallet_name",
                     help="btcli wallet name, e.g. --wallet.name myvali")
    key.add_argument("--wallet.hotkey", "--wallet-hotkey", dest="wallet_hotkey",
                     default="default", help="hotkey within the wallet. default: %(default)s")
    key.add_argument("--wallet.path", "--wallet-path", dest="wallet_path",
                     default=DEFAULT_WALLET_PATH,
                     help="wallet directory. default: %(default)s")
    key.add_argument("--hotkey-file", help="path to a btcli hotkey JSON file")
    key.add_argument("--mnemonic-env", metavar="VAR",
                     help="env var holding the hotkey mnemonic (keeps it out of argv)")
    key.add_argument("--uri", help="dev key such as //Alice. TESTING ONLY - public key")

    chain = parser.add_argument_group("chain (optional, needs the full bittensor package)")
    chain.add_argument("--netuid", type=int, default=5, help="subnet id. default: %(default)s")
    chain.add_argument("--network", default="finney", help="subtensor network. default: %(default)s")
    chain.add_argument("--chain-endpoint", default="", help="explicit subtensor ws endpoint")
    chain.add_argument("--check-registration", action="store_true",
                       help="before sending, verify the hotkey is registered and holds a "
                            "validator permit (miners require both by default)")
    chain.add_argument("--from-metagraph", action="store_true",
                       help="build the miner list from the live metagraph instead of --miners")
    chain.add_argument("--resolve-hotkeys", action="store_true",
                       help="fill in hotkeys for miner entries that only have ip/port")

    selection = parser.add_argument_group("selection")
    selection.add_argument("--miner-uid", type=int, action="append", dest="miner_uids",
                           metavar="UID", help="only this uid (repeatable)")
    selection.add_argument("--miner-hotkey", action="append", dest="miner_hotkeys",
                           metavar="SS58", help="only this hotkey (repeatable)")
    selection.add_argument("--limit", type=int, help="query at most N miners")
    selection.add_argument("--include-nonserving", action="store_true",
                           help="also query axons advertising 0.0.0.0 or port 0")
    selection.add_argument("--problem-id", action="append", dest="problem_ids",
                           metavar="ID", help="only this problem (repeatable)")
    selection.add_argument("--language", action="append", dest="languages",
                           choices=["python", "rust"], help="only problems in this language")
    selection.add_argument("--max-problems", type=int, help="use at most N problems")

    wire = parser.add_argument_group("wire settings")
    wire.add_argument("--deadline", type=float, default=300.0,
                      help="deadline_s sent to the miner. default: %(default)s")
    wire.add_argument("--problem-id-mode", choices=["derived", "uuid", "real"],
                      default="derived",
                      help="what to put in the wire problem_id. 'derived' reproduces the "
                           "real validator (per-miner opaque id); 'real' sends the true id, "
                           "which is easier to correlate against your own miner's logs. "
                           "default: %(default)s")
    wire.add_argument("--max-public-examples", type=int,
                      help="send at most N public examples per problem")
    wire.add_argument("--no-public-examples", action="store_true",
                      help="send no public examples at all")
    wire.add_argument("--max-response-bytes", type=int, default=128_000,
                      help="reject miner responses larger than this. default: %(default)s")
    wire.add_argument("--no-verify", action="store_true",
                      help="skip sr25519 verification of miner responses")

    transport = parser.add_argument_group("transport")
    transport.add_argument("--dispatch-concurrency", type=int, default=256,
                           help="max miners queried at once. default: %(default)s")
    transport.add_argument("--send-concurrency", type=int, default=32,
                           help="max signatures waiting for the wire. default: %(default)s")
    transport.add_argument("--connect-timeout", type=float, default=10.0,
                           help="TCP connect timeout. default: %(default)s")
    transport.add_argument("--wire-grace", type=float, default=10.0,
                           help="seconds to keep waiting past deadline_s before giving "
                                "up, so a reply finishing right on the deadline is not "
                                "dropped on the wire. default: %(default)s")
    transport.add_argument("--attempts", type=int, default=1,
                           help="attempts per miner per problem. default: %(default)s")
    transport.add_argument("--retry-on", choices=["transport", "error"], default="transport",
                           help="'transport' retries only connect/timeout/5xx; 'error' retries "
                                "any non-200. default: %(default)s")
    transport.add_argument("--problem-delay", type=float, default=0.0,
                           help="seconds to wait between problems. default: %(default)s")
    transport.add_argument("--trust-env", action="store_true",
                           help="honour HTTP_PROXY/HTTPS_PROXY. Off by default: miners are "
                                "plain HTTP on raw IPs and a proxy silently breaks them")

    output = parser.add_argument_group("output")
    output.add_argument("--code-preview-chars", type=int, default=800,
                        help="characters of each returned solution to inline in report.txt "
                             "(0 disables). default: %(default)s")
    output.add_argument("--no-save-bodies", action="store_true",
                        help="do not write responses/ (raw bodies and extracted code)")
    output.add_argument("--run-id", help="name the run directory instead of a timestamp")
    output.add_argument("--quiet", action="store_true", help="only print the final summary")
    output.add_argument("--dry-run", action="store_true",
                        help="resolve everything and show the exact request that would be "
                             "sent, without sending it")
    return parser


# --------------------------------------------------------------------------- #
# Setup helpers
# --------------------------------------------------------------------------- #
def resolve_identity(args: argparse.Namespace) -> SigningIdentity:
    """Pick exactly one key source, with a clear error when none is given."""
    chosen = [
        name
        for name, value in (
            ("--wallet.name", args.wallet_name),
            ("--hotkey-file", args.hotkey_file),
            ("--mnemonic-env", args.mnemonic_env),
            ("--uri", args.uri),
        )
        if value
    ]
    if len(chosen) > 1:
        raise WalletError(
            f"pick one signing key source, got {len(chosen)}: {', '.join(chosen)}"
        )
    if not chosen:
        raise WalletError(
            "no signing key. Every request to a miner is sr25519-signed, so a hotkey "
            "is mandatory. Use one of:\n"
            "  --wallet.name <name> --wallet.hotkey <hotkey>   (a btcli wallet)\n"
            "  --hotkey-file <path>                            (a raw hotkey JSON)\n"
            "  --mnemonic-env <VAR>                            (mnemonic from the env)\n"
            "  --uri //Alice                                   (dev key, testing only)"
        )
    if args.wallet_name:
        return load_from_wallet(args.wallet_name, args.wallet_hotkey, args.wallet_path)
    if args.hotkey_file:
        return load_from_hotkey_file(args.hotkey_file)
    if args.mnemonic_env:
        return load_from_mnemonic_env(args.mnemonic_env)
    return load_from_uri(args.uri)


def resolve_miners(args: argparse.Namespace, identity: SigningIdentity) -> tuple[list[Miner], str]:
    """Load the miner list from the file or the chain."""
    if args.from_metagraph:
        from .chain import miners_from_metagraph

        miners = miners_from_metagraph(
            args.netuid,
            network=args.network,
            chain_endpoint=args.chain_endpoint,
            include_nonserving=args.include_nonserving,
            exclude_hotkey=identity.ss58_address,
        )
        return miners, f"metagraph netuid={args.netuid} ({args.chain_endpoint or args.network})"

    miners = load_miners(args.miners, allow_missing_hotkey=args.resolve_hotkeys)
    return miners, args.miners


def build_config(args: argparse.Namespace) -> DispatchConfig:
    max_examples: Optional[int] = args.max_public_examples
    if args.no_public_examples:
        max_examples = 0
    return DispatchConfig(
        deadline_s=args.deadline,
        dispatch_concurrency=max(1, args.dispatch_concurrency),
        send_concurrency=max(1, args.send_concurrency),
        connect_timeout_s=args.connect_timeout,
        wire_grace_s=max(0.0, args.wire_grace),
        max_response_bytes=max(1, args.max_response_bytes),
        max_public_examples=max_examples,
        problem_id_mode=args.problem_id_mode,
        attempts=max(1, args.attempts),
        retry_on=args.retry_on,
        verify_responses=not args.no_verify,
    )


def make_run_id(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%d-%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(3)}"


# --------------------------------------------------------------------------- #
# Console output
# --------------------------------------------------------------------------- #
def _emit(message: str = "", *, quiet: bool = False) -> None:
    if not quiet:
        print(message, flush=True)


def _progress_line(result: MinerResult) -> str:
    uid = f"uid={result.uid}" if result.uid is not None else "uid=?"
    marker = {True: "ok ", False: "SIG", None: "   "}[result.signature_verified]
    detail = "" if result.ok else f"  {result.miner_error or result.error}"[:90]
    return (
        f"  [{result.status_text():>10}] {uid:<8} {result.hotkey[:12]}.. "
        f"{result.endpoint:<22} {result.latency_s:6.2f}s {marker}{detail}"
    )


def _print_dry_run(
    identity: SigningIdentity,
    miners: list[Miner],
    problems: list[Problem],
    config: DispatchConfig,
) -> None:
    from .dispatch import wire_problem_id

    miner, problem = miners[0], problems[0]
    wire_id = wire_problem_id(problem, miner, config.problem_id_mode)
    task = problem.to_task_request(
        wire_problem_id=wire_id,
        deadline_s=config.deadline_s,
        max_public_examples=config.max_public_examples,
    )
    body = task.model_dump_json().encode("utf-8")
    headers = sign_message(identity.keypair, body, signed_for=miner.hotkey)
    headers["Content-Type"] = "application/json"
    headers["Content-Length"] = str(len(body))

    print("DRY RUN - nothing will be sent.\n")
    print(f"{len(problems)} problem(s) x {len(miners)} miner(s) "
          f"= {len(problems) * len(miners)} requests would go out.\n")
    print(f"Example request: problem {problem.problem_id!r} -> {miner.endpoint}\n")
    print(f"POST {miner.solve_url}")
    for name, value in headers.items():
        shown = value if len(value) <= 96 else value[:93] + "..."
        print(f"{name}: {shown}")
    print()
    preview = body.decode("utf-8")
    print(preview if len(preview) <= 4000 else preview[:4000] + "\n... [truncated]")
    print(f"\n({len(body)} bytes)")
    print("\nSignature covers: sha256(body).uuid.timestamp.signed_for")
    print(f"  signed by  : {identity.ss58_address}")
    print(f"  signed for : {miner.hotkey}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
async def run(args: argparse.Namespace) -> int:
    quiet = args.quiet

    # ---- key ------------------------------------------------------------- #
    identity = resolve_identity(args)
    if not crypto_available():
        raise WalletError(
            "no sr25519 crypto stack is importable, so signatures would be "
            "worthless to a real miner. Install bittensor-wallet."
        )
    _emit(f"validator hotkey : {identity.describe()}", quiet=quiet)

    # ---- miners ---------------------------------------------------------- #
    miners, miners_origin = resolve_miners(args, identity)
    chain_note = ""

    if args.resolve_hotkeys and any(not miner.hotkey for miner in miners):
        from .chain import resolve_missing_hotkeys

        notes = resolve_missing_hotkeys(
            miners, args.netuid, network=args.network, chain_endpoint=args.chain_endpoint
        )
        chain_note = "\n".join(notes)
        for note in notes:
            _emit(f"  resolve: {note}", quiet=quiet)

    selected, skipped = select_miners(
        miners,
        uids=args.miner_uids,
        hotkeys=args.miner_hotkeys,
        include_nonserving=args.include_nonserving,
        limit=args.limit,
    )
    if not selected:
        raise MinerListError(
            f"no miners left to query out of {len(miners)} listed in {miners_origin}. "
            + "; ".join(f"{miner.short_hotkey()}: {reason}" for miner, reason in skipped[:5])
        )
    _emit(f"miners           : {len(selected)} of {len(miners)} from {miners_origin}", quiet=quiet)

    # ---- problems -------------------------------------------------------- #
    problems = select_problems(
        load_problems(args.problems),
        ids=args.problem_ids,
        languages=args.languages,
        limit=args.max_problems,
    )
    _emit(f"problems         : {len(problems)} from {args.problems}", quiet=quiet)

    config = build_config(args)

    # ---- registration preflight ------------------------------------------ #
    if args.check_registration:
        from .chain import check_validator_status

        status = check_validator_status(
            identity.ss58_address,
            args.netuid,
            network=args.network,
            chain_endpoint=args.chain_endpoint,
        )
        summary = status.summary()
        chain_note = f"{chain_note}\n{summary}".strip()
        _emit(f"chain            : {summary}", quiet=quiet)
        if not status.likely_accepted and not status.error:
            _emit(
                "  NOTE: miners running the default policy will answer 403 for this "
                "hotkey. Continuing anyway - the 403s themselves are informative.",
                quiet=quiet,
            )

    if args.dry_run:
        _print_dry_run(identity, selected, problems, config)
        return EXIT_OK

    # ---- dispatch -------------------------------------------------------- #
    context = RunContext(
        run_id=make_run_id(args.run_id),
        started_at=time.time(),
        validator_hotkey=identity.ss58_address,
        wallet_source=identity.source,
        netuid=args.netuid,
        miners_file=miners_origin,
        problems_path=args.problems,
        miners_total=len(miners),
        miners_selected=len(selected),
        skipped=skipped,
        selected=selected,
        problems=problems,
        config=config,
    )
    out_dir = Path(args.out).expanduser() / context.run_id
    results_by_problem: dict[str, list[MinerResult]] = {}

    client = build_http_client(config, trust_env=args.trust_env)
    gate = SendGate(config.send_concurrency)
    interrupted = False

    _emit(
        f"\nsending {len(problems)} problem(s) to {len(selected)} miner(s) "
        f"= {len(problems) * len(selected)} requests\n",
        quiet=quiet,
    )

    try:
        async with client:
            for index, problem in enumerate(problems, 1):
                _emit(
                    f"[{index}/{len(problems)}] {problem.problem_id} "
                    f"({problem.language}, entrypoint={problem.entrypoint})",
                    quiet=quiet,
                )
                started = time.monotonic()
                results = await dispatch_problem(
                    client=client,
                    miners=selected,
                    problem=problem,
                    keypair=identity.keypair,
                    validator_hotkey=identity.ss58_address,
                    config=config,
                    gate=gate,
                    on_result=None if quiet else lambda r: print(_progress_line(r), flush=True),
                )
                results_by_problem[problem.problem_id] = results
                answered = sum(1 for result in results if result.ok)
                _emit(
                    f"    -> {answered}/{len(results)} answered in "
                    f"{human_duration(time.monotonic() - started)}\n",
                    quiet=quiet,
                )
                if args.problem_delay > 0 and index < len(problems):
                    await asyncio.sleep(args.problem_delay)
    except (KeyboardInterrupt, asyncio.CancelledError):
        interrupted = True
        _emit("\ninterrupted - writing partial results", quiet=quiet)

    # ---- output ---------------------------------------------------------- #
    context.finished_at = time.time()
    # Only report problems we actually attempted, so counts stay honest.
    context.problems = [
        problem for problem in problems if problem.problem_id in results_by_problem
    ] or problems

    written = write_outputs(
        out_dir,
        context,
        results_by_problem,
        code_preview_chars=max(0, args.code_preview_chars),
        save_bodies=not args.no_save_bodies,
    )

    every = [result for results in results_by_problem.values() for result in results]
    answered = sum(1 for result in every if result.ok)
    verified = sum(1 for result in every if result.signature_verified is True)

    print()
    print(f"requests : {len(every)}")
    print(f"answered : {answered}")
    print(f"sig ok   : {verified}")
    print(f"elapsed  : {human_duration(context.elapsed_s)}")
    print(f"report   : {written['report']}")
    print(f"jsonl    : {written['jsonl']}")
    print(f"csv      : {written['csv']}")

    if interrupted:
        return EXIT_INTERRUPTED
    if every and answered == 0:
        return EXIT_NO_ANSWERS
    return EXIT_OK


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (WalletError, MinerListError, ProblemError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except Exception as exc:  # noqa: BLE001
        from .chain import ChainError

        if isinstance(exc, ChainError):
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
