"""Render run results to a text report, JSONL, CSV, and raw response files.

The text report is the deliverable a human reads. It answers, in order:
what did I run, what did each miner say, and -- when things failed -- why.

The layout is deliberately fixed-width and stable across runs so two reports
diff cleanly.
"""

from __future__ import annotations

import csv
import json
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from .dispatch import DispatchConfig, MinerResult, Outcome
from .miners import Miner
from .problems import Problem

REPORT_WIDTH = 118
_RULE = "=" * REPORT_WIDTH
_THIN = "-" * REPORT_WIDTH


@dataclass
class RunContext:
    """Everything about a run that is not a per-miner result."""

    run_id: str
    started_at: float
    finished_at: float = 0.0
    validator_hotkey: str = ""
    wallet_source: str = ""
    netuid: Optional[int] = None
    miners_file: str = ""
    problems_path: str = ""
    miners_total: int = 0
    miners_selected: int = 0
    skipped: list[tuple[Miner, str]] = field(default_factory=list)
    selected: list[Miner] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    config: Optional[DispatchConfig] = None
    chain_note: str = ""
    dry_run: bool = False

    @property
    def elapsed_s(self) -> float:
        return max(0.0, (self.finished_at or self.started_at) - self.started_at)


# --------------------------------------------------------------------------- #
# Small formatting helpers
# --------------------------------------------------------------------------- #
def utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def human_duration(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.2f}s"
    minutes, rest = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {rest:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m {rest:02d}s"


def _pad(value: Any, width: int) -> str:
    text = "" if value is None else str(value)
    if len(text) > width:
        return text[: max(1, width - 1)] + "…"
    return text.ljust(width)


def _oneline(text: str, limit: int) -> str:
    flat = " ".join(str(text).split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _safe_name(text: str) -> str:
    """Make a problem id safe to use as a single path component.

    Separators become dashes, so the result can never descend a directory. The
    bare names "." and ".." would still resolve to the current/parent directory,
    so they are replaced outright.
    """
    keep = [char if (char.isalnum() or char in "-_.") else "-" for char in str(text)]
    name = "".join(keep)[:80]
    if name in ("", ".", ".."):
        return "unnamed"
    return name


# --------------------------------------------------------------------------- #
# Per-result presentation
# --------------------------------------------------------------------------- #
_SIG_TEXT = {True: "OK", False: "BAD", None: "-"}


def _note(result: MinerResult) -> str:
    """The single most useful sentence about this result."""
    if result.outcome == Outcome.OK:
        return "-"
    if result.outcome == Outcome.OK_UNVERIFIED:
        return f"unverified: {result.signature_detail}"
    if result.miner_error:
        return result.miner_error
    return result.error or result.outcome


def _result_row(result: MinerResult, code_width: int = 8) -> str:
    code = f"{result.code_bytes}B" if result.ok else "-"
    return (
        f"{_pad(result.uid if result.uid is not None else '?', 5)} "
        f"{_pad(result.hotkey, 20)} "
        f"{_pad(result.endpoint, 23)} "
        f"{_pad(result.status_text(), 11)} "
        f"{_pad(f'{result.latency_s:.2f}s', 9)} "
        f"{_pad(_SIG_TEXT[result.signature_verified], 4)} "
        f"{_pad(code, code_width)} "
        f"{_oneline(_note(result), REPORT_WIDTH - 85)}"
    )


_HEADER_ROW = (
    f"{_pad('UID', 5)} {_pad('HOTKEY', 20)} {_pad('ENDPOINT', 23)} "
    f"{_pad('STATUS', 11)} {_pad('TIME', 9)} {_pad('SIG', 4)} "
    f"{_pad('CODE', 8)} NOTE"
)


def _counts(results: Iterable[MinerResult]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in results:
        counts[result.outcome] = counts.get(result.outcome, 0) + 1
    return counts


def _summary_line(results: list[MinerResult]) -> str:
    if not results:
        return "no results"
    counts = _counts(results)
    successes = [result for result in results if result.ok]
    verified = sum(1 for result in results if result.signature_verified is True)
    parts = [f"{len(successes)}/{len(results)} answered"]
    for outcome in (
        Outcome.HTTP_ERROR,
        Outcome.TIMEOUT,
        Outcome.TRANSPORT_ERROR,
        Outcome.INVALID_PAYLOAD,
        Outcome.ID_MISMATCH,
        Outcome.OVERSIZE,
        Outcome.SEND_STALLED,
        Outcome.DISPATCH_ERROR,
    ):
        if counts.get(outcome):
            parts.append(f"{outcome}={counts[outcome]}")
    parts.append(f"sig-verified={verified}")
    if successes:
        latencies = sorted(result.latency_s for result in successes)
        parts.append(f"median={statistics.median(latencies):.2f}s")
        parts.append(f"max={latencies[-1]:.2f}s")
    return "  ".join(parts)


def _http_status_breakdown(results: list[MinerResult]) -> dict[int, int]:
    breakdown: dict[int, int] = {}
    for result in results:
        if result.http_status is not None and result.http_status != 200:
            breakdown[result.http_status] = breakdown.get(result.http_status, 0) + 1
    return breakdown


# --------------------------------------------------------------------------- #
# Diagnosis
# --------------------------------------------------------------------------- #
def _diagnose(context: RunContext, results: list[MinerResult]) -> list[str]:
    """Turn failure patterns into the specific thing to go fix.

    Every line here corresponds to a check a real miner actually performs, so a
    match is a concrete cause rather than a guess.
    """
    notes: list[str] = []
    if not results:
        return ["No requests were sent."]

    total = len(results)
    statuses = _http_status_breakdown(results)
    counts = _counts(results)

    if statuses.get(403):
        notes.append(
            f"HTTP 403 'unauthorized signer' on {statuses[403]}/{total} requests. "
            "The reference miner ships with MINER_REQUIRE_VALIDATOR_PERMIT=true: it "
            "looks your hotkey up in the netuid metagraph and requires a validator "
            "permit (and >= MINER_MIN_STAKE). A hotkey that is unregistered, or "
            "registered without a permit, is rejected before the problem is ever "
            "read. Fix: use a registered validator hotkey, or -- on miners you "
            "control -- set MINER_REQUIRE_VALIDATOR_PERMIT=false."
        )
    if statuses.get(401):
        ages = [
            result.signed_age_s
            for result in results
            if result.http_status == 401 and result.signed_age_s is not None
        ]
        age_note = ""
        if ages:
            age_note = (
                f" Signatures were {min(ages):.2f}-{max(ages):.2f}s old when "
                "rejected; well under 8s means the clock is not the problem."
            )
        notes.append(
            f"HTTP 401 'invalid signature' on {statuses[401]}/{total} requests. "
            "Three things cause this: (a) the miner's hotkey in your list is wrong, "
            "so Epistula-Signed-For does not match what the miner expects; (b) your "
            "system clock is more than 8s off UTC -- check `timedatectl`; (c) the "
            "signing key is not the hotkey you think it is." + age_note
        )
    if statuses.get(409):
        notes.append(
            f"HTTP 409 'replayed request' on {statuses[409]}/{total} requests. Each "
            "request carries a one-shot Epistula-Uuid. This normally means the same "
            "request reached the miner twice -- check for a retry or a duplicate "
            "entry in the miner list."
        )
    if statuses.get(400):
        notes.append(
            f"HTTP 400 'invalid task request' on {statuses[400]}/{total} requests. "
            "The miner could not parse the TaskRequest -- usually a statement or "
            "example field outside the wire limits."
        )
    if statuses.get(413):
        notes.append(
            f"HTTP 413 on {statuses[413]}/{total} requests: the request body exceeds "
            "the miner's MINER_MAX_REQUEST_BYTES (default 1 MB). Shrink the "
            "statement or use --max-public-examples."
        )
    if statuses.get(504):
        notes.append(
            f"HTTP 504 'solve deadline exceeded' on {statuses[504]}/{total} requests. "
            "The miner accepted the work but its own model call ran past the deadline. "
            "Raise --deadline to give it more room."
        )
    # A *uniform* connect failure across the whole pool almost never means the
    # whole pool is down -- it means this host cannot reach those ports at all.
    # Reported first, because it reframes every other note below it.
    unreachable = counts.get(Outcome.TRANSPORT_ERROR, 0) + counts.get(Outcome.TIMEOUT, 0)
    if total >= 3 and unreachable == total:
        notes.append(
            f"EVERY one of the {total} requests failed before any miner replied. When "
            "it is all of them and none succeeded, the cause is usually local: this "
            "host cannot open outbound TCP to miner ports (a firewall, a corporate "
            "network, a cloud egress rule, or a sandbox that only allows 80/443). "
            "Miners serve on high ports, so a rule that permits only 80/443 blocks "
            "the entire pool and looks identical to every miner being offline. Test "
            "it directly:  python3 -c \"import socket;socket.create_connection("
            "('<miner-ip>', <port>), timeout=5)\"  -- if that hangs from this host "
            "but the miner is up, the address list is fine and the network is not."
        )

    if counts.get(Outcome.TRANSPORT_ERROR):
        notes.append(
            f"{counts[Outcome.TRANSPORT_ERROR]}/{total} requests never reached a "
            "miner (connection refused, DNS, or filtered). The axon address is stale "
            "or the port is not open from this host. Confirm with "
            "`curl -m 5 http://<ip>:<port>/health`."
        )
    if counts.get(Outcome.TIMEOUT):
        notes.append(
            f"{counts[Outcome.TIMEOUT]}/{total} requests connected but produced no "
            "reply within the deadline. That is a slow or wedged miner, not a "
            "configuration problem; --deadline controls how long to wait."
        )
    if counts.get(Outcome.OK_UNVERIFIED):
        notes.append(
            f"{counts[Outcome.OK_UNVERIFIED]}/{total} miners returned a solution "
            "whose signature did not verify. A production validator DISCARDS these -- "
            "the response is unattributable. Per-miner detail is in the SIG column."
        )
    if counts.get(Outcome.ID_MISMATCH):
        notes.append(
            f"{counts[Outcome.ID_MISMATCH]}/{total} miners echoed the wrong "
            "problem_id. A validator rejects these: the reply cannot be tied to the "
            "request it answers."
        )
    if counts.get(Outcome.SEND_STALLED):
        notes.append(
            f"{counts[Outcome.SEND_STALLED]}/{total} requests were abandoned before "
            "sending because the transport could not take the body within 6s of "
            "signing. Lower --send-concurrency or --dispatch-concurrency."
        )

    answered = sum(1 for result in results if result.ok)
    if answered == total:
        notes.append(f"All {total} requests returned a solution.")
    elif answered == 0 and not notes:
        notes.append("No miner returned a solution; see the per-problem notes above.")
    return notes


# --------------------------------------------------------------------------- #
# Text report
# --------------------------------------------------------------------------- #
def render_report(
    context: RunContext,
    results_by_problem: dict[str, list[MinerResult]],
    *,
    code_preview_chars: int = 800,
) -> str:
    lines: list[str] = []
    add = lines.append
    every: list[MinerResult] = [
        result for results in results_by_problem.values() for result in results
    ]

    add(_RULE)
    add(" MockValidator - signed POST /solve probe against Hone/RLVR miners")
    add(_RULE)
    add(f" run id           : {context.run_id}")
    add(f" started (UTC)    : {utc(context.started_at)}")
    if context.finished_at:
        add(
            f" finished (UTC)   : {utc(context.finished_at)}"
            f"   (elapsed {human_duration(context.elapsed_s)})"
        )
    add(f" validator hotkey : {context.validator_hotkey or '<none>'}")
    add(f" key source       : {context.wallet_source or '<none>'}")
    if context.netuid is not None:
        add(f" netuid           : {context.netuid}")
    if context.chain_note:
        for line in context.chain_note.splitlines():
            add(f" chain            : {line}")
    add(
        f" miners           : {context.miners_selected} queried"
        f" / {context.miners_total} listed in {context.miners_file}"
    )
    add(f" problems         : {len(context.problems)} from {context.problems_path}")
    add(f" requests         : {len(every)}")
    if context.dry_run:
        add(" MODE             : DRY RUN - nothing was sent")

    config = context.config
    if config is not None:
        add("")
        add(" settings")
        add(f"   deadline_s ................ {config.deadline_s}")
        add(f"   problem_id_mode ........... {config.problem_id_mode}")
        add(f"   dispatch_concurrency ...... {config.dispatch_concurrency}")
        add(f"   send_concurrency .......... {config.send_concurrency}")
        add(f"   connect_timeout_s ......... {config.connect_timeout_s}")
        add(f"   max_response_bytes ........ {config.max_response_bytes}")
        add(f"   attempts / retry_on ....... {config.attempts} / {config.retry_on}")
        add(f"   verify_responses .......... {config.verify_responses}")
        if config.max_public_examples is not None:
            add(f"   max_public_examples ....... {config.max_public_examples}")

    if context.skipped:
        add("")
        add(f" skipped miners ({len(context.skipped)})")
        for miner, reason in context.skipped:
            add(f"   {miner.label:<10} {miner.short_hotkey(16):<20} {reason}")

    warned = list(_iter_warnings(context))
    if warned:
        add("")
        add(" miner list warnings")
        for miner, warning in warned:
            add(f"   {miner.label:<10} {miner.short_hotkey(16):<20} {warning}")

    # ---- per problem ---------------------------------------------------- #
    for index, problem in enumerate(context.problems, 1):
        results = results_by_problem.get(problem.problem_id, [])
        add("")
        add(_RULE)
        add(f" PROBLEM {index}/{len(context.problems)}  {problem.problem_id}")
        add(_THIN)
        add(
            f" language={problem.language}  entrypoint={problem.entrypoint}  "
            f"statement={len(problem.statement)} chars  "
            f"public_examples={len(problem.public_examples)}"
        )
        add(f" source: {problem.source}")
        if results:
            sample = results[0]
            if sample.wire_problem_id != problem.problem_id:
                add(
                    f" wire problem_id: per-miner ({context.config.problem_id_mode if context.config else '?'}), "
                    f"e.g. {sample.wire_problem_id[:32]}..."
                )
            add(f" request body: {sample.request_bytes} bytes")
        add(_THIN)
        add(" " + _HEADER_ROW)
        for result in results:
            add(" " + _result_row(result))
        add(_THIN)
        add(" " + _summary_line(results))

        # The NOTE column is truncated to keep the table scannable; anything
        # that did not simply succeed gets its full reason spelled out here.
        troubled = [result for result in results if result.outcome != Outcome.OK]
        if troubled:
            add("")
            add(" details")
            for result in troubled:
                uid = f"uid={result.uid}" if result.uid is not None else "uid=?"
                head = f"{uid} {result.short_hotkey()} {result.endpoint} -> {result.status_text()}"
                add(f"   {head}")
                for detail in _details_of(result):
                    for line in _wrap(detail, REPORT_WIDTH - 8):
                        add(f"       {line}")

        if code_preview_chars > 0:
            answered = [result for result in results if result.ok and result.code]
            if answered:
                add("")
                add(" returned solutions")
                for result in answered:
                    add(
                        f"   --- {result.label_for_code()} "
                        f"({result.code_bytes} bytes, {result.latency_s:.2f}s) ---"
                    )
                    preview = result.code[:code_preview_chars]
                    for line in preview.splitlines():
                        add(f"     {line}")
                    if len(result.code) > code_preview_chars:
                        add(
                            f"     ... [{len(result.code) - code_preview_chars} more "
                            "characters; full body in responses/]"
                        )
                    add("")

    # ---- per miner across problems -------------------------------------- #
    if len(context.problems) > 1 and every:
        add("")
        add(_RULE)
        add(" PER-MINER TOTALS (across all problems)")
        add(_THIN)
        add(
            f" {_pad('UID', 5)} {_pad('HOTKEY', 20)} {_pad('ENDPOINT', 23)} "
            f"{_pad('ANSWERED', 10)} {_pad('SIG OK', 8)} {_pad('MEDIAN', 9)} OUTCOMES"
        )
        by_hotkey: dict[str, list[MinerResult]] = {}
        for result in every:
            by_hotkey.setdefault(result.hotkey, []).append(result)
        for hotkey, group in by_hotkey.items():
            answered = [result for result in group if result.ok]
            verified = sum(1 for result in group if result.signature_verified is True)
            median = (
                f"{statistics.median(sorted(r.latency_s for r in answered)):.2f}s"
                if answered
                else "-"
            )
            outcomes = ", ".join(
                f"{name}={count}" for name, count in sorted(_counts(group).items())
            )
            first = group[0]
            add(
                f" {_pad(first.uid if first.uid is not None else '?', 5)} "
                f"{_pad(hotkey, 20)} {_pad(first.endpoint, 23)} "
                f"{_pad(f'{len(answered)}/{len(group)}', 10)} "
                f"{_pad(f'{verified}/{len(group)}', 8)} "
                f"{_pad(median, 9)} {_oneline(outcomes, 30)}"
            )

    # ---- overall --------------------------------------------------------- #
    add("")
    add(_RULE)
    add(" OVERALL")
    add(_THIN)
    add(" " + _summary_line(every))
    statuses = _http_status_breakdown(every)
    if statuses:
        add(
            " http status breakdown: "
            + ", ".join(f"{status}x{count}" for status, count in sorted(statuses.items()))
        )

    add("")
    add(" diagnosis")
    for note in _diagnose(context, every):
        wrapped = _wrap(note, REPORT_WIDTH - 6)
        add(f"   * {wrapped[0]}")
        for continuation in wrapped[1:]:
            add(f"     {continuation}")

    add(_RULE)
    return "\n".join(lines) + "\n"


def _details_of(result: MinerResult) -> list[str]:
    """Every diagnostic fact recorded for a result that did not cleanly succeed."""
    details: list[str] = []
    if result.miner_error:
        details.append(f"miner said: {result.miner_error}")
    # `error` often just wraps `miner_error` ("HTTP 403: unauthorized signer");
    # only add it when it carries something the miner's own words did not.
    if result.error and not (
        result.miner_error and result.miner_error in result.error
    ):
        details.append(result.error)
    if result.signature_verified is False and result.signature_detail:
        details.append(f"signature: {result.signature_detail}")
    if result.signed_age_s is not None:
        details.append(
            f"the signature was {result.signed_age_s:.3f}s old when rejected "
            "(the miner's window is 8s)"
        )
    if len(result.attempts) > 1:
        tried = ", ".join(
            f"#{attempt.number} {attempt.outcome}"
            + (f" {attempt.http_status}" if attempt.http_status else "")
            for attempt in result.attempts
        )
        details.append(f"attempts: {tried}")
    if result.response_bytes:
        details.append(f"response was {result.response_bytes} bytes")
    return details or ["no further detail recorded"]


def _iter_warnings(context: RunContext):
    """Every parse-time warning, from queried and skipped miners alike."""
    seen: set[int] = set()
    for miner in list(context.selected) + [m for m, _ in context.skipped]:
        if id(miner) in seen or not miner.warnings:
            continue
        seen.add(id(miner))
        for warning in miner.warnings:
            yield miner, warning


def _wrap(text: str, width: int) -> list[str]:
    words = str(text).split()
    lines: list[str] = []
    current = ""
    for word in words:
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


# --------------------------------------------------------------------------- #
# Machine-readable outputs
# --------------------------------------------------------------------------- #
def write_outputs(
    out_dir: Path,
    context: RunContext,
    results_by_problem: dict[str, list[MinerResult]],
    *,
    code_preview_chars: int = 800,
    save_bodies: bool = True,
) -> dict[str, Path]:
    """Write report.txt, results.jsonl, summary.csv, run.json, and responses/."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    every = [result for results in results_by_problem.values() for result in results]

    report_path = out_dir / "report.txt"
    report_path.write_text(
        render_report(context, results_by_problem, code_preview_chars=code_preview_chars),
        encoding="utf-8",
    )
    written["report"] = report_path

    jsonl_path = out_dir / "results.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for result in every:
            handle.write(json.dumps(result.to_dict(), ensure_ascii=False) + "\n")
    written["jsonl"] = jsonl_path

    csv_path = out_dir / "summary.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "problem_id", "uid", "hotkey", "endpoint", "outcome", "http_status",
                "latency_s", "signature_verified", "code_bytes", "response_bytes",
                "note",
            ]
        )
        for result in every:
            writer.writerow(
                [
                    result.problem_id,
                    result.uid if result.uid is not None else "",
                    result.hotkey,
                    result.endpoint,
                    result.outcome,
                    result.http_status if result.http_status is not None else "",
                    f"{result.latency_s:.3f}",
                    result.signature_verified if result.signature_verified is not None else "",
                    result.code_bytes,
                    result.response_bytes,
                    _oneline(_note(result), 200),
                ]
            )
    written["csv"] = csv_path

    run_path = out_dir / "run.json"
    run_path.write_text(
        json.dumps(_run_metadata(context, every), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written["run"] = run_path

    if save_bodies:
        responses_dir = out_dir / "responses"
        for problem_id, results in results_by_problem.items():
            for result in results:
                if not result.response_body:
                    continue
                target = responses_dir / _safe_name(problem_id)
                target.mkdir(parents=True, exist_ok=True)
                stem = f"{result.uid if result.uid is not None else 'x'}-{result.hotkey[:10]}"
                (target / f"{_safe_name(stem)}.json").write_text(
                    result.response_body, encoding="utf-8"
                )
                if result.code:
                    suffix = "rs" if _language_of(context, problem_id) == "rust" else "py"
                    (target / f"{_safe_name(stem)}.{suffix}").write_text(
                        result.code, encoding="utf-8"
                    )
        written["responses"] = responses_dir

    return written


def _language_of(context: RunContext, problem_id: str) -> str:
    for problem in context.problems:
        if problem.problem_id == problem_id:
            return problem.language
    return "python"


def _run_metadata(context: RunContext, results: list[MinerResult]) -> dict[str, Any]:
    config = context.config
    return {
        "run_id": context.run_id,
        "started_at": context.started_at,
        "started_at_utc": utc(context.started_at),
        "finished_at": context.finished_at,
        "finished_at_utc": utc(context.finished_at) if context.finished_at else None,
        "elapsed_s": round(context.elapsed_s, 3),
        "validator_hotkey": context.validator_hotkey,
        "wallet_source": context.wallet_source,
        "netuid": context.netuid,
        "miners_file": context.miners_file,
        "problems_path": context.problems_path,
        "miners_listed": context.miners_total,
        "miners_queried": context.miners_selected,
        "skipped": [
            {"hotkey": miner.hotkey, "uid": miner.uid, "reason": reason}
            for miner, reason in context.skipped
        ],
        "problems": [
            {
                "problem_id": problem.problem_id,
                "language": problem.language,
                "entrypoint": problem.entrypoint,
                "statement_chars": len(problem.statement),
                "public_examples": len(problem.public_examples),
                "source": problem.source,
            }
            for problem in context.problems
        ],
        "config": _config_dict(config) if config else None,
        "totals": {
            "requests": len(results),
            "answered": sum(1 for result in results if result.ok),
            "signature_verified": sum(
                1 for result in results if result.signature_verified is True
            ),
            "outcomes": _counts(results),
            "http_status": _http_status_breakdown(results),
        },
    }


def _config_dict(config: DispatchConfig) -> dict[str, Any]:
    return {
        "deadline_s": config.deadline_s,
        "dispatch_concurrency": config.dispatch_concurrency,
        "send_concurrency": config.send_concurrency,
        "connect_timeout_s": config.connect_timeout_s,
        "wire_grace_s": config.wire_grace_s,
        "max_response_bytes": config.max_response_bytes,
        "max_public_examples": config.max_public_examples,
        "problem_id_mode": config.problem_id_mode,
        "attempts": config.attempts,
        "retry_on": config.retry_on,
        "verify_responses": config.verify_responses,
    }
