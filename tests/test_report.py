"""Report rendering, diagnosis, and the machine-readable outputs."""

from __future__ import annotations

import csv
import json
import time

from mockvalidator.dispatch import DispatchConfig, MinerResult, Outcome
from mockvalidator.miners import Miner
from mockvalidator.problems import Problem
from mockvalidator.report import (
    RunContext,
    human_duration,
    render_report,
    write_outputs,
)
from mockvalidator.protocol import TestCase as WireTestCase

HK = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"


def flat(text: str) -> str:
    """Collapse whitespace so assertions survive the report's line wrapping."""
    return " ".join(text.split())


def make_problem(problem_id="p1", language="python") -> Problem:
    return Problem(
        problem_id=problem_id,
        language=language,
        statement="Implement add(a, b).",
        entrypoint="add",
        public_examples=[WireTestCase(args=[1, 2], expected=3)],
        source=f"problems/{problem_id}/cases.json",
    )


def make_result(**overrides) -> MinerResult:
    base = dict(
        problem_id="p1",
        wire_problem_id="wire-1",
        uid=3,
        hotkey=HK,
        endpoint="1.2.3.4:8091",
        url="http://1.2.3.4:8091",
        outcome=Outcome.OK,
        http_status=200,
        latency_ms=1234.0,
        signature_verified=True,
        problem_id_echo_ok=True,
        code="def add(a, b):\n    return a + b\n",
        raw_response="```python\ndef add(a, b):\n    return a + b\n```",
        response_body='{"problem_id":"wire-1","code":"x"}',
        request_bytes=512,
        response_bytes=64,
    )
    base.update(overrides)
    return MinerResult(**base)


def make_context(problems=None, **overrides) -> RunContext:
    base = dict(
        run_id="testrun",
        started_at=time.time(),
        finished_at=time.time() + 5,
        validator_hotkey="5Grwva…",
        wallet_source="dev URI //Alice",
        netuid=5,
        miners_file="miners/miners.json",
        problems_path="problems",
        miners_total=1,
        miners_selected=1,
        problems=problems or [make_problem()],
        config=DispatchConfig(),
    )
    base.update(overrides)
    return RunContext(**base)


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def test_report_contains_the_essentials():
    context = make_context()
    text = render_report(context, {"p1": [make_result()]})
    assert "MockValidator" in text
    assert "testrun" in text
    assert "netuid           : 5" in text
    assert "PROBLEM 1/1  p1" in text
    assert "200 OK" in text
    assert "1.2.3.4:8091" in text
    assert "1/1 answered" in text
    assert "All 1 requests returned a solution." in text


def test_report_inlines_returned_code_by_default():
    text = render_report(make_context(), {"p1": [make_result()]})
    assert "returned solutions" in text
    assert "return a + b" in text


def test_code_preview_can_be_disabled():
    text = render_report(make_context(), {"p1": [make_result()]}, code_preview_chars=0)
    assert "returned solutions" not in text


def test_long_code_is_truncated_with_a_pointer():
    result = make_result(code="x" * 5000)
    text = render_report(make_context(), {"p1": [result]}, code_preview_chars=100)
    assert "more characters; full body in responses/" in text


def test_failed_results_render_their_reason():
    result = make_result(
        outcome=Outcome.HTTP_ERROR,
        http_status=403,
        miner_error="unauthorized signer",
        signature_verified=None,
        code="",
    )
    text = render_report(make_context(), {"p1": [result]})
    assert "403" in text
    assert "unauthorized signer" in text
    assert "0/1 answered" in text


def test_skipped_miners_are_accounted_for():
    skipped = [(Miner(hotkey=HK, ip="0.0.0.0", port=0, uid=9), "not serving an axon")]
    context = make_context(skipped=skipped, miners_total=2)
    text = render_report(context, {"p1": [make_result()]})
    assert "skipped miners (1)" in text
    assert "not serving an axon" in text


def test_miner_warnings_surface_for_queried_miners():
    from mockvalidator.miners import parse_miners

    miner = parse_miners('[{"hotkey":"odd","ip":"1.1.1.1","port":1,"uid":2}]')[0]
    assert miner.warnings  # produced by the parser, not the dataclass
    text = render_report(make_context(selected=[miner]), {"p1": [make_result()]})
    assert "miner list warnings" in text
    assert "ss58" in text


def test_per_miner_totals_appear_for_multiple_problems():
    problems = [make_problem("p1"), make_problem("p2")]
    results = {
        "p1": [make_result(problem_id="p1")],
        "p2": [make_result(problem_id="p2", outcome=Outcome.TIMEOUT, http_status=None)],
    }
    text = render_report(make_context(problems=problems), results)
    assert "PER-MINER TOTALS" in text
    assert "1/2" in text


# --------------------------------------------------------------------------- #
# Diagnosis
# --------------------------------------------------------------------------- #
def test_403_diagnosis_names_the_permit_setting():
    result = make_result(outcome=Outcome.HTTP_ERROR, http_status=403,
                         miner_error="unauthorized signer", code="")
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "MINER_REQUIRE_VALIDATOR_PERMIT" in text
    assert "requires a validator permit" in text


def test_401_diagnosis_mentions_clock_and_recipient():
    result = make_result(outcome=Outcome.HTTP_ERROR, http_status=401,
                         miner_error="invalid signature", signed_age_s=0.42, code="")
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "timedatectl" in text
    assert "Epistula-Signed-For" in text
    assert "0.42" in text


def test_transport_diagnosis_suggests_a_curl():
    result = make_result(outcome=Outcome.TRANSPORT_ERROR, http_status=None,
                         signature_verified=None, code="")
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "curl" in text
    assert "never reached a miner" in text


def test_unverified_diagnosis_explains_the_consequence():
    result = make_result(outcome=Outcome.OK_UNVERIFIED, signature_verified=False,
                         signature_detail="response carried no Epistula headers")
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "DISCARDS these" in text


def test_504_diagnosis_suggests_a_longer_deadline():
    result = make_result(outcome=Outcome.HTTP_ERROR, http_status=504,
                         miner_error="solve deadline exceeded", code="")
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "--deadline" in text


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #
def test_write_outputs_produces_every_artifact(tmp_path):
    context = make_context()
    written = write_outputs(tmp_path / "run", context, {"p1": [make_result()]})

    assert written["report"].is_file()
    assert written["jsonl"].is_file()
    assert written["csv"].is_file()
    assert written["run"].is_file()

    records = [json.loads(line) for line in written["jsonl"].read_text().splitlines()]
    assert len(records) == 1
    assert records[0]["outcome"] == "ok"
    assert records[0]["code_bytes"] > 0

    rows = list(csv.DictReader(written["csv"].read_text().splitlines()))
    assert rows[0]["problem_id"] == "p1"
    assert rows[0]["http_status"] == "200"

    metadata = json.loads(written["run"].read_text())
    assert metadata["totals"]["answered"] == 1
    assert metadata["problems"][0]["problem_id"] == "p1"


def test_response_bodies_are_saved_with_the_right_extension(tmp_path):
    context = make_context(problems=[make_problem("rustp", language="rust")])
    result = make_result(problem_id="rustp", code="fn main() {}")
    write_outputs(tmp_path / "run", context, {"rustp": [result]})
    saved = {p.name for p in (tmp_path / "run" / "responses" / "rustp").iterdir()}
    assert any(name.endswith(".rs") for name in saved)
    assert any(name.endswith(".json") for name in saved)


def test_save_bodies_can_be_disabled(tmp_path):
    write_outputs(
        tmp_path / "run", make_context(), {"p1": [make_result()]}, save_bodies=False
    )
    assert not (tmp_path / "run" / "responses").exists()


def test_problem_ids_are_sanitised_for_the_filesystem(tmp_path):
    context = make_context(problems=[make_problem("../evil/../id")])
    result = make_result(problem_id="../evil/../id")
    write_outputs(tmp_path / "run", context, {"../evil/../id": [result]})
    responses = tmp_path / "run" / "responses"
    children = list(responses.iterdir())
    assert len(children) == 1
    # Separators are gone, so the id cannot escape its parent directory.
    assert "/" not in children[0].name
    assert children[0].resolve().parent == responses.resolve()


def test_dot_dot_problem_id_cannot_name_the_parent_directory(tmp_path):
    from mockvalidator.report import _safe_name

    assert _safe_name("..") == "unnamed"
    assert _safe_name(".") == "unnamed"
    assert _safe_name("") == "unnamed"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def test_human_duration():
    assert human_duration(0.25) == "250ms"
    assert human_duration(4.5) == "4.50s"
    assert human_duration(65) == "1m 05s"
    assert human_duration(3725) == "1h 02m 05s"


# --------------------------------------------------------------------------- #
# The per-problem details block
# --------------------------------------------------------------------------- #
def test_details_block_spells_out_a_truncated_note():
    """The NOTE column is truncated; the details block must not be."""
    long_id = "e" * 64
    result = make_result(
        outcome=Outcome.ID_MISMATCH,
        problem_id_echo_ok=False,
        error=f"miner echoed problem_id 'wrong', expected '{long_id}'",
        code="",
    )
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "details" in text
    assert long_id in text  # present in full, unlike the table cell


def test_details_block_is_absent_when_everything_succeeded():
    text = render_report(make_context(), {"p1": [make_result()]})
    assert " details" not in text


def details_block(text: str) -> str:
    """The ' details' section of the first problem, up to the next blank line."""
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip() == "details")
    block: list[str] = []
    for line in lines[start + 1:]:
        if not line.strip():
            break
        block.append(line)
    return "\n".join(block)


def test_details_block_does_not_repeat_the_miner_error():
    """`error` usually just wraps `miner_error`; printing both is noise."""
    result = make_result(
        outcome=Outcome.HTTP_ERROR,
        http_status=403,
        miner_error="unauthorized signer",
        error="HTTP 403: unauthorized signer",
        code="",
    )
    block = details_block(render_report(make_context(), {"p1": [result]}))
    assert block.count("unauthorized signer") == 1
    assert "HTTP 403:" not in block


def test_details_block_reports_signature_age_on_a_401():
    result = make_result(
        outcome=Outcome.HTTP_ERROR, http_status=401,
        miner_error="invalid signature", signed_age_s=0.123, code="",
    )
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "0.123s old when rejected" in text


def test_details_block_lists_every_attempt():
    from mockvalidator.dispatch import Attempt

    result = make_result(
        outcome=Outcome.TRANSPORT_ERROR, http_status=None, code="",
        signature_verified=None,
        attempts=[
            Attempt(number=1, outcome=Outcome.TRANSPORT_ERROR, error="refused"),
            Attempt(number=2, outcome=Outcome.TRANSPORT_ERROR, error="refused"),
        ],
    )
    text = flat(render_report(make_context(), {"p1": [result]}))
    assert "attempts: #1 transport_error, #2 transport_error" in text


def test_miner_result_short_hotkey_fits_its_width():
    result = make_result()
    assert len(result.short_hotkey(18)) == 18
    assert result.short_hotkey(18).startswith("5FHne")
    short = make_result(hotkey="abc")
    assert short.short_hotkey(18) == "abc"


# --------------------------------------------------------------------------- #
# Uniform connect failure means "check your own egress", not "the pool is down"
# --------------------------------------------------------------------------- #
def unreachable_results(count: int, outcome=Outcome.TRANSPORT_ERROR):
    return [
        make_result(uid=index, outcome=outcome, http_status=None,
                    signature_verified=None, code="")
        for index in range(count)
    ]


def test_whole_pool_unreachable_blames_local_egress_first():
    text = flat(render_report(make_context(), {"p1": unreachable_results(10)}))
    assert "EVERY one of the 10 requests failed" in text
    assert "only allows 80/443" in text
    # It must lead, because it reframes the per-miner notes under it.
    assert text.index("EVERY one of the 10") < text.index("never reached a miner")


def test_timeouts_also_count_toward_the_uniform_failure_signal():
    results = unreachable_results(3) + unreachable_results(2, Outcome.TIMEOUT)
    text = flat(render_report(make_context(), {"p1": results}))
    assert "EVERY one of the 5 requests failed" in text


def test_partial_failure_does_not_blame_local_egress():
    """One miner answering proves egress works; the rest really are unreachable."""
    results = unreachable_results(4) + [make_result(uid=99)]
    text = flat(render_report(make_context(), {"p1": results}))
    assert "EVERY one of the" not in text
    assert "never reached a miner" in text


def test_tiny_runs_do_not_trigger_the_egress_note():
    """Two failures is not enough evidence to call it a network-wide problem."""
    text = flat(render_report(make_context(), {"p1": unreachable_results(2)}))
    assert "EVERY one of the" not in text
