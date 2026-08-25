"""Problem loading, wire validation, and selection."""

from __future__ import annotations

import json

import pytest

from mockvalidator.problems import (
    ProblemError,
    load_problems,
    select_problems,
)


# --------------------------------------------------------------------------- #
# Shipped samples
# --------------------------------------------------------------------------- #
def test_loads_the_shipped_challenge_directories():
    problems = load_problems("problems")
    ids = {problem.problem_id for problem in problems}
    assert ids == {"two-sum-indices", "interval-merge-ledger", "token-bucket-replay"}


def test_challenge_directory_fields():
    problem = next(
        p for p in load_problems("problems") if p.problem_id == "two-sum-indices"
    )
    assert problem.language == "python"
    assert problem.entrypoint == "two_sum_indices"
    assert len(problem.public_examples) == 3
    assert "two_sum_indices" in problem.statement
    assert problem.example_names[0] == "first pair wins"


def test_rust_problem_uses_main_as_entrypoint():
    problem = next(
        p for p in load_problems("problems") if p.problem_id == "token-bucket-replay"
    )
    assert problem.language == "rust"
    assert problem.entrypoint == "main"


def test_single_challenge_directory():
    problems = load_problems("problems/two-sum-indices")
    assert len(problems) == 1
    assert problems[0].problem_id == "two-sum-indices"


def test_flat_jsonl_example_file():
    problems = load_problems("examples/problems.sample.jsonl")
    assert [p.problem_id for p in problems] == ["flat-echo-upper", "flat-digit-sum"]
    assert problems[0].public_examples[0].expected == "HI!"


# --------------------------------------------------------------------------- #
# The wire contract
# --------------------------------------------------------------------------- #
def test_to_task_request_hides_the_real_id():
    """The wire id is separate from the true problem id by design."""
    problem = load_problems("problems/two-sum-indices")[0]
    task = problem.to_task_request(wire_problem_id="opaque-123", deadline_s=42.0)
    assert task.problem_id == "opaque-123"
    assert task.deadline_s == 42.0
    assert len(task.public_examples) == 3


def test_max_public_examples_is_applied():
    problem = load_problems("problems/two-sum-indices")[0]
    task = problem.to_task_request(
        wire_problem_id="x", deadline_s=10.0, max_public_examples=1
    )
    assert len(task.public_examples) == 1

    none_sent = problem.to_task_request(
        wire_problem_id="x", deadline_s=10.0, max_public_examples=0
    )
    assert none_sent.public_examples == []


def test_case_name_labels_do_not_reach_the_wire():
    problem = load_problems("problems/two-sum-indices")[0]
    body = problem.to_task_request(wire_problem_id="x", deadline_s=10.0).model_dump_json()
    assert "first pair wins" not in body


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
def write(tmp_path, name, payload, statement=None):
    directory = tmp_path / name
    directory.mkdir()
    (directory / "cases.json").write_text(json.dumps(payload), encoding="utf-8")
    if statement is not None:
        (directory / "PROBLEM.md").write_text(statement, encoding="utf-8")
    return directory


def test_missing_statement_is_an_error(tmp_path):
    write(tmp_path, "p", {"language": "python", "entrypoint": "solve", "cases": []})
    with pytest.raises(ProblemError, match="no statement"):
        load_problems(str(tmp_path))


def test_bad_language_is_an_error(tmp_path):
    write(tmp_path, "p", {"language": "cobol", "entrypoint": "solve"}, "do a thing")
    with pytest.raises(ProblemError, match="language must be"):
        load_problems(str(tmp_path))


def test_missing_entrypoint_is_an_error(tmp_path):
    write(tmp_path, "p", {"language": "python"}, "do a thing")
    with pytest.raises(ProblemError, match="no entrypoint"):
        load_problems(str(tmp_path))


def test_invalid_entrypoint_fails_the_wire_contract(tmp_path):
    write(tmp_path, "p", {"language": "python", "entrypoint": "9bad"}, "do a thing")
    with pytest.raises(ProblemError, match="wire contract"):
        load_problems(str(tmp_path))


def test_oversized_statement_fails_the_wire_contract(tmp_path):
    write(tmp_path, "p", {"language": "python", "entrypoint": "solve"}, "x" * 500_001)
    with pytest.raises(ProblemError, match="wire contract"):
        load_problems(str(tmp_path))


def test_malformed_example_is_an_error(tmp_path):
    write(
        tmp_path,
        "p",
        {"language": "python", "entrypoint": "solve", "cases": [{"args": "not-a-list"}]},
        "do a thing",
    )
    with pytest.raises(ProblemError, match="is invalid"):
        load_problems(str(tmp_path))


def test_duplicate_ids_are_rejected(tmp_path):
    for name in ("a", "b"):
        write(
            tmp_path,
            name,
            {"problem_id": "same", "language": "python", "entrypoint": "solve"},
            "do a thing",
        )
    with pytest.raises(ProblemError, match="duplicate problem id"):
        load_problems(str(tmp_path))


def test_empty_directory_is_an_error(tmp_path):
    with pytest.raises(ProblemError, match="no problems found"):
        load_problems(str(tmp_path))


def test_missing_path_is_an_error():
    with pytest.raises(ProblemError, match="not found"):
        load_problems("problems/nope")


def test_statement_file_cannot_escape_the_directory(tmp_path):
    directory = write(
        tmp_path,
        "p",
        {"language": "python", "entrypoint": "solve", "statement_file": "../secret.md"},
    )
    (tmp_path / "secret.md").write_text("secret", encoding="utf-8")
    with pytest.raises(ProblemError, match="must stay inside"):
        load_problems(str(directory))


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #
def test_select_by_id():
    selected = select_problems(load_problems("problems"), ids=["two-sum-indices"])
    assert [p.problem_id for p in selected] == ["two-sum-indices"]


def test_select_by_unknown_id_is_an_error():
    with pytest.raises(ProblemError, match="no such problem id"):
        select_problems(load_problems("problems"), ids=["nope"])


def test_select_by_language():
    selected = select_problems(load_problems("problems"), languages=["rust"])
    assert [p.problem_id for p in selected] == ["token-bucket-replay"]


def test_select_limit():
    assert len(select_problems(load_problems("problems"), limit=2)) == 2


def test_selecting_nothing_is_an_error():
    with pytest.raises(ProblemError, match="no problems left"):
        select_problems(load_problems("problems"), languages=["rust"], limit=0)
