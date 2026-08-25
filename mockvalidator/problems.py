"""Load problems from disk and turn them into wire-ready tasks.

Supported layouts, auto-detected:

1. **Hone challenge directory** (what ``examples/sample_challenges`` uses)::

       problems/
         extent-journal/
           PROBLEM.md      <- the statement shown to the solver
           cases.json      <- {"language","entrypoint","cases":[...]}

   The problem id defaults to the directory name. ``cases`` become
   ``public_examples`` -- they are the *public* examples, which is precisely
   what a validator forwards. Hidden tests never exist on this side.

2. **Self-contained ``problem.json``** in a directory, with the statement either
   inline (``statement``) or in a sibling file (``statement_file``).

3. **Flat ``.json``** -- a single problem object, or an array of them.

4. **Flat ``.jsonl``** -- one problem object per line.

Every problem is validated against the same constraints ``TaskRequest`` enforces
(statement length, entrypoint pattern, language, example count) *before* any
request goes out, so a malformed problem is a startup error rather than a fleet
of HTTP 400s.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pydantic import ValidationError

from .protocol import TaskRequest, TestCase

#: Statement filenames tried inside a challenge directory, in order.
_STATEMENT_FILES = ("PROBLEM.md", "problem.md", "STATEMENT.md", "statement.md",
                    "README.md", "PROBLEM.txt", "problem.txt")
#: Metadata filenames tried inside a challenge directory, in order.
_META_FILES = ("cases.json", "problem.json", "meta.json", "task.json")


class ProblemError(ValueError):
    """Raised when a problem cannot be loaded or fails wire validation."""


@dataclass
class Problem:
    """A validator-side problem, ready to become a ``TaskRequest``."""

    problem_id: str
    language: str
    statement: str
    entrypoint: str
    public_examples: list[TestCase] = field(default_factory=list)
    prompt_variant: int = 0
    source: str = ""
    #: Names for the public examples, purely for the report.
    example_names: list[str] = field(default_factory=list)

    def to_task_request(
        self,
        *,
        wire_problem_id: str,
        deadline_s: float,
        max_public_examples: Optional[int] = None,
    ) -> TaskRequest:
        """Build the exact model that gets serialized onto the wire.

        ``wire_problem_id`` is separate from ``problem_id`` on purpose: the real
        validator sends a fresh random id per request and keeps the true problem
        identity to itself, so a miner cannot recognise or cache a problem it has
        seen before. See ``--problem-id-mode``.
        """
        examples = self.public_examples
        if max_public_examples is not None:
            examples = examples[:max_public_examples]
        return TaskRequest(
            problem_id=wire_problem_id,
            language=self.language,  # type: ignore[arg-type]
            statement=self.statement,
            entrypoint=self.entrypoint,
            public_examples=examples,
            deadline_s=deadline_s,
            prompt_variant=self.prompt_variant,
        )


# --------------------------------------------------------------------------- #
# Field extraction
# --------------------------------------------------------------------------- #
def _coerce_examples(raw: Any, origin: str) -> tuple[list[TestCase], list[str]]:
    if raw in (None, ""):
        return [], []
    if not isinstance(raw, list):
        raise ProblemError(f"{origin}: public examples must be a list, got {type(raw).__name__}")
    examples: list[TestCase] = []
    names: list[str] = []
    for index, case in enumerate(raw, 1):
        if not isinstance(case, dict):
            raise ProblemError(f"{origin}: example #{index} is not an object")
        try:
            examples.append(TestCase.model_validate(case))
        except ValidationError as exc:
            raise ProblemError(f"{origin}: example #{index} is invalid: {exc}") from exc
        names.append(str(case.get("name") or f"case {index}"))
    return examples, names


def _problem_from_mapping(
    data: dict, *, default_id: str, origin: str, statement_override: str = ""
) -> Problem:
    if not isinstance(data, dict):
        raise ProblemError(f"{origin}: expected a JSON object")

    problem_id = str(
        data.get("problem_id") or data.get("id") or data.get("name") or default_id
    ).strip()
    if not problem_id:
        raise ProblemError(f"{origin}: could not determine a problem id")

    statement = statement_override or str(
        data.get("statement") or data.get("prompt") or data.get("description") or ""
    )
    if not statement.strip():
        raise ProblemError(
            f"{origin}: no statement. Provide PROBLEM.md next to the metadata, or a "
            "'statement' field."
        )

    language = str(data.get("language") or data.get("lang") or "").strip().lower()
    if language not in ("python", "rust"):
        raise ProblemError(
            f"{origin}: language must be 'python' or 'rust', got {language!r}. "
            "The wire contract accepts nothing else."
        )

    entrypoint = str(data.get("entrypoint") or data.get("function") or "").strip()
    if not entrypoint:
        # Upstream Rust challenges are whole programs whose entrypoint is `main`.
        entrypoint = "main" if language == "rust" else ""
    if not entrypoint:
        raise ProblemError(f"{origin}: no entrypoint (the function the solver must define)")

    raw_examples = data.get("public_examples")
    if raw_examples is None:
        raw_examples = data.get("cases")
    if raw_examples is None:
        raw_examples = data.get("examples")
    examples, names = _coerce_examples(raw_examples, origin)

    try:
        prompt_variant = int(data.get("prompt_variant", 0) or 0)
    except (TypeError, ValueError):
        raise ProblemError(f"{origin}: prompt_variant must be an integer")

    problem = Problem(
        problem_id=problem_id,
        language=language,
        statement=statement,
        entrypoint=entrypoint,
        public_examples=examples,
        prompt_variant=prompt_variant,
        source=origin,
        example_names=names,
    )
    _validate(problem, origin)
    return problem


def _validate(problem: Problem, origin: str) -> None:
    """Reject now what a miner would reject later, with a better message."""
    try:
        problem.to_task_request(wire_problem_id="validation-probe", deadline_s=60.0)
    except ValidationError as exc:
        raise ProblemError(f"{origin}: does not satisfy the wire contract:\n{exc}") from exc


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise ProblemError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ProblemError(f"{path}: invalid JSON: {exc}") from exc


def _load_challenge_dir(directory: Path) -> Optional[Problem]:
    """Load a Hone-style challenge directory, or return None if it isn't one."""
    meta_path = next(
        (directory / name for name in _META_FILES if (directory / name).is_file()), None
    )
    statement_path = next(
        (directory / name for name in _STATEMENT_FILES if (directory / name).is_file()),
        None,
    )
    if meta_path is None:
        return None

    data = _read_json(meta_path)
    if not isinstance(data, dict):
        raise ProblemError(f"{meta_path}: expected a JSON object")

    statement = ""
    # An explicit statement_file wins over the conventional filenames.
    declared = data.get("statement_file")
    if declared:
        candidate = (directory / str(declared)).resolve()
        if directory.resolve() not in candidate.parents and candidate.parent != directory.resolve():
            raise ProblemError(f"{meta_path}: statement_file must stay inside {directory}")
        if not candidate.is_file():
            raise ProblemError(f"{meta_path}: statement_file {declared!r} not found")
        statement_path = candidate

    if statement_path is not None:
        try:
            statement = statement_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ProblemError(f"cannot read {statement_path}: {exc}") from exc

    origin = f"{meta_path}" + (f" + {statement_path.name}" if statement_path else "")
    return _problem_from_mapping(
        data, default_id=directory.name, origin=origin, statement_override=statement
    )


def _load_flat_file(path: Path) -> list[Problem]:
    """Load a .json (object or array) or .jsonl file of problems."""
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        problems: list[Problem] = []
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise ProblemError(f"cannot read {path}: {exc}") from exc
        for number, line in enumerate(lines, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ProblemError(f"{path} line {number}: invalid JSON: {exc}") from exc
            problems.append(
                _problem_from_mapping(
                    data,
                    default_id=f"{path.stem}-{number}",
                    origin=f"{path}:{number}",
                )
            )
        return problems

    data = _read_json(path)
    if isinstance(data, list):
        return [
            _problem_from_mapping(
                item, default_id=f"{path.stem}-{index}", origin=f"{path}[{index - 1}]"
            )
            for index, item in enumerate(data, 1)
        ]
    return [_problem_from_mapping(data, default_id=path.stem, origin=str(path))]


def load_problems(path: str) -> list[Problem]:
    """Load every problem reachable from ``path`` (a file or a directory)."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ProblemError(f"problem path not found: {target}")

    if target.is_file():
        problems = _load_flat_file(target)
        if not problems:
            raise ProblemError(f"{target}: no problems found")
        return problems

    problems: list[Problem] = []

    # A directory that is itself one challenge (PROBLEM.md + cases.json).
    single = _load_challenge_dir(target)
    if single is not None:
        return [single]

    for child in sorted(target.iterdir()):
        if child.name.startswith(".") or child.name.lower() == "readme.md":
            continue
        if child.is_dir():
            loaded = _load_challenge_dir(child)
            if loaded is not None:
                problems.append(loaded)
        elif child.suffix.lower() in (".json", ".jsonl", ".ndjson"):
            problems.extend(_load_flat_file(child))

    if not problems:
        raise ProblemError(
            f"{target}: no problems found. Expected either challenge "
            "subdirectories (PROBLEM.md + cases.json) or .json/.jsonl problem files."
        )

    _reject_duplicate_ids(problems)
    return problems


def _reject_duplicate_ids(problems: list[Problem]) -> None:
    seen: dict[str, str] = {}
    for problem in problems:
        previous = seen.get(problem.problem_id)
        if previous is not None:
            raise ProblemError(
                f"duplicate problem id {problem.problem_id!r} in {previous} and "
                f"{problem.source}. Ids label result rows, so they must be unique."
            )
        seen[problem.problem_id] = problem.source


def select_problems(
    problems: list[Problem],
    *,
    ids: Optional[list[str]] = None,
    languages: Optional[list[str]] = None,
    limit: Optional[int] = None,
) -> list[Problem]:
    """Apply --problem-id / --language / --max-problems filters."""
    selected = problems
    if ids:
        wanted = set(ids)
        selected = [problem for problem in selected if problem.problem_id in wanted]
        missing = wanted - {problem.problem_id for problem in selected}
        if missing:
            raise ProblemError(f"no such problem id(s): {', '.join(sorted(missing))}")
    if languages:
        wanted_langs = {lang.lower() for lang in languages}
        selected = [problem for problem in selected if problem.language in wanted_langs]
    if limit is not None and limit >= 0:
        selected = selected[:limit]
    if not selected:
        raise ProblemError("no problems left after filtering")
    return selected
