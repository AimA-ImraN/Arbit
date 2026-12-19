"""Submission module: validate the source file, language and problem.

A problem lives in ``problems/<problem_id>/``::

    problem.json        {"title": ..., "time_limit": 1.0, "memory_limit_mb": 64,
                         "output_limit_kb": 64, "max_processes": 8,
                         "wall_time_limit": 0, "checker": "trailing"}
    statement.md        problem statement shown in the CLI / web page
    tests/<name>.in     test input
    tests/<name>.out    expected output
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from judge import config
from judge.config import Limits, Problem, TestCase

PROBLEM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CHECKER_MODES = ("trailing", "exact", "tokens")


class SubmissionError(ValueError):
    """Raised for invalid input from the user (bad language, missing file...)."""


@dataclass
class Submission:
    source_path: Path
    source: bytes
    language: str
    problem: Problem


def normalize_language(language: str | None, source_path: Path | None = None) -> str:
    """Map a user-supplied language name (or the file extension) to c/cpp/python."""
    if language:
        key = language.strip().lower()
        if key not in config.LANGUAGE_ALIASES:
            raise SubmissionError(
                f"unsupported language '{language}' (use one of: c, cpp, python)")
        return config.LANGUAGE_ALIASES[key]
    if source_path is not None:
        ext = source_path.suffix.lower()
        if ext in config.EXTENSION_LANGUAGE:
            return config.EXTENSION_LANGUAGE[ext]
    raise SubmissionError("cannot detect the language; pass --lang c|cpp|python")


_CPP_MARKERS = re.compile(rb"#\s*include\s*<(iostream|bits/stdc\+\+\.h|vector|string|algorithm|map|set|"
                          rb"queue|stack|sstream|fstream|iomanip|cmath|cstdio|cstdlib|cstring)>"
                          rb"|\bstd::|\busing\s+namespace\b|\bcout\b|\bcin\b|\bclass\s+\w+\s*[{:]"
                          rb"|\btemplate\s*<|\bnew\s+\w+|\bnullptr\b")
_C_MARKERS = re.compile(rb"#\s*include\s*[<\"]|\bint\s+main\s*\(|\bprintf\s*\(|\bscanf\s*\(")


def detect_language(source: bytes) -> str:
    """Guess c / cpp / python from the code itself (used by the web UI's
    "Auto-detect" choice, so pasting Python with "C++" selected cannot happen)."""
    if _CPP_MARKERS.search(source):
        return "cpp"
    if _C_MARKERS.search(source):
        return "c"
    return "python"


def _natural_key(name: str):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", name)]


def _positive_number(meta: dict, key: str, default, kind, problem_dir: Path):
    value = meta.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SubmissionError(f"{problem_dir}/problem.json: '{key}' must be a number")
    value = kind(value)
    if value < 0 or (value == 0 and key not in ("wall_time_limit",)):
        raise SubmissionError(f"{problem_dir}/problem.json: '{key}' must be positive")
    return value


def load_problem(problem_id: str, problems_dir: Path | None = None) -> Problem:
    """Load and validate one problem definition."""
    problems_dir = Path(problems_dir or config.PROBLEMS_DIR)
    if not PROBLEM_ID_RE.match(problem_id or ""):
        raise SubmissionError(f"invalid problem id '{problem_id}'")
    pdir = problems_dir / problem_id
    meta_path = pdir / "problem.json"
    if not meta_path.is_file():
        raise SubmissionError(f"unknown problem '{problem_id}' (no {meta_path})")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SubmissionError(f"{meta_path}: invalid JSON ({exc})") from exc
    if not isinstance(meta, dict):
        raise SubmissionError(f"{meta_path}: must contain a JSON object")

    limits = Limits(
        time_limit=_positive_number(meta, "time_limit", 1.0, float, pdir),
        wall_time_limit=_positive_number(meta, "wall_time_limit", 0.0, float, pdir),
        memory_limit_mb=_positive_number(meta, "memory_limit_mb", 64, int, pdir),
        output_limit_kb=_positive_number(meta, "output_limit_kb", 64, int, pdir),
        max_processes=_positive_number(meta, "max_processes", 8, int, pdir),
        max_open_files=_positive_number(meta, "max_open_files", 64, int, pdir),
    )
    checker = meta.get("checker", "trailing")
    if checker not in CHECKER_MODES:
        raise SubmissionError(f"{meta_path}: checker must be one of {CHECKER_MODES}")

    tests_dir = pdir / "tests"
    tests: list[TestCase] = []
    if tests_dir.is_dir():
        for inp in sorted(tests_dir.glob("*.in"), key=lambda p: _natural_key(p.stem)):
            out = inp.with_suffix(".out")
            if not out.is_file():
                raise SubmissionError(f"test '{inp.name}' has no matching .out file")
            tests.append(TestCase(inp.stem, inp.resolve(), out.resolve()))
    if not tests:
        raise SubmissionError(f"problem '{problem_id}' has no tests in {tests_dir}")

    statement_path = pdir / "statement.md"
    statement = statement_path.read_text(encoding="utf-8") if statement_path.is_file() else ""
    return Problem(
        problem_id=problem_id,
        title=str(meta.get("title", problem_id)),
        path=pdir.resolve(),
        limits=limits,
        checker=checker,
        statement=statement,
        tests=tests,
    )


def list_problems(problems_dir: Path | None = None) -> list[Problem]:
    problems_dir = Path(problems_dir or config.PROBLEMS_DIR)
    result = []
    if problems_dir.is_dir():
        for d in sorted(problems_dir.iterdir()):
            if d.is_dir() and (d / "problem.json").is_file():
                result.append(load_problem(d.name, problems_dir))
    return result


def make_submission(source_path, language: str | None, problem_id: str,
                    problems_dir: Path | None = None, source: bytes | None = None) -> Submission:
    """Validate everything the user gave us before any process is started."""
    source_path = Path(source_path)
    lang = normalize_language(language, source_path)
    if source is None:
        if not source_path.is_file():
            raise SubmissionError(f"source file not found: {source_path}")
        size = source_path.stat().st_size
        if size > config.MAX_SOURCE_BYTES:
            raise SubmissionError(f"source file too large ({size} bytes, max {config.MAX_SOURCE_BYTES})")
        source = source_path.read_bytes()
    if len(source) > config.MAX_SOURCE_BYTES:
        raise SubmissionError(f"source too large ({len(source)} bytes, max {config.MAX_SOURCE_BYTES})")
    if not source.strip():
        raise SubmissionError("source file is empty")
    if b"\x00" in source:
        raise SubmissionError("source file contains NUL bytes (binary file?)")
    problem = load_problem(problem_id, problems_dir)
    return Submission(source_path=source_path, source=source, language=lang, problem=problem)
