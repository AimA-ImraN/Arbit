"""Checker: compare the program's output with the expected output.

Modes (set per problem in problem.json, "checker"):

  trailing (default)  trailing whitespace at the end of every line and
                      trailing empty lines are ignored; "\\r\\n" == "\\n"
  exact               byte-for-byte identical
  tokens              whitespace-separated tokens must be identical
                      (any amount / kind of whitespace between them)

The checker never loads more than the output limit into memory: the
program's stdout file is capped by RLIMIT_FSIZE.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CheckResult:
    ok: bool
    message: str = ""


def _normalize_lines(data: bytes) -> list[bytes]:
    lines = data.replace(b"\r\n", b"\n").split(b"\n")
    lines = [ln.rstrip(b" \t\r\f\v") for ln in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    return lines


def _show(b: bytes, limit: int = 60) -> str:
    s = b.decode("utf-8", "replace")
    return repr(s if len(s) <= limit else s[:limit] + "...")


def check(output: bytes, expected: bytes, mode: str = "trailing") -> CheckResult:
    if mode == "exact":
        if output == expected:
            return CheckResult(True)
        n = min(len(output), len(expected))
        pos = next((i for i in range(n) if output[i] != expected[i]), n)
        return CheckResult(False, f"output differs at byte {pos} "
                                  f"(got {len(output)} bytes, expected {len(expected)})")
    if mode == "tokens":
        got, exp = output.split(), expected.split()
        for i, (g, e) in enumerate(zip(got, exp)):
            if g != e:
                return CheckResult(False, f"token {i + 1}: got {_show(g)}, expected {_show(e)}")
        if len(got) != len(exp):
            return CheckResult(False, f"got {len(got)} tokens, expected {len(exp)}")
        return CheckResult(True)
    # trailing (default)
    got, exp = _normalize_lines(output), _normalize_lines(expected)
    for i, (g, e) in enumerate(zip(got, exp)):
        if g != e:
            return CheckResult(False, f"line {i + 1}: got {_show(g)}, expected {_show(e)}")
    if len(got) != len(exp):
        if len(got) < len(exp):
            return CheckResult(False, f"output ended early: got {len(got)} lines, expected {len(exp)}")
        return CheckResult(False, f"extra output: got {len(got)} lines, expected {len(exp)}")
    return CheckResult(True)
