"""Reporter: human-readable table and JSON output."""
from __future__ import annotations

import json
import os
import sys

from judge.config import VERDICT_NAMES

COLORS = {"AC": "32", "WA": "31", "TLE": "33", "MLE": "35", "RE": "31", "CE": "36",
          "IE": "41;97", "SKIPPED": "90"}


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and os.environ.get("NO_COLOR") is None


def colored(verdict: str, stream=sys.stdout, text: str | None = None) -> str:
    text = text if text is not None else verdict
    if not _use_color(stream):
        return text
    return f"\033[{COLORS.get(verdict, '0')}m{text}\033[0m"


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_text(report: dict, stream=sys.stdout, verbose: bool = False) -> str:
    v = report["verdict"]
    lines = []
    head = f"Submission"
    if report.get("id") is not None:
        head += f" #{report['id']}"
    lines.append(f"{head}: {report['source_name']}  [{report['language_name']}]  "
                 f"problem '{report['problem_id']}' ({report['problem_title']})")
    lim = report["limits"]
    lines.append(f"Limits: time {lim['time_limit']:g}s (wall {lim['wall_limit']:g}s), "
                 f"memory {lim['memory_limit_mb']} MB, output {lim['output_limit_kb']} KB, "
                 f"processes {lim['max_processes']}")
    lines.append(f"Isolation: {report['isolation']['summary']}")
    for note in report["isolation"].get("notes", []):
        lines.append(f"  note: {note}")
    comp = report.get("compile")
    if comp is not None:
        status = "OK" if comp["ok"] else "FAILED"
        lines.append(f"Compile: {status} ({comp['time']:.2f}s)")
        if comp.get("log") and (not comp["ok"] or verbose):
            lines.append("  " + comp["log"].replace("\n", "\n  "))
    if report["tests"]:
        lines.append("")
        lines.append(f"  {'Test':<12} {'Verdict':<8} {'CPU':>7} {'Wall':>7} {'Memory':>9}  Details")
        lines.append("  " + "-" * 70)
        for t in report["tests"]:
            mem = f"{t['memory_kb'] / 1024:.1f}MB" if t["verdict"] != "SKIPPED" else "-"
            cpu = f"{t['cpu_time']:.3f}s" if t["verdict"] != "SKIPPED" else "-"
            wall = f"{t['wall_time']:.3f}s" if t["verdict"] != "SKIPPED" else "-"
            verdict_cell = colored(t["verdict"], stream, f"{t['verdict']:<8}")
            lines.append(f"  {t['name']:<12} {verdict_cell} {cpu:>7} {wall:>7} {mem:>9}  {t['detail']}")
            if verbose and t.get("stderr"):
                lines.append("      stderr: " + t["stderr"].strip().replace("\n", "\n              "))
    lines.append("")
    lines.append(f"Verdict: {colored(v, stream)} - {VERDICT_NAMES.get(v, v)}   "
                 f"({report['passed']}/{report['total']} tests passed, "
                 f"max time {report['max_time']:.3f}s, max memory {report['max_memory_kb'] / 1024:.1f} MB)")
    if report.get("error"):
        lines.append(f"Error: {report['error']}")
    return "\n".join(lines)
