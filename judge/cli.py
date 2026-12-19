"""Command line interface.

    python3 -m judge submit SOURCE --problem ID [--lang c|cpp|python] [--json] [-v]
    python3 -m judge problems                     list problems
    python3 -m judge show ID                      show a problem statement
    python3 -m judge history [--limit N]          recent submissions
    python3 -m judge report SUBMISSION_ID [--json]
    python3 -m judge capabilities [--json]        what isolation works on this machine
    python3 -m judge web [--host H] [--port P]    start the web interface

Isolation options for submit, capabilities and web (before or after the command):
    --level full|userns|basic   force an isolation level (default: best available)
    --no-seccomp --no-landlock --no-cgroups     turn one feature off (for experiments)

Exit status of "submit": 0 = AC, 1 = any other verdict, 2 = usage / setup error.
"""
from __future__ import annotations

import argparse
import json
import sys

from judge import capabilities, config, reporter
from judge.submission import SubmissionError, list_problems, load_problem, make_submission


def _add_isolation_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("isolation")
    g.add_argument("--level", choices=["full", "userns", "basic"],
                   help="force an isolation level (default: best available)")
    g.add_argument("--no-seccomp", action="store_true", help="disable the seccomp filter")
    g.add_argument("--no-landlock", action="store_true", help="disable Landlock")
    g.add_argument("--no-cgroups", action="store_true", help="do not use cgroups v2")


def _plan(args):
    return capabilities.detect(force_level=args.level, use_seccomp=not args.no_seccomp,
                               use_landlock=not args.no_landlock, use_cgroups=not args.no_cgroups)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="arbit", description="Arbit (OS Lab project)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("submit", help="judge a source file")
    p.add_argument("source", help="path to the .c / .cpp / .py file")
    p.add_argument("--problem", "-p", required=True, help="problem id (see 'problems')")
    p.add_argument("--lang", "-l", help="c, cpp or python (default: from the file extension)")
    p.add_argument("--json", action="store_true", help="print the full JSON report")
    p.add_argument("--verbose", "-v", action="store_true", help="show compiler log and stderr")
    p.add_argument("--stop-on-failure", action="store_true", help="skip tests after the first failure")
    p.add_argument("--no-history", action="store_true", help="do not save to the history database")
    p.add_argument("--keep-temp", action="store_true", help="keep the temporary directory (debugging)")
    _add_isolation_args(p)

    sub.add_parser("problems", help="list problems")
    p = sub.add_parser("show", help="show a problem statement")
    p.add_argument("problem")

    p = sub.add_parser("history", help="list recent submissions")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--problem")

    p = sub.add_parser("report", help="show a stored submission report")
    p.add_argument("id", type=int)
    p.add_argument("--json", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")

    p = sub.add_parser("capabilities", help="show which isolation features work here")
    p.add_argument("--json", action="store_true")
    _add_isolation_args(p)

    p = sub.add_parser("web", help="start the web interface")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5050)
    _add_isolation_args(p)
    return parser


def cmd_submit(args) -> int:
    from judge import core
    try:
        sub = make_submission(args.source, args.lang, args.problem)
    except SubmissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        plan = _plan(args)
    except capabilities.JudgeSetupError as exc:
        print(f"judge setup error: {exc}", file=sys.stderr)
        return 2
    report = core.judge(sub, plan=plan, record=not args.no_history,
                        stop_on_failure=args.stop_on_failure, keep_temp=args.keep_temp)
    if args.json:
        print(reporter.to_json(report))
    else:
        print(reporter.to_text(report, verbose=args.verbose))
    return 0 if report["verdict"] == config.AC else 1


def cmd_problems(args) -> int:
    problems = list_problems()
    if not problems:
        print(f"no problems found in {config.PROBLEMS_DIR}")
        return 0
    print(f"{'ID':<16} {'Title':<30} {'Time':>6} {'Memory':>8} {'Tests':>6}")
    for p in problems:
        print(f"{p.problem_id:<16} {p.title:<30} {p.limits.time_limit:>5g}s "
              f"{p.limits.memory_limit_mb:>6}MB {len(p.tests):>6}")
    return 0


def cmd_show(args) -> int:
    try:
        p = load_problem(args.problem)
    except SubmissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"# {p.title}  ({p.problem_id})")
    print(f"Time limit: {p.limits.time_limit:g}s   Memory limit: {p.limits.memory_limit_mb} MB   "
          f"Checker: {p.checker}   Tests: {len(p.tests)}\n")
    print(p.statement or "(no statement)")
    return 0


def cmd_history(args) -> int:
    from judge.history import History
    rows = History().list(limit=args.limit, problem_id=args.problem)
    if not rows:
        print("no submissions yet")
        return 0
    print(f"{'ID':>5}  {'Time':<25} {'Problem':<14} {'Lang':<7} {'Verdict':<8} {'Tests':>6} "
          f"{'CPU':>7} {'Mem':>8}  Source")
    for r in rows:
        verdict = reporter.colored(r["verdict"], sys.stdout, f"{r['verdict']:<8}")
        print(f"{r['id']:>5}  {r['created_at']:<25} {r['problem_id']:<14} {r['language']:<7} "
              f"{verdict} {r['passed']:>3}/{r['total']:<2} {r['max_time']:>6.3f}s "
              f"{r['max_memory_kb'] / 1024:>6.1f}MB  {r['source_name']}")
    return 0


def cmd_report(args) -> int:
    from judge.history import History
    rep = History().get(args.id)
    if rep is None:
        print(f"no submission #{args.id}", file=sys.stderr)
        return 2
    print(reporter.to_json(rep) if args.json else reporter.to_text(rep, verbose=args.verbose))
    return 0


def cmd_capabilities(args) -> int:
    try:
        plan = _plan(args)
    except capabilities.JudgeSetupError as exc:
        print(f"judge setup error: {exc}", file=sys.stderr)
        return 2
    probe, cg = capabilities._CACHE["probe"]
    data = {"plan": plan.as_dict(), "summary": plan.summary(), "probe": probe,
            "cgroups": {"available": cg.available, "base": str(cg.base) if cg.base else None,
                        "reason": cg.reason, "memory_peak": cg.has_memory_peak}}
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    yes = lambda b: "yes" if b else "no"
    print(f"Isolation level : {plan.level}   ({plan.summary()})")
    print(f"Running as      : {'root' if probe.get('euid') == 0 else 'normal user'} (euid {probe.get('euid')})")
    print(f"Namespaces      : {', '.join(plan.namespaces) or 'none'}")
    print(f"chroot jail     : {yes(plan.jail)}")
    print(f"Sandbox UID     : {plan.sandbox_uid if plan.sandbox_uid is not None else 'same as judge'}")
    print(f"Landlock        : {yes(plan.landlock)} (kernel ABI {plan.landlock_abi})")
    print(f"seccomp filter  : {yes(plan.seccomp)}")
    print(f"cgroups v2      : {yes(plan.cgroups is not None)}"
          + (f" at {cg.base}" if plan.cgroups is not None else f" ({cg.reason})"))
    print("Always on       : fork/exec, setsid, setrlimit (CPU, AS, FSIZE, STACK, NOFILE, NPROC, CORE),"
          " wall-clock kill, subreaper")
    for note in plan.notes:
        print(f"note: {note}")
    return 0


def cmd_web(args) -> int:
    try:
        from judge.web import create_app
    except ImportError as exc:
        print(f"Flask is not installed ({exc}). Install it with: sudo apt install python3-flask",
              file=sys.stderr)
        return 2
    try:
        plan = _plan(args)
    except capabilities.JudgeSetupError as exc:
        print(f"judge setup error: {exc}", file=sys.stderr)
        return 2
    app = create_app(plan)
    print(f"Arbit web UI: http://{args.host}:{args.port}/  (isolation: {plan.summary()})")
    app.run(host=args.host, port=args.port, threaded=False, debug=False)
    return 0


COMMANDS = {"submit": cmd_submit, "problems": cmd_problems, "show": cmd_show,
            "history": cmd_history, "report": cmd_report, "capabilities": cmd_capabilities,
            "web": cmd_web}


def _isolation_options_last(argv: list[str]) -> list[str]:
    """Allow the isolation options before the command too
    ("judge --level basic web" == "judge web --level basic")."""
    moved, rest, i = [], [], 0
    while i < len(argv) and argv[i].startswith("-") and argv[i] not in ("-h", "--help"):
        a = argv[i]
        if a in ("--no-seccomp", "--no-landlock", "--no-cgroups") or a.startswith("--level="):
            moved.append(a)
        elif a == "--level" and i + 1 < len(argv):
            moved += [a, argv[i + 1]]
            i += 1
        else:
            break
        i += 1
    rest = argv[i:]
    if moved and rest:
        return rest[:1] + moved + rest[1:]
    return argv


def main(argv=None) -> int:
    if sys.platform != "linux":
        print("Arbit needs Linux (it uses Linux kernel features).", file=sys.stderr)
        return 2
    args = build_parser().parse_args(_isolation_options_last(sys.argv[1:] if argv is None else list(argv)))
    try:
        return COMMANDS[args.command](args)
    except KeyboardInterrupt:
        print("\ninterrupted - all sandboxed processes were killed and temp files removed",
              file=sys.stderr)
        return 130
