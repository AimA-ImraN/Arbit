"""The judging pipeline: Submission -> Compiler -> Sandbox/Monitor -> Checker
-> Verdict -> Reporter / History.

Cleanup guarantees:
  * every temporary directory is created by ``tempfile.mkdtemp`` under
    /tmp/arbit-*, and removed in a ``finally`` block (also on Ctrl+C,
    SIGTERM, exceptions and timeouts);
  * every sandboxed process group and cgroup is killed / removed in
    ``sandbox.run``'s ``finally`` block, and again by an ``atexit`` /
    signal handler (``sandbox.emergency_cleanup``);
  * the judge is a "child subreaper" (prctl PR_SET_CHILD_SUBREAPER), so any
    orphaned descendant is re-parented to the judge and reaped - no zombies.
"""
from __future__ import annotations

import atexit
import ctypes
import math
import os
import shutil
import signal
import tempfile
import threading
from pathlib import Path

from judge import capabilities, checker, config, sandbox, verdict
from judge.compiler import compile_submission, find_python
from judge.config import AC, CE, IE, SKIPPED
from judge.jail import safe_rmtree
from judge.submission import Submission

PR_SET_CHILD_SUBREAPER = 36

PY_BOOTSTRAP = ("import builtins, sys, runpy\n"
                "builtins.exit = builtins.quit = sys.exit\n"
                "sys.argv = sys.argv[1:]\n"
                "runpy.run_path(sys.argv[0], run_name='__main__')\n")
_INSTALLED = False


def _set_subreaper() -> None:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except (OSError, AttributeError):
        pass


def _on_term(signum, frame):
    # Turn SIGTERM / SIGHUP into an exception so every "finally" block runs.
    raise SystemExit(128 + signum)


def install_process_guards() -> None:
    """Subreaper + cleanup handlers (idempotent; main thread only for signals)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    _set_subreaper()
    atexit.register(sandbox.emergency_cleanup)
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGHUP, _on_term)
        # SIGINT keeps Python's default: KeyboardInterrupt, which also runs "finally".


def remove_stale_tempdirs() -> int:
    """Delete /tmp/arbit-* left behind by a judge that was SIGKILLed."""
    removed = 0
    try:
        entries = list(config.TMP_ROOT.glob(config.TMP_PREFIX + "*"))
    except OSError:
        return 0
    for d in entries:
        try:
            owner_pid = int(d.name[len(config.TMP_PREFIX):].split("-")[0])
        except ValueError:
            continue
        if owner_pid == os.getpid() or Path(f"/proc/{owner_pid}").exists():
            continue
        try:
            if d.stat().st_uid != os.geteuid():
                continue
            safe_rmtree(d)
            removed += 1
        except (OSError, RuntimeError):
            continue
    return removed


def _limits_dict(limits) -> dict:
    return {
        "time_limit": limits.time_limit,
        "wall_limit": limits.wall_limit,
        "memory_limit_mb": limits.memory_limit_mb,
        "output_limit_kb": limits.output_limit_kb,
        "max_processes": limits.max_processes,
    }


def _prepare_box(path: Path, plan, files: dict[str, Path]) -> Path:
    path.mkdir(mode=0o755)
    for name, src in files.items():
        dst = path / name
        shutil.copy2(src, dst)
        os.chmod(dst, 0o755 if os.access(src, os.X_OK) else 0o644)
        if plan.sandbox_uid is not None:
            os.chown(dst, plan.sandbox_uid, plan.sandbox_gid)
    if plan.sandbox_uid is not None:
        os.chown(path, plan.sandbox_uid, plan.sandbox_gid)
    return path


SNIPPET_CHARS = 2000   # how much input / expected / actual output a report keeps per test


def _snippet(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    if len(text) > SNIPPET_CHARS:
        text = text[:SNIPPET_CHARS] + "\n... (cut)"
    return text


def _compile(plan, language: str, source: bytes, tmp: Path, scratch: Path):
    """Compile (or syntax-check) the source inside the sandbox."""
    lang = config.LANGUAGES[language]
    build = _prepare_box(tmp / "build", plan, {})
    src_file = build / lang["source"]
    src_file.write_bytes(source)
    if plan.sandbox_uid is not None:
        os.chown(src_file, plan.sandbox_uid, plan.sandbox_gid)
    comp = compile_submission(plan, language, build, scratch)
    return comp, build / comp.artifact if comp.ok else None


def _run_program(plan, language: str, limits, comp, artifact: Path, tmp: Path, scratch: Path,
                 idx, input_path: Path, keep_temp: bool = False):
    """Run the compiled program once on one input file; return (run, output, truncated)."""
    box = _prepare_box(tmp / f"box-{idx}", plan, {comp.artifact: artifact})
    if language == "python":
        # -S skips "site" (and with it distro hooks such as Ubuntu's apport
        # crash handler, which can hang after a MemoryError); the bootstrap
        # puts back exit()/quit() that "site" normally provides.
        prog = f"/work/{comp.artifact}" if plan.jail else str(box / comp.artifact)
        argv = [find_python(), "-I", "-S", "-B", "-c", PY_BOOTSTRAP, prog]
    else:
        argv = [f"/work/{comp.artifact}" if plan.jail else str(box / comp.artifact)]
    out_path = scratch / f"out-{idx}.txt"
    spec = sandbox.RunSpec(
        argv=argv,
        workdir=box,
        stdin_path=input_path,
        stdout_path=out_path,
        cpu_seconds=math.ceil(limits.time_limit) + 1,
        wall_seconds=limits.wall_limit,
        memory_bytes=limits.memory_bytes,
        as_bytes=limits.memory_bytes + config.AS_HEADROOM[language],
        fsize_bytes=limits.output_bytes,
        # half of the memory limit (at least 8 MB): a runaway recursion
        # then ends as a stack overflow (RE), not as a memory verdict
        stack_bytes=max(8 << 20, limits.memory_bytes // 2),
        nproc=limits.max_processes,
        # With the judge's own UID, RLIMIT_NPROC also counts the user's
        # other processes, so it can refuse even a thread.  seccomp
        # already forbids new processes (threads stay allowed), so the
        # rlimit is only needed with a sandbox UID / user namespace or
        # when seccomp is off.
        rlimit_nproc=(plan.sandbox_uid is not None or "user" in plan.namespaces
                      or not plan.seccomp),
        nofile=limits.max_open_files,
        seccomp=True,
        max_disk_bytes=config.MAX_WORKDIR_BYTES,
        max_files=config.MAX_WORKDIR_FILES,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
             "HOME": "/work" if plan.jail else str(box),
             "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
    )
    run = sandbox.run(plan, spec, scratch)
    try:
        with open(out_path, "rb") as f:
            output = f.read(limits.output_bytes + 1)
    except OSError:
        output = b""
    if not keep_temp:
        safe_rmtree(box)
    return run, output, len(output) > limits.output_bytes


def _test_entry(name, run, v, detail) -> dict:
    return {
        "name": name,
        "verdict": v,
        "cpu_time": round(run.cpu_time, 3),
        "wall_time": round(run.wall_time, 3),
        "memory_kb": run.peak_memory_kb,
        "cgroup_peak_kb": run.cgroup_peak_kb,
        "peak_processes": run.peak_processes,
        "exit_code": run.exit_code,
        "signal": verdict.signal_name(run.signal) if run.signal is not None else None,
        "detail": detail,
        "stderr": run.stderr.decode("utf-8", "replace")[:2000],
    }


def judge(sub: Submission, plan=None, record: bool = True, stop_on_failure: bool = False,
          keep_temp: bool = False, history=None) -> dict:
    """Judge one submission and return the full report (a JSON-serialisable dict)."""
    install_process_guards()
    if plan is None:
        plan = capabilities.detect()
    problem = sub.problem
    limits = problem.limits
    lang = config.LANGUAGES[sub.language]
    report = {
        "id": None,
        "source_name": sub.source_path.name,
        "source": sub.source.decode("utf-8", "replace"),
        "language": sub.language,
        "language_name": lang["name"],
        "problem_id": problem.problem_id,
        "problem_title": problem.title,
        "limits": _limits_dict(limits),
        "isolation": dict(plan.as_dict(), summary=plan.summary()),
        "compile": None,
        "tests": [],
        "verdict": IE,
        "passed": 0,
        "total": len(problem.tests),
        "max_time": 0.0,
        "max_memory_kb": 0,
        "error": None,
    }

    remove_stale_tempdirs()
    tmp = Path(tempfile.mkdtemp(prefix=f"{config.TMP_PREFIX}{os.getpid()}-", dir=config.TMP_ROOT))
    try:
        os.chmod(tmp, 0o711)
        scratch = tmp / "scratch"
        scratch.mkdir(mode=0o700)

        # ---------------- compile ----------------
        comp, artifact = _compile(plan, sub.language, sub.source, tmp, scratch)
        report["compile"] = {"ok": comp.ok, "time": round(comp.time, 3), "log": comp.log}
        if comp.internal_error:
            report["verdict"] = IE
            report["error"] = comp.internal_error
            return _finish(report, record, history)
        if not comp.ok:
            report["verdict"] = CE
            return _finish(report, record, history)

        # ---------------- run every test ----------------
        overall = AC
        for idx, test in enumerate(problem.tests):
            if stop_on_failure and overall != AC:
                report["tests"].append({"name": test.name, "verdict": SKIPPED, "cpu_time": 0.0,
                                        "wall_time": 0.0, "memory_kb": 0, "detail": "",
                                        "exit_code": None, "signal": None, "stderr": ""})
                continue
            run, output, truncated = _run_program(plan, sub.language, limits, comp, artifact,
                                                  tmp, scratch, idx, test.input_path, keep_temp)
            expected = test.output_path.read_bytes()
            check_res = None
            if not run.setup_error and not run.timed_out and run.signal is None and run.exit_code == 0:
                check_res = checker.check(output, expected, problem.checker)
            v, detail = verdict.decide(run, limits, check_res, truncated)
            entry = _test_entry(test.name, run, v, detail)
            try:
                entry["input"] = _snippet(test.input_path.read_bytes())
            except OSError:
                entry["input"] = ""
            entry["expected"] = _snippet(expected)
            entry["output"] = _snippet(output)
            report["tests"].append(entry)
            report["max_time"] = max(report["max_time"], round(run.cpu_time, 3))
            report["max_memory_kb"] = max(report["max_memory_kb"], run.peak_memory_kb)
            if v == AC:
                report["passed"] += 1
            elif overall == AC:
                overall = v
        report["verdict"] = overall
        return _finish(report, record, history)
    except capabilities.JudgeSetupError as exc:
        report["verdict"] = IE
        report["error"] = str(exc)
        return _finish(report, record, history)
    finally:
        sandbox.reap_orphans()
        if keep_temp:
            report["temp_dir"] = str(tmp)
        else:
            try:
                safe_rmtree(tmp)
            except RuntimeError as exc:
                report["error"] = (report.get("error") or "") + f" [cleanup: {exc}]"


# Limits for "run any code" (no problem, the user's own input).
RUN_LIMITS = config.Limits(time_limit=2.0, memory_limit_mb=256, output_limit_kb=64,
                           max_processes=8, max_open_files=64)


def run_code(source: bytes, language: str, stdin: bytes, plan=None) -> dict:
    """Compile and run any program once on the given input, in the same
    sandbox and with the same limits machinery as judging.  Nothing is
    compared: the result is the program's output plus a status
    (AC = finished normally, or CE / TLE / MLE / RE / IE)."""
    install_process_guards()
    if plan is None:
        plan = capabilities.detect()
    limits = RUN_LIMITS
    result = {"language": language, "language_name": config.LANGUAGES[language]["name"],
              "verdict": IE, "detail": "", "compile_log": "", "output": "", "stderr": "",
              "cpu_time": 0.0, "wall_time": 0.0, "memory_kb": 0, "exit_code": None,
              "limits": _limits_dict(limits), "error": None}
    remove_stale_tempdirs()
    tmp = Path(tempfile.mkdtemp(prefix=f"{config.TMP_PREFIX}{os.getpid()}-", dir=config.TMP_ROOT))
    try:
        os.chmod(tmp, 0o711)
        scratch = tmp / "scratch"
        scratch.mkdir(mode=0o700)
        input_path = scratch / "input.txt"
        input_path.write_bytes(stdin)
        comp, artifact = _compile(plan, language, source, tmp, scratch)
        result["compile_log"] = comp.log
        if comp.internal_error:
            result["error"] = comp.internal_error
            return result
        if not comp.ok:
            result["verdict"] = CE
            return result
        run, output, truncated = _run_program(plan, language, limits, comp, artifact,
                                              tmp, scratch, 0, input_path)
        v, detail = verdict.decide(run, limits, checker.CheckResult(True), truncated)
        result.update(verdict=v, detail=detail, output=_snippet(output[:limits.output_bytes]),
                      stderr=run.stderr.decode("utf-8", "replace")[:4000],
                      cpu_time=round(run.cpu_time, 3), wall_time=round(run.wall_time, 3),
                      memory_kb=run.peak_memory_kb, exit_code=run.exit_code)
        return result
    except capabilities.JudgeSetupError as exc:
        result["error"] = str(exc)
        return result
    finally:
        sandbox.reap_orphans()
        try:
            safe_rmtree(tmp)
        except RuntimeError as exc:
            result["error"] = (result.get("error") or "") + f" [cleanup: {exc}]"


def _finish(report: dict, record: bool, history) -> dict:
    if record:
        from judge.history import History
        h = history or History()
        try:
            report["id"] = h.record(report)
        except Exception as exc:  # history must never hide the verdict
            report["error"] = (report.get("error") or "") + f" [history not saved: {exc}]"
    return report
