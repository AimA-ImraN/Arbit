"""Compiler module.

C and C++ are compiled with gcc / g++ inside the same sandbox as the
programs (chroot jail, Landlock, limits), but with the "compile profile":
seccomp is off because gcc must fork cc1/as/ld, and the limits are larger.
Compiling inside the sandbox matters: ``#include "/etc/shadow"`` would
otherwise let a submission read arbitrary files through compiler errors.

Python is interpreted, so "compiling" is a syntax check with the built-in
``compile()`` function (no .pyc files are written).  A syntax error gives
CE; anything else is left for run time, so there are no false CEs.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from judge import config, sandbox
from judge.capabilities import IsolationPlan, JudgeSetupError

PY_CHECK = ("import sys\n"
            "src = open(sys.argv[1], 'rb').read()\n"
            "compile(src, sys.argv[1], 'exec', dont_inherit=True)\n")


@dataclass
class CompileResult:
    ok: bool
    log: str
    time: float
    artifact: str          # file name inside the work directory to run
    internal_error: str | None = None


def find_python() -> str:
    """The Python interpreter used for submissions (must live under /usr or /bin)."""
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("python3")
    if found is None:
        raise JudgeSetupError("python3 not found")
    return os.path.realpath(found)


def tool_path(name: str) -> str:
    path = shutil.which(name, path="/usr/bin:/bin:/usr/local/bin")
    if path is None:
        pkg = "g++" if name == "g++" else "build-essential"
        raise JudgeSetupError(f"{name} not found - install it with: sudo apt install {pkg}")
    return path


def visible(plan: IsolationPlan, workdir: Path, name: str) -> str:
    """Path of a file in the work directory as the sandboxed program sees it."""
    return f"/work/{name}" if plan.jail else str(workdir / name)


def compile_submission(plan: IsolationPlan, language: str, workdir: Path,
                       scratch: Path) -> CompileResult:
    """Compile (or syntax-check) the source that is already in ``workdir``."""
    lang = config.LANGUAGES[language]
    src_name = lang["source"]
    log_path = scratch / "compile.log"
    wd = visible(plan, workdir, "")
    if language == "c":
        argv = [tool_path("gcc"), *config.C_FLAGS, "-o", visible(plan, workdir, "main"),
                visible(plan, workdir, src_name), "-lm"]
        artifact = "main"
    elif language == "cpp":
        argv = [tool_path("g++"), *config.CPP_FLAGS, "-o", visible(plan, workdir, "main"),
                visible(plan, workdir, src_name)]
        artifact = "main"
    else:
        py = find_python()
        check = workdir / ".syntax_check.py"
        check.write_text(PY_CHECK)
        if plan.sandbox_uid is not None:
            os.chown(check, plan.sandbox_uid, plan.sandbox_gid)
        argv = [py, "-I", "-S", "-B", visible(plan, workdir, ".syntax_check.py"),
                visible(plan, workdir, src_name)]
        artifact = src_name

    limits = config.COMPILE_LIMITS
    spec = sandbox.RunSpec(
        argv=argv,
        workdir=workdir,
        stdin_path=None,
        stdout_path=log_path,
        stderr_into_stdout=True,
        cpu_seconds=limits["cpu_seconds"],
        wall_seconds=limits["wall_seconds"],
        memory_bytes=limits["memory_bytes"],
        as_bytes=limits["memory_bytes"] * 2,
        fsize_bytes=limits["fsize_bytes"],
        nproc=limits["nproc"],
        # RLIMIT_NPROC counts *all* processes of a UID.  When the compiler runs
        # with the user's own UID (no sandbox UID) that count is shared with
        # the user's other programs, and gcc's vfork() then fails and retries
        # forever.  The compiler is trusted code, so only a dedicated sandbox
        # UID (or the cgroup's pids.max) limits it.
        rlimit_nproc=plan.sandbox_uid is not None,
        nofile=256,
        seccomp=language == "python",   # gcc needs fork(); the syntax check does not
        compile_profile=language != "python",
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
             "TMPDIR": wd.rstrip("/") or "/", "HOME": wd.rstrip("/") or "/"},
    )
    res = sandbox.run(plan, spec, scratch)
    try:
        raw = log_path.read_bytes()[: config.MAX_COMPILE_LOG]
    except OSError:
        raw = b""
    log = raw.decode("utf-8", "replace")
    if language == "python":
        (workdir / ".syntax_check.py").unlink(missing_ok=True)

    if res.setup_error:
        return CompileResult(False, log, res.wall_time, artifact,
                             internal_error=f"compiler sandbox failed: {res.setup_error}")
    if res.timed_out or (res.signal is not None):
        why = "timed out" if res.timed_out else f"was killed by signal {res.signal}"
        return CompileResult(False, (log + f"\n[judge] compiler {why}").strip(), res.wall_time, artifact)
    ok = res.exited and res.exit_code == 0
    if ok and language != "python" and not (workdir / artifact).is_file():
        return CompileResult(False, log + "\n[judge] compiler produced no executable", res.wall_time, artifact)
    # Show paths relative to the work directory, not the sandbox's absolute paths
    log = log.replace(visible(plan, workdir, ""), "")
    return CompileResult(ok, log.strip(), res.wall_time, artifact)
