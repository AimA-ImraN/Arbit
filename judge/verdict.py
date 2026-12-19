"""Verdict engine: turn what the kernel told us into one verdict per test.

Decision order (first match wins) and why:

 1. IE   the sandbox itself failed to start (SETUP_ERROR from the launcher)
 2. MLE  the cgroup OOM killer fired, or the measured peak memory is above the
         limit (checked *before* TLE and RE: a program that ran out of memory
         may then hang, or die with SIGSEGV / SIGABRT / MemoryError - still MLE)
 3. TLE  killed by the wall-clock timer (infinite loop, sleep(), blocking read)
 4. TLE  CPU time above the limit, or killed by SIGXCPU (RLIMIT_CPU)
 5. RE   killed by any other signal:
           SIGSEGV segmentation fault   SIGFPE  arithmetic error (x/0)
           SIGABRT abort()/assert       SIGBUS  bus error
           SIGXFSZ output/file limit    SIGSYS  forbidden system call (seccomp)
           SIGKILL killed (e.g. by the judge)
 6. RE   normal exit with a non-zero exit code
 7. WA / AC from the checker

Memory: the limit is compared with the *peak resident set size* (ru_maxrss
of the program, or memory.peak of its cgroup) - real memory used - never
with the virtual address space, so a Python program that merely maps a
large interpreter is not given a false MLE.
"""
from __future__ import annotations

import signal as _signal

from judge.config import AC, IE, MLE, RE, TLE, WA

SIGNAL_TEXT = {
    _signal.SIGSEGV: "segmentation fault (invalid memory access)",
    _signal.SIGFPE: "floating point exception (e.g. division by zero)",
    _signal.SIGABRT: "aborted (abort() / failed assert / uncaught C++ exception)",
    _signal.SIGBUS: "bus error",
    _signal.SIGILL: "illegal instruction",
    _signal.SIGXFSZ: "output limit exceeded (file size limit, SIGXFSZ)",
    _signal.SIGSYS: "forbidden system call blocked by seccomp (SIGSYS)",
    _signal.SIGKILL: "killed (SIGKILL)",
    _signal.SIGPIPE: "broken pipe (SIGPIPE)",
    _signal.SIGXCPU: "CPU time limit exceeded (SIGXCPU)",
}

MEMORY_ERROR_MARKERS = (b"MemoryError", b"std::bad_alloc", b"Cannot allocate memory",
                        b"out of memory")


def signal_name(sig: int) -> str:
    try:
        return _signal.Signals(sig).name
    except ValueError:
        return f"signal {sig}"


def decide(run, limits, check_result=None, output_truncated: bool = False):
    """Return (verdict, detail) for one finished run."""
    if run.setup_error:
        return IE, f"sandbox setup failed: {run.setup_error}"
    limit_kb = limits.memory_limit_mb * 1024
    peak_kb = run.peak_memory_kb
    if run.oom_killed:
        return MLE, f"killed by the cgroup OOM killer (limit {limits.memory_limit_mb} MB)"
    if peak_kb > limit_kb:
        return MLE, f"peak memory {peak_kb / 1024:.1f} MB > {limits.memory_limit_mb} MB"

    if getattr(run, "disk_exceeded", None):
        return RE, f"file limit exceeded: {run.disk_exceeded} (submissions must use stdin/stdout)"

    if run.timed_out:
        if run.cpu_time > limits.time_limit:
            return TLE, f"CPU time {run.cpu_time:.2f}s > {limits.time_limit:g}s (killed at wall limit)"
        return TLE, (f"wall-clock time {run.wall_time:.2f}s > {limits.wall_limit:g}s "
                     f"(sleeping / blocked / waiting)")
    failed = (run.signal is not None) or (run.exit_code not in (0, None))
    if failed and any(m in run.stderr for m in MEMORY_ERROR_MARKERS):
        return MLE, "memory allocation failed (address-space limit reached)"

    if run.signal == _signal.SIGXCPU or run.cpu_time > limits.time_limit:
        return TLE, f"CPU time {run.cpu_time:.2f}s > {limits.time_limit:g}s"

    if run.signal is not None:
        return RE, f"{signal_name(run.signal)}: {SIGNAL_TEXT.get(run.signal, 'killed by signal')}"
    if run.exit_code != 0:
        return RE, f"exit code {run.exit_code} (non-zero)"
    if output_truncated:
        return RE, "output limit exceeded"
    if check_result is None:
        return IE, "no checker result"
    if not check_result.ok:
        return WA, check_result.message
    return AC, ""
