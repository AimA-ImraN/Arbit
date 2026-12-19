"""Sandbox runner: start one program under limits and isolation.

Flow for one run (see also launcher/tj_launcher.c)::

    judge (Python)
      os.fork()
        child: os.setsid()                    new session + process group
               write pid -> cgroup.procs      (if cgroups v2 is available)
               os.dup2(stdin file, 0)         test input
               os.dup2(stdout file, 1)        program output (size capped by RLIMIT_FSIZE)
               os.dup2(stderr pipe, 2)        drained by the monitor
               os.dup2(report pipe, 3)        exit status + rusage from the launcher
               os.execve(tj_launcher, ...)    -> namespaces, chroot, setrlimit,
                                                 setuid, Landlock, seccomp, execve(program)
      parent: monitor.monitor(...)            wait4 + wall clock + sampling

The parent never runs the untrusted program itself and never trusts what
the program prints: the exit status and resource usage come from wait4()
in the launcher's box-init process, which the program cannot write to.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path

from judge import config, monitor
from judge.capabilities import IsolationPlan, ensure_launcher
from judge.jail import build_skeleton, safe_rmtree

RESULT_RE = re.compile(
    r"^RESULT status=(-?\d+) utime_us=(\d+) stime_us=(\d+) maxrss_kb=(\d+)$")

# Processes started by this judge process that are still running.  Used by
# the Ctrl+C / SIGTERM handler to make sure nothing is left behind.
_ACTIVE_GROUPS: set[int] = set()
_ACTIVE_CGROUPS: set = set()


@dataclass
class RunSpec:
    argv: list[str]                  # program argv as seen by the program
    workdir: Path                    # host path of the program's working directory
    stdin_path: Path | None
    stdout_path: Path
    capture_stderr: bool = True
    stderr_into_stdout: bool = False
    cpu_seconds: int = 1             # RLIMIT_CPU soft limit (whole seconds)
    wall_seconds: float = 3.0
    memory_bytes: int = 64 << 20     # cgroup memory.max (+ margin)
    as_bytes: int = 0                # RLIMIT_AS (0 = unlimited)
    fsize_bytes: int = 64 << 10      # RLIMIT_FSIZE (caps stdout too)
    stack_bytes: int = 0
    nproc: int = 8
    rlimit_nproc: bool = True        # False: no RLIMIT_NPROC (cgroup pids.max still applies)
    nofile: int = 64
    seccomp: bool = True
    compile_profile: bool = False
    max_disk_bytes: int = 0          # files the program may write in workdir (0 = no check)
    max_files: int = 0
    env: dict = field(default_factory=dict)


@dataclass
class RunResult:
    status: int | None = None        # raw wait status of the program
    exited: bool = False
    exit_code: int | None = None
    signal: int | None = None
    cpu_time: float = 0.0            # user + system seconds
    wall_time: float = 0.0
    peak_memory_kb: int = 0          # ru_maxrss of the program
    cgroup_peak_kb: int | None = None
    oom_killed: bool = False
    timed_out: bool = False
    peak_processes: int = 0
    stderr: bytes = b""
    stderr_truncated: bool = False
    setup_error: str | None = None
    disk_exceeded: str | None = None  # working-directory limit hit (monitor)
    notes: list[str] = field(default_factory=list)


def _env_args(env: dict) -> list[str]:
    return [f"--env={k}={v}" for k, v in env.items()]


def _launcher_args(plan: IsolationPlan, spec: RunSpec, jail: Path | None) -> list[str]:
    args = [f"--workdir={spec.workdir}"]
    if jail is not None:
        args.append(f"--jail={jail}")
    if plan.namespaces:
        args.append("--ns=" + ",".join(plan.namespaces))
    if plan.sandbox_uid is not None:
        args += [f"--uid={plan.sandbox_uid}", f"--gid={plan.sandbox_gid}"]
    args.append(f"--cpu={max(1, int(spec.cpu_seconds))}")
    if spec.as_bytes > 0:
        args.append(f"--as={spec.as_bytes}")
    args.append(f"--fsize={spec.fsize_bytes}")
    if spec.stack_bytes > 0:
        args.append(f"--stack={spec.stack_bytes}")
    args.append(f"--nofile={spec.nofile}")
    if spec.rlimit_nproc:
        args.append(f"--nproc={spec.nproc}")
        if plan.sandbox_uid is None:
            # same UID as the judge: RLIMIT_NPROC must count the user's other processes
            args.append("--nproc-relative")
    if plan.landlock:
        args.append("--landlock")
    if plan.seccomp and spec.seccomp:
        args.append("--seccomp")
    if spec.compile_profile:
        args.append("--compile-profile")
    args += _env_args(spec.env)
    args.append("--")
    args += spec.argv
    return args


def _child(launcher: str, args: list[str], stdin_fd: int, stdout_fd: int, stderr_fd: int,
           report_fd: int, cgroup_procs: str | None) -> None:
    """Runs in the forked child.  Never returns."""
    try:
        os.setsid()
        if cgroup_procs is not None:
            with open(cgroup_procs, "w") as f:
                f.write(str(os.getpid()))
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        # Move every source fd above 9 first, so that dup2() onto 0..3 can
        # never overwrite a source that happens to live in 0..3 already.
        import fcntl
        high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10)
                for fd in (stdin_fd, stdout_fd, stderr_fd, report_fd)]
        for target, fd in enumerate(high):
            os.dup2(fd, target)            # dup2 clears FD_CLOEXEC on the target
            os.set_inheritable(target, True)
        os.closerange(4, 65536)
        os.execve(launcher, [launcher] + args, {})
    except BaseException as exc:  # report and exit without running any parent code
        try:
            os.write(report_fd if report_fd > 2 else 3,
                     f"SETUP_ERROR judge child: {exc}\n".encode())
        except OSError:
            pass
    os._exit(127)


def _sweep_uid(uid: int) -> None:
    """Kill any process still owned by the sandbox UID (root mode only)."""
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if os.stat(f"/proc/{entry}").st_uid == uid:
                os.kill(int(entry), signal.SIGKILL)
        except OSError:
            continue


def _reap_group(pgid: int, timeout: float = 3.0) -> None:
    """Wait for every (already SIGKILLed) child of ours in process group pgid.

    That is the launcher itself and any orphan of the program that was
    re-parented to the judge (we are a child subreaper), so no zombie stays.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            wpid, _ = os.waitpid(-pgid, os.WNOHANG)
        except ChildProcessError:
            return
        except InterruptedError:
            continue
        if wpid == 0:
            if time.monotonic() > deadline:
                return
            monitor.kill_process_group(pgid)
            time.sleep(0.005)


def reap_orphans() -> None:
    """Reap zombies re-parented to the judge (it is a child subreaper)."""
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def run(plan: IsolationPlan, spec: RunSpec, scratch: Path) -> RunResult:
    """Run one program.  ``scratch`` is a private directory for the jail skeleton."""
    launcher = str(ensure_launcher())
    result = RunResult()
    jail = None
    cg = None
    opened: list[int] = []
    pid = None
    try:
        if plan.jail:
            jail = build_skeleton(scratch / f"jail-{time.monotonic_ns()}", spec.compile_profile)
        if plan.cgroups is not None:
            # small margin for the launcher, box init and kernel/page-cache memory
            cg = plan.cgroups.create(memory_max=spec.memory_bytes + (16 << 20),
                                     pids_max=spec.nproc + 3)
            _ACTIVE_CGROUPS.add(cg)

        stdin_fd = os.open(spec.stdin_path or os.devnull, os.O_RDONLY | os.O_CLOEXEC)
        opened.append(stdin_fd)
        stdout_fd = os.open(spec.stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
        opened.append(stdout_fd)
        report_r, report_w = os.pipe2(os.O_CLOEXEC)
        opened += [report_r, report_w]
        if spec.stderr_into_stdout:
            err_r, err_w = None, stdout_fd
        else:
            err_r, err_w = os.pipe2(os.O_CLOEXEC)
            opened += [err_r, err_w]

        args = _launcher_args(plan, spec, jail)
        start = time.monotonic()
        pid = os.fork()
        if pid == 0:
            _child(launcher, args, stdin_fd, stdout_fd, err_w, report_w,
                   cg.procs_file if cg is not None else None)
        _ACTIVE_GROUPS.add(pid)
        # parent: close the child's ends so EOF is seen when the child exits
        for fd in (stdin_fd, stdout_fd, report_w) + ((err_w,) if err_r is not None else ()):
            os.close(fd)
            opened.remove(fd)

        mon = monitor.monitor(pid, report_r, err_r, spec.wall_seconds,
                              config.MAX_STDERR_CAPTURE, start, cg,
                              workdir=spec.workdir if (spec.max_disk_bytes or spec.max_files) else None,
                              max_disk_bytes=spec.max_disk_bytes, max_files=spec.max_files)
        result.wall_time = mon.wall_time
        result.timed_out = mon.timed_out
        result.stderr = mon.stderr
        result.stderr_truncated = mon.stderr_truncated
        result.peak_processes = mon.sampled_procs
        result.disk_exceeded = mon.disk_exceeded

        got_result = False
        for line in mon.report_lines:
            m = RESULT_RE.match(line)
            if m:
                got_result = True
                result.status = int(m.group(1))
                result.cpu_time = (int(m.group(2)) + int(m.group(3))) / 1e6
                result.peak_memory_kb = int(m.group(4))
            elif line.startswith("SETUP_ERROR"):
                result.setup_error = line[len("SETUP_ERROR "):]
            elif line.startswith("NOTE "):
                result.notes.append(line[5:])
        if not got_result:
            # killed by the wall-clock timer (or the launcher failed): use samples
            result.cpu_time = mon.sampled_cpu
            result.peak_memory_kb = mon.sampled_hwm_kb
            if not result.timed_out and result.setup_error is None and not result.disk_exceeded:
                result.setup_error = (f"launcher ended without a result "
                                      f"(status {mon.launcher_status})")
        if result.status is not None:
            st = result.status
            if os.WIFEXITED(st):
                result.exited = True
                result.exit_code = os.WEXITSTATUS(st)
                # 127 + SETUP_ERROR = the sandbox could not be set up
            elif os.WIFSIGNALED(st):
                result.signal = os.WTERMSIG(st)
        if cg is not None:
            peak = cg.memory_peak()
            result.cgroup_peak_kb = peak // 1024 if peak is not None else None
            result.oom_killed = cg.oom_kills() > 0
            pp = cg.pids_peak()
            if pp is not None:
                # minus the launcher and the box-init process
                result.peak_processes = max(result.peak_processes, pp - 2)
            if result.oom_killed and not got_result:
                # the OOM killer took a supervisor process too: still the
                # program's fault (it used the memory), so not a judge error
                result.setup_error = None
                result.signal = signal.SIGKILL
        return result
    finally:
        if pid is not None:
            monitor.kill_process_group(pid)
            _reap_group(pid)
            _ACTIVE_GROUPS.discard(pid)
        if cg is not None:
            cg.destroy()
            _ACTIVE_CGROUPS.discard(cg)
        if plan.sandbox_uid is not None:
            _sweep_uid(plan.sandbox_uid)
        reap_orphans()
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
        if jail is not None:
            safe_rmtree(jail)


def emergency_cleanup() -> None:
    """Kill every process group / cgroup this judge started (Ctrl+C, SIGTERM)."""
    for pgid in list(_ACTIVE_GROUPS):
        monitor.kill_process_group(pgid)
        _reap_group(pgid)
        _ACTIVE_GROUPS.discard(pgid)
    for cg in list(_ACTIVE_CGROUPS):
        cg.destroy()
        _ACTIVE_CGROUPS.discard(cg)
    reap_orphans()
