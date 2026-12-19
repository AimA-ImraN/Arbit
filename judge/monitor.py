"""Monitor: wait for the sandboxed process tree, enforce the wall-clock limit,
sample memory / CPU / process count, and kill everything when needed.

The monitor runs in the judge (parent) process.  While the child runs it
loops on ``select()`` over two pipes and a non-blocking ``wait4()``:

  * fd 3 report pipe  - "RESULT status=... utime_us=... maxrss_kb=..." from
                        the launcher (the exact rusage of the submission)
  * stderr pipe       - the program's stderr, drained continuously so the
                        program never blocks; only the first N bytes are kept
  * wait4(WNOHANG)    - has the launcher exited?
  * wall clock        - past the deadline -> SIGKILL the whole process group
                        (and the cgroup), verdict TLE

Memory and CPU are also sampled from /proc so that a run killed by the
wall-clock timer still reports how much it used.
"""
from __future__ import annotations

import os
import select
import signal
import time
from dataclasses import dataclass, field

CLK_TCK = os.sysconf("SC_CLK_TCK")
POLL_INTERVAL = 0.01      # seconds between wait4/select rounds
SAMPLE_INTERVAL = 0.05    # seconds between /proc samples


@dataclass
class MonitorResult:
    report_lines: list[str] = field(default_factory=list)
    stderr: bytes = b""
    stderr_truncated: bool = False
    wall_time: float = 0.0
    timed_out: bool = False
    launcher_status: int | None = None
    sampled_hwm_kb: int = 0          # largest VmHWM seen in /proc
    sampled_cpu: float = 0.0         # largest utime+stime seen in /proc
    sampled_procs: int = 0           # largest number of processes seen
    disk_exceeded: str | None = None  # why the working-directory limit was hit


def workdir_usage(path) -> tuple[int, int]:
    """(bytes on disk, number of entries) below ``path``.  Symlinks are not
    followed.  A directory the program made unreadable is made readable
    again (the judge owns it, or is root), so nothing can be hidden."""
    total = count = 0
    stack = [str(path)]
    while stack:
        d = stack.pop()
        try:
            entries = list(os.scandir(d))
        except PermissionError:
            try:
                os.chmod(d, 0o700)
                entries = list(os.scandir(d))
            except OSError:
                continue
        except OSError:
            continue
        for e in entries:
            count += 1
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            total += st.st_blocks * 512
            if e.is_dir(follow_symlinks=False):
                stack.append(e.path)
    return total, count


def _children(pid: int) -> list[int]:
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            return [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return []


def descendants(pid: int) -> list[int]:
    out, stack = [], [pid]
    while stack:
        p = stack.pop()
        for c in _children(p):
            out.append(c)
            stack.append(c)
    return out


def _vm_hwm_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _cpu_seconds(pid: int) -> float:
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        fields = data[data.rindex(")") + 2:].split()
        # fields[11] = utime, fields[12] = stime (0-based after the comm field)
        return (int(fields[11]) + int(fields[12])) / CLK_TCK
    except (OSError, ValueError, IndexError):
        return 0.0


def kill_process_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def monitor(pid: int, report_fd: int, stderr_fd: int | None, wall_limit: float,
            stderr_cap: int, start: float, cgroup=None, workdir=None,
            max_disk_bytes: int = 0, max_files: int = 0) -> MonitorResult:
    """Wait for launcher ``pid`` (also the process-group id) to finish.
    With ``workdir``, the files the program creates there are limited to
    ``max_disk_bytes`` / ``max_files`` (checked with every sample)."""
    res = MonitorResult()
    deadline = start + wall_limit
    fds = {report_fd: "report"}
    if stderr_fd is not None:
        fds[stderr_fd] = "stderr"
    report_buf = bytearray()
    err_buf = bytearray()
    last_sample = 0.0

    def drain(timeout: float) -> None:
        nonlocal fds
        if not fds:
            if timeout > 0:
                time.sleep(timeout)
            return
        try:
            ready, _, _ = select.select(list(fds), [], [], timeout)
        except InterruptedError:
            return
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                del fds[fd]
                continue
            if fds.get(fd) == "report":
                report_buf.extend(chunk)
            else:
                room = stderr_cap - len(err_buf)
                if room > 0:
                    err_buf.extend(chunk[:room])
                if len(chunk) > max(room, 0):
                    res.stderr_truncated = True

    def sample() -> None:
        procs = descendants(pid)
        res.sampled_procs = max(res.sampled_procs, len(procs))
        for p in procs:
            res.sampled_hwm_kb = max(res.sampled_hwm_kb, _vm_hwm_kb(p))
        # the submission is the deepest process (launcher -> box init -> program)
        if procs:
            res.sampled_cpu = max(res.sampled_cpu, max(_cpu_seconds(p) for p in procs[1:] or procs))
        if workdir is not None and (max_disk_bytes or max_files):
            used, n = workdir_usage(workdir)
            if max_disk_bytes and used - base_bytes > max_disk_bytes:
                res.disk_exceeded = f"wrote more than {max_disk_bytes // (1024 * 1024)} MB of files"
            elif max_files and n - base_files > max_files:
                res.disk_exceeded = f"created more than {max_files} files"

    # what is already there (the program itself) does not count
    base_bytes, base_files = workdir_usage(workdir) if workdir is not None else (0, 0)

    status = None
    while status is None:
        drain(POLL_INTERVAL)
        now = time.monotonic()
        if now - last_sample >= SAMPLE_INTERVAL:
            sample()
            last_sample = now
            if res.disk_exceeded:
                kill_process_group(pid)
                if cgroup is not None:
                    cgroup.kill_all()
                _, status, _ = os.wait4(pid, 0)
                break
        try:
            wpid, st, _ = os.wait4(pid, os.WNOHANG)
        except ChildProcessError:
            break
        if wpid == pid:
            status = st
            break
        if time.monotonic() > deadline:
            res.timed_out = True
            kill_process_group(pid)
            if cgroup is not None:
                cgroup.kill_all()
            _, status, _ = os.wait4(pid, 0)
            break

    res.wall_time = time.monotonic() - start
    res.launcher_status = status

    # The launcher is gone.  Anything still in its process group or cgroup is
    # a leftover (e.g. a background child): kill it so the pipes reach EOF.
    kill_process_group(pid)
    if cgroup is not None:
        cgroup.kill_all()
    end = time.monotonic() + 1.0
    while fds and time.monotonic() < end:
        drain(0.05)

    res.report_lines = bytes(report_buf).decode("utf-8", "replace").splitlines()
    res.stderr = bytes(err_buf)
    return res
