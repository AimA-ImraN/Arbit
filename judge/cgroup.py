"""cgroups v2 support: per-run memory / process limits and accounting.

When the judge can write to a cgroup v2 hierarchy it creates::

    <base>/arbit/                 controllers: memory pids
    <base>/arbit/run-<id>/        memory.max, memory.swap.max, pids.max

where <base> is ``/sys/fs/cgroup`` when running as root, or the systemd
user-manager cgroup (``.../user@UID.service``) for a normal desktop user
(systemd delegates that subtree to the user).

Every run cgroup is removed again after the run (``destroy``), also when
the judge is interrupted.  ``cleanup_stale`` removes run cgroups left over
by a judge that was killed with SIGKILL.
"""
from __future__ import annotations

import errno
import os
import signal
import time
import uuid
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")
GROUP_NAME = "arbit"


def _read(path: Path) -> str:
    return path.read_text().strip()


def _write(path: Path, value: str) -> None:
    with open(path, "w") as f:
        f.write(value)


def _own_cgroup() -> Path | None:
    """Path of the cgroup the current process belongs to (cgroup v2 only)."""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                rel = line[3:].strip()
                return CGROUP_ROOT / rel.lstrip("/")
    except OSError:
        pass
    return None


class RunCgroup:
    """One cgroup per sandboxed run."""

    def __init__(self, path: Path):
        self.path = path

    # -- setup --------------------------------------------------------
    def configure(self, memory_max: int, pids_max: int) -> None:
        _write(self.path / "memory.max", str(memory_max))
        swap = self.path / "memory.swap.max"
        if swap.exists():
            _write(swap, "0")
        # memory.oom.group stays 0: the OOM killer must kill only the
        # program, not the launcher that reports its exit status.
        _write(self.path / "pids.max", str(pids_max))

    @property
    def procs_file(self) -> str:
        return str(self.path / "cgroup.procs")

    # -- accounting ----------------------------------------------------
    def memory_peak(self) -> int | None:
        p = self.path / "memory.peak"
        try:
            return int(_read(p))
        except (OSError, ValueError):
            return None

    def oom_kills(self) -> int:
        try:
            for line in _read(self.path / "memory.events").splitlines():
                key, _, value = line.partition(" ")
                if key == "oom_kill":
                    return int(value)
        except (OSError, ValueError):
            pass
        return 0

    def pids_peak(self) -> int | None:
        try:
            return int(_read(self.path / "pids.peak"))
        except (OSError, ValueError):
            return None

    def pids_current(self) -> int | None:
        try:
            return int(_read(self.path / "pids.current"))
        except (OSError, ValueError):
            return None

    def cpu_usage_usec(self) -> int | None:
        try:
            for line in _read(self.path / "cpu.stat").splitlines():
                key, _, value = line.partition(" ")
                if key == "usage_usec":
                    return int(value)
        except (OSError, ValueError):
            pass
        return None

    # -- teardown ------------------------------------------------------
    def procs(self) -> list[int]:
        try:
            return [int(x) for x in _read(self.path / "cgroup.procs").split()]
        except (OSError, ValueError):
            return []

    def kill_all(self) -> None:
        kill_file = self.path / "cgroup.kill"
        if kill_file.exists():
            try:
                _write(kill_file, "1")
                return
            except OSError:
                pass
        for pid in self.procs():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    def destroy(self, timeout: float = 2.0) -> bool:
        """Kill everything left in the cgroup and remove it."""
        if not self.path.exists():
            return True
        deadline = time.monotonic() + timeout
        while True:
            self.kill_all()
            try:
                os.rmdir(self.path)
                return True
            except FileNotFoundError:
                return True
            except OSError as exc:
                if exc.errno not in (errno.EBUSY, errno.ENOTEMPTY) or time.monotonic() > deadline:
                    return False
            time.sleep(0.01)


class CgroupManager:
    """Detects a usable cgroup v2 location and creates run cgroups."""

    def __init__(self):
        self.base: Path | None = None
        self.reason = ""
        self.has_memory_peak = False
        self.has_pids_peak = False

    @property
    def available(self) -> bool:
        return self.base is not None

    def detect(self) -> "CgroupManager":
        if not (CGROUP_ROOT / "cgroup.controllers").exists():
            self.reason = "cgroup v2 (unified hierarchy) not mounted at /sys/fs/cgroup"
            return self
        if os.geteuid() == 0:
            candidates = [CGROUP_ROOT]
        else:
            own = _own_cgroup()
            candidates = []
            if own is not None:
                # walk up to the systemd user manager, which is delegated to us
                p = own
                while p != CGROUP_ROOT and p != p.parent:
                    if p.name == f"user@{os.getuid()}.service":
                        candidates.append(p)
                        break
                    p = p.parent
            if not candidates:
                self.reason = ("not root and no delegated systemd user cgroup "
                               "(run with sudo for cgroup limits)")
                return self
        errors = []
        for parent in candidates:
            try:
                self._init_base(parent)
                self._self_test()
                return self
            except OSError as exc:
                errors.append(f"{parent}: {exc.strerror or exc}")
                self.base = None
        self.reason = "; ".join(errors) or "no writable cgroup"
        return self

    def _init_base(self, parent: Path) -> None:
        controllers = _read(parent / "cgroup.controllers").split()
        for c in ("memory", "pids"):
            if c not in controllers:
                raise OSError(errno.ENOTSUP, f"controller '{c}' not available in {parent}")
        subtree = _read(parent / "cgroup.subtree_control").split()
        missing = [c for c in ("memory", "pids") if c not in subtree]
        if missing:
            _write(parent / "cgroup.subtree_control", " ".join("+" + c for c in missing))
        base = parent / GROUP_NAME
        base.mkdir(exist_ok=True)
        enabled = _read(base / "cgroup.subtree_control").split()
        want = [c for c in ("memory", "pids") if c not in enabled]
        if want:
            _write(base / "cgroup.subtree_control", " ".join("+" + c for c in want))
        self.base = base

    def _self_test(self) -> None:
        """Create a run cgroup and move a short-lived child into it."""
        run = self.create(memory_max=64 << 20, pids_max=4)
        try:
            self.has_memory_peak = (run.path / "memory.peak").exists()
            self.has_pids_peak = (run.path / "pids.peak").exists()
            pid = os.fork()
            if pid == 0:
                try:
                    _write(run.path / "cgroup.procs", str(os.getpid()))
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            _, status = os.waitpid(pid, 0)
            if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
                raise OSError(errno.EACCES, "cannot move a process into the judge cgroup")
        finally:
            run.destroy()

    def create(self, memory_max: int, pids_max: int) -> RunCgroup:
        assert self.base is not None
        path = self.base / f"run-{os.getpid()}-{uuid.uuid4().hex[:10]}"
        path.mkdir()
        run = RunCgroup(path)
        try:
            run.configure(memory_max, pids_max)
        except OSError:
            run.destroy()
            raise
        return run

    def cleanup_stale(self) -> int:
        """Remove run cgroups whose judge process no longer exists."""
        if self.base is None:
            return 0
        removed = 0
        for d in self.base.glob("run-*"):
            try:
                owner = int(d.name.split("-")[1])
            except (IndexError, ValueError):
                continue
            if owner != os.getpid() and Path(f"/proc/{owner}").exists():
                continue  # another judge instance is still using it
            if RunCgroup(d).destroy():
                removed += 1
        return removed
