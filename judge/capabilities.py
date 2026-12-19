"""Find out which isolation features work on this machine.

Nothing is assumed: the C launcher is built, then ``tj_launcher --probe``
actually tries each kernel feature in a throw-away child process, and the
cgroup manager moves a real test process into a test cgroup.  The result is
an ``IsolationPlan`` that says exactly what will be enabled, and
``describe()`` reports what is missing and why.

Isolation levels (chosen automatically, highest available):

  full    judge runs as root: new mount/net/ipc/uts/pid namespaces, chroot
          jail, dedicated unprivileged UID, Landlock, seccomp, cgroups v2
  userns  normal user, unprivileged user namespaces allowed: same as full
          but the program keeps the caller's UID (no setuid possible)
  basic   normal user, user namespaces blocked (e.g. Ubuntu 24.04+ AppArmor
          policy): setrlimit + Landlock + seccomp (+ cgroups if delegated)

All levels always use: fork/exec, setsid process group, setrlimit
(CPU, AS, FSIZE, STACK, NOFILE, NPROC, CORE), wall-clock timeout + SIGKILL.
"""
from __future__ import annotations

import json
import os
import platform
import pwd
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from judge import config
from judge.cgroup import CgroupManager


class JudgeSetupError(RuntimeError):
    """The judge cannot run on this machine (missing gcc, cannot build launcher...)."""


@dataclass
class IsolationPlan:
    level: str                       # full / userns / basic
    namespaces: list[str] = field(default_factory=list)
    jail: bool = False
    sandbox_uid: int | None = None
    sandbox_gid: int | None = None
    landlock_abi: int = 0
    landlock: bool = False
    seccomp: bool = False
    cgroups: CgroupManager | None = None
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = [self.level]
        if self.namespaces:
            parts.append("ns=" + ",".join(self.namespaces))
        if self.jail:
            parts.append("chroot")
        if self.sandbox_uid is not None:
            parts.append(f"uid={self.sandbox_uid}")
        if self.landlock:
            parts.append(f"landlock(abi {self.landlock_abi})")
        if self.seccomp:
            parts.append("seccomp")
        if self.cgroups is not None:
            parts.append("cgroup-v2")
        return " ".join(parts)

    def as_dict(self) -> dict:
        return {
            "level": self.level,
            "namespaces": self.namespaces,
            "chroot_jail": self.jail,
            "sandbox_uid": self.sandbox_uid,
            "landlock": self.landlock,
            "landlock_abi": self.landlock_abi,
            "seccomp": self.seccomp,
            "cgroups_v2": self.cgroups is not None,
            "notes": self.notes,
        }


# ------------------------------------------------------------------ launcher
def _chown_to_sudo_user(path: Path) -> None:
    """Files created under sudo stay usable by the real user afterwards."""
    if os.geteuid() != 0:
        return
    try:
        uid = int(os.environ["SUDO_UID"])
        gid = int(os.environ.get("SUDO_GID", uid))
    except (KeyError, ValueError):
        return
    try:
        os.chown(path, uid, gid)
    except OSError:
        pass


def ensure_launcher() -> Path:
    """Compile launcher/tj_launcher.c if the binary is missing or outdated."""
    src, binary = config.LAUNCHER_SRC, config.LAUNCHER_BIN
    if not src.is_file():
        raise JudgeSetupError(f"launcher source missing: {src}")
    if binary.is_file() and binary.stat().st_mtime >= src.stat().st_mtime and os.access(binary, os.X_OK):
        return binary
    gcc = shutil.which("gcc")
    if gcc is None:
        raise JudgeSetupError("gcc not found - install it with: sudo apt install build-essential")
    import fcntl
    config.BUILD_DIR.mkdir(parents=True, exist_ok=True)
    _chown_to_sudo_user(config.BUILD_DIR)
    lock_path = config.BUILD_DIR / ".build.lock"
    with open(lock_path, "a") as lock:
        _chown_to_sudo_user(lock_path)
        fcntl.flock(lock, fcntl.LOCK_EX)          # one build at a time
        try:
            # another judge may have built it while we waited for the lock
            if binary.is_file() and binary.stat().st_mtime >= src.stat().st_mtime:
                return binary
            for stale in config.BUILD_DIR.glob(binary.name + ".tmp*"):
                stale.unlink(missing_ok=True)     # left by a killed build
            tmp = binary.with_name(binary.name + f".tmp{os.getpid()}")
            try:
                cmd = [gcc, "-O2", "-Wall", "-Wextra", "-o", str(tmp), str(src)]
                proc = subprocess.run(cmd, capture_output=True, text=True)
                if proc.returncode != 0:
                    raise JudgeSetupError("cannot build the sandbox launcher:\n" + proc.stderr)
                os.chmod(tmp, 0o755)
                os.replace(tmp, binary)
            finally:
                tmp.unlink(missing_ok=True)
            _chown_to_sudo_user(binary)
            return binary
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def probe_launcher(binary: Path) -> dict:
    proc = subprocess.run([str(binary), "--probe"], capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise JudgeSetupError(f"launcher probe failed: {proc.stderr.strip()}")
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        raise JudgeSetupError(f"launcher probe gave bad output: {proc.stdout!r}") from exc


# ------------------------------------------------------------------ sandbox uid
def _uid_has_processes(uid: int) -> bool:
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                if os.stat(f"/proc/{entry}").st_uid == uid:
                    return True
            except OSError:
                continue
    return False


def pick_sandbox_uid() -> int:
    for uid in config.SANDBOX_UID_RANGE:
        try:
            pwd.getpwuid(uid)
            continue  # belongs to a real account
        except KeyError:
            pass
        if not _uid_has_processes(uid):
            return uid
    raise JudgeSetupError("no free sandbox UID in range 61000-61099")


# ------------------------------------------------------------------ plan
_CACHE: dict = {}


def detect(force_level: str | None = None, use_seccomp: bool = True,
           use_landlock: bool = True, use_cgroups: bool = True) -> IsolationPlan:
    """Return the isolation plan for this machine (probing is cached)."""
    key = "probe"
    if key not in _CACHE:
        binary = ensure_launcher()
        probe = probe_launcher(binary)
        cg = CgroupManager().detect()
        if cg.available:
            cg.cleanup_stale()
        _CACHE[key] = (probe, cg)
    probe, cg = _CACHE[key]

    notes: list[str] = []
    levels = []
    if probe.get("euid") == 0 and probe.get("root_ns"):
        levels.append("full")
    if probe.get("user_ns") and probe.get("euid") != 0:
        levels.append("userns")
    levels.append("basic")

    if force_level:
        if force_level not in ("full", "userns", "basic"):
            raise JudgeSetupError(f"unknown isolation level '{force_level}'")
        if force_level not in levels:
            raise JudgeSetupError(
                f"isolation level '{force_level}' is not available here (available: {', '.join(levels)})")
        level = force_level
    else:
        level = levels[0]

    plan = IsolationPlan(level=level)
    if level == "full":
        plan.namespaces = ["mnt", "net", "ipc", "uts", "pid"]
        plan.jail = True
        plan.sandbox_uid = pick_sandbox_uid()
        plan.sandbox_gid = plan.sandbox_uid
    elif level == "userns":
        plan.namespaces = ["user", "mnt", "net", "ipc", "uts", "pid"]
        plan.jail = True
    else:
        if probe.get("euid") == 0:
            notes.append("running as root without namespaces: the program runs as root inside "
                         "Landlock/seccomp only (use the 'full' level)")
        elif not probe.get("user_ns"):
            notes.append("unprivileged user namespaces are blocked on this host "
                         "(no chroot / network namespace); run with sudo for full isolation")

    plan.landlock_abi = int(probe.get("landlock_abi") or 0)
    if use_landlock and plan.landlock_abi >= 1:
        plan.landlock = True
    elif plan.landlock_abi < 1:
        notes.append("Landlock LSM not available (kernel < 5.13 or not enabled): "
                     "file access is limited by Unix permissions" +
                     (" and the chroot jail" if plan.jail else " only"))
    if use_seccomp and probe.get("seccomp"):
        plan.seccomp = True
    elif not probe.get("seccomp"):
        notes.append(f"seccomp filter not supported on this architecture ({platform.machine()})")

    if use_cgroups and cg.available:
        plan.cgroups = cg
    elif use_cgroups:
        notes.append("cgroups v2 not used: " + cg.reason)

    if level == "basic" and not plan.seccomp:
        notes.append("WARNING: without seccomp a submission could open network connections")
    plan.notes = notes
    return plan
