"""Directory skeleton for the chroot jail.

Only empty directories, empty files (mount points) and copies of top-level
symlinks are created here; the read-only bind mounts themselves are made by
the C launcher inside a private mount namespace, so they are invisible to
the host and disappear automatically when the sandbox exits.  Removing the
jail afterwards is therefore a plain ``rmtree`` of empty directories.

Jail layout (as seen by the program after chroot)::

    /usr /bin /lib /lib64 ...   read-only bind mounts of the host (or symlinks)
    /etc/ld.so.cache            read-only (dynamic loader cache)
    /dev/null zero urandom random
    /proc                       private proc of the sandbox's PID namespace
    /work                       the per-test working directory (read-write)
"""
from __future__ import annotations

import os
from pathlib import Path

TOP_LEVEL = ("usr", "bin", "lib", "lib64", "lib32", "libx32", "sbin")
ETC_FILES_RUN = ("ld.so.cache",)
ETC_FILES_COMPILE = ("ld.so.cache", "ld.so.conf")
DEV_FILES = ("null", "zero", "urandom", "random")


def build_skeleton(jail: Path, compile_profile: bool = False) -> Path:
    jail.mkdir(mode=0o755)
    for name in TOP_LEVEL:
        host = Path("/") / name
        if host.is_symlink():
            os.symlink(os.readlink(host), jail / name)
        elif host.is_dir():
            (jail / name).mkdir(mode=0o755)
    etc = jail / "etc"
    etc.mkdir(mode=0o755)
    for name in (ETC_FILES_COMPILE if compile_profile else ETC_FILES_RUN):
        if (Path("/etc") / name).exists():
            (etc / name).touch(mode=0o644)
    if compile_profile and Path("/etc/ld.so.conf.d").is_dir():
        (etc / "ld.so.conf.d").mkdir(mode=0o755)
    dev = jail / "dev"
    dev.mkdir(mode=0o755)
    for name in DEV_FILES:
        if (Path("/dev") / name).exists():
            (dev / name).touch(mode=0o666)
    (jail / "proc").mkdir(mode=0o555)
    (jail / "work").mkdir(mode=0o755)
    return jail


def mounts_under(path: Path) -> list[str]:
    """Mount points (in the judge's mount namespace) at or below ``path``."""
    root = os.path.realpath(path)
    found = []
    try:
        with open("/proc/self/mountinfo") as f:
            for line in f:
                mp = line.split()[4].encode().decode("unicode_escape")
                if mp == root or mp.startswith(root.rstrip("/") + "/"):
                    found.append(mp)
    except OSError:
        pass
    return found


def safe_rmtree(path: Path) -> None:
    """Delete a temporary directory, but never if anything is mounted inside it.

    The jail's bind mounts live in a private mount namespace and vanish with
    the sandbox, so this check should never trigger; it is a safety net so a
    bug can never make the judge delete files of the host's /usr.
    """
    import shutil
    if not os.path.lexists(path):
        return
    mounted = mounts_under(path)
    if mounted:
        raise RuntimeError(f"refusing to delete {path}: still mounted: {mounted[:3]}")
    shutil.rmtree(path, ignore_errors=True)


def visible_path(host_path: str) -> bool:
    """True if a host path will also exist inside the jail (for interpreters)."""
    parts = Path(host_path).parts
    return len(parts) > 1 and parts[1] in TOP_LEVEL
