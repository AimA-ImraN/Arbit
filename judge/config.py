"""Shared constants, paths and small data classes."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------- paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROBLEMS_DIR = Path(os.environ.get("ARBIT_PROBLEMS", PROJECT_ROOT / "problems"))
DATA_DIR = Path(os.environ.get("ARBIT_DATA", PROJECT_ROOT / "data"))
LOG_DIR = Path(os.environ.get("ARBIT_LOGS", PROJECT_ROOT / "logs"))
BUILD_DIR = PROJECT_ROOT / "build"
LAUNCHER_SRC = PROJECT_ROOT / "launcher" / "tj_launcher.c"
LAUNCHER_BIN = BUILD_DIR / "tj_launcher"

# Parent directory for per-submission temporary directories.  Must not be
# mounted "noexec", because compiled programs are executed from there.
TMP_ROOT = Path(os.environ.get("ARBIT_TMP", "/tmp"))
TMP_PREFIX = "arbit-"

# ---------------------------------------------------------------- verdicts
AC = "AC"   # Accepted
WA = "WA"   # Wrong Answer
TLE = "TLE"  # Time Limit Exceeded
MLE = "MLE"  # Memory Limit Exceeded
RE = "RE"   # Runtime Error
CE = "CE"   # Compilation Error
IE = "IE"   # Internal (judge) Error - never the submission's fault
SKIPPED = "SKIPPED"  # test not run because an earlier test failed

VERDICT_NAMES = {
    AC: "Accepted",
    WA: "Wrong Answer",
    TLE: "Time Limit Exceeded",
    MLE: "Memory Limit Exceeded",
    RE: "Runtime Error",
    CE: "Compilation Error",
    IE: "Internal Error",
    SKIPPED: "Skipped",
}

# ---------------------------------------------------------------- languages
LANGUAGES = {
    "c": {"name": "C (gcc, C11)", "source": "main.c", "compiled": True},
    "cpp": {"name": "C++ (g++, C++17)", "source": "main.cpp", "compiled": True},
    "python": {"name": "Python 3", "source": "solution.py", "compiled": False},
}
LANGUAGE_ALIASES = {
    "c": "c", "gcc": "c",
    "cpp": "cpp", "c++": "cpp", "cxx": "cpp", "cc": "cpp", "g++": "cpp",
    "python": "python", "py": "python", "python3": "python",
}
EXTENSION_LANGUAGE = {".c": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".py": "python"}

# GNU dialects (like Codeforces / ICPC judges): C11 / C++17 plus POSIX
# declarations such as pid_t, fork(), popen() that strict -std=c11 hides.
C_FLAGS = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-pipe"]
CPP_FLAGS = ["-std=gnu++17", "-O2", "-Wall", "-Wextra", "-pipe"]

MAX_SOURCE_BYTES = 256 * 1024
MAX_COMPILE_LOG = 8 * 1024
MAX_STDERR_CAPTURE = 8 * 1024

# Files a running submission may create in its working directory.
# RLIMIT_FSIZE only caps each single file, so without these a program could
# fill the disk with thousands of small files.  The monitor checks the
# directory while the program runs and kills it past either limit (RE).
MAX_WORKDIR_BYTES = 32 * 1024 * 1024
MAX_WORKDIR_FILES = 500

# Extra virtual address space allowed on top of the memory limit.  RLIMIT_AS
# counts *reserved* address space (shared libraries, the interpreter, malloc
# arenas), not memory actually used, so a small Python program already has a
# large VSZ.  The memory verdict itself is decided from measured peak RSS (or
# the cgroup OOM counter), not from RLIMIT_AS.
AS_HEADROOM = {"c": 64 << 20, "cpp": 96 << 20, "python": 256 << 20}

# Limits for the compiler stage (gcc/g++ need far more than a solution).
COMPILE_LIMITS = {
    "cpu_seconds": 20,
    "wall_seconds": 40.0,
    "memory_bytes": 1536 << 20,
    "fsize_bytes": 64 << 20,
    "nproc": 32,
}

# Range of UIDs used for the unprivileged sandbox user when the judge runs
# as root.  The first UID that is not in /etc/passwd and owns no processes
# is chosen.
SANDBOX_UID_RANGE = range(61000, 61100)


@dataclass
class Limits:
    """Per-problem resource limits."""
    time_limit: float = 1.0            # CPU seconds
    wall_time_limit: float = 0.0       # 0 = derived from time_limit
    memory_limit_mb: int = 64
    output_limit_kb: int = 64
    max_processes: int = 8             # threads included (RLIMIT_NPROC / pids.max)
    max_open_files: int = 64

    @property
    def wall_limit(self) -> float:
        if self.wall_time_limit > 0:
            return self.wall_time_limit
        return self.time_limit * 2.0 + 1.0

    @property
    def memory_bytes(self) -> int:
        return self.memory_limit_mb << 20

    @property
    def output_bytes(self) -> int:
        return self.output_limit_kb << 10


@dataclass
class TestCase:
    name: str
    input_path: Path
    output_path: Path


@dataclass
class Problem:
    problem_id: str
    title: str
    path: Path
    limits: Limits
    checker: str = "trailing"
    statement: str = ""
    tests: list[TestCase] = field(default_factory=list)
