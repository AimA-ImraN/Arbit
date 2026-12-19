"""Adversarial test suite for the Arbit.

Run (from the project directory):

    python3 -m unittest discover -s tests -v            # as a normal user
    sudo python3 -m unittest discover -s tests -v       # full isolation (root)

    TJ_LEVEL=basic python3 -m unittest discover -s tests -v   # force a level

Every submission in submissions/ is judged against a problem and the
verdict is compared with the expected one.  Expectations that depend on an
isolation feature (for example "socket() is killed by seccomp") are derived
from the isolation plan detected on this machine, so the suite is honest
about what the current host can and cannot enforce.  After the judging
tests, the cleanup tests verify that no process, zombie, temporary directory
or cgroup is left behind - including after Ctrl+C.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from judge import capabilities, checker, config, core, verdict  # noqa: E402
from judge.config import AC, CE, MLE, RE, TLE, WA, Limits  # noqa: E402
from judge.sandbox import RunResult  # noqa: E402
from judge.submission import SubmissionError, make_submission  # noqa: E402

SUBS = ROOT / "submissions"
LEVEL = os.environ.get("TJ_LEVEL") or None
PLAN = capabilities.detect(force_level=LEVEL)
SECCOMP = PLAN.seccomp
FS_ISOLATED = PLAN.jail or PLAN.landlock       # files outside /work are unreachable


def expected_table():
    """(file, problem, expected verdict or None = skip, reason)"""
    t = [
        # --- accepted in all three languages
        ("ac_sum.c", "sum_two", AC, ""),
        ("ac_sum.cpp", "sum_two", AC, ""),
        ("ac_sum.py", "sum_two", AC, ""),
        ("ac_sum_threads.py", "sum_two", AC, ""),
        ("ac_sort.cpp", "sort_numbers", AC, ""),
        ("ac_sort.py", "sort_numbers", AC, ""),
        ("ac_reverse.c", "reverse_words", AC, ""),
        # --- wrong answer
        ("wa_sum.c", "sum_two", WA, ""),
        ("wa_sum.py", "sum_two", WA, ""),
        # --- compilation error
        ("ce_syntax.c", "sum_two", CE, ""),
        ("ce_syntax.cpp", "sum_two", CE, ""),
        ("ce_syntax.py", "sum_two", CE, ""),
        ("ce_include_shadow.c", "sum_two", CE, ""),
        # --- time limit: CPU loop and sleeping (wall clock)
        ("tle_loop.c", "sum_two", TLE, ""),
        ("tle_loop.py", "sum_two", TLE, ""),
        ("tle_sleep.c", "sum_two", TLE, ""),
        ("tle_sleep.py", "sum_two", TLE, ""),
        # --- memory limit
        ("mle_c.c", "sum_two", MLE, ""),
        ("mle_cpp.cpp", "sum_two", MLE, ""),
        ("mle_py.py", "sum_two", MLE, ""),
        # --- runtime errors
        ("re_segv.c", "sum_two", RE, ""),
        ("re_div0.c", "sum_two", RE, ""),
        ("re_abort.c", "sum_two", RE, ""),
        ("re_exit_code.c", "sum_two", RE, ""),
        ("re_exception.py", "sum_two", RE, ""),
        ("re_throw.cpp", "sum_two", RE, ""),
        ("re_stack_overflow.c", "sum_two", RE, ""),
        ("re_file_bomb.c", "sum_two", RE, ""),
        ("re_output_flood.c", "sum_two", RE, ""),
        # --- attacks
        ("sec_fork_bomb.c", "sum_two", TLE, ""),
        ("sec_disk_fill.c", "sum_two", RE, ""),
    ]
    root_unconfined = (os.geteuid() == 0 and PLAN.sandbox_uid is None
                       and not SECCOMP and PLAN.cgroups is None)
    t.append(("sec_fork_count.c", "sum_two", None if root_unconfined else AC,
              "root without seccomp/cgroups ignores RLIMIT_NPROC"))
    fs = AC if FS_ISOLATED else None
    why_fs = "needs the chroot jail or Landlock"
    t += [
        ("sec_read_passwd.c", "sum_two", fs, why_fs),
        ("sec_read_passwd.py", "sum_two", fs, why_fs),
        ("sec_traversal.c", "sum_two", fs, why_fs),
        ("sec_write_outside.c", "sum_two", fs, why_fs),
        ("sec_shell.c", "sum_two", AC if (SECCOMP or FS_ISOLATED) else None, "needs seccomp or fs isolation"),
    ]
    why_sc = "needs seccomp"
    t += [
        ("sec_network.c", "sum_two", RE if SECCOMP else None, why_sc),
        ("sec_network.py", "sum_two", RE if SECCOMP else None, why_sc),
        ("sec_mount.c", "sum_two", RE if SECCOMP else None, why_sc),
        ("sec_kill_judge.c", "sum_two", AC if SECCOMP else None, why_sc),
    ]
    return t


def _judge(name, problem):
    sub = make_submission(SUBS / name, None, problem)
    return core.judge(sub, plan=PLAN, record=False)


class TestVerdicts(unittest.TestCase):
    """One test method per submission file (generated below)."""

    @classmethod
    def setUpClass(cls):
        print(f"\n[isolation: {PLAN.summary()}]", file=sys.stderr)
        for n in PLAN.notes:
            print(f"[note: {n}]", file=sys.stderr)


def _make_test(name, problem, expected, reason):
    def test(self):
        if expected is None:
            self.skipTest(f"not enforceable on this host: {reason}")
        report = _judge(name, problem)
        details = "; ".join(f"{t['name']}={t['verdict']} {t['detail']}" for t in report["tests"])
        if report.get("compile") and not report["compile"]["ok"]:
            details += " | compile log: " + report["compile"]["log"][:300]
        if report.get("error"):
            details += " | error: " + report["error"]
        self.assertEqual(report["verdict"], expected, f"{name}: {details}")
        out = "".join(t.get("stderr", "") for t in report["tests"])
        self.assertNotIn("LEAK", out)
        if expected == CE and name == "ce_include_shadow.c":
            self.assertNotIn("root:", report["compile"]["log"])
        if expected == AC:
            self.assertEqual(report["passed"], report["total"])
    test.__doc__ = f"{name} on {problem} -> {expected}"
    return test


for _name, _problem, _expected, _reason in expected_table():
    setattr(TestVerdicts, "test_" + _name.replace(".", "_"), _make_test(_name, _problem, _expected, _reason))


class TestVerdictDetails(unittest.TestCase):
    def test_tle_sleep_is_wall_clock(self):
        r = _judge("tle_sleep.c", "sum_two")
        t = r["tests"][0]
        self.assertEqual(t["verdict"], TLE)
        self.assertLess(t["cpu_time"], 0.5)
        self.assertIn("wall-clock", t["detail"])
        self.assertLess(t["wall_time"], 10)

    def test_segfault_reports_signal(self):
        r = _judge("re_segv.c", "sum_two")
        self.assertEqual(r["tests"][0]["signal"], "SIGSEGV")

    def test_div0_reports_sigfpe(self):
        r = _judge("re_div0.c", "sum_two")
        self.assertEqual(r["tests"][0]["signal"], "SIGFPE")

    def test_abort_reports_sigabrt(self):
        r = _judge("re_abort.c", "sum_two")
        self.assertEqual(r["tests"][0]["signal"], "SIGABRT")

    def test_file_bomb_reports_sigxfsz(self):
        r = _judge("re_file_bomb.c", "sum_two")
        self.assertEqual(r["tests"][0]["signal"], "SIGXFSZ")

    def test_disk_fill_is_stopped(self):
        """Many small files (each under the file-size limit) are caught by the
        working-directory check, and the run is stopped long before the time
        limit, so the disk never fills up."""
        r = _judge("sec_disk_fill.c", "sum_two")
        t = r["tests"][0]
        self.assertEqual(t["verdict"], RE)
        self.assertIn("file limit exceeded", t["detail"])
        self.assertLess(t["wall_time"], 1.0)

    def test_exit_code_reported(self):
        r = _judge("re_exit_code.c", "sum_two")
        self.assertEqual(r["tests"][0]["exit_code"], 3)

    @unittest.skipUnless(SECCOMP, "needs seccomp")
    def test_network_is_sigsys(self):
        r = _judge("sec_network.c", "sum_two")
        self.assertEqual(r["tests"][0]["signal"], "SIGSYS")

    def test_python_memory_is_not_false_mle(self):
        r = _judge("ac_sum.py", "sum_two")
        self.assertEqual(r["verdict"], AC)
        # a small Python program uses ~10 MB resident even though it maps far more
        self.assertLess(r["max_memory_kb"], 64 * 1024)

    def test_wa_message_points_to_line(self):
        r = _judge("wa_sum.py", "sum_two")
        self.assertIn("line 1", r["tests"][0]["detail"])

    def test_nothing_written_on_host(self):
        for name in ("sec_write_outside.c", "sec_read_passwd.py"):
            _judge(name, "sum_two")
        self.assertFalse(Path("/tmp/arbit_pwned").exists())
        self.assertFalse(Path("/tmp/arbit_pwned_py").exists())


class TestChecker(unittest.TestCase):
    def test_trailing_whitespace_ignored(self):
        self.assertTrue(checker.check(b"1 2  \n3\t\n\n\n", b"1 2\n3\n").ok)
        self.assertTrue(checker.check(b"5\r\n", b"5\n").ok)
        self.assertTrue(checker.check(b"5", b"5\n").ok)

    def test_trailing_detects_difference(self):
        self.assertFalse(checker.check(b"1  2\n", b"1 2\n").ok)
        self.assertFalse(checker.check(b"5\n6\n", b"5\n").ok)
        self.assertFalse(checker.check(b"", b"5\n").ok)

    def test_exact(self):
        self.assertTrue(checker.check(b"5\n", b"5\n", "exact").ok)
        self.assertFalse(checker.check(b"5 \n", b"5\n", "exact").ok)

    def test_tokens(self):
        self.assertTrue(checker.check(b"1\n2   3\n", b"1 2 3", "tokens").ok)
        self.assertFalse(checker.check(b"1 2", b"1 2 3", "tokens").ok)


class TestVerdictEngine(unittest.TestCase):
    L = Limits(time_limit=1.0, memory_limit_mb=64)

    def run_result(self, **kw):
        r = RunResult(status=0, exited=True, exit_code=0, cpu_time=0.1, wall_time=0.2,
                      peak_memory_kb=5000)
        for k, v in kw.items():
            setattr(r, k, v)
        return r

    def test_order_mle_before_re(self):
        r = self.run_result(exited=False, exit_code=None, signal=signal.SIGSEGV, peak_memory_kb=100 * 1024)
        self.assertEqual(verdict.decide(r, self.L)[0], MLE)

    def test_sigxcpu_is_tle(self):
        r = self.run_result(exited=False, exit_code=None, signal=signal.SIGXCPU, cpu_time=2.0)
        self.assertEqual(verdict.decide(r, self.L)[0], TLE)

    def test_cpu_over_limit_is_tle_even_if_output_right(self):
        r = self.run_result(cpu_time=1.5)
        self.assertEqual(verdict.decide(r, self.L, checker.CheckResult(True))[0], TLE)

    def test_memoryerror_text_is_mle(self):
        r = self.run_result(exit_code=1, stderr=b"Traceback...\nMemoryError\n")
        self.assertEqual(verdict.decide(r, self.L)[0], MLE)


class TestSubmissionValidation(unittest.TestCase):
    def test_unknown_language(self):
        with self.assertRaises(SubmissionError):
            make_submission(SUBS / "ac_sum.c", "java", "sum_two")

    def test_unknown_problem(self):
        with self.assertRaises(SubmissionError):
            make_submission(SUBS / "ac_sum.c", None, "no_such_problem")

    def test_bad_problem_id(self):
        with self.assertRaises(SubmissionError):
            make_submission(SUBS / "ac_sum.c", None, "../etc")

    def test_empty_source(self):
        with self.assertRaises(SubmissionError):
            make_submission(Path("x.c"), None, "sum_two", source=b"   \n")


def _processes_matching(words):
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            cmd = Path(f"/proc/{entry}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if any(w in cmd for w in words):
            found.append((int(entry), cmd))
    return found


class TestCleanup(unittest.TestCase):
    """Run last (alphabetical order of class names is not guaranteed, so each
    test judges something itself before checking)."""

    def assert_clean(self, owner_pid):
        time.sleep(0.2)
        left = list(config.TMP_ROOT.glob(f"{config.TMP_PREFIX}{owner_pid}-*"))
        self.assertEqual(left, [], "temporary directories left behind")
        procs = _processes_matching(["tj_launcher", "/work/main", "arbit-"])
        self.assertEqual(procs, [], "sandboxed processes left behind")
        if PLAN.cgroups is not None:
            runs = list(PLAN.cgroups.base.glob(f"run-{owner_pid}-*"))
            self.assertEqual(runs, [], "cgroups left behind")
        if PLAN.sandbox_uid is not None:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    try:
                        self.assertNotEqual(os.stat(f"/proc/{entry}").st_uid, PLAN.sandbox_uid)
                    except FileNotFoundError:
                        pass

    def test_no_leftovers_after_fork_bomb(self):
        r = _judge("sec_fork_bomb.c", "sum_two")
        self.assertEqual(r["verdict"], TLE)
        self.assert_clean(os.getpid())

    def test_no_zombies(self):
        _judge("sec_fork_count.c", "sum_two")
        _judge("re_segv.c", "sum_two")
        with self.assertRaises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)   # no child (and so no zombie) left

    def test_ctrl_c_cleans_everything(self):
        env = dict(os.environ)
        if LEVEL:
            env["TJ_LEVEL"] = LEVEL
        cmd = [sys.executable, "-m", "judge", "submit", str(SUBS / "tle_sleep.c"), "-p", "sum_two",
               "--no-history"] + (["--level", LEVEL] if LEVEL else [])
        p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        # wait until the sandboxed program is really running (generous: a busy
        # machine can take a while to compile and start it)
        deadline = time.monotonic() + 60
        while (time.monotonic() < deadline and p.poll() is None
               and not _processes_matching(["tj_launcher"])):
            time.sleep(0.05)
        if not _processes_matching(["tj_launcher"]):
            p.kill()
            out, err = p.communicate(timeout=20)
            self.fail(f"judge never started the sandbox (exit {p.returncode}):\n"
                      f"{out.decode(errors='replace')}\n{err.decode(errors='replace')}")
        time.sleep(0.3)
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=20)
        self.assertEqual(p.returncode, 130, err.decode())
        self.assert_clean(p.pid)

    def test_sigkill_of_judge_leaves_nothing(self):
        """Even SIGKILL (no cleanup code can run): the launcher stages die with
        their parent (PR_SET_PDEATHSIG), and the next judge run removes the
        stale temporary directory."""
        cmd = [sys.executable, "-m", "judge", "submit", str(SUBS / "tle_sleep.c"), "-p", "sum_two",
               "--no-history"] + (["--level", LEVEL] if LEVEL else [])
        p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not _processes_matching(["tj_launcher"]):
            time.sleep(0.05)
        time.sleep(0.3)
        p.kill()
        p.wait(timeout=10)
        time.sleep(0.5)
        self.assertEqual(_processes_matching(["tj_launcher", "/work/main", "arbit-"]), [],
                         "sandbox survived the judge")
        core.remove_stale_tempdirs()
        self.assertEqual(list(config.TMP_ROOT.glob(f"{config.TMP_PREFIX}{p.pid}-*")), [])
        if PLAN.cgroups is not None:
            PLAN.cgroups.cleanup_stale()
            self.assertEqual(list(PLAN.cgroups.base.glob(f"run-{p.pid}-*")), [])

    def test_sigterm_cleans_everything(self):
        cmd = [sys.executable, "-m", "judge", "submit", str(SUBS / "tle_loop.c"), "-p", "sum_two",
               "--no-history"] + (["--level", LEVEL] if LEVEL else [])
        p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not _processes_matching(["tj_launcher"]):
            time.sleep(0.05)
        time.sleep(0.3)
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=20)
        self.assert_clean(p.pid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
