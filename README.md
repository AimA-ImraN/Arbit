# Arbit

**Arbit** is a secure online judge built on Linux kernel primitives.

OS Lab project, UET Lahore. Aima Imran (2024-CS-155).

A small online judge that compiles and runs untrusted C, C++ and Python programs
on Linux. It gives each one a verdict: **AC (accepted), WA(wrong answer), TLE(time limit exceeded), MLE(memory limit exceed), RE(runtime error) or CE(compilation error)**. 
It is built directly on kernel primitives: `fork`, `execve`, `dup2`, pipes, `wait4`, signals,
`setrlimit`, namespaces, `chroot`, cgroups v2, Landlock and seccomp.

## Requirements (Ubuntu 22.04 / 24.04 / 26.04)

```bash
sudo apt update
sudo apt install build-essential python3 python3-flask
```

Nothing else is needed. The C sandbox launcher (`launcher/tj_launcher.c`) is compiled
automatically into `build/` on first use.

## Running it in the VMware Ubuntu VM (step by step)

1. In VMware: **VM → Settings → Options → Shared Folders → Always enabled → Add…**,
   then pick the project folder and name the share `os-lab-project`.
2. In the Ubuntu Terminal:
   ```bash
   sudo apt update && sudo apt install -y build-essential python3-flask
   cp -r /mnt/hgfs/os-lab-project/. ~/os-lab-project/
   cd ~/os-lab-project
   sudo bash scripts/demo.sh                       # every verdict, full isolation
   bash scripts/demo.sh                            # same, as a normal user
   sudo python3 -m unittest discover -s tests -v   # 69 tests
   python3 -m judge web                            # then open http://127.0.0.1:5050
   ```
   If `/mnt/hgfs` is empty, run `sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other` first.
   Work on the copy in your home directory, not inside `/mnt/hgfs`: shared folders do not
   support everything the sandbox needs.

## Quick start

```bash
cd ~/os-lab-project
python3 -m judge capabilities                              # what isolation works on this machine
python3 -m judge problems                                  # list problems
python3 -m judge submit submissions/ac_sum.cpp -p sum_two  # judge a file
python3 -m judge submit my.py -p sort_numbers --json       # JSON report
python3 -m judge history                                   # submission history (SQLite)
python3 -m judge report 3                                  # show a stored report
python3 -m judge web                                       # web UI on http://127.0.0.1:5050
bash scripts/demo.sh                                       # demo of every verdict
python3 -m unittest discover -s tests -v                   # adversarial test suite
```

### Web UI pages

| Page | What it does |
|------|--------------|
| **Problems** | 10 problems (Easy to Medium), with a "Solved" mark once you get AC |
| **Problem page** | statement, limits, code editor; language can be auto-detected |
| **Result** | green banner for Accepted, red for everything else; for each test, its input, the expected output and your output; compiler errors; "Edit code & try again" |
| **Run Code** | run *any* C, C++ or Python program on your own input (2 s, 256 MB), in the same sandbox |
| **History** | every submission; click a row to open it |
| **Sandbox** | which isolation features are active on this machine |

Run any of these with `sudo` for **full isolation**. This adds a dedicated
unprivileged UID, the chroot jail, all namespaces, and cgroups. For example:
`sudo python3 -m judge submit ...` or `sudo bash scripts/demo.sh`.

## Isolation levels (chosen automatically, reported honestly)

| level  | when | what is used |
|--------|------|--------------|
| full   | run as root (sudo) | mount/net/ipc/uts/pid namespaces, read-only chroot jail, separate UID 610xx, Landlock, seccomp, cgroups v2 (memory.max, swap 0, pids.max, OOM detection) |
| userns | normal user, user namespaces allowed | same as full, but keeps your UID (no setuid without root) |
| basic  | normal user, user namespaces blocked (Ubuntu 24.04+ AppArmor default) | Landlock + seccomp + rlimits (+ cgroups if systemd delegates them) |

All levels always use `fork`/`exec`, `setsid`, `setrlimit` (CPU, AS, FSIZE, STACK,
NOFILE, NPROC, CORE), a wall-clock timer with `SIGKILL`, and a child subreaper.
`python3 -m judge capabilities` prints exactly what is active and why anything is missing.
For experiments, use `--level`, `--no-seccomp`, `--no-landlock` and `--no-cgroups`.

## Adding a problem

```
problems/<id>/problem.json   {"title": "...", "time_limit": 1.0, "memory_limit_mb": 64,
                              "output_limit_kb": 64, "max_processes": 8, "checker": "trailing"}
problems/<id>/statement.md
problems/<id>/tests/1.in  1.out  2.in  2.out ...
```

There are three checker modes:
- `trailing` (default): ignores trailing whitespace and trailing blank lines.
- `exact`: compares byte for byte.
- `tokens`: compares whitespace-separated tokens.

## Layout

```
judge/        Python controller (one module per component)
launcher/     tj_launcher.c - C launcher: namespaces, chroot, rlimits, setuid, Landlock, seccomp
problems/     10 practice problems (statement, limits and tests in each folder)
submissions/  sample + adversarial submissions (ac_*, wa_*, ce_*, tle_*, mle_*, re_*, sec_*)
tests/        unittest suite (verdicts, attacks, cleanup, Ctrl+C)
scripts/      demo.sh
data/ logs/   history.db and submissions.log (created on first submission)
```
