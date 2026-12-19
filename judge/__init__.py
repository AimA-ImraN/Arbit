"""Arbit - an OS Lab project (UET Lahore, Aima Imran, 2024-CS-155).

The package is split into one module per component of the proposal:

    submission.py   Submission module   - validate source / language / problem
    compiler.py     Compiler module     - gcc / g++ / python syntax check
    sandbox.py      Sandbox runner      - fork, dup2, exec, limits, isolation
    monitor.py      Monitor             - wait4, wall clock, memory, kill
    checker.py      Checker             - output comparison
    verdict.py      Verdict engine      - status + usage + checker -> verdict
    reporter.py     Reporter            - CLI table and JSON
    history.py      Logger              - SQLite submission history + text log
    capabilities.py Host probing        - which isolation features work here
    cgroup.py       cgroups v2          - memory / pids limits and accounting
    jail.py         chroot skeleton     - directory layout of the jail
    core.py         Pipeline            - ties everything together
    cli.py          Command line interface
    web.py          Minimal Flask web interface
"""

__version__ = "1.0.0"
