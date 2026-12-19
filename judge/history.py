"""Submission history: SQLite database + human-readable log file.

    data/history.db       table "submissions" (one row per judged submission)
    logs/submissions.log  one line per submission: time, id, problem, language, verdict

When the judge runs under sudo the files are chowned back to the user who
ran sudo, so the normal (non-root) CLI and web UI can still use them.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from judge import config

_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS submissions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT    NOT NULL,
    problem_id    TEXT    NOT NULL,
    language      TEXT    NOT NULL,
    source_name   TEXT    NOT NULL,
    verdict       TEXT    NOT NULL,
    passed        INTEGER NOT NULL,
    total         INTEGER NOT NULL,
    max_time      REAL    NOT NULL,
    max_memory_kb INTEGER NOT NULL,
    isolation     TEXT    NOT NULL,
    report_json   TEXT    NOT NULL
);
"""


def _chown_to_sudo_user(path: Path) -> None:
    if os.geteuid() != 0:
        return
    try:
        uid = int(os.environ["SUDO_UID"])
        gid = int(os.environ.get("SUDO_GID", uid))
        os.chown(path, uid, gid)
    except (KeyError, ValueError, OSError):
        pass


class History:
    def __init__(self, data_dir: Path | None = None, log_dir: Path | None = None):
        self.data_dir = Path(data_dir or config.DATA_DIR)
        self.log_dir = Path(log_dir or config.LOG_DIR)
        self.db_path = self.data_dir / "history.db"
        self.log_path = self.log_dir / "submissions.log"

    def _connect(self) -> sqlite3.Connection:
        for d in (self.data_dir, self.log_dir):
            if not d.exists():
                d.mkdir(parents=True, exist_ok=True)
                _chown_to_sudo_user(d)
        new = not self.db_path.exists()
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute(SCHEMA)
        if new:
            conn.commit()
            _chown_to_sudo_user(self.db_path)
        return conn

    def record(self, report: dict) -> int:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        report = dict(report)
        report["created_at"] = now
        with _LOCK:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT INTO submissions (created_at, problem_id, language, source_name, verdict, "
                    "passed, total, max_time, max_memory_kb, isolation, report_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (now, report["problem_id"], report["language"], report["source_name"],
                     report["verdict"], report["passed"], report["total"], report["max_time"],
                     report["max_memory_kb"], report["isolation"]["summary"],
                     json.dumps(report)))
                conn.commit()
                sub_id = int(cur.lastrowid)
            finally:
                conn.close()
            new_log = not self.log_path.exists()
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{now}  #{sub_id:<5} {report['problem_id']:<14} {report['language']:<7} "
                        f"{report['verdict']:<4} {report['passed']}/{report['total']}  "
                        f"{report['max_time']:.3f}s {report['max_memory_kb'] / 1024:.1f}MB  "
                        f"{report['source_name']}\n")
            if new_log:
                _chown_to_sudo_user(self.log_path)
        return sub_id

    def list(self, limit: int = 50, problem_id: str | None = None) -> list[dict]:
        if not self.db_path.exists():
            return []
        conn = self._connect()
        try:
            if problem_id:
                rows = conn.execute("SELECT * FROM submissions WHERE problem_id = ? "
                                    "ORDER BY id DESC LIMIT ?", (problem_id, limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM submissions ORDER BY id DESC LIMIT ?",
                                    (limit,)).fetchall()
            return [{k: r[k] for k in r.keys() if k != "report_json"} for r in rows]
        finally:
            conn.close()

    def get(self, sub_id: int) -> dict | None:
        if not self.db_path.exists():
            return None
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM submissions WHERE id = ?", (sub_id,)).fetchone()
            if row is None:
                return None
            report = json.loads(row["report_json"])
            report["id"] = row["id"]
            return report
        finally:
            conn.close()
