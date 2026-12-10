"""Audit runner and SQLite persistence."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .checks import HostContext, run_all_checks
from .models import AuditRun

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    started_at TEXT NOT NULL,
    total INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    skipped INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    pci_requirement TEXT NOT NULL,
    cis_control TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    host TEXT NOT NULL
);
"""


def run_audit(ctx: HostContext) -> AuditRun:
    """Run all checks against a host context and return the audit run."""
    findings = run_all_checks(ctx)
    return AuditRun(host=ctx.name, findings=findings)


def store_run(db_path: Path, run: AuditRun) -> int:
    """Persist a run and its findings; returns the run id."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        cur = conn.execute(
            "INSERT INTO runs (host, started_at, total, passed, failed, skipped) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (run.host, run.started_at, run.total, run.passed, run.failed, run.skipped),
        )
        run_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO findings (run_id, check_id, title, severity, pci_requirement, "
            "cis_control, status, evidence, remediation, host) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(run_id, f.check_id, f.title, f.severity, f.pci_requirement, f.cis_control,
              f.status, f.evidence, f.remediation, f.host) for f in run.findings],
        )
        conn.commit()
        return run_id
    finally:
        conn.close()


def load_latest_runs(db_path: Path, limit: int = 20) -> list[dict]:
    """Return the most recent runs (newest first) as dicts."""
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def load_findings_for_run(db_path: Path, run_id: int) -> list[dict]:
    """Return all findings for a run as dicts."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY check_id, severity",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
