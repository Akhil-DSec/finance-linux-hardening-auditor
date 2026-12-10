"""Tests for the audit runner, SQLite storage, reports, and CLI."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from auditor.audit import (
    load_findings_for_run,
    load_latest_runs,
    run_audit,
    store_run,
)
from auditor.checks import HostContext
from auditor.cli import main
from auditor.mappings import CHECKS
from auditor.reports import write_json_report, write_markdown_report


def test_run_audit_hardened_summary(hardened_ctx):
    run = run_audit(hardened_ctx)
    assert run.host == "hardened"
    assert run.total == 27
    assert run.passed == 27
    assert run.failed == 0
    assert run.skipped == 0


def test_run_audit_misconfigured_summary(misconfigured_ctx):
    run = run_audit(misconfigured_ctx)
    assert run.total == 30
    assert run.failed == 28
    assert run.failures_by_severity() == {"Critical": 1, "High": 9, "Medium": 16, "Low": 2, "Info": 0}


def test_run_audit_failures_by_pci(misconfigured_ctx):
    run = run_audit(misconfigured_ctx)
    by_pci = run.failures_by_pci()
    assert by_pci["Req 2.2.1"] == 11
    assert by_pci["Req 7.2.1"] == 3
    assert by_pci["Req 3.3.1"] == 3


def test_store_and_load_round_trip(hardened_ctx, tmp_path: Path):
    db = tmp_path / "test.db"
    run = run_audit(hardened_ctx)
    run_id = store_run(db, run)
    assert run_id == 1
    runs = load_latest_runs(db)
    assert len(runs) == 1
    assert runs[0]["host"] == "hardened"
    assert runs[0]["failed"] == 0
    findings = load_findings_for_run(db, run_id)
    assert len(findings) == 27
    assert all(f["status"] == "PASS" for f in findings)


def test_store_multiple_runs_newest_first(hardened_ctx, misconfigured_ctx, tmp_path: Path):
    db = tmp_path / "test.db"
    store_run(db, run_audit(hardened_ctx))
    store_run(db, run_audit(misconfigured_ctx))
    runs = load_latest_runs(db)
    assert [r["host"] for r in runs] == ["misconfigured", "hardened"]


def test_load_latest_runs_empty_db(tmp_path: Path):
    assert load_latest_runs(tmp_path / "missing.db") == []


def test_store_creates_parent_dirs(hardened_ctx, tmp_path: Path):
    db = tmp_path / "nested" / "deep" / "results.db"
    store_run(db, run_audit(hardened_ctx))
    assert db.is_file()


def test_json_report_contents(misconfigured_ctx, tmp_path: Path):
    run = run_audit(misconfigured_ctx)
    path = write_json_report(run, tmp_path / "report.json")
    data = json.loads(path.read_text())
    assert data["host"] == "misconfigured"
    assert data["summary"]["failed"] == 28
    assert len(data["findings"]) == 30
    assert data["summary"]["failures_by_severity"]["Critical"] == 1


def test_markdown_report_contains_failures(misconfigured_ctx, tmp_path: Path):
    run = run_audit(misconfigured_ctx)
    path = write_markdown_report(run, tmp_path / "report.md")
    text = path.read_text()
    assert "# Hardening Audit Report — misconfigured" in text
    assert "Failed: **28**" in text
    assert "AUTH-02" in text
    assert "does not certify PCI DSS compliance" in text


def test_markdown_report_clean_host(hardened_ctx, tmp_path: Path):
    run = run_audit(hardened_ctx)
    path = write_markdown_report(run, tmp_path / "report.md")
    assert "No failed checks" in path.read_text()


def test_cli_list_checks(capsys):
    assert main(["list-checks"]) == 0
    out = capsys.readouterr().out
    assert "SSH-01" in out and "AUTH-02" in out
    assert len([line for line in out.splitlines() if line.strip()]) == len(CHECKS) + 1


def test_cli_audit_clean_exit_zero(hardened_ctx, tmp_path: Path):
    db = tmp_path / "r.db"
    rc = main(["audit", "--host", str(hardened_ctx.root), "--name", "hardened",
               "--db", str(db), "--quiet"])
    assert rc == 0


def test_cli_audit_findings_exit_one(misconfigured_ctx, tmp_path: Path):
    db = tmp_path / "r.db"
    rc = main(["audit", "--host", str(misconfigured_ctx.root), "--name", "misconfigured",
               "--db", str(db), "--quiet"])
    assert rc == 1


def test_cli_audit_missing_host_exit_two(tmp_path: Path):
    rc = main(["audit", "--host", str(tmp_path / "nope"), "--db", str(tmp_path / "r.db"), "--quiet"])
    assert rc == 2


def test_cli_audit_writes_reports(misconfigured_ctx, tmp_path: Path):
    json_path = tmp_path / "out.json"
    md_path = tmp_path / "out.md"
    rc = main(["audit", "--host", str(misconfigured_ctx.root), "--name", "misconfigured",
               "--db", str(tmp_path / "r.db"), "--json", str(json_path),
               "--md", str(md_path), "--quiet"])
    assert rc == 1
    assert json.loads(json_path.read_text())["summary"]["failed"] == 28
    assert "AUTH-02" in md_path.read_text()


def test_cli_audit_stores_run_in_db(misconfigured_ctx, tmp_path: Path):
    db = tmp_path / "r.db"
    main(["audit", "--host", str(misconfigured_ctx.root), "--name", "misconfigured",
          "--db", str(db), "--quiet"])
    conn = sqlite3.connect(db)
    count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    conn.close()
    assert count == 30
