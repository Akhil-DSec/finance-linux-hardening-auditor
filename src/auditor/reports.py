"""JSON and Markdown report generation."""

from __future__ import annotations

import json
from pathlib import Path

from .models import AuditRun


def run_to_dict(run: AuditRun) -> dict:
    return {
        "host": run.host,
        "started_at": run.started_at,
        "summary": {
            "total": run.total,
            "passed": run.passed,
            "failed": run.failed,
            "skipped": run.skipped,
            "failures_by_severity": run.failures_by_severity(),
            "failures_by_pci_requirement": run.failures_by_pci(),
        },
        "findings": [f.to_dict() for f in run.findings],
    }


def write_json_report(run: AuditRun, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run_to_dict(run), indent=2), encoding="utf-8")
    return path


def write_markdown_report(run: AuditRun, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Hardening Audit Report — {run.host}",
        "",
        f"Generated: {run.started_at} (UTC)",
        "",
        "## Summary",
        "",
        f"- Total checks: **{run.total}**",
        f"- Passed: **{run.passed}**",
        f"- Failed: **{run.failed}**",
        f"- Skipped: **{run.skipped}**",
        "",
        "### Failures by severity",
        "",
    ]
    for sev, count in run.failures_by_severity().items():
        lines.append(f"- {sev}: {count}")
    lines += ["", "### Failures by PCI DSS v4.0 requirement", ""]
    pci = run.failures_by_pci()
    if pci:
        for req, count in pci.items():
            lines.append(f"- {req}: {count}")
    else:
        lines.append("- None")
    lines += ["", "## Findings", ""]
    failures = [f for f in run.findings if f.status == "FAIL"]
    if not failures:
        lines.append("No failed checks. All evaluated controls passed.")
    for f in failures:
        lines += [
            f"### [{f.severity}] {f.check_id} — {f.title}",
            "",
            f"- PCI DSS: {f.pci_requirement} | CIS: {f.cis_control}",
            f"- Evidence: {f.evidence}",
            f"- Remediation: {f.remediation}",
            "",
        ]
    lines += [
        "## Scope note",
        "",
        "This report is a readiness/gap assessment against synthetic and "
        "read-only local data. It does not certify PCI DSS compliance.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
