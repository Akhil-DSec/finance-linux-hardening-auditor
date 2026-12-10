"""Data models for the hardening auditor."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


@dataclass
class Finding:
    """One check outcome (PASS, FAIL, or SKIP)."""

    check_id: str
    title: str
    severity: str
    pci_requirement: str
    cis_control: str
    status: str  # PASS | FAIL | SKIP
    evidence: str
    remediation: str
    host: str = ""

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "pci_requirement": self.pci_requirement,
            "cis_control": self.cis_control,
            "status": self.status,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "host": self.host,
        }


@dataclass
class AuditRun:
    """Summary of one audit run over a host."""

    host: str
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    findings: list[Finding] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def passed(self) -> int:
        return sum(1 for f in self.findings if f.status == "PASS")

    @property
    def failed(self) -> int:
        return sum(1 for f in self.findings if f.status == "FAIL")

    @property
    def skipped(self) -> int:
        return sum(1 for f in self.findings if f.status == "SKIP")

    def failures_by_severity(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            if f.status == "FAIL":
                counts[f.severity] += 1
        return counts

    def failures_by_pci(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            if f.status == "FAIL":
                counts[f.pci_requirement] = counts.get(f.pci_requirement, 0) + 1
        return dict(sorted(counts.items()))
