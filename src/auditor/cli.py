"""Command-line interface.

Exit codes:
  0  audit clean (no failed checks)
  1  audit found failed checks (host is non-compliant with the checks)
  2  runtime error (e.g. host path does not exist)

Usage:
  python -m auditor.cli audit --host fixtures/misconfigured --name misconfigured
  python -m auditor.cli audit --live --name this-host
  python -m auditor.cli list-checks
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from the repo root: `python -m auditor.cli` with src/ on path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.audit import run_audit, store_run  # noqa: E402
from auditor.checks import HostContext  # noqa: E402
from auditor.mappings import CHECKS  # noqa: E402
from auditor.reports import write_json_report, write_markdown_report  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor",
        description="Linux server hardening & PCI DSS readiness auditor (read-only, synthetic-lab safe).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Run the audit against a host fixture or the live system.")
    audit.add_argument("--host", type=Path, default=None,
                       help="Fixture directory (e.g. fixtures/misconfigured).")
    audit.add_argument("--live", action="store_true",
                       help="Audit the live local system (read-only).")
    audit.add_argument("--name", type=str, default="host",
                       help="Host label used in reports and the database.")
    audit.add_argument("--db", type=Path, default=Path("data/results.db"),
                       help="SQLite database path for run history.")
    audit.add_argument("--json", type=Path, default=None, help="Write JSON report to this path.")
    audit.add_argument("--md", type=Path, default=None, help="Write Markdown report to this path.")
    audit.add_argument("--quiet", action="store_true", help="Suppress per-finding output.")

    sub.add_parser("list-checks", help="List all checks with their PCI DSS / CIS mappings.")
    return parser


def cmd_audit(args: argparse.Namespace) -> int:
    if args.live:
        ctx = HostContext(name=args.name, root=Path("/"), live=True)
    else:
        if args.host is None:
            print("error: --host is required unless --live is given", file=sys.stderr)
            return 2
        if not args.host.is_dir():
            print(f"error: host directory not found: {args.host}", file=sys.stderr)
            return 2
        ctx = HostContext(name=args.name, root=args.host, live=False)

    run = run_audit(ctx)
    run_id = store_run(args.db, run)

    if not args.quiet:
        print(f"Host: {run.host}  (run id {run_id})")
        print(f"Total: {run.total}  Passed: {run.passed}  Failed: {run.failed}  Skipped: {run.skipped}")
        for f in run.findings:
            if f.status == "FAIL":
                print(f"  [{f.severity}] {f.check_id} {f.title} — {f.evidence}")
        print("Failures by severity:", {k: v for k, v in run.failures_by_severity().items() if v})

    if args.json:
        write_json_report(run, args.json)
        print(f"JSON report: {args.json}")
    if args.md:
        write_markdown_report(run, args.md)
        print(f"Markdown report: {args.md}")

    return 0 if run.failed == 0 else 1


def cmd_list_checks() -> int:
    print(f"{'ID':<9}{'Severity':<10}{'PCI DSS':<11}{'CIS':<12}Title")
    for check_id, meta in sorted(CHECKS.items()):
        print(f"{check_id:<9}{meta['severity']:<10}{meta['pci_requirement']:<11}"
              f"{meta['cis_control']:<12}{meta['title']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "list-checks":
        return cmd_list_checks()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
