"""Streamlit dashboard for the Linux hardening & PCI DSS readiness auditor.

Reads audit runs from the SQLite database (data/results.db) and presents
per-host compliance posture, severity breakdowns, and findings. Run with:

    streamlit run app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve() / "src"))

from auditor.audit import load_findings_for_run, load_latest_runs  # noqa: E402

DB_PATH = Path(__file__).resolve().parent / "data" / "results.db"

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

st.set_page_config(page_title="Linux Hardening Auditor", layout="wide")
st.title("Linux Server Hardening & PCI DSS Readiness Auditor")
st.caption(
    "Read-only auditor over synthetic fixtures and the local system. "
    "Findings are readiness gaps — this tool does not certify PCI DSS compliance."
)

runs = load_latest_runs(DB_PATH)
if not runs:
    st.info(
        "No audit runs found yet. Run the CLI first, for example:\n\n"
        "`python -m auditor.cli audit --host fixtures/misconfigured --name misconfigured`"
    )
    st.stop()

hosts = [f"{r['host']} (run {r['id']}, {r['started_at'][:19]})" for r in runs]
selected = st.selectbox("Audit run", hosts)
run = runs[hosts.index(selected)]
findings = load_findings_for_run(DB_PATH, run["id"])

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total checks", run["total"])
col2.metric("Passed", run["passed"])
col3.metric("Failed", run["failed"])
col4.metric("Skipped", run["skipped"])

st.subheader("Failures by severity")
sev_counts = {s: 0 for s in SEVERITY_ORDER}
for f in findings:
    if f["status"] == "FAIL":
        sev_counts[f["severity"]] += 1
st.bar_chart(sev_counts)

st.subheader("Failures by PCI DSS v4.0 requirement")
pci_counts: dict[str, int] = {}
for f in findings:
    if f["status"] == "FAIL":
        pci_counts[f["pci_requirement"]] = pci_counts.get(f["pci_requirement"], 0) + 1
if pci_counts:
    st.bar_chart(pci_counts)
else:
    st.success("No failures for this host.")

st.subheader("Findings")
status_filter = st.multiselect("Status", ["FAIL", "PASS", "SKIP"], default=["FAIL"])
severity_filter = st.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
rows = [
    {
        "Check": f["check_id"],
        "Title": f["title"],
        "Severity": f["severity"],
        "Status": f["status"],
        "PCI DSS": f["pci_requirement"],
        "CIS": f["cis_control"],
        "Evidence": f["evidence"],
        "Remediation": f["remediation"],
    }
    for f in findings
    if f["status"] in status_filter and f["severity"] in severity_filter
]
st.dataframe(rows, use_container_width=True, hide_index=True)
st.caption(f"Showing {len(rows)} of {len(findings)} findings for run {run['id']} ({run['host']}).")
