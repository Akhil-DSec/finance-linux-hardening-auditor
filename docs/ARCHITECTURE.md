# Architecture

![Architecture diagram](architecture.png)

## Components

### Inputs

| Source | What the auditor reads |
| --- | --- |
| `fixtures/hardened/` | Synthetic hardened host: sshd_config, PAM files, sysctl.conf, sudoers, firewall.json, listening.json, auth.log, and a `scan/` tree with correct file modes |
| `fixtures/misconfigured/` | Synthetic misconfigured host with the same layout and deliberately weak settings |
| Live local system (`--live`) | Real `/etc` files plus read-only commands: `ss -tln` for listening services, `ufw status` / `iptables -S` for firewall state |

Fixture layout mirrors a real host root: `etc/ssh/sshd_config`,
`etc/pam.d/common-password`, `etc/pam.d/common-auth`, `etc/sysctl.conf`,
`etc/sudoers`, `var/log/auth.log`. The `scan/` tree holds files with real
Unix modes so permission checks exercise `os.stat` rather than a manifest
(`etc/shadow` 640, SSH host key 600, and a world-writable `tmp/evil.sh` 777
in the misconfigured fixture).

### Check engine (`src/auditor/`)

| Module | Responsibility |
| --- | --- |
| `checks.py` | 15 checks in 9 groups; each returns `Finding` objects with severity, PCI DSS v4.0 requirement, CIS-style control, evidence, and remediation |
| `parsers.py` | Pure-function parsers for sshd_config, sysctl.conf, PAM files, sudoers, auth.log, and the JSON manifests |
| `mappings.py` | Check catalogue: severities, PCI DSS / CIS mappings, expected sysctl values, sensitive-file rules, unexpected-service list, brute-force threshold (10) |
| `models.py` | `Finding` and `AuditRun` dataclasses, severity ordering, summary helpers |
| `audit.py` | Runs all checks for a host and persists runs + findings to SQLite |
| `reports.py` | JSON and Markdown report writers |
| `cli.py` | `audit` and `list-checks` commands; exit codes 0 / 1 / 2 |

Checks are read-only. Nothing on the audited host is modified, no
credentials are read or stored, and no network scan is performed.

### Storage

`data/results.db` (SQLite) has two tables:

- `runs(id, host, started_at, total, passed, failed, skipped)`
- `findings(id, run_id, check_id, title, severity, pci_requirement, cis_control, status, evidence, remediation, host)`

Every CLI run appends a row, so the dashboard can compare hosts and track
runs over time.

### Outputs

- **CLI** — per-finding output, summary counts, exit code 0 (clean) / 1
  (findings) / 2 (error).
- **Reports** — `--json` and `--md` write a machine-readable report and a
  human-readable report with severity and PCI DSS breakdowns.
- **Dashboard** (`app.py`) — Streamlit app reading `data/results.db`: run
  selector, pass/fail/skip metrics, severity and PCI DSS bar charts, and a
  filterable findings table.

## Data flow

```
fixtures / live system
        │  read-only
        ▼
check engine (parsers + mappings)
        │  findings
        ▼
SQLite store ──► JSON / Markdown reports
        │
        ▼
Streamlit dashboard
```
