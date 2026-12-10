# Finance: Linux Server Hardening & PCI DSS Compliance Auditor

A read-only auditor that evaluates a Linux host against hardening checks
mapped to PCI DSS v4.0 requirements and CIS-style controls. It runs against
two seeded synthetic hosts (one hardened, one misconfigured) and against the
live local system, stores every run in SQLite, and serves the results through
a Streamlit dashboard with JSON and Markdown reports.

This is a **readiness and gap-assessment tool**. It does not certify PCI DSS
compliance, and it never modifies the host it audits.

## Verified results

All numbers below come from real runs of this exact code on 2026-12-09
(see `docs/TEST_RESULTS.md` for the full evidence).

| Host | Checks | Passed | Failed | Skipped | Exit code |
| --- | --- | --- | --- | --- | --- |
| `fixtures/hardened` | 27 | 27 | 0 | 0 | 0 |
| `fixtures/misconfigured` | 30 | 2 | 28 | 0 | 1 |
| Live VM (read-only) | 23 | 7 | 12 | 4 | 1 |

Misconfigured host failures by severity: **1 Critical, 9 High, 16 Medium,
2 Low**. The single Critical finding is a successful root login from an IP
that had just made 47 failed login attempts.

Test suite: **73 pytest tests, 73 passed**. Streamlit smoke test: **HTTP 200**.

## Dashboard & Architecture

![Architecture diagram](docs/architecture.png)

The auditor has three layers:

- **Inputs** — synthetic fixture trees (`fixtures/hardened`,
  `fixtures/misconfigured`) with real config files and real file modes, or
  the live local system read through `/etc` files and read-only commands
  (`ss -tln`, `ufw`/`iptables` status).
- **Check engine** (`src/auditor/`) — 15 checks across 9 groups: SSH
  configuration, PAM/password policy, firewall state, world-writable files,
  sensitive file permissions, kernel sysctl hardening, sudoers, failed-login
  analysis, and listening services. Every check maps to a PCI DSS v4.0
  requirement and a CIS-style control, carries a severity, and ships
  remediation text. Parsers are pure functions, so each check is unit-testable
  against fixtures without touching a live system.
- **Outputs** — SQLite run history (`data/results.db`), JSON and Markdown
  reports, CLI exit codes (0 clean / 1 findings / 2 error), and a Streamlit
  dashboard showing per-host posture, severity and PCI DSS breakdowns, and a
  filterable findings table.

## Checks

| ID | Check | Severity | PCI DSS | CIS |
| --- | --- | --- | --- | --- |
| SSH-01 | SSH root login disabled | High | Req 2.2.1 | CIS 5.2.10 |
| SSH-02 | SSH password authentication disabled | Medium | Req 8.3.2 | CIS 5.2.4 |
| SSH-03 | SSH Protocol 2 only | Medium | Req 2.2.1 | CIS 5.2.2 |
| SSH-04 | SSH MaxAuthTries ≤ 4 | Low | Req 8.3.6 | CIS 5.2.5 |
| PAM-01 | Password minimum length ≥ 12 | Medium | Req 8.3.6 | CIS 5.3.1 |
| PAM-02 | Password history (remember ≥ 5) | Low | Req 8.3.5 | CIS 5.3.2 |
| PAM-03 | Account lockout via pam_faillock | Medium | Req 8.3.4 | CIS 5.3.3 |
| FW-01 | Firewall active, default-deny | High | Req 1.2.1 | CIS 3.5.1 |
| WW-01 | No world-writable files in sensitive paths | Medium | Req 2.2.1 | CIS 6.1.2 |
| PERM-01 | Sensitive file permissions restrictive | High | Req 3.3.1 | CIS 6.1.2 |
| SYS-01 | Kernel network hardening (sysctl, 9 keys) | Medium | Req 2.2.1 | CIS 3.2.1 |
| SUDO-01 | No NOPASSWD entries in sudoers | High | Req 7.2.1 | CIS 5.1.2 |
| SUDO-02 | No non-admin user with unrestricted sudo ALL | High | Req 7.2.1 | CIS 5.1.2 |
| AUTH-01 | No brute-force pattern in auth logs | High | Req 10.2.4 | CIS 5.4.1 |
| AUTH-02 | No successful login from a brute-forcing source | Critical | Req 10.2.5 | CIS 5.4.1 |
| SVC-01 | No unexpected listening services | Medium | Req 1.2.1 | CIS 2.2.1 |

Run `python -m auditor.cli list-checks` for the full catalogue.

## Quick start

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt

# Audit the misconfigured synthetic host
PYTHONPATH=src .venv/bin/python -m auditor.cli audit \
  --host fixtures/misconfigured --name misconfigured \
  --db data/results.db --json data/misconfigured-report.json --md data/misconfigured-report.md

# Audit the hardened synthetic host (exit 0)
PYTHONPATH=src .venv/bin/python -m auditor.cli audit \
  --host fixtures/hardened --name hardened --db data/results.db

# Audit the live local system (read-only)
PYTHONPATH=src .venv/bin/python -m auditor.cli audit --live --name live-vm --db data/results.db

# Dashboard
.venv/bin/streamlit run app.py
```

See `docs/INSTALLATION.md` for the full setup guide.

## Exit codes

- `0` — audit clean, no failed checks
- `1` — audit found failed checks (host is non-compliant with the checks)
- `2` — runtime error (for example, host directory not found)

## Synthetic data

All fixture data is synthetic and labelled as such in the files. The
misconfigured host's auth log contains a fabricated brute-force pattern
(47 failed logins from `203.0.113.45`, a TEST-NET-3 documentation address,
followed by a successful root login). No real credentials, hostnames, or
network data are included anywhere in this repository.

## Known Limitations & Production Considerations

- This tool assesses readiness against a fixed check set; it is not a
  substitute for a PCI DSS assessment by a Qualified Security Assessor.
- The live sysctl check reads `/etc/sysctl.conf` only; runtime values from
  `sysctl -a` are not consulted, so a key set at runtime but absent from the
  file is reported as missing.
- The live firewall check degrades to SKIP when `ufw`/`iptables` state is
  not readable by the invoking user.
- Checks that need files the host does not have (for example no
  `sshd_config` on a host without OpenSSH) are reported as SKIP, not PASS.
- The auth-log analysis reads the whole log file; on a production host, scope
  it to a time window and rotate-aware log handling.
- The auditor only covers the checks listed above; it does not scan for
  vulnerabilities, malware, or misconfigurations outside that set.

Full detail: `docs/LIMITATIONS.md`.

## Contact

Questions or issues: akhil.cyg@gmail.com

## License

MIT — see `LICENSE`.
