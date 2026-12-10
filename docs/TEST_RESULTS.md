# Test Results

All results below are from real runs on 2026-12-09, Python 3.12.3, on this
Linux VM. Commands were run from the repository root with the project
virtual environment (`.venv`).

## Unit / integration tests

```bash
.venv/bin/python -m pytest -q
```

Result: **73 passed, 0 failed** (0.17s).

Test files:

| File | Tests | Coverage |
| --- | --- | --- |
| `tests/test_parsers.py` | 19 | sshd_config, sysctl.conf, PAM (pwquality/unix/faillock), sudoers, auth.log, JSON manifests |
| `tests/test_checks.py` | 38 | Every check against both fixtures, plus missing-file SKIP behaviour and full-run counts |
| `tests/test_runner.py` | 16 | Audit runner summaries, SQLite round-trip, JSON/Markdown reports, CLI exit codes 0/1/2 |

## Auditor runs

```bash
PYTHONPATH=src .venv/bin/python -m auditor.cli audit --host fixtures/hardened --name hardened --db data/results.db --json data/hardened-report.json --md data/hardened-report.md
PYTHONPATH=src .venv/bin/python -m auditor.cli audit --host fixtures/misconfigured --name misconfigured --db data/results.db --json data/misconfigured-report.json --md data/misconfigured-report.md
PYTHONPATH=src .venv/bin/python -m auditor.cli audit --live --name live-vm --db data/results.db --json data/live-report.json --md data/live-report.md
```

### Hardened synthetic host — exit 0

| Metric | Value |
| --- | --- |
| Total check outcomes | 27 |
| Passed | 27 |
| Failed | 0 |
| Skipped | 0 |

### Misconfigured synthetic host — exit 1

| Metric | Value |
| --- | --- |
| Total check outcomes | 30 |
| Passed | 2 |
| Failed | 28 |
| Skipped | 0 |

Failures by severity: **Critical 1, High 9, Medium 16, Low 2**.

Failures by PCI DSS v4.0 requirement:

| Requirement | Failures |
| --- | --- |
| Req 2.2.1 | 11 |
| Req 1.2.1 | 4 |
| Req 7.2.1 | 3 |
| Req 3.3.1 | 3 |
| Req 8.3.6 | 2 |
| Req 8.3.2 | 1 |
| Req 8.3.4 | 1 |
| Req 8.3.5 | 1 |
| Req 10.2.4 | 1 |
| Req 10.2.5 | 1 |

The 2 passing outcomes on the misconfigured host are SSH-03 (Protocol 2)
and PERM-01 for `/etc/passwd` (644, which is acceptable).

Notable evidence from the run:

- AUTH-01: 47 failed logins from `203.0.113.45` (synthetic TEST-NET-3 address).
- AUTH-02 (Critical): successful root login from `203.0.113.45` after those
  47 failures.
- PERM-01: `/etc/shadow` mode 0o644, SSH host private key 0o644,
  `/etc/sudoers` 0o644.
- SUDO-01: two NOPASSWD entries (`deploy`, `backup`); SUDO-02: one broad
  grant (`deploy ALL=(ALL) NOPASSWD: ALL`).
- SVC-01: unexpected listeners on ports 21 (ftp), 23 (telnet), 3306 (mysql).
- SYS-01: all 9 expected sysctl keys wrong.
- WW-01: 1 world-writable file (`tmp/evil.sh`, mode 777).

### Live VM (read-only) — exit 1

| Metric | Value |
| --- | --- |
| Total check outcomes | 23 |
| Passed | 7 |
| Failed | 12 |
| Skipped | 4 |

Failures: PAM-01, PAM-02, PAM-03 (3) and SYS-01 (9 keys "not set" —
`/etc/sysctl.conf` exists on the VM but contains none of the 9 expected
keys; see `docs/LIMITATIONS.md`).

Skipped: SSH-01 (no `sshd_config` on the VM), FW-01 (no readable firewall
state — `ufw` not installed, `iptables -S` not permitted), AUTH-01 (no
`/var/log/auth.log`), PERM-01 for `etc/ssh/ssh_host_rsa_key` (no SSH host
key on the VM).

Passed: WW-01 (no world-writable files under `/etc`), SUDO-01, SUDO-02,
SVC-01 (`ss -tln` returned no listening TCP services), and PERM-01 for
`/etc/shadow` (640), `/etc/passwd` (644), `/etc/sudoers` (440).

## Streamlit smoke test

```bash
.venv/bin/streamlit run app.py --server.port 8507 --server.headless true
curl -s -o /dev/null -w "HTTP %{http_code}" http://localhost:8507/
```

Result: **HTTP 200**.

## CLI exit codes verified

| Command | Exit code |
| --- | --- |
| `audit --host fixtures/hardened` | 0 |
| `audit --host fixtures/misconfigured` | 1 |
| `audit --live` | 1 |
| `audit --host <missing directory>` | 2 |
| `list-checks` | 0 |

## Generated reports

- `data/hardened-report.json` / `data/hardened-report.md`
- `data/misconfigured-report.json` / `data/misconfigured-report.md`
- `data/live-report.json` / `data/live-report.md`
- `data/results.db` — SQLite store with 3 runs (run ids 1–3)
