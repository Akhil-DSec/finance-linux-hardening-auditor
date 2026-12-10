# Development Log

## 2026-12-09 — Project built (single session)

### What was built

Finance: Linux Server Hardening & PCI DSS Compliance Auditor — Python 3.12,
CLI + Streamlit dashboard + SQLite, in
`~/workspace/finance-linux-hardening-auditor/`.

- 15 checks in 9 groups (SSH, PAM, firewall, world-writable files,
  sensitive file permissions, sysctl, sudoers, auth-log analysis, listening
  services), each mapped to a PCI DSS v4.0 requirement and a CIS-style
  control, with severity and remediation text.
- Pure-function parsers (`src/auditor/parsers.py`) so checks are unit-testable
  against fixtures without touching a live system.
- Two synthetic fixture hosts (`fixtures/hardened`, `fixtures/misconfigured`)
  with real config files and a real file-mode scan tree (`scan/`).
- SQLite run history, JSON + Markdown reports, CLI exit codes 0/1/2.
- Streamlit dashboard (`app.py`) reading `data/results.db`.
- Architecture diagram generated with matplotlib
  (`scripts/generate_architecture.py` → `docs/architecture.png`, 1668×948).
  No dashboard screenshots were fabricated.

### Verification (all real runs, see docs/TEST_RESULTS.md)

- pytest: 73 passed, 0 failed.
- Hardened fixture: 27 total, 27 passed, 0 failed, exit 0.
- Misconfigured fixture: 30 total, 2 passed, 28 failed
  (1 Critical, 9 High, 16 Medium, 2 Low), exit 1.
- Live VM (read-only): 23 total, 7 passed, 12 failed, 4 skipped, exit 1.
- Streamlit smoke test: HTTP 200.

### Bugs found and fixed during the build

1. **SUDO-02 regex missed NOPASSWD broad grants.** The first version only
   matched `) ALL` at the end of the command spec, so
   `deploy ALL=(ALL) NOPASSWD: ALL` was not flagged. Fixed the pattern to
   `\)\s*(NOPASSWD:\s*)?ALL\s*$`; the misconfigured count went from
   27 to 28 failures (SUDO-02 now correctly flags `deploy`, while the
   limited `backup ... NOPASSWD: /usr/bin/rsync` entry is still not flagged
   as broad). Covered by `test_sudoers_misconfigured_broad_grant_flagged`
   and `test_sudoers_limited_rsync_not_broad`.
2. **Live PERM-01 checks looked under the wrong base path.** The first
   version resolved sensitive paths under the world-writable scan root
   (`/etc`), producing `/etc/etc/shadow` on a live run and 4 spurious
   SKIP results. Split the properties: `scan_root` (world-writable scan)
   vs `perm_base` (sensitive-file base, `/` on live). Live run then
   correctly evaluated `/etc/shadow` (640, PASS), `/etc/passwd` (644,
   PASS), `/etc/sudoers` (440, PASS), and SKIP only for the absent SSH
   host key.
3. **Architecture diagram arrow routing.** The first render had the
   "reports" and "reads runs" arrows crossing in the middle of the figure.
   Re-routed: vertical SQLite → Reports arrow, diagonal SQLite → dashboard
   arrow. Re-rendered and checked visually.

4. **Fixture file modes do not survive git.** Git tracks only the
   executable bit, so the permission-sensitive modes in the `scan/` trees
   (shadow 640, SSH host key 600, `evil.sh` 777) would be lost on a fresh
   clone and the permission checks would silently change outcome. Fixed
   with a session-scoped pytest fixture in `tests/conftest.py` that
   restores the modes before the suite runs, plus
   `scripts/set_fixture_modes.sh` for manual use. Verified by flattening
   all scan-tree modes to 644 and re-running: pytest restored them and
   still passed 73/73.

- SYS-01 emits one finding per sysctl key (9 sub-checks) so each key maps
  individually to evidence; this is why the misconfigured host has 9
  SYS-01 failures and the hardened host has 9 SYS-01 passes.
- PERM-01 emits one finding per sensitive file for the same reason.
- Brute-force threshold fixed at 10 failed logins per source IP for the
  analysed log window; documented as a lab heuristic in
  `docs/LIMITATIONS.md`.
- Live sysctl check reads `/etc/sysctl.conf` only (not runtime `sysctl`
  values) — recorded as a known limitation, not silently worked around.
- All fixture data is synthetic; the brute-force source `203.0.113.45`
  is a TEST-NET-3 documentation address.
