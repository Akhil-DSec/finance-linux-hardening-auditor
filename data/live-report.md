# Hardening Audit Report — live-vm

Generated: 2026-12-09T20:06:06.353610+00:00 (UTC)

## Summary

- Total checks: **23**
- Passed: **7**
- Failed: **12**
- Skipped: **4**

### Failures by severity

- Critical: 0
- High: 0
- Medium: 11
- Low: 1
- Info: 0

### Failures by PCI DSS v4.0 requirement

- Req 2.2.1: 9
- Req 8.3.4: 1
- Req 8.3.5: 1
- Req 8.3.6: 1

## Findings

### [Medium] PAM-01 — Password minimum length of 12 or more

- PCI DSS: Req 8.3.6 | CIS: CIS 5.3.1
- Evidence: pam_pwquality minlen is 'not set'; expected 12 or more
- Remediation: Set minlen=12 (or higher) in pam_pwquality.so options in /etc/pam.d/common-password.

### [Low] PAM-02 — Password history enforced (remember 5 or more)

- PCI DSS: Req 8.3.5 | CIS: CIS 5.3.2
- Evidence: pam_unix remember is 'not set'; expected 5 or more
- Remediation: Add remember=5 (or higher) to pam_unix.so in /etc/pam.d/common-password.

### [Medium] PAM-03 — Account lockout after repeated failures (pam_faillock)

- PCI DSS: Req 8.3.4 | CIS: CIS 5.3.3
- Evidence: pam_faillock not configured in common-auth; no account lockout after repeated failures
- Remediation: Configure pam_faillock.so with deny=5 and unlock_time=900 in /etc/pam.d/common-auth.

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.ip_forward is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.send_redirects is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.default.send_redirects is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.accept_redirects is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.default.accept_redirects is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.accept_source_route is 'not set'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.rp_filter is 'not set'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.log_martians is 'not set'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.tcp_syncookies is 'not set'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

## Scope note

This report is a readiness/gap assessment against synthetic and read-only local data. It does not certify PCI DSS compliance.
