# Hardening Audit Report — misconfigured

Generated: 2026-12-09T20:06:06.033759+00:00 (UTC)

## Summary

- Total checks: **30**
- Passed: **2**
- Failed: **28**
- Skipped: **0**

### Failures by severity

- Critical: 1
- High: 9
- Medium: 16
- Low: 2
- Info: 0

### Failures by PCI DSS v4.0 requirement

- Req 1.2.1: 4
- Req 10.2.4: 1
- Req 10.2.5: 1
- Req 2.2.1: 11
- Req 3.3.1: 3
- Req 7.2.1: 3
- Req 8.3.2: 1
- Req 8.3.4: 1
- Req 8.3.5: 1
- Req 8.3.6: 2

## Findings

### [High] SSH-01 — SSH root login disabled

- PCI DSS: Req 2.2.1 | CIS: CIS 5.2.10
- Evidence: PermitRootLogin is 'yes'; root login is not disabled
- Remediation: Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.

### [Medium] SSH-02 — SSH password authentication disabled

- PCI DSS: Req 8.3.2 | CIS: CIS 5.2.4
- Evidence: PasswordAuthentication is 'yes'; password logins are allowed
- Remediation: Set 'PasswordAuthentication no' and use SSH key authentication only.

### [Low] SSH-04 — SSH MaxAuthTries limited to 4 or fewer

- PCI DSS: Req 8.3.6 | CIS: CIS 5.2.5
- Evidence: MaxAuthTries is '6'; expected 4 or fewer
- Remediation: Set 'MaxAuthTries 4' (or lower) in /etc/ssh/sshd_config.

### [Medium] PAM-01 — Password minimum length of 12 or more

- PCI DSS: Req 8.3.6 | CIS: CIS 5.3.1
- Evidence: pam_pwquality minlen is '8'; expected 12 or more
- Remediation: Set minlen=12 (or higher) in pam_pwquality.so options in /etc/pam.d/common-password.

### [Low] PAM-02 — Password history enforced (remember 5 or more)

- PCI DSS: Req 8.3.5 | CIS: CIS 5.3.2
- Evidence: pam_unix remember is 'not set'; expected 5 or more
- Remediation: Add remember=5 (or higher) to pam_unix.so in /etc/pam.d/common-password.

### [Medium] PAM-03 — Account lockout after repeated failures (pam_faillock)

- PCI DSS: Req 8.3.4 | CIS: CIS 5.3.3
- Evidence: pam_faillock not configured in common-auth; no account lockout after repeated failures
- Remediation: Configure pam_faillock.so with deny=5 and unlock_time=900 in /etc/pam.d/common-auth.

### [High] FW-01 — Host firewall active with default-deny policy

- PCI DSS: Req 1.2.1 | CIS: CIS 3.5.1
- Evidence: Firewall active=False, default_policy='allow'; expected active with default-deny
- Remediation: Enable the host firewall (ufw/iptables/nftables) with a default-deny inbound policy and allow only required services.

### [Medium] WW-01 — No world-writable files in sensitive paths

- PCI DSS: Req 2.2.1 | CIS: CIS 6.1.2
- Evidence: 1 world-writable file(s): tmp/evil.sh
- Remediation: Remove world-writable permission (chmod o-w) or delete unexpected world-writable files under /etc and other sensitive paths.

### [High] PERM-01 — Sensitive file permissions are restrictive

- PCI DSS: Req 3.3.1 | CIS: CIS 6.1.2
- Evidence: etc/shadow mode 0o644 is too permissive; /etc/shadow must be 640 or stricter (no group/other write, no other access)
- Remediation: Set /etc/shadow to 640, /etc/passwd to 644, SSH host private keys to 600, and /etc/sudoers to 440, owned by root.

### [High] PERM-01 — Sensitive file permissions are restrictive

- PCI DSS: Req 3.3.1 | CIS: CIS 6.1.2
- Evidence: etc/ssh/ssh_host_rsa_key mode 0o644 is too permissive; SSH host private key must be 600 (owner only)
- Remediation: Set /etc/shadow to 640, /etc/passwd to 644, SSH host private keys to 600, and /etc/sudoers to 440, owned by root.

### [High] PERM-01 — Sensitive file permissions are restrictive

- PCI DSS: Req 3.3.1 | CIS: CIS 6.1.2
- Evidence: etc/sudoers mode 0o644 is too permissive; /etc/sudoers must be 440 or stricter (no write, no other access)
- Remediation: Set /etc/shadow to 640, /etc/passwd to 644, SSH host private keys to 600, and /etc/sudoers to 440, owned by root.

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.ip_forward is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.send_redirects is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.default.send_redirects is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.accept_redirects is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.default.accept_redirects is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.accept_source_route is '1'; expected 0
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.rp_filter is '0'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.conf.all.log_martians is '0'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [Medium] SYS-01 — Kernel network hardening (sysctl) applied

- PCI DSS: Req 2.2.1 | CIS: CIS 3.2.1
- Evidence: net.ipv4.tcp_syncookies is '0'; expected 1
- Remediation: Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).

### [High] SUDO-01 — No NOPASSWD entries in sudoers

- PCI DSS: Req 7.2.1 | CIS: CIS 5.1.2
- Evidence: NOPASSWD entry: 'deploy ALL=(ALL) NOPASSWD: ALL'
- Remediation: Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d/*; require password authentication for privilege escalation.

### [High] SUDO-01 — No NOPASSWD entries in sudoers

- PCI DSS: Req 7.2.1 | CIS: CIS 5.1.2
- Evidence: NOPASSWD entry: 'backup ALL=(ALL) NOPASSWD: /usr/bin/rsync'
- Remediation: Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d/*; require password authentication for privilege escalation.

### [High] SUDO-02 — No non-admin user granted unrestricted sudo (ALL)

- PCI DSS: Req 7.2.1 | CIS: CIS 5.1.2
- Evidence: Broad sudo grant for 'deploy': 'deploy ALL=(ALL) NOPASSWD: ALL'
- Remediation: Restrict sudo to named admin accounts/groups and least-privilege commands; remove broad ALL=(ALL) grants for service or application users.

### [High] AUTH-01 — No brute-force pattern in authentication logs

- PCI DSS: Req 10.2.4 | CIS: CIS 5.4.1
- Evidence: 47 failed logins from 203.0.113.45 (users: root); exceeds threshold of 10
- Remediation: Investigate the source IP, block it at the firewall, review affected accounts, and confirm account lockout (pam_faillock) is active.

### [Critical] AUTH-02 — No successful login from a brute-forcing source

- PCI DSS: Req 10.2.5 | CIS: CIS 5.4.1
- Evidence: Successful login for root from brute-forcing source 203.0.113.45 after 47 failures
- Remediation: Treat as a suspected compromise: isolate the host, force credential rotation for the affected account, and review the full audit trail.

### [Medium] SVC-01 — No unexpected network services listening

- PCI DSS: Req 1.2.1 | CIS: CIS 2.2.1
- Evidence: Unexpected service listening: port 21 (ftp) on 0.0.0.0
- Remediation: Stop and disable unneeded services (e.g. telnet, FTP, database listeners exposed on 0.0.0.0) and remove the packages if unused.

### [Medium] SVC-01 — No unexpected network services listening

- PCI DSS: Req 1.2.1 | CIS: CIS 2.2.1
- Evidence: Unexpected service listening: port 23 (telnet) on 0.0.0.0
- Remediation: Stop and disable unneeded services (e.g. telnet, FTP, database listeners exposed on 0.0.0.0) and remove the packages if unused.

### [Medium] SVC-01 — No unexpected network services listening

- PCI DSS: Req 1.2.1 | CIS: CIS 2.2.1
- Evidence: Unexpected service listening: port 3306 (mysql) on 0.0.0.0
- Remediation: Stop and disable unneeded services (e.g. telnet, FTP, database listeners exposed on 0.0.0.0) and remove the packages if unused.

## Scope note

This report is a readiness/gap assessment against synthetic and read-only local data. It does not certify PCI DSS compliance.
