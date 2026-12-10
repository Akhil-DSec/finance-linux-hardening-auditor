"""Check catalogue: PCI DSS v4.0 and CIS-style mappings.

Each entry documents the check, its severity when it fails, and the
requirement it evidences. The auditor is a readiness/gap tool: it does not
certify PCI DSS compliance.
"""

from __future__ import annotations

CHECKS = {
    "SSH-01": {
        "title": "SSH root login disabled",
        "severity": "High",
        "pci_requirement": "Req 2.2.1",
        "cis_control": "CIS 5.2.10",
        "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.",
    },
    "SSH-02": {
        "title": "SSH password authentication disabled",
        "severity": "Medium",
        "pci_requirement": "Req 8.3.2",
        "cis_control": "CIS 5.2.4",
        "remediation": "Set 'PasswordAuthentication no' and use SSH key authentication only.",
    },
    "SSH-03": {
        "title": "SSH Protocol 2 only",
        "severity": "Medium",
        "pci_requirement": "Req 2.2.1",
        "cis_control": "CIS 5.2.2",
        "remediation": "Set 'Protocol 2' in /etc/ssh/sshd_config; Protocol 1 is insecure.",
    },
    "SSH-04": {
        "title": "SSH MaxAuthTries limited to 4 or fewer",
        "severity": "Low",
        "pci_requirement": "Req 8.3.6",
        "cis_control": "CIS 5.2.5",
        "remediation": "Set 'MaxAuthTries 4' (or lower) in /etc/ssh/sshd_config.",
    },
    "PAM-01": {
        "title": "Password minimum length of 12 or more",
        "severity": "Medium",
        "pci_requirement": "Req 8.3.6",
        "cis_control": "CIS 5.3.1",
        "remediation": "Set minlen=12 (or higher) in pam_pwquality.so options in /etc/pam.d/common-password.",
    },
    "PAM-02": {
        "title": "Password history enforced (remember 5 or more)",
        "severity": "Low",
        "pci_requirement": "Req 8.3.5",
        "cis_control": "CIS 5.3.2",
        "remediation": "Add remember=5 (or higher) to pam_unix.so in /etc/pam.d/common-password.",
    },
    "PAM-03": {
        "title": "Account lockout after repeated failures (pam_faillock)",
        "severity": "Medium",
        "pci_requirement": "Req 8.3.4",
        "cis_control": "CIS 5.3.3",
        "remediation": "Configure pam_faillock.so with deny=5 and unlock_time=900 in /etc/pam.d/common-auth.",
    },
    "FW-01": {
        "title": "Host firewall active with default-deny policy",
        "severity": "High",
        "pci_requirement": "Req 1.2.1",
        "cis_control": "CIS 3.5.1",
        "remediation": "Enable the host firewall (ufw/iptables/nftables) with a default-deny inbound policy and allow only required services.",
    },
    "WW-01": {
        "title": "No world-writable files in sensitive paths",
        "severity": "Medium",
        "pci_requirement": "Req 2.2.1",
        "cis_control": "CIS 6.1.2",
        "remediation": "Remove world-writable permission (chmod o-w) or delete unexpected world-writable files under /etc and other sensitive paths.",
    },
    "PERM-01": {
        "title": "Sensitive file permissions are restrictive",
        "severity": "High",
        "pci_requirement": "Req 3.3.1",
        "cis_control": "CIS 6.1.2",
        "remediation": "Set /etc/shadow to 640, /etc/passwd to 644, SSH host private keys to 600, and /etc/sudoers to 440, owned by root.",
    },
    "SYS-01": {
        "title": "Kernel network hardening (sysctl) applied",
        "severity": "Medium",
        "pci_requirement": "Req 2.2.1",
        "cis_control": "CIS 3.2.1",
        "remediation": "Set the expected sysctl values in /etc/sysctl.conf and apply with 'sysctl -p' (e.g. net.ipv4.ip_forward=0, net.ipv4.tcp_syncookies=1).",
    },
    "SUDO-01": {
        "title": "No NOPASSWD entries in sudoers",
        "severity": "High",
        "pci_requirement": "Req 7.2.1",
        "cis_control": "CIS 5.1.2",
        "remediation": "Remove NOPASSWD from /etc/sudoers and /etc/sudoers.d/*; require password authentication for privilege escalation.",
    },
    "SUDO-02": {
        "title": "No non-admin user granted unrestricted sudo (ALL)",
        "severity": "High",
        "pci_requirement": "Req 7.2.1",
        "cis_control": "CIS 5.1.2",
        "remediation": "Restrict sudo to named admin accounts/groups and least-privilege commands; remove broad ALL=(ALL) grants for service or application users.",
    },
    "AUTH-01": {
        "title": "No brute-force pattern in authentication logs",
        "severity": "High",
        "pci_requirement": "Req 10.2.4",
        "cis_control": "CIS 5.4.1",
        "remediation": "Investigate the source IP, block it at the firewall, review affected accounts, and confirm account lockout (pam_faillock) is active.",
    },
    "AUTH-02": {
        "title": "No successful login from a brute-forcing source",
        "severity": "Critical",
        "pci_requirement": "Req 10.2.5",
        "cis_control": "CIS 5.4.1",
        "remediation": "Treat as a suspected compromise: isolate the host, force credential rotation for the affected account, and review the full audit trail.",
    },
    "SVC-01": {
        "title": "No unexpected network services listening",
        "severity": "Medium",
        "pci_requirement": "Req 1.2.1",
        "cis_control": "CIS 2.2.1",
        "remediation": "Stop and disable unneeded services (e.g. telnet, FTP, database listeners exposed on 0.0.0.0) and remove the packages if unused.",
    },
}

# Services that should never be exposed on a hardened PCI in-scope host.
UNEXPECTED_SERVICES = {
    21: "ftp",
    23: "telnet",
    111: "rpcbind",
    2049: "nfs",
    3306: "mysql",
    5432: "postgresql",
    6379: "redis",
    27017: "mongodb",
}

# Brute-force threshold: more than this many failed logins from one source
# in the analysed log window is flagged.
BRUTE_FORCE_THRESHOLD = 10

# Expected sysctl values for kernel network hardening.
EXPECTED_SYSCTL = {
    "net.ipv4.ip_forward": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.tcp_syncookies": "1",
}

# Sensitive files and the permission rules they must satisfy.
# Each rule: (relative path, description, predicate on mode bits)
SENSITIVE_FILES = [
    ("etc/shadow", "/etc/shadow must be 640 or stricter (no group/other write, no other access)"),
    ("etc/passwd", "/etc/passwd must be 644 or stricter (no group/other write)"),
    ("etc/ssh/ssh_host_rsa_key", "SSH host private key must be 600 (owner only)"),
    ("etc/sudoers", "/etc/sudoers must be 440 or stricter (no write, no other access)"),
]
