"""Hardening checks.

Each check takes a :class:`HostContext` and returns a list of
:class:`~auditor.models.Finding` objects. Checks are read-only: they read
configuration files, parse logs, and (live mode only) run read-only
commands such as ``ss -tln``. Nothing is modified on the host.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .mappings import (
    BRUTE_FORCE_THRESHOLD,
    CHECKS,
    EXPECTED_SYSCTL,
    SENSITIVE_FILES,
    UNEXPECTED_SERVICES,
)
from .models import Finding
from . import parsers


@dataclass
class HostContext:
    """Where the auditor reads configuration from.

    ``root`` is a fixture directory (e.g. ``fixtures/hardened``) or ``/``
    for a live audit of the local system. ``live`` selects live-only
    behaviour (running ``ss`` for listening services) instead of reading
    fixture JSON manifests.
    """

    name: str
    root: Path
    live: bool = False

    def path(self, *parts: str) -> Path:
        return self.root.joinpath(*parts)

    def read_text(self, *parts: str) -> str | None:
        p = self.path(*parts)
        try:
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    @property
    def scan_root(self) -> Path:
        """Tree scanned for world-writable files.

        Fixtures ship a ``scan/`` tree with real file modes; a live audit
        scans the real ``/etc`` tree (bounded, read-only).
        """
        fixture_scan = self.root / "scan"
        return fixture_scan if fixture_scan.is_dir() else self.root / "etc"

    @property
    def perm_base(self) -> Path:
        """Base directory for sensitive-file paths (``etc/shadow`` etc.).

        Fixtures ship the files under ``scan/``; a live audit checks the
        real filesystem root.
        """
        fixture_scan = self.root / "scan"
        return fixture_scan if fixture_scan.is_dir() else self.root


def _finding(check_id: str, status: str, evidence: str, host: str) -> Finding:
    meta = CHECKS[check_id]
    return Finding(
        check_id=check_id,
        title=meta["title"],
        severity=meta["severity"],
        pci_requirement=meta["pci_requirement"],
        cis_control=meta["cis_control"],
        status=status,
        evidence=evidence,
        remediation=meta["remediation"],
        host=host,
    )


# ---------------------------------------------------------------- SSH checks
def check_ssh(ctx: HostContext) -> list[Finding]:
    text = ctx.read_text("etc", "ssh", "sshd_config")
    if text is None:
        return [_finding("SSH-01", "SKIP", "sshd_config not found", ctx.name)]
    cfg = parsers.parse_sshd_config(text)
    out: list[Finding] = []

    root_login = cfg.get("permitrootlogin")
    if root_login == "no":
        out.append(_finding("SSH-01", "PASS", "PermitRootLogin no", ctx.name))
    else:
        out.append(_finding(
            "SSH-01", "FAIL",
            f"PermitRootLogin is '{root_login or 'not set (defaults to prohibit-password)'}'; root login is not disabled",
            ctx.name))

    pw_auth = cfg.get("passwordauthentication")
    if pw_auth == "no":
        out.append(_finding("SSH-02", "PASS", "PasswordAuthentication no", ctx.name))
    else:
        out.append(_finding(
            "SSH-02", "FAIL",
            f"PasswordAuthentication is '{pw_auth or 'not set (defaults to yes)'}'; password logins are allowed",
            ctx.name))

    protocol = cfg.get("protocol", "2")
    if protocol == "2":
        out.append(_finding("SSH-03", "PASS", "Protocol 2", ctx.name))
    else:
        out.append(_finding("SSH-03", "FAIL", f"Protocol is '{protocol}'; Protocol 1 is insecure", ctx.name))

    tries = cfg.get("maxauthtries")
    try:
        n = int(tries) if tries is not None else None
    except ValueError:
        n = None
    if n is not None and n <= 4:
        out.append(_finding("SSH-04", "PASS", f"MaxAuthTries {n}", ctx.name))
    else:
        out.append(_finding(
            "SSH-04", "FAIL",
            f"MaxAuthTries is '{tries or 'not set (defaults to 6)'}'; expected 4 or fewer",
            ctx.name))
    return out


# ---------------------------------------------------------------- PAM checks
def check_pam(ctx: HostContext) -> list[Finding]:
    out: list[Finding] = []
    pw_text = ctx.read_text("etc", "pam.d", "common-password")
    if pw_text is None:
        return [_finding("PAM-01", "SKIP", "common-password not found", ctx.name)]
    quality = parsers.parse_pam_pwquality(pw_text)
    minlen_raw = quality.get("minlen")
    try:
        minlen = int(minlen_raw) if minlen_raw is not None else None
    except ValueError:
        minlen = None
    if minlen is not None and minlen >= 12:
        out.append(_finding("PAM-01", "PASS", f"pam_pwquality minlen={minlen}", ctx.name))
    else:
        out.append(_finding(
            "PAM-01", "FAIL",
            f"pam_pwquality minlen is '{minlen_raw or 'not set'}'; expected 12 or more",
            ctx.name))

    unix_opts = parsers.parse_pam_unix_options(pw_text)
    remember_raw = unix_opts.get("remember")
    try:
        remember = int(remember_raw) if remember_raw is not None else None
    except ValueError:
        remember = None
    if remember is not None and remember >= 5:
        out.append(_finding("PAM-02", "PASS", f"pam_unix remember={remember}", ctx.name))
    else:
        out.append(_finding(
            "PAM-02", "FAIL",
            f"pam_unix remember is '{remember_raw or 'not set'}'; expected 5 or more",
            ctx.name))

    auth_text = ctx.read_text("etc", "pam.d", "common-auth")
    if auth_text is None:
        out.append(_finding("PAM-03", "SKIP", "common-auth not found", ctx.name))
        return out
    faillock = parsers.parse_pam_faillock(auth_text)
    deny_raw = faillock.get("deny")
    try:
        deny = int(deny_raw) if deny_raw is not None else None
    except ValueError:
        deny = None
    if deny is not None and deny <= 5:
        out.append(_finding("PAM-03", "PASS", f"pam_faillock deny={deny} unlock_time={faillock.get('unlock_time', 'not set')}", ctx.name))
    else:
        out.append(_finding(
            "PAM-03", "FAIL",
            "pam_faillock not configured in common-auth; no account lockout after repeated failures",
            ctx.name))
    return out


# ------------------------------------------------------------- firewall check
def check_firewall(ctx: HostContext) -> list[Finding]:
    if ctx.live:
        return _check_firewall_live(ctx)
    fw_path = ctx.path("firewall.json")
    if not fw_path.is_file():
        return [_finding("FW-01", "SKIP", "firewall.json manifest not found", ctx.name)]
    try:
        fw = parsers.parse_firewall_json(fw_path)
    except (json.JSONDecodeError, OSError) as exc:
        return [_finding("FW-01", "SKIP", f"firewall.json unreadable: {exc}", ctx.name)]
    if fw.get("active") is True and str(fw.get("default_policy", "")).lower() == "deny":
        rules = fw.get("rules", [])
        return [_finding("FW-01", "PASS",
                         f"Firewall active, default-deny, {len(rules)} allow rule(s)", ctx.name)]
    return [_finding(
        "FW-01", "FAIL",
        f"Firewall active={fw.get('active')}, default_policy='{fw.get('default_policy')}'; expected active with default-deny",
        ctx.name)]


def _check_firewall_live(ctx: HostContext) -> list[Finding]:
    """Live firewall check: best-effort, read-only. Tries ufw, then iptables."""
    for cmd in (["ufw", "status"], ["iptables", "-S"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0:
            continue
        output = proc.stdout.strip()
        if cmd[0] == "ufw":
            if "Status: active" in output:
                return [_finding("FW-01", "PASS", "ufw Status: active", ctx.name)]
            return [_finding("FW-01", "FAIL", f"ufw status: {output.splitlines()[0] if output else 'inactive'}", ctx.name)]
        if "-P INPUT DROP" in output or "-P INPUT REJECT" in output:
            return [_finding("FW-01", "PASS", "iptables default INPUT policy is DROP/REJECT", ctx.name)]
        return [_finding("FW-01", "FAIL", "iptables INPUT policy is not DROP/REJECT (or no rules)", ctx.name)]
    return [_finding("FW-01", "SKIP", "No readable firewall state (ufw/iptables unavailable or not permitted)", ctx.name)]


# --------------------------------------------------- file permission checks
def _mode_octal(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def check_world_writable(ctx: HostContext) -> list[Finding]:
    root = ctx.scan_root
    if not root.is_dir():
        return [_finding("WW-01", "SKIP", f"Scan tree {root} not found", ctx.name)]
    bad: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            try:
                if _mode_octal(p) & 0o002:
                    bad.append(str(p.relative_to(root)))
            except OSError:
                continue
    if not bad:
        return [_finding("WW-01", "PASS", f"No world-writable files found under {root}", ctx.name)]
    shown = ", ".join(sorted(bad)[:5])
    suffix = f" (+{len(bad) - 5} more)" if len(bad) > 5 else ""
    return [_finding("WW-01", "FAIL", f"{len(bad)} world-writable file(s): {shown}{suffix}", ctx.name)]


def _perm_ok(rel: str, mode: int) -> bool:
    if rel == "etc/shadow":
        return mode & 0o027 == 0  # no group/other write, no other access
    if rel == "etc/passwd":
        return mode & 0o022 == 0  # no group/other write
    if rel == "etc/ssh/ssh_host_rsa_key":
        return mode & 0o077 == 0  # owner only
    if rel == "etc/sudoers":
        return mode & 0o027 == 0  # no group/other write, no other access
    return True


def check_sensitive_permissions(ctx: HostContext) -> list[Finding]:
    root = ctx.perm_base
    out: list[Finding] = []
    for rel, desc in SENSITIVE_FILES:
        p = root / rel
        if not p.exists():
            out.append(_finding("PERM-01", "SKIP", f"{rel} not present in scan tree", ctx.name))
            continue
        mode = _mode_octal(p)
        if _perm_ok(rel, mode):
            out.append(_finding("PERM-01", "PASS", f"{rel} mode {oct(mode)}", ctx.name))
        else:
            out.append(_finding(
                "PERM-01", "FAIL",
                f"{rel} mode {oct(mode)} is too permissive; {desc}", ctx.name))
    return out


# ------------------------------------------------------------- sysctl checks
def check_sysctl(ctx: HostContext) -> list[Finding]:
    text = ctx.read_text("etc", "sysctl.conf")
    if text is None:
        return [_finding("SYS-01", "SKIP", "sysctl.conf not found", ctx.name)]
    values = parsers.parse_sysctl_conf(text)
    out: list[Finding] = []
    for key, expected in EXPECTED_SYSCTL.items():
        actual = values.get(key)
        if actual == expected:
            out.append(_finding("SYS-01", "PASS", f"{key}={actual}", ctx.name))
        else:
            out.append(_finding(
                "SYS-01", "FAIL",
                f"{key} is '{actual or 'not set'}'; expected {expected}", ctx.name))
    return out


# ------------------------------------------------------------- sudoers checks
def check_sudoers(ctx: HostContext) -> list[Finding]:
    text = ctx.read_text("etc", "sudoers")
    if text is None:
        return [_finding("SUDO-01", "SKIP", "sudoers not found", ctx.name)]
    entries = parsers.parse_sudoers(text)
    out: list[Finding] = []
    nopasswd = [e for e in entries if e["nopasswd"]]
    if not nopasswd:
        out.append(_finding("SUDO-01", "PASS", "No NOPASSWD entries in sudoers", ctx.name))
    else:
        for e in nopasswd:
            out.append(_finding(
                "SUDO-01", "FAIL",
                f"NOPASSWD entry: '{e['raw']}'", ctx.name))
    admin_groups = {"%sudo", "%wheel", "%admin"}
    broad = [e for e in entries
             if e["principal"] not in admin_groups and e["principal"] != "root"
             and re_broad_all(e["commands"])]
    if not broad:
        out.append(_finding("SUDO-02", "PASS", "No non-admin user granted unrestricted sudo ALL", ctx.name))
    else:
        for e in broad:
            out.append(_finding(
                "SUDO-02", "FAIL",
                f"Broad sudo grant for '{e['principal']}': '{e['raw']}'", ctx.name))
    return out


def re_broad_all(commands: str) -> bool:
    """True when the command spec grants unrestricted ALL, e.g. (ALL) ALL,
    (ALL:ALL) ALL, or (ALL) NOPASSWD: ALL. A limited command list
    (e.g. NOPASSWD: /usr/bin/rsync) is not broad."""
    import re as _re
    return bool(_re.search(r"\)\s*(NOPASSWD:\s*)?ALL\s*$", commands.strip()))


# ---------------------------------------------------------- auth log checks
def check_auth_log(ctx: HostContext) -> list[Finding]:
    text = ctx.read_text("var", "log", "auth.log")
    if text is None:
        return [_finding("AUTH-01", "SKIP", "auth.log not found", ctx.name)]
    summary = parsers.parse_auth_log(text)
    out: list[Finding] = []
    brute = {ip: n for ip, n in summary["failed_by_ip"].items() if n > BRUTE_FORCE_THRESHOLD}
    if not brute:
        out.append(_finding(
            "AUTH-01", "PASS",
            f"{summary['total_failed']} failed login(s) in log, none above threshold of {BRUTE_FORCE_THRESHOLD} per source",
            ctx.name))
    else:
        for ip, n in sorted(brute.items()):
            users = ", ".join(summary["failed_users_by_ip"].get(ip, []))
            out.append(_finding(
                "AUTH-01", "FAIL",
                f"{n} failed logins from {ip} (users: {users}); exceeds threshold of {BRUTE_FORCE_THRESHOLD}",
                ctx.name))
    compromised = [ip for ip in brute if ip in summary["accepted_by_ip"]]
    if not compromised:
        out.append(_finding("AUTH-02", "PASS", "No successful login from a brute-forcing source", ctx.name))
    else:
        for ip in sorted(compromised):
            users = ", ".join(summary["accepted_by_ip"][ip])
            out.append(_finding(
                "AUTH-02", "FAIL",
                f"Successful login for {users} from brute-forcing source {ip} after {summary['failed_by_ip'][ip]} failures",
                ctx.name))
    return out


# ----------------------------------------------------- listening services
def check_listening_services(ctx: HostContext) -> list[Finding]:
    services: list[dict] = []
    if ctx.live:
        services = _listening_services_live()
        if services is None:
            return [_finding("SVC-01", "SKIP", "'ss' not available to enumerate listening services", ctx.name)]
    else:
        path = ctx.path("listening.json")
        if not path.is_file():
            return [_finding("SVC-01", "SKIP", "listening.json manifest not found", ctx.name)]
        try:
            services = parsers.parse_listening_json(path)
        except (json.JSONDecodeError, OSError, KeyError, ValueError) as exc:
            return [_finding("SVC-01", "SKIP", f"listening.json unreadable: {exc}", ctx.name)]
    out: list[Finding] = []
    bad = [s for s in services if s["port"] in UNEXPECTED_SERVICES]
    if not bad:
        ports = ", ".join(str(s["port"]) for s in services) or "none"
        out.append(_finding("SVC-01", "PASS", f"Listening services on ports: {ports}; no unexpected services", ctx.name))
    else:
        for s in sorted(bad, key=lambda x: x["port"]):
            out.append(_finding(
                "SVC-01", "FAIL",
                f"Unexpected service listening: port {s['port']} ({s['service'] or UNEXPECTED_SERVICES[s['port']]}) on {s['address']}",
                ctx.name))
    return out


def _listening_services_live() -> list[dict] | None:
    try:
        proc = subprocess.run(["ss", "-tln"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    services: list[dict] = []
    import re as _re
    for line in proc.stdout.splitlines():
        m = _re.search(r":(\d+)\s", line)
        if m and line.strip().startswith(("tcp", "LISTEN")) is False:
            continue
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "LISTEN":
            addr = parts[4]
            port = addr.rsplit(":", 1)[-1]
            try:
                services.append({"port": int(port), "service": "", "address": addr})
            except ValueError:
                continue
    return services


ALL_CHECKS = [
    check_ssh,
    check_pam,
    check_firewall,
    check_world_writable,
    check_sensitive_permissions,
    check_sysctl,
    check_sudoers,
    check_auth_log,
    check_listening_services,
]


def run_all_checks(ctx: HostContext) -> list[Finding]:
    """Run every check against the host context and return all findings."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(ctx))
    return findings
