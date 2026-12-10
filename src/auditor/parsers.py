"""Parsers for Linux configuration files and logs.

All parsers are pure functions over text/paths so they can be unit-tested
against synthetic fixtures without touching the live system.
"""

from __future__ import annotations

import json
import re
from pathlib import Path


def parse_sshd_config(text: str) -> dict[str, str]:
    """Parse sshd_config into {directive: value}. First occurrence wins;
    comments and blank lines are ignored. Keys are lower-cased."""
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            key = parts[0].lower()
            if key not in result:
                result[key] = parts[1].strip()
    return result


def parse_sysctl_conf(text: str) -> dict[str, str]:
    """Parse sysctl.conf / sysctl.d style key = value lines."""
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            result[key.strip()] = value.strip()
    return result


def parse_pam_pwquality(text: str) -> dict[str, str]:
    """Extract pam_pwquality.so options (e.g. minlen=14) from a PAM file."""
    options: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if "pam_pwquality.so" in line:
            for token in line.split():
                if "=" in token:
                    key, _, value = token.partition("=")
                    options[key] = value
    return options


def parse_pam_unix_options(text: str) -> dict[str, str]:
    """Extract pam_unix.so options (e.g. remember=5) from a PAM file."""
    options: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if "pam_unix.so" in line:
            for token in line.split():
                if "=" in token:
                    key, _, value = token.partition("=")
                    options[key] = value
    return options


def parse_pam_faillock(text: str) -> dict[str, str]:
    """Extract pam_faillock.so options (e.g. deny=5) from a PAM file."""
    options: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if "pam_faillock.so" in line:
            for token in line.split():
                if "=" in token:
                    key, _, value = token.partition("=")
                    options[key] = value
    return options


def parse_sudoers(text: str) -> list[dict]:
    """Parse sudoers entries into a list of dicts.

    Returns one dict per non-comment, non-directive rule line with keys:
    principal, nopasswd (bool), commands (str), raw (original line).
    Lines such as ``Defaults`` and ``#includedir`` are skipped.
    """
    entries: list[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("Defaults", "@includedir", "#include")):
            continue
        match = re.match(r"^(\S+)\s+(\S+)\s*=\s*(.*)$", line)
        if not match:
            continue
        principal, _hostspec, rest = match.groups()
        entries.append(
            {
                "principal": principal,
                "nopasswd": "NOPASSWD" in rest.upper(),
                "commands": rest.strip(),
                "raw": line,
            }
        )
    return entries


FAILED_LOGIN_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
ACCEPTED_LOGIN_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)")


def parse_auth_log(text: str) -> dict:
    """Summarise an auth.log: failed logins per source IP and successful
    logins per source IP."""
    failed: dict[str, int] = {}
    failed_users: dict[str, set[str]] = {}
    accepted: dict[str, list[str]] = {}
    for line in text.splitlines():
        m = FAILED_LOGIN_RE.search(line)
        if m:
            user, ip = m.groups()
            failed[ip] = failed.get(ip, 0) + 1
            failed_users.setdefault(ip, set()).add(user)
            continue
        m = ACCEPTED_LOGIN_RE.search(line)
        if m:
            user, ip = m.groups()
            accepted.setdefault(ip, []).append(user)
    return {
        "failed_by_ip": failed,
        "failed_users_by_ip": {ip: sorted(users) for ip, users in failed_users.items()},
        "accepted_by_ip": accepted,
        "total_failed": sum(failed.values()),
        "total_accepted": sum(len(v) for v in accepted.values()),
    }


def parse_listening_json(path: Path) -> list[dict]:
    """Parse a listening-services JSON file: [{port, service, address}]."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return [{"port": int(item["port"]), "service": str(item.get("service", "")),
             "address": str(item.get("address", ""))} for item in data]


def parse_firewall_json(path: Path) -> dict:
    """Parse a firewall state JSON file: {active, default_policy, rules}."""
    return json.loads(path.read_text(encoding="utf-8"))
