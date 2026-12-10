"""Unit tests for the config/log parsers."""

from __future__ import annotations

from pathlib import Path

from auditor import parsers


def test_sshd_parses_directives():
    cfg = parsers.parse_sshd_config("PermitRootLogin no\nPasswordAuthentication yes\n# comment\n\nPort 22\n")
    assert cfg["permitrootlogin"] == "no"
    assert cfg["passwordauthentication"] == "yes"
    assert cfg["port"] == "22"


def test_sshd_first_occurrence_wins():
    cfg = parsers.parse_sshd_config("PermitRootLogin yes\nPermitRootLogin no\n")
    assert cfg["permitrootlogin"] == "yes"


def test_sshd_keys_lowercased():
    cfg = parsers.parse_sshd_config("MaxAuthTries 3\n")
    assert cfg["maxauthtries"] == "3"


def test_sshd_empty_text():
    assert parsers.parse_sshd_config("") == {}


def test_sysctl_parses_key_values():
    values = parsers.parse_sysctl_conf("net.ipv4.ip_forward = 0\n# comment\nnet.ipv4.tcp_syncookies=1\n")
    assert values["net.ipv4.ip_forward"] == "0"
    assert values["net.ipv4.tcp_syncookies"] == "1"


def test_sysctl_ignores_comments_and_blank_lines():
    values = parsers.parse_sysctl_conf("# only a comment\n\n; another comment\n")
    assert values == {}


def test_pam_pwquality_minlen():
    text = "password requisite pam_pwquality.so retry=3 minlen=14 dcredit=-1\n"
    assert parsers.parse_pam_pwquality(text)["minlen"] == "14"


def test_pam_pwquality_absent_returns_empty():
    assert parsers.parse_pam_pwquality("password requisite pam_deny.so\n") == {}


def test_pam_unix_remember():
    text = "password [success=1 default=ignore] pam_unix.so sha512 remember=5\n"
    assert parsers.parse_pam_unix_options(text)["remember"] == "5"


def test_pam_faillock_deny():
    text = "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
    opts = parsers.parse_pam_faillock(text)
    assert opts["deny"] == "5"
    assert opts["unlock_time"] == "900"


def test_pam_faillock_absent_returns_empty():
    assert parsers.parse_pam_faillock("auth required pam_unix.so\n") == {}


def test_sudoers_parses_entries():
    text = "root ALL=(ALL:ALL) ALL\ndeploy ALL=(ALL) NOPASSWD: ALL\n"
    entries = parsers.parse_sudoers(text)
    assert len(entries) == 2
    assert entries[0]["principal"] == "root"
    assert entries[0]["nopasswd"] is False
    assert entries[1]["principal"] == "deploy"
    assert entries[1]["nopasswd"] is True


def test_sudoers_skips_defaults_and_comments():
    text = "# comment\nDefaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n"
    entries = parsers.parse_sudoers(text)
    assert len(entries) == 1
    assert entries[0]["principal"] == "%sudo"


def test_sudoers_limited_command_not_nopasswd_all():
    text = "backup ALL=(ALL) NOPASSWD: /usr/bin/rsync\n"
    entries = parsers.parse_sudoers(text)
    assert entries[0]["nopasswd"] is True
    assert entries[0]["commands"] == "(ALL) NOPASSWD: /usr/bin/rsync"


def test_auth_log_counts_failures_per_ip():
    text = (
        "Dec  1 08:00:01 h sshd[1]: Failed password for root from 203.0.113.45 port 40001 ssh2\n"
        "Dec  1 08:00:02 h sshd[2]: Failed password for root from 203.0.113.45 port 40002 ssh2\n"
        "Dec  1 08:00:03 h sshd[3]: Failed password for invalid user admin from 198.51.100.7 port 40003 ssh2\n"
    )
    summary = parsers.parse_auth_log(text)
    assert summary["failed_by_ip"] == {"203.0.113.45": 2, "198.51.100.7": 1}
    assert summary["total_failed"] == 3


def test_auth_log_records_accepted_logins():
    text = "Dec  1 08:01:12 h sshd[9]: Accepted publickey for ops from 10.0.0.15 port 42001 ssh2\n"
    summary = parsers.parse_auth_log(text)
    assert summary["accepted_by_ip"] == {"10.0.0.15": ["ops"]}
    assert summary["total_accepted"] == 1


def test_auth_log_empty():
    summary = parsers.parse_auth_log("")
    assert summary["total_failed"] == 0
    assert summary["total_accepted"] == 0


def test_listening_json_parsed(tmp_path: Path):
    p = tmp_path / "listening.json"
    p.write_text('[{"port": 22, "service": "ssh", "address": "0.0.0.0"}]')
    services = parsers.parse_listening_json(p)
    assert services == [{"port": 22, "service": "ssh", "address": "0.0.0.0"}]


def test_firewall_json_parsed(tmp_path: Path):
    p = tmp_path / "firewall.json"
    p.write_text('{"active": true, "default_policy": "deny", "rules": []}')
    fw = parsers.parse_firewall_json(p)
    assert fw["active"] is True
    assert fw["default_policy"] == "deny"
