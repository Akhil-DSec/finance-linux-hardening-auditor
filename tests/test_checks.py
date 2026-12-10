"""Tests for each hardening check against both synthetic fixtures."""

from __future__ import annotations

from auditor import checks
from auditor.checks import HostContext


def _statuses(findings):
    return {f.check_id: f.status for f in findings}


def _by_id(findings, check_id):
    return [f for f in findings if f.check_id == check_id]


# ------------------------------------------------------------------ SSH
def test_ssh_hardened_all_pass(hardened_ctx):
    assert all(f.status == "PASS" for f in checks.check_ssh(hardened_ctx))


def test_ssh_misconfigured_root_login_fails(misconfigured_ctx):
    f = _by_id(checks.check_ssh(misconfigured_ctx), "SSH-01")[0]
    assert f.status == "FAIL"
    assert f.severity == "High"
    assert f.pci_requirement == "Req 2.2.1"
    assert "yes" in f.evidence


def test_ssh_misconfigured_password_auth_fails(misconfigured_ctx):
    assert _by_id(checks.check_ssh(misconfigured_ctx), "SSH-02")[0].status == "FAIL"


def test_ssh_misconfigured_protocol_passes(misconfigured_ctx):
    # Both fixtures use Protocol 2; only the misconfigurations differ.
    assert _by_id(checks.check_ssh(misconfigured_ctx), "SSH-03")[0].status == "PASS"


def test_ssh_misconfigured_maxauthtries_fails(misconfigured_ctx):
    f = _by_id(checks.check_ssh(misconfigured_ctx), "SSH-04")[0]
    assert f.status == "FAIL"
    assert "6" in f.evidence


def test_ssh_missing_config_skips(tmp_ctx):
    findings = checks.check_ssh(tmp_ctx)
    assert findings[0].status == "SKIP"


# ------------------------------------------------------------------ PAM
def test_pam_hardened_all_pass(hardened_ctx):
    assert all(f.status == "PASS" for f in checks.check_pam(hardened_ctx))


def test_pam_misconfigured_minlen_fails(misconfigured_ctx):
    f = _by_id(checks.check_pam(misconfigured_ctx), "PAM-01")[0]
    assert f.status == "FAIL" and "8" in f.evidence


def test_pam_misconfigured_remember_fails(misconfigured_ctx):
    assert _by_id(checks.check_pam(misconfigured_ctx), "PAM-02")[0].status == "FAIL"


def test_pam_misconfigured_faillock_fails(misconfigured_ctx):
    f = _by_id(checks.check_pam(misconfigured_ctx), "PAM-03")[0]
    assert f.status == "FAIL"
    assert f.pci_requirement == "Req 8.3.4"


def test_pam_missing_config_skips(tmp_ctx):
    assert checks.check_pam(tmp_ctx)[0].status == "SKIP"


# -------------------------------------------------------------- firewall
def test_firewall_hardened_passes(hardened_ctx):
    f = checks.check_firewall(hardened_ctx)[0]
    assert f.status == "PASS"
    assert "default-deny" in f.evidence


def test_firewall_misconfigured_fails(misconfigured_ctx):
    f = checks.check_firewall(misconfigured_ctx)[0]
    assert f.status == "FAIL"
    assert f.severity == "High"


def test_firewall_missing_manifest_skips(tmp_ctx):
    assert checks.check_firewall(tmp_ctx)[0].status == "SKIP"


# ------------------------------------------------------- file permissions
def test_world_writable_hardened_passes(hardened_ctx):
    assert checks.check_world_writable(hardened_ctx)[0].status == "PASS"


def test_world_writable_misconfigured_finds_evil_file(misconfigured_ctx):
    f = checks.check_world_writable(misconfigured_ctx)[0]
    assert f.status == "FAIL"
    assert "evil.sh" in f.evidence


def test_sensitive_perms_hardened_all_pass(hardened_ctx):
    assert all(f.status == "PASS" for f in checks.check_sensitive_permissions(hardened_ctx))


def test_sensitive_perms_misconfigured_three_failures(misconfigured_ctx):
    fails = [f for f in checks.check_sensitive_permissions(misconfigured_ctx) if f.status == "FAIL"]
    assert len(fails) == 3
    assert {f.evidence.split(" mode")[0] for f in fails} == {
        "etc/shadow", "etc/ssh/ssh_host_rsa_key", "etc/sudoers"}


def test_sensitive_perms_passwd_ok_in_both(hardened_ctx, misconfigured_ctx):
    for ctx in (hardened_ctx, misconfigured_ctx):
        f = [x for x in checks.check_sensitive_permissions(ctx) if "passwd" in x.evidence][0]
        assert f.status == "PASS"  # 644 is acceptable for /etc/passwd


# ---------------------------------------------------------------- sysctl
def test_sysctl_hardened_all_nine_pass(hardened_ctx):
    findings = checks.check_sysctl(hardened_ctx)
    assert len(findings) == 9
    assert all(f.status == "PASS" for f in findings)


def test_sysctl_misconfigured_all_nine_fail(misconfigured_ctx):
    findings = checks.check_sysctl(misconfigured_ctx)
    assert len(findings) == 9
    assert all(f.status == "FAIL" for f in findings)


def test_sysctl_missing_config_skips(tmp_ctx):
    assert checks.check_sysctl(tmp_ctx)[0].status == "SKIP"


# --------------------------------------------------------------- sudoers
def test_sudoers_hardened_passes(hardened_ctx):
    assert all(f.status == "PASS" for f in checks.check_sudoers(hardened_ctx))


def test_sudoers_misconfigured_two_nopasswd(misconfigured_ctx):
    fails = [f for f in checks.check_sudoers(misconfigured_ctx) if f.check_id == "SUDO-01"]
    assert len(fails) == 2
    assert any("deploy" in f.evidence for f in fails)
    assert any("backup" in f.evidence for f in fails)


def test_sudoers_misconfigured_broad_grant_flagged(misconfigured_ctx):
    fails = [f for f in checks.check_sudoers(misconfigured_ctx) if f.check_id == "SUDO-02"]
    assert len(fails) == 1
    assert "deploy" in fails[0].evidence


def test_sudoers_limited_rsync_not_broad(misconfigured_ctx):
    fails = [f for f in checks.check_sudoers(misconfigured_ctx) if f.check_id == "SUDO-02"]
    assert not any("backup" in f.evidence for f in fails)


def test_sudoers_missing_config_skips(tmp_ctx):
    assert checks.check_sudoers(tmp_ctx)[0].status == "SKIP"


# -------------------------------------------------------------- auth log
def test_auth_log_hardened_passes(hardened_ctx):
    assert all(f.status == "PASS" for f in checks.check_auth_log(hardened_ctx))


def test_auth_log_misconfigured_brute_force(misconfigured_ctx):
    f = _by_id(checks.check_auth_log(misconfigured_ctx), "AUTH-01")[0]
    assert f.status == "FAIL"
    assert "47 failed logins" in f.evidence
    assert "203.0.113.45" in f.evidence


def test_auth_log_misconfigured_success_after_brute_force(misconfigured_ctx):
    f = _by_id(checks.check_auth_log(misconfigured_ctx), "AUTH-02")[0]
    assert f.status == "FAIL"
    assert f.severity == "Critical"


def test_auth_log_missing_skips(tmp_ctx):
    assert checks.check_auth_log(tmp_ctx)[0].status == "SKIP"


# ---------------------------------------------------- listening services
def test_listening_hardened_passes(hardened_ctx):
    assert checks.check_listening_services(hardened_ctx)[0].status == "PASS"


def test_listening_misconfigured_three_unexpected(misconfigured_ctx):
    fails = [f for f in checks.check_listening_services(misconfigured_ctx) if f.status == "FAIL"]
    assert len(fails) == 3
    ports = {f.evidence.split("port ")[1].split(" ")[0] for f in fails}
    assert ports == {"21", "23", "3306"}


def test_listening_missing_manifest_skips(tmp_ctx):
    assert checks.check_listening_services(tmp_ctx)[0].status == "SKIP"


# ------------------------------------------------------------ full runner
def test_run_all_hardened_zero_failures(hardened_ctx):
    findings = checks.run_all_checks(hardened_ctx)
    assert len(findings) == 27
    assert sum(1 for f in findings if f.status == "FAIL") == 0
    assert sum(1 for f in findings if f.status == "PASS") == 27


def test_run_all_misconfigured_counts(misconfigured_ctx):
    findings = checks.run_all_checks(misconfigured_ctx)
    assert len(findings) == 30
    assert sum(1 for f in findings if f.status == "FAIL") == 28
    assert sum(1 for f in findings if f.status == "PASS") == 2


def test_run_all_misconfigured_severity_breakdown(misconfigured_ctx):
    findings = checks.run_all_checks(misconfigured_ctx)
    by_sev = {}
    for f in findings:
        if f.status == "FAIL":
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    assert by_sev == {"Critical": 1, "High": 9, "Medium": 16, "Low": 2}


def test_every_finding_has_mapping_and_remediation(hardened_ctx, misconfigured_ctx):
    for ctx in (hardened_ctx, misconfigured_ctx):
        for f in checks.run_all_checks(ctx):
            assert f.pci_requirement.startswith("Req ")
            assert f.cis_control.startswith("CIS ")
            assert f.remediation
            assert f.severity in ("Critical", "High", "Medium", "Low", "Info")
