"""Shared fixtures for the auditor test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from auditor.checks import HostContext  # noqa: E402

# Git tracks only the executable bit, so the permission-sensitive modes of
# the fixture scan trees (shadow 640, SSH host key 600, evil.sh 777, ...)
# are restored here so the suite passes on a fresh clone.
FIXTURE_MODES = {
    "hardened": {
        "scan/etc/shadow": 0o640,
        "scan/etc/passwd": 0o644,
        "scan/etc/ssh/ssh_host_rsa_key": 0o600,
        "scan/etc/sudoers": 0o440,
        "scan/tmp/normal.txt": 0o644,
    },
    "misconfigured": {
        "scan/etc/shadow": 0o644,
        "scan/etc/passwd": 0o644,
        "scan/etc/ssh/ssh_host_rsa_key": 0o644,
        "scan/etc/sudoers": 0o644,
        "scan/tmp/evil.sh": 0o777,
    },
}


@pytest.fixture(scope="session", autouse=True)
def restore_fixture_modes():
    import os

    for host, modes in FIXTURE_MODES.items():
        for rel, mode in modes.items():
            os.chmod(REPO_ROOT / "fixtures" / host / rel, mode)
    yield


@pytest.fixture
def hardened_ctx() -> HostContext:
    return HostContext(name="hardened", root=REPO_ROOT / "fixtures" / "hardened")


@pytest.fixture
def misconfigured_ctx() -> HostContext:
    return HostContext(name="misconfigured", root=REPO_ROOT / "fixtures" / "misconfigured")


@pytest.fixture
def tmp_ctx(tmp_path: Path) -> HostContext:
    """An empty host tree (no config files at all)."""
    return HostContext(name="empty", root=tmp_path)
