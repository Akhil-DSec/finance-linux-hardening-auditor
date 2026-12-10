#!/bin/sh
# Set the file modes of the fixture scan trees.
# Git tracks only the executable bit, so the permission-sensitive modes
# (e.g. /etc/shadow 640, SSH host key 600, world-writable evil.sh 777)
# must be restored after a fresh clone. The pytest suite does this
# automatically (see tests/conftest.py); this script is for manual use.
set -eu
cd "$(dirname "$0")/.."

chmod 640 fixtures/hardened/scan/etc/shadow
chmod 644 fixtures/hardened/scan/etc/passwd
chmod 600 fixtures/hardened/scan/etc/ssh/ssh_host_rsa_key
chmod 440 fixtures/hardened/scan/etc/sudoers
chmod 644 fixtures/hardened/scan/tmp/normal.txt

chmod 644 fixtures/misconfigured/scan/etc/shadow
chmod 644 fixtures/misconfigured/scan/etc/passwd
chmod 644 fixtures/misconfigured/scan/etc/ssh/ssh_host_rsa_key
chmod 644 fixtures/misconfigured/scan/etc/sudoers
chmod 777 fixtures/misconfigured/scan/tmp/evil.sh

echo "Fixture modes set."
