#!/bin/bash
set -euo pipefail
echo "=== TALLY DIRS ==="
sudo ls -la /var/run/faillock /run/faillock 2>&1 || true
echo
echo "=== TALLY FILE ==="
sudo ls -l /var/run/faillock/lmu 2>&1 || true
sudo od -An -tx1 /var/run/faillock/lmu 2>/dev/null | head -5 || true
echo
echo "=== FAILLOCK ROOT ==="
sudo faillock --user lmu
echo
echo "=== JOURNAL PAM ==="
sudo journalctl -b --no-pager | grep -Ei "faillock|pam_unix|pamtester|authentication failure" | tail -30 || true
