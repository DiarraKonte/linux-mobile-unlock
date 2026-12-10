#!/bin/bash
set -euo pipefail
cd "$HOME/linux-mobile-unlock"
sudo install -Dm755 target/release/libpam_mobileunlock.so /usr/local/lib/security/pam_mobileunlock.so
sudo cp /tmp/pam-hyprlock-audit /etc/pam.d/hyprlock-audit
sudo chmod 644 /etc/pam.d/hyprlock-audit
if ! grep -q '^deny = 3$' /etc/security/faillock.conf; then
    printf '\ndeny = 3\nfail_interval = 900\nunlock_time = 600\n' | sudo tee -a /etc/security/faillock.conf >/dev/null
fi
ls -l /usr/local/lib/security/pam_mobileunlock.so /etc/pam.d/hyprlock-audit
file /usr/local/lib/security/pam_mobileunlock.so
ldd /usr/local/lib/security/pam_mobileunlock.so
