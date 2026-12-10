#!/bin/bash
set -euo pipefail
sudo mkdir -p /etc/systemd/system/getty@tty1.service.d
sudo cp /tmp/autologin.conf /etc/systemd/system/getty@tty1.service.d/autologin.conf
sudo chmod 644 /etc/systemd/system/getty@tty1.service.d/autologin.conf
sudo systemctl daemon-reload
cat /etc/systemd/system/getty@tty1.service.d/autologin.conf
