#!/bin/bash
set -euo pipefail
sudo -n install -Dm755 "$HOME/linux-mobile-unlock/target/release/lmu-service" /usr/local/bin/lmu-service
systemctl --user restart lmu-service.service
systemctl --user is-active lmu-service.service
