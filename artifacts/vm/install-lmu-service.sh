#!/bin/bash
set -euo pipefail
cd "$HOME/linux-mobile-unlock"
sudo install -Dm755 target/release/lmu-service /usr/local/bin/lmu-service
sudo install -Dm755 target/release/lmu-cli /usr/local/bin/lmu-cli
mkdir -p "$HOME/.config/systemd/user"
cp /tmp/lmu-service.service "$HOME/.config/systemd/user/lmu-service.service"
systemctl --user daemon-reload
ls -l /usr/local/bin/lmu-service /usr/local/bin/lmu-cli
