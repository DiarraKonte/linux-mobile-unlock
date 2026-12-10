#!/bin/bash
set -euo pipefail
sudo -n pacman -S --noconfirm wtype
command -v wtype
