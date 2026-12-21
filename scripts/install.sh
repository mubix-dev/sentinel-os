#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo: sudo ./scripts/install.sh"
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
USER_NAME="${SUDO_USER:-$USER}"

step() { echo -e "\n\033[1;34m==> $*\033[0m"; }

step "Installing packages"
apt-get update -y
apt-get install -y build-essential nftables iproute2 python3-venv python3-pip

step "Checking kernel features"
uname -r
[[ -f /sys/fs/cgroup/cgroup.controllers ]] && echo "cgroup v2: OK" || echo "WARNING: cgroup v2 not found (firewall blocking will not work)"
[[ -e /dev/uinput ]] && echo "uinput: OK" || modprobe uinput || echo "WARNING: /dev/uinput missing (badusb_sim will not work)"

step "Building"
cd "$ROOT"
sudo -u "$USER_NAME" make

step "Creating group 'sentinel' and adding $USER_NAME"
groupadd -f sentinel
usermod -aG sentinel "$USER_NAME"

step "Creating state and log folders"
mkdir -p /var/lib/sentinel /var/log/sentinel
chmod 750 /var/lib/sentinel
chmod 755 /var/log/sentinel

step "Python environment for the dashboard"
sudo -u "$USER_NAME" python3 -m venv "$ROOT/api/.venv"
sudo -u "$USER_NAME" "$ROOT/api/.venv/bin/pip" install -q -r "$ROOT/api/requirements.txt"

step "Done"
cat <<EOF
Next steps (three terminals):
  1) sudo ./scripts/start_daemon.sh          # daemon in the foreground
  2) sudo ./scripts/start_dashboard.sh       # then open http://localhost:8080
  3) ./bin/sentinelctl status                 # CLI (sudo until you log out/in for the group)
EOF
