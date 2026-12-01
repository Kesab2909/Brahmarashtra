#!/usr/bin/env bash
# Idempotent Ubuntu 24.04 VPS hardening script for Hetzner CX22 + Tailscale.
# Enforces:
#   - UFW deny incoming by default; allow incoming ONLY on tailscale0 interface
#   - SSH key-only authentication (PasswordAuthentication no)
#   - fail2ban SSH jail protection
#   - Unattended security upgrades

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo $0)." >&2
  exit 1
fi

echo "[harden] Installing firewall, fail2ban, and unattended-upgrades..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ufw \
  fail2ban \
  unattended-upgrades \
  apt-listchanges

echo "[harden] Configuring SSH daemon for key-only authentication..."
mkdir -p /etc/ssh/sshd_config.d
cat <<'EOF' > /etc/ssh/sshd_config.d/99-brahmastra-hardening.conf
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
X11Forwarding no
MaxAuthTries 4
ClientAliveInterval 300
ClientAliveCountMax 2
EOF

sshd -t
systemctl reload ssh || systemctl reload sshd

echo "[harden] Configuring fail2ban SSH jail..."
mkdir -p /etc/fail2ban/jail.d
cat <<'EOF' > /etc/fail2ban/jail.d/sshd.local
[sshd]
enabled = true
port = ssh
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
EOF

systemctl enable --now fail2ban
systemctl restart fail2ban

echo "[harden] Enabling unattended security upgrades..."
cat <<'EOF' > /etc/apt/apt.conf.d/20auto-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF

systemctl enable --now unattended-upgrades

echo "[harden] Configuring UFW (deny incoming by default, allow tailscale0 only)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow in on tailscale0 comment "Tailscale private mesh only"

if ! ip link show tailscale0 >/dev/null 2>&1; then
  echo "WARNING: tailscale0 interface not found yet." >&2
  echo "Connect Tailscale (`tailscale up`) BEFORE enabling UFW to avoid SSH lockout," >&2
  echo "or verify console access in Hetzner Cloud before running `ufw --force enable`." >&2
  exit 0
fi

ufw --force enable
ufw status verbose
echo "[harden] Ubuntu 24.04 security hardening complete."
