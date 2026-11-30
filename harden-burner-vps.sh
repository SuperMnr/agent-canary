#!/usr/bin/env bash
# harden-burner-vps.sh
# Minimal quarantine firewall baseline for a disposable Ubuntu 24.04 AI agent VPS.
# Review every rule before running on a remote machine so you do not lock yourself out.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root (sudo bash harden-burner-vps.sh)"
  exit 1
fi

echo "[1/4] Updating base packages and installing ufw..."
apt-get update -qq
apt-get install -y -qq ufw fail2ban

echo "[2/4] Setting default deny incoming and outgoing..."
ufw --force reset
ufw default deny incoming
ufw default deny outgoing

echo "[3/4] Allowing SSH + DNS + NTP + HTTPS (customize allowlist IPs for strict mode)..."
ufw allow 22/tcp comment "SSH"
ufw allow out 53/udp comment "DNS"
ufw allow out 53/tcp comment "DNS TCP"
ufw allow out 123/udp comment "NTP"
ufw allow out 443/tcp comment "HTTPS APIs"
ufw allow out 41641/udp comment "Tailscale WireGuard"

echo "[4/4] Blocking RFC1918 LAN ranges and cloud metadata endpoint outbound..."
ufw deny out to 169.254.169.254 comment "Block cloud metadata"
ufw deny out to 10.0.0.0/8 comment "Block RFC1918 10/8"
ufw deny out to 172.16.0.0/12 comment "Block RFC1918 172.16/12"
ufw deny out to 192.168.0.0/16 comment "Block RFC1918 192.168/16"

ufw --force enable
ufw status verbose
echo "[DONE] Quarantine firewall baseline active. Keep zero prod DBs or personal keys on this host."
