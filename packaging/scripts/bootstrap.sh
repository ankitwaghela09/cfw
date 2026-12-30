#!/bin/bash
# Bootstrap a minimal Debian 12 system for the cfw firewall appliance.
# Run inside the Packer QEMU VM via SSH after Debian installer finishes.
set -euo pipefail

echo "==> Updating package index"
apt-get update

echo "==> Installing base system packages"
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  nftables \
  keepalived \
  strongswan-starter \
  strongswan-charon \
  wireguard-tools \
  iproute2 \
  iptables \
  ca-certificates \
  openssh-server \
  sudo \
  curl \
  gnupg \
  lsb-release \
  apparmor \
  unattended-upgrades \
  cron \
  logrotate \
  bash-completion

echo "==> Enabling services at boot"
systemctl enable nftables
systemctl enable keepalived
systemctl enable ssh
systemctl enable unattended-upgrades
systemctl enable cron

echo "==> Bootstrap complete"
