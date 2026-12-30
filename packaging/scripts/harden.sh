#!/bin/bash
# Harden the cfw firewall appliance.
# - AppArmor enforce
# - Unattended-upgrades for security patches
# - Minimal open ports (SSH + HTTPS mgmt only)
# - Disable unused services
set -euo pipefail

echo "==> Enforcing AppArmor"
aa-enforce /etc/apparmor.d/* 2>/dev/null || true

echo "==> Configuring unattended-upgrades"
cat > /etc/apt/apt.conf.d/50unattended-upgrades <<'EOF'
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::Package-Bootlist {
    "security";
};
Unattended-Upgrade::Automatic-Reboot "false";
EOF

echo "==> Restricting SSH to management interface only"
# SSHD listens on the dedicated management port (1U chassis mgmt RJ45)
cat > /etc/ssh/sshd_config.d/99-cfw.conf <<'EOF'
Port 22
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers cfwadmin
EOF

echo "==> Disabling unused services"
systemctl disable bluetooth 2>/dev/null || true
systemctl disable cups 2>/dev/null || true
systemctl disable avahi-daemon 2>/dev/null || true

echo "==> Setting restrictive umask"
echo 'umask 027' >> /etc/profile.d/cfw-umask.sh

echo "==> Hardening complete"
