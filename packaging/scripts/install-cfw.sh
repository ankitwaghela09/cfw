#!/bin/bash
# Install cfw Go binaries and default configuration.
# Expects cfwd and cfwctl binaries in /tmp/cfw-packer/bin/.
set -euo pipefail

BIN_DIR="/tmp/cfw-packer/bin"
CFW_HOME="/opt/cfw"
CFW_ETC="/etc/cfw"
CFW_VAR="/var/lib/cfw"

echo "==> Installing cfw binaries"
mkdir -p "$CFW_HOME/bin" "$CFW_ETC" "$CFW_VAR"

if [ -f "$BIN_DIR/cfwd" ]; then
  install -m 0755 "$BIN_DIR/cfwd" "$CFW_HOME/bin/cfwd"
fi
if [ -f "$BIN_DIR/cfwctl" ]; then
  install -m 0755 "$BIN_DIR/cfwctl" "$CFW_HOME/bin/cfwctl"
fi

# Symlink into PATH
ln -sf "$CFW_HOME/bin/cfwd" /usr/local/bin/cfwd
ln -sf "$CFW_HOME/bin/cfwctl" /usr/local/bin/cfwctl

# Default config directory
mkdir -p "$CFW_ETC/policies"
cat > "$CFW_ETC/cfw.conf" <<'EOF'
# cfw daemon configuration
listen="0.0.0.0:8443"
zones="LAN:eth0,WAN:eth1"
apply=false
EOF

# Create cfwadmin user if not present
id cfwadmin 2>/dev/null || useradd -m -s /bin/bash cfwadmin

# systemd service for cfwd
cat > /etc/systemd/system/cfwd.service <<'EOF'
[Unit]
Description=cfw firewall daemon
After=network.target

[Service]
Type=simple
ExecStart=/opt/cfw/bin/cfwd --listen 0.0.0.0:8443 --zones LAN:eth0,WAN:eth1
Restart=always
RestartSec=5
User=cfwadmin
Group=cfwadmin
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/cfw /run/cfw

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable cfwfd 2>/dev/null || systemctl enable cfwd || true

echo "==> cfw installed"
