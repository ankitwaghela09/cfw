#!/bin/bash
# Install cfw-specific packages (.deb) built on CI.
# Expects .deb files to be present in /tmp/cfw-packer/debs/.
set -euo pipefail

DEB_DIR="/tmp/cfw-packer/debs"

if [ ! -d "$DEB_DIR" ]; then
  echo "==> No .deb directory found at $DEB_DIR, skipping package install"
  exit 0
fi

echo "==> Installing cfw .deb packages"
dpkg -i "$DEB_DIR"/*.deb || apt-get install -y -f

echo "==> cfw packages installed"
