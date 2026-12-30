# Packer template for cfw turnkey firewall appliance disk image.
# Builds a minimal Debian 12 (bookworm) disk image with nftables, keepalived,
# strongswan, wireguard-tools, and the cfw Go binaries installed.
#
# Run on a Linux build host with packer installed:
#   packer init .
#   packer build cfw-appliance.pkr.hcl

source "debian-12-qemu" "qemu" {
  boot_command = [
    "<esc><esc><enter>",
    "/install/vmlinuz ",
    "initrd=/install/initrd.gz ",
    "auto=true ",
    "priority=critical ",
    "preseed/url=http://{{ .HTTPIP }}:{{ .HTTPPort }}/preseed.cfg ",
    "debian-installer=en_US.UTF-8 ",
    "locale=en_US.UTF-8 ",
    "kbd-chooser/method=us ",
    "netcfg/get_hostname=cfw-appliance ",
    "netcfg/get_domain=local ",
    "fb=false ",
    "debconf/frontend=noninteractive ",
    "console-setup/ask_detect=false ",
    "console-setup/layoutcode=us ",
    "console-setup/variantcode=us ",
    "timezone=UTC ",
    "clock-setup/utc=true ",
    "partman-auto/disk=/dev/sda ",
    "partman-auto/choose_recipe=atomic ",
    "partman-partitioning/confirm_write_new_label=true ",
    "partman/choose_partition=finish ",
    "partman/confirm=true ",
    "partman/confirm_nooverwrite=true ",
    "grub-installer/bootdev=/dev/sda ",
    "<enter><wait>",
  ]

  boot_wait         = "5s"
  http_directory    = "http"
  http_port_min     = 8000
  http_port_max     = 9000
  ssh_username      = "cfwadmin"
  ssh_password      = "cfwadmin"
  ssh_port          = 22
  ssh_timeout       = "1h"
  ssh_handshake_attempts = 100

  # 1U appliance class hardware: 2 vCPU, 8 GB RAM, 120 GB disk
  cpus              = 2
  memory            = 8192
  disk_size         = 120000
  format            = "qcow2"

  # VirtIO networking for best Linux performance
  nic_card_model    = "virtio"
  disk_interface    = "virtio"
  accelerator       = "kvm"
}

build {
  sources = ["source.debian-12-qemu.qemu"]

  # Transfer bootstrap + hardening scripts
  type = "file"
  source_pack = "packer/packer-files"
  destination = "/tmp/cfw-packer"

  # Run bootstrap: debootstrap base system
  type = "shell"
  inline = [
    "chmod +x /tmp/cfw-packer/scripts/bootstrap.sh",
    "/tmp/cfw-packer/scripts/bootstrap.sh",
  ]

  # Install cfw binaries + networking packages
  type = "shell"
  inline = [
    "chmod +x /tmp/cfw-packer/scripts/install-packages.sh",
    "/tmp/cfw-packer/scripts/install-packages.sh",
  ]

  # Harden the appliance (AppArmor, unattended-upgrades, firewall mgmt plane)
  type = "shell"
  inline = [
    "chmod +x /tmp/cfw-packer/scripts/harden.sh",
    "/tmp/cfw-packer/scripts/harden.sh",
  ]

  # Install cfw Go binaries built on CI
  type = "shell"
  inline = [
    "chmod +x /tmp/cfw-packer/scripts/install-cfw.sh",
    "/tmp/cfw-packer/scripts/install-cfw.sh",
  ]

  # Clean up and shrink image
  type = "shell"
  inline = [
    "apt-get clean",
    "rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*",
    "zerofree /dev/sda1 || true",
  ]

  # Post-processors: compress qcow2 output
  post-processor = "compress"
  type           = "gzip"
  output         = "cfw-appliance-{{ .BuildName }}-{{ timestamp }}.qcow2.gz"
}
