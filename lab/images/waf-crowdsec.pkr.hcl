packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.1.0"
    }
  }
}

variable "accelerator" {
  type        = string
  default     = "kvm"
  description = "build.sh passes kvm or tcg"
}

variable "timeout_factor" {
  type        = number
  default     = 1
  description = "build.sh multiplies the SSH timeout under tcg"
}

variable "output_directory" {
  type    = string
  default = "output/waf-crowdsec"
}

variable "ssh_public_key" {
  type        = string
  description = "Throwaway public key authorised for the build only"
}

variable "ssh_private_key_file" {
  type        = string
  description = "Private key matching ssh_public_key"
}

variable "image_base_url" {
  type    = string
  default = "https://cloud-images.ubuntu.com/noble/current"
}

variable "image_checksum" {
  type        = string
  default     = "file:https://cloud-images.ubuntu.com/noble/current/SHA256SUMS"
  description = "build.sh passes the sha256 taken from the GPG-verified SHA256SUMS"
}

variable "go_url" {
  type        = string
  description = "build.sh passes the waf-go row of pins.tsv (go.dev/dl)"
}

variable "go_sha256" {
  type        = string
  description = "SHA-256 of the Go toolchain archive, from pins.tsv"
}

variable "key_url" {
  type        = string
  description = "build.sh passes the CrowdSec repository key URL from pins.tsv"
}

variable "key_sha256" {
  type        = string
  description = "SHA-256 of the repository key file, from pins.tsv"
}

variable "key_fingerprint" {
  type        = string
  default     = "6A89E3C2303A901A889971D3376ED5326E93CD0C"
  description = "Fingerprint of the packagecloud repository key, checked in the VM"
}

variable "crowdsec_version" {
  type    = string
  default = "1.8.2"
}

variable "crowdsec_deb_sha256" {
  type        = string
  description = "SHA-256 of the crowdsec deb, from pins.tsv"
}

variable "hub_tree_sha256" {
  type        = string
  description = "SHA-256 of the vendored deploy/compose/config/crowdsec/hub-tree.tar, from pins.tsv"
}

source "qemu" "waf-crowdsec" {
  iso_url          = "${var.image_base_url}/noble-server-cloudimg-amd64.img"
  iso_checksum     = var.image_checksum
  disk_image       = true
  use_backing_file = false
  disk_size        = "8G"
  disk_compression = true
  format           = "qcow2"
  accelerator      = var.accelerator
  headless         = true
  memory           = 4096
  cpus             = 4
  output_directory = var.output_directory
  vm_name          = "waf-crowdsec.qcow2"
  cd_label         = "cidata"
  cd_content = {
    "meta-data" = "instance-id: ostyr-packer-build\n"
    "user-data" = "#cloud-config\nssh_pwauth: false\nusers:\n  - name: ubuntu\n    lock_passwd: true\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    ssh_authorized_keys:\n      - ${var.ssh_public_key}\n"
  }
  communicator         = "ssh"
  ssh_username         = "ubuntu"
  ssh_private_key_file = var.ssh_private_key_file
  ssh_timeout          = "${10 * var.timeout_factor}m"
  shutdown_command     = "sudo shutdown -P now"
}

build {
  sources = ["source.qemu.waf-crowdsec"]

  provisioner "file" {
    source      = "${path.root}/waf-crowdsec"
    destination = "/tmp"
  }

  provisioner "file" {
    source      = "${path.root}/../../deploy/compose/image/caddy"
    destination = "/tmp"
  }

  provisioner "file" {
    source      = "${path.root}/../../deploy/compose/config/crowdsec/hub-tree.tar"
    destination = "/tmp/hub-tree.tar"
  }

  provisioner "shell" {
    environment_vars = [
      "GO_URL=${var.go_url}",
      "GO_SHA256=${var.go_sha256}",
      "KEY_URL=${var.key_url}",
      "KEY_SHA256=${var.key_sha256}",
      "KEY_FINGERPRINT=${var.key_fingerprint}",
      "CROWDSEC_VERSION=${var.crowdsec_version}",
      "DEB_SHA256=${var.crowdsec_deb_sha256}",
      "HUB_TREE_SHA256=${var.hub_tree_sha256}",
    ]
    execute_command = "cloud-init status --wait && sudo {{ .Vars }} bash '{{ .Path }}'"
    inline          = ["bash /tmp/waf-crowdsec/provision.sh"]
  }
}
