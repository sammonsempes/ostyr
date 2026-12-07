#!/usr/bin/env bash
# Usage: lab/profiles/v0-pve.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once both VMs answer SSH: runs proxmox-single.setup.sh unchanged (the `pve` VM is built the same way), then proves `server`
# reaches the Proxmox API on 8006 over TLS verified by the PVE CA read back from the VM (200 or 401 is a served reply).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly PVE_CA_REMOTE="/etc/pve/pve-root-ca.pem"
readonly CA_ON_SERVER="/home/ubuntu/pve-root-ca.pem"
readonly SSH_TIMEOUT_SECONDS=120

lab_state="${1:?usage: v0-pve.setup.sh <lab-state-dir> <lab-prefix>}"
lab_prefix="${2:?usage: v0-pve.setup.sh <lab-state-dir> <lab-prefix>}"
read -r _ pve_user pve_address < <(awk '$1 == "pve"' "$lab_state/vms.txt") || true
[[ -n "${pve_address:-}" ]] || die "vms.txt lacks the pve VM"
read -r _ server_user server_address < <(awk '$1 == "server"' "$lab_state/vms.txt") || true
[[ -n "${server_address:-}" ]] || die "vms.txt lacks the server VM"

"$(dirname "${BASH_SOURCE[0]}")/proxmox-single.setup.sh" "$lab_state" "$lab_prefix"

key="$lab_state/id_ed25519"
ssh_options=(-i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
timeout "$SSH_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$pve_user@$pve_address" "pveversion"
timeout "$SSH_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$pve_user@$pve_address" "sudo cat $PVE_CA_REMOTE" >"$lab_state/pve-root-ca.pem"
grep -q 'BEGIN CERTIFICATE' "$lab_state/pve-root-ca.pem" || die "PVE CA not read back from the pve VM"
timeout "$SSH_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$server_user@$server_address" "cat >$CA_ON_SERVER" <"$lab_state/pve-root-ca.pem"
code="$(timeout "$SSH_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$server_user@$server_address" \
    "curl -sS --noproxy '*' --max-time 20 --cacert $CA_ON_SERVER -o /dev/null -w '%{http_code}' https://$pve_address:8006/api2/json/version")"
case "$code" in
    200 | 401) log "Proxmox API https://$pve_address:8006 reached from server over TLS (HTTP $code, PVE CA $CA_ON_SERVER)" ;;
    *) die "server got HTTP $code from the Proxmox API" ;;
esac
