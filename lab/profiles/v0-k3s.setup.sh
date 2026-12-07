#!/usr/bin/env bash
# Usage: lab/profiles/v0-k3s.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once both VMs answer SSH: starts k3s on the k3s VM, waits for the node to be Ready, copies the cluster CA to `server`
# and proves `server` reaches the API on 6443 over TLS verified by that CA (200, 401 or 403 is a served reply).
# The cluster CA is also kept in <lab-state-dir>/k3s-server-ca.crt and the kubeconfig in <lab-state-dir>/k3s.yaml (mode 600).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly CA_REMOTE="/var/lib/rancher/k3s/server/tls/server-ca.crt"
readonly CA_ON_SERVER="/home/ubuntu/k3s-server-ca.crt"
readonly READY_ATTEMPTS=90
readonly READY_DELAY_SECONDS=10
readonly SSH_TIMEOUT_SECONDS=120

lab_state="${1:?usage: v0-k3s.setup.sh <lab-state-dir> <lab-prefix>}"
: "${2:?usage: v0-k3s.setup.sh <lab-state-dir> <lab-prefix>}"
key="$lab_state/id_ed25519"
read -r _ k3s_user k3s_address < <(awk '$1 == "k3s"' "$lab_state/vms.txt") || true
[[ -n "${k3s_address:-}" ]] || die "vms.txt lacks the k3s VM"
read -r _ server_user server_address < <(awk '$1 == "server"' "$lab_state/vms.txt") || true
[[ -n "${server_address:-}" ]] || die "vms.txt lacks the server VM"

ssh_options=(-i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
k3s_ssh() { timeout "$SSH_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$k3s_user@$k3s_address" "$@"; }
server_ssh() { timeout "$SSH_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$server_user@$server_address" "$@"; }

k3s_ssh sudo systemctl start k3s
node_ready() {
    k3s_ssh "k3s kubectl get nodes --no-headers 2>/dev/null | awk '\$2 == \"Ready\"' | grep -q ."
}
ready=0
for ((attempt = 0; attempt < READY_ATTEMPTS && ready == 0; attempt++)); do
    if node_ready; then ready=1; else sleep "$READY_DELAY_SECONDS"; fi
done
((ready == 1)) || die "k3s node not Ready after $((READY_ATTEMPTS * READY_DELAY_SECONDS)) s"
k3s_ssh "k3s kubectl get nodes"

k3s_ssh "sudo cat $CA_REMOTE" >"$lab_state/k3s-server-ca.crt"
grep -q 'BEGIN CERTIFICATE' "$lab_state/k3s-server-ca.crt" || die "cluster CA not read back from the k3s VM"
k3s_ssh "sudo cat /etc/rancher/k3s/k3s.yaml" | sed "s#https://127.0.0.1:6443#https://$k3s_address:6443#" >"$lab_state/k3s.yaml"
chmod 600 "$lab_state/k3s.yaml"
timeout "$SSH_TIMEOUT_SECONDS" ssh "${ssh_options[@]}" "$server_user@$server_address" "cat >$CA_ON_SERVER" <"$lab_state/k3s-server-ca.crt"
code="$(server_ssh "curl -sS --noproxy '*' --max-time 20 --cacert $CA_ON_SERVER -o /dev/null -w '%{http_code}' https://$k3s_address:6443/version")"
case "$code" in
    200 | 401 | 403) log "k3s API https://$k3s_address:6443 reached from server over TLS (HTTP $code, cluster CA $CA_ON_SERVER, kubeconfig $lab_state/k3s.yaml)" ;;
    *) die "server got HTTP $code from the k3s API" ;;
esac
