#!/usr/bin/env bash
# Usage: lab/up.sh <task-id>
# Creates the VMs of the task's lab profile on an isolated libvirt network. LAB_PROFILE overrides the profile named in the backlog file.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

readonly GB_PER_VM=4
readonly HOST_RESERVED_GB=8
readonly KIB_PER_GB=1048576
readonly INIT_TIMEOUT_SECONDS=300
readonly SSH_ATTEMPTS=120
readonly SSH_DELAY_SECONDS=5
readonly SUBNET_FIRST=100
readonly SUBNET_LAST=199

task_id="${1:?usage: up.sh <task-id>}"
validate_task_id "$task_id"
run_reaper

resolve_profile() {
    local profile="${LAB_PROFILE:-}"
    local backlog_file
    if [[ -z "$profile" ]]; then
        backlog_file="$(find "$REPO_DIR/backlog" -maxdepth 1 -name "$task_id-*.md" | head -n 1)"
        [[ -n "$backlog_file" ]] || die "no backlog file for $task_id"
        profile="$(sed -n "s/^- \*\*Lab profile\*\*: \`\([^\`]*\)\`.*/\1/p" "$backlog_file" | head -n 1)"
        [[ -n "$profile" ]] || die "no 'Lab profile' field in $backlog_file"
    fi
    validate_profile_name "$profile"
    [[ -f "$LAB_DIR/profiles/$profile.yaml" ]] || die "unknown profile '$profile'"
    printf '%s' "$profile"
}

max_vms() {
    local mem_kib
    if [[ -n "${LAB_MAX_VMS:-}" ]]; then
        printf '%s' "$LAB_MAX_VMS"
    else
        mem_kib="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
        printf '%s' "$(((mem_kib / KIB_PER_GB - HOST_RESERVED_GB) / GB_PER_VM))"
    fi
}

check_quota() {
    local wanted="$1"
    local running=0 limit domain
    while read -r domain; do
        running=$((running + $(domain_units "$domain")))
    done < <(virsh_lab list --state-running --name | names_with_prefix "ostyr-")
    limit="$(max_vms)"
    if ((running + wanted > limit)); then
        die "quota exceeded: $running lab VMs running + $wanted requested > LAB_MAX_VMS=$limit"
    fi
}

ensure_base_images() {
    local profile_file="$1"
    local -a images
    local image resolved
    mapfile -t images < <(awk '$1 == "base_image:" {print $2}' "$profile_file" | sort -u)
    for image in "${images[@]}"; do
        if ! "$LAB_DIR/images/build.sh" --check "${image%.qcow2}" 9>&- 8>&-; then
            exec 8>>"$LAB_LOCK_DIR/build-${image%.qcow2}.lock"
            acquire_lock 8 "$LAB_LOCK_DIR/build-${image%.qcow2}.lock"
            "$LAB_DIR/images/build.sh" "${image%.qcow2}" 9>&- 8>&- || die "build of base image ${image%.qcow2} failed, no lab was created"
            exec 8>&-
        fi
        resolved="$(newest_base "${image%.qcow2}")"
        [[ -n "$resolved" ]] || die "no base volume for $image"
        warn_if_stale "$resolved"
    done
}

resolve_profile_bases() {
    local profile_file="$1" image resolved
    awk '$1 == "base_image:" {print $2}' "$profile_file" | sort -u | while read -r image; do
        resolved="$(newest_base "${image%.qcow2}")"
        sed -i "s|base_image: *$image\$|base_image: $resolved|" "$profile_file"
    done
}

free_subnet_octet() {
    local used candidate
    used="$({
        ip -4 route
        ip -4 -o addr
        virsh_lab net-list --all --name | awk 'NF' | while read -r network; do
            virsh_lab net-dumpxml "$network"
        done
    } | { grep -o '192\.168\.[0-9]*' || true; } | cut -d. -f3 | sort -un)"
    candidate="$(seq "$SUBNET_FIRST" "$SUBNET_LAST" | { grep -vxF "$used" || true; } | head -n 1)"
    [[ -n "$candidate" ]] || die "no free 192.168.x.0/24 subnet"
    printf '%s' "$candidate"
}

wait_for_ssh() {
    local key="$1" user="$2" address="$3"
    local attempt
    for ((attempt = 0; attempt < ssh_attempts; attempt++)); do
        if ssh -n -i "$key" -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
            "$user@$address" "exit 0" 2>/dev/null; then
            return 0
        fi
        sleep "$SSH_DELAY_SECONDS"
    done
    die "SSH did not answer on $address"
}

profile="$(resolve_profile)"
profile_source="$LAB_DIR/profiles/$profile.yaml"
validate_profile_fields "$profile_source"
validate_profile_choices "$profile_source"
apply_limit="${LAB_APPLY_TIMEOUT:-$APPLY_TIMEOUT_SECONDS}"
apply_grace="${LAB_APPLY_KILL_GRACE:-$APPLY_KILL_GRACE_SECONDS}"
[[ "$apply_limit" =~ ^[1-9][0-9]*$ && "$apply_grace" =~ ^[1-9][0-9]*$ ]] || die "invalid apply bound '$apply_limit' or grace '$apply_grace' (seconds, at least 1)"
mkdir -p "$LAB_STATE_ROOT" "$LAB_LOCK_DIR"
record_up_pid "$task_id"
ensure_plugin_cache
exec 9>>"$LAB_LOCK_DIR/up.lock"
acquire_lock 9 "$LAB_LOCK_DIR/up.lock"
ensure_pool
flock -u 9
ensure_base_images "$profile_source"
acquire_lock 9 "$LAB_LOCK_DIR/up.lock"
vm_count="$(profile_units "$profile_source")"
[[ -z "$(virsh_lab net-list --all --name | awk -v n="$(lab_prefix "$task_id")" '$0 == n')" ]] || die "lab for $task_id already exists, run lab/down.sh $task_id first"
check_quota "$vm_count"

lab_state="$(state_dir "$task_id")"
mkdir -p "$lab_state"
cp "$profile_source" "$lab_state/profile.yaml"
resolve_profile_bases "$lab_state/profile.yaml"
ssh-keygen -q -t ed25519 -N '' -C "ostyr-lab-$task_id" -f "$lab_state/id_ed25519"


accel="$(lab_accel)"
factor="$(accel_timeout_factor)"
domain_type=kvm
[[ "$accel" == "kvm" ]] || domain_type=qemu
ssh_attempts=$((SSH_ATTEMPTS * factor))
egress="$(profile_egress "$profile_source")"
ttl_minutes="$(profile_ttl_minutes "$profile_source")"
subnet_octet="$(free_subnet_octet)"
proxy_url=""
if [[ "$egress" == "proxy" ]]; then proxy_url="http://192.168.$subnet_octet.1:$PROXY_PORT"; fi

jq -n \
    --arg task_id "$task_id" \
    --arg profile_file "$lab_state/profile.yaml" \
    --arg pool "$LAB_POOL" \
    --argjson subnet_octet "$subnet_octet" \
    --arg proxy_url "$proxy_url" \
    --arg ssh_public_key "$(cat "$lab_state/id_ed25519.pub")" \
    --argjson created_at "$(date +%s)" \
    --argjson ttl_minutes "$ttl_minutes" \
    --arg domain_type "$domain_type" \
    '$ARGS.named' >"$lab_state/vars.json"

BOUND_SECONDS="${LAB_INIT_TIMEOUT:-$INIT_TIMEOUT_SECONDS}" run_tofu_bounded "$task_id" init -input=false -no-color >"$lab_state/init.log" 2>&1 || {
    cat "$lab_state/init.log" >&2
    die "init failed or timed out after ${LAB_INIT_TIMEOUT:-$INIT_TIMEOUT_SECONDS}s: the provider is neither in $LAB_PLUGIN_CACHE nor downloadable"
}
apply_status=0
run_apply_bounded "$task_id" "$apply_limit" "$apply_grace" apply -input=false -auto-approve -no-color -state="$lab_state/lab.tfstate" \
    -var-file="$lab_state/vars.json" || apply_status=$?
if ((apply_status == TIMEOUT_STATUS)); then
    flock -u 9
    log "error: apply of $task_id did not end within ${apply_limit}s: lock released, destroying the half-made lab (exit $TIMEOUT_STATUS)"
    "$LAB_DIR/down.sh" "$task_id" 9>&- 8>&- || log "destroy failed, run lab/down.sh $task_id"
    exit "$TIMEOUT_STATUS"
fi
((apply_status == 0)) ||
    die "apply failed on 192.168.$subnet_octet.0/24 (held by: $(subnet_holder "$subnet_octet")); run lab/down.sh $task_id to clean up"

flock -u 9

if [[ "$egress" == "proxy" ]]; then proxy_start "$task_id" "192.168.$subnet_octet.1" "$LAB_DIR/profiles/$profile.egress" 9>&- 8>&-; fi

vms="$(run_tofu "$task_id" output -raw -state="$lab_state/lab.tfstate" vms)"
printf '%s\n' "$vms" >"$lab_state/vms.txt"
while read -r name user address; do
    wait_for_ssh "$lab_state/id_ed25519" "$user" "$address"
    printf '%s  %s  ssh -i %s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null %s@%s\n' \
        "$(lab_prefix "$task_id")-$name" "$address" "$lab_state/id_ed25519" "$user" "$address"
done <"$lab_state/vms.txt"

setup_script="$LAB_DIR/profiles/$profile.setup.sh"
if [[ -f "$setup_script" ]]; then
    "$setup_script" "$lab_state" "$(lab_prefix "$task_id")" 9>&- 8>&-
fi
