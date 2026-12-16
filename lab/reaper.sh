#!/usr/bin/env bash
# Usage: lab/reaper.sh
# Destroys, through down.sh, every lab with a domain created more than its own metadata ttl (1 to 360 minutes) ago, else LAB_VM_TTL_MINUTES (default 120). Reads the creation time in domain metadata.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

readonly SECONDS_PER_MINUTE=60
readonly DEFAULT_TTL_MINUTES=120

ttl_minutes="${LAB_VM_TTL_MINUTES:-$DEFAULT_TTL_MINUTES}"
[[ "$ttl_minutes" =~ ^[0-9]+$ ]] || die "invalid LAB_VM_TTL_MINUTES '$ttl_minutes'"
now="$(date +%s)"

metadata_field() {
    local domain="$1" field="$2"
    virsh_lab metadata "$domain" --uri urn:ostyr:lab 2>/dev/null | tr -d ' \n' |
        sed -n "s|.*<\([A-Za-z]*:\)\{0,1\}$field>\([^<]*\)</.*|\2|p"
}

domain_ttl() {
    local value
    value="$(metadata_field "$1" ttl || true)"
    if [[ "$value" =~ ^[0-9]{1,$TTL_DIGITS_MAX}$ ]] && ((10#$value >= 1 && 10#$value <= MAX_TTL_MINUTES)); then
        printf '%s' "$((10#$value))"
    else
        printf '%s' "$ttl_minutes"
    fi
}

expired_tasks() {
    local domain created task domain_minutes
    virsh_lab list --all --name | names_with_prefix "ostyr-" | while read -r domain; do
        created="$(metadata_field "$domain" created || true)"
        task="$(metadata_field "$domain" task || true)"
        domain_minutes="$(domain_ttl "$domain")"
        if [[ "$created" =~ ^[0-9]+$ && "$task" =~ ^[A-Za-z0-9]+$ && "$domain" == "$(lab_prefix "$task")-"* ]] &&
            ((now - created > domain_minutes * SECONDS_PER_MINUTE)); then
            printf '%s\n' "$task"
        fi
    done | sort -u
}

while read -r task; do
    log "reaper: lab $task is past its time to live, destroying"
    LAB_REAPER_ACTIVE=1 "$LAB_DIR/down.sh" "$task" || log "reaper: destroying $task failed"
done < <(expired_tasks)
