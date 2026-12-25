#!/usr/bin/env bash
# Usage: backup-proof.sh run                    (as root in the compose directory inside the lab VM: a running stack, a recipient, lab-enrol.sh done)
#        backup-proof.sh killed <audit_tool>    (the same: SIGKILL in the pause, --unpause, then a run while lab-analyst signs in; the live audit log verified from its first line)
#        backup-proof.sh open <key> <file.age> <audit_tool> [other key]   (on another VM, without Docker: opens the file, compares it with its manifest)
# Prints "name value" lines and never a secret. The pause of a small stack is short: the volume huntstate gets a file of 700 MiB of random bytes for the mode killed.
set -euo pipefail
export LC_ALL=C
umask 077

readonly MODE="${1:?usage: backup-proof.sh run|killed|open}"
readonly DIRECTORY=/var/backups/ostyr
readonly STATE_DIR=/var/lib/ostyr-backup
readonly HOST_NAME=lab.example
readonly POLLS=600
readonly PAGE_SECONDS=20
readonly LARGE_BYTES=734003200

die() {
    printf 'FAIL %s\n' "$*" >&2
    exit 1
}

states() {
    docker ps -a --format '{{.Names}} {{.State}}' | sort
}

paused() {
    docker ps -q --filter status=paused | wc -l
}

newest() {
    find "$DIRECTORY" -name 'ostyr-*.tar.age' | sort | tail -n 1
}

page() {
    curl -q -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time "$PAGE_SECONDS" --cacert secrets/ca.crt --resolve "$HOST_NAME:9443:127.0.0.1" "https://$HOST_NAME:9443/login" || true
}

pause_line() {
    sed -n 's/^backup: \([0-9]* containers were paused for .*\)$/pause \1/p' "$scratch/err"
}

nothing_left() {
    [[ "$(states)" == "$1" ]] || die "$2: the states of the containers changed"
    [[ -z "$(ls -A "$STATE_DIR/work")" && ! -e "$STATE_DIR/paused" ]] || die "$2: a clear copy or the list of the pause is left"
}

# verify_copy <name> <audit_tool> <log>: the tool refuses a log under a directory of another account, so it reads a copy of root.
verify_copy() {
    install -m 0600 "$3" "$scratch/audit-copy"
    printf '%s %s\n' "$1" "$("$2" verify "$scratch/audit-copy")"
}

prove_run() {
    local before start
    before="$(states)"
    start="$(date +%s)"
    ./backup.sh >"$scratch/out" 2>"$scratch/err" || die "the run failed: $(tail -n 2 "$scratch/err")"
    printf 'run_seconds %s\n' "$(($(date +%s) - start))"
    pause_line
    nothing_left "$before" "after the run"
    printf 'file_bytes %s\npage %s\n' "$(stat -c %s "$(newest)")" "$(page)"
}

prove_killed() {
    local audit_tool="$1" before volume pid i sign_in=0
    volume="$(docker volume inspect --format '{{.Mountpoint}}' ostyr_huntstate)"
    # shellcheck disable=SC2064
    trap "rm -rf -- '$scratch' '$volume/lab-large'" EXIT
    before="$(states)"
    head -c "$LARGE_BYTES" /dev/urandom >"$volume/lab-large"
    ./backup.sh >"$scratch/out" 2>"$scratch/err" &
    pid=$!
    for ((i = 0; i < POLLS; i++)); do
        [[ "$(paused)" -eq 0 ]] || break
        sleep 0.1
    done
    kill -KILL "$pid" || die "the run ended before the kill: $(tail -n 1 "$scratch/err")"
    wait "$pid" || printf 'killed_status %s\n' "$?"
    printf 'paused_after_the_kill %s\n' "$(paused)"
    [[ "$(paused)" -gt 0 && -s "$STATE_DIR/paused" ]] || die "the kill came outside the pause"
    [[ -n "$(ls -A "$STATE_DIR/work")" ]] || die "the kill left no clear copy to remove"
    ./backup.sh --unpause
    nothing_left "$before" "after --unpause"
    printf 'after_unpause all as before\npage %s\n' "$(page)"
    ./backup.sh >"$scratch/out" 2>"$scratch/err" &
    pid=$!
    bash tests/login-proof.sh secrets/ca.crt lab-analyst >"$scratch/login" || sign_in=$?
    [[ -e "/proc/$pid" ]] || die "the sign-in came after the run"
    printf 'sign_in_during_the_run status %s %s\n' "$sign_in" "$(head -n 1 "$scratch/login")"
    wait "$pid" || die "the run beside a sign-in failed: $(tail -n 2 "$scratch/err")"
    pause_line
    verify_copy live_audit "$audit_tool" "$(docker volume inspect --format '{{.Mountpoint}}' ostyr_state)/audit.log"
}

prove_open() {
    local key="$1" file="$2" audit_tool="$3" other="${4:-}" clear="$scratch/clear" name line count=0
    local -a lines files
    mkdir "$clear" "$scratch/secrets" "$scratch/state"
    age -d -i "$key" "$file" | tar -C "$clear" --same-permissions --numeric-owner -xf -
    mapfile -t lines < <(sed -n 's/^member //p' "$clear/manifest")
    for line in "${lines[@]}"; do
        name="${line%% *}"
        [[ "$name $(stat -c %s "$clear/$name") $(sha256sum <"$clear/$name" | cut -d' ' -f1)" == "$line" ]] || die "$name is not what the manifest says"
    done
    [[ "$(find "$clear" -type f | wc -l)" -eq $((${#lines[@]} + 1)) ]] || die "the file holds a member the manifest does not name"
    printf 'members_equal_to_the_manifest %s\n' "${#lines[@]}"
    grep -vE '^(file|member|image|address) ' "$clear/manifest" | sed 's/^/manifest: /'
    tar -C "$scratch/secrets" --numeric-owner -xf "$clear/secrets.tar"
    tar -C "$scratch/state" --numeric-owner -xf "$clear/volume-state.tar"
    mapfile -t files < <(find "$scratch/secrets/secrets" -maxdepth 1 -type f -size -8k ! -name '*.crt' ! -name '*.key' -exec grep -lIE '^[A-Za-z0-9+/=_.:-]{20,}$' {} +)
    for name in "${files[@]}"; do
        grep -m 1 -oE '^[A-Za-z0-9+/=_.:-]{20,}$' "$name" >"$scratch/marker"
        grep -qaF -f "$scratch/marker" "$clear/secrets.tar" || die "the marker of ${name##*/} is not in the clear members"
        ! grep -qaF -f "$scratch/marker" "$file" || die "the marker of ${name##*/} is in the encrypted file"
        count=$((count + 1))
    done
    [[ "$count" -ge 10 ]] || die "only $count secret markers were looked for"
    printf 'secret_markers_only_in_clear %s\n' "$count"
    printf 'gateway_password_owner %s\n' "$(stat -c %u:%a "$scratch/secrets/secrets/nats_gateway_password")"
    verify_copy saved_audit "$audit_tool" "$scratch/state/audit.log"
    if [[ -n "$other" ]]; then
        ! age -d -i "$other" "$file" >"$scratch/none" 2>"$scratch/refusal" || die "another key opens the file"
        printf 'other_key refused: %s, %s bytes out\n' "$(head -n 1 "$scratch/refusal")" "$(stat -c %s "$scratch/none")"
    fi
}

systemd-detect-virt --quiet --vm || die "in a lab VM only"
[[ "$(id -u)" -eq 0 ]] || die "run as root"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
case "$MODE" in
run) prove_run ;;
killed) prove_killed "${2:?audit_tool}" ;;
open) prove_open "${2:?key}" "${3:?file}" "${4:?audit_tool}" "${5:-}" ;;
*) die "unknown mode" ;;
esac
