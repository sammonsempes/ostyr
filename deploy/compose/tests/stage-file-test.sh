#!/usr/bin/env bash
# Usage: sudo stage-file-test.sh [path to init.sh]
# Loads only the stage_file, link_set, unlink_published and check_present functions of init.sh (the ancestor walk never runs) and checks the descriptor layer.
set -euo pipefail

init_source="$(readlink -f "${1:-$(dirname "${BASH_SOURCE[0]}")/../init.sh}")"
mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
work="$(mktemp -d "${CARGO_TARGET_DIR:-$PWD/target}/stage-file-test.XXXXXX")"
readonly init_source work
trap 'rm -rf "$work"' EXIT
failures=0
swap_at=none

# The attacker of the staging: the first chmod or chown after swap_at names it finds the file replaced.
chmod() {
    if [[ "$swap_at" == chmod ]]; then
        swap_at=none
        rm "$scratch/a"
        printf 'evil' >"$scratch/a"
    fi
    command chmod "$@"
}

chown() {
    if [[ "$swap_at" == chown ]]; then
        swap_at=none
        mv "$scratch/a" "$work/original"
        ln -s "$work/decoy" "$scratch/a"
    fi
    command chown "$@"
}

chmod 0700 "$work"

check() {
    if [[ "$2" == "$3" ]]; then
        printf 'ok: %s\n' "$1"
    else
        printf 'FAIL: %s (got %s, want %s)\n' "$1" "$2" "$3" >&2
        failures=$((failures + 1))
    fi
}

for function_name in stage_file close_staged link_set unlink_published check_present expected_owner expected_mode is_present; do
    sed -n "/^${function_name}() {/,/^}/p" "$init_source" >>"$work/functions.sh"
done
readonly SERVICE_UID=65532
readonly TLS_FILES=(a b)
readonly publish_names=(a b)
export LC_ALL=C
source "$work/functions.sh"
check "test list of names" "${TLS_FILES[*]}" "a b"
check "test list of published names" "${publish_names[*]}" "a b"

reset() {
    rm -rf "$work/scratch" "$work/secrets" "$work/decoy" "$work/original" "$work/second-name"
    mkdir "$work/scratch" "$work/secrets"
    SECRETS_DIR="$work/secrets"
    scratch="$work/scratch"
    declare -gA staged_inode=()
    linked_names=()
    staged_descriptors=()
    for name in a b; do
        printf 'x' >"$scratch/$name"
        chmod 0644 "$scratch/$name"
    done
    printf 'decoy' >"$work/decoy"
    chmod 0644 "$work/decoy"
}

reset
stage_file a 0600 "$SERVICE_UID:$SERVICE_UID"
check 'mode set through the descriptor' "$(stat -c %a "$scratch/a")" 600
check 'owner set through the descriptor' "$(stat -c %u:%g "$scratch/a")" "$SERVICE_UID:$SERVICE_UID"
check 'inode recorded for the staged file' "${staged_inode[a]}" "$(stat -c %d:%i "$scratch/a")"
check 'the staged descriptor stays open' "$(stat -L -c %d:%i "/proc/self/fd/${staged_descriptors[0]}")" "${staged_inode[a]}"
close_staged
check 'close_staged empties the list' "${#staged_descriptors[@]}" 0

reset
swap_at="chmod"
stage_file a 0644 0:0
check 'the file was replaced during staging' "$swap_at" none
stage_file b 0644 0:0
status=0
link_set || status=$?
check 'a name replaced during staging is refused (record from the descriptor)' "$status" 1
check 'nothing was published after the replacement' "$(find "$SECRETS_DIR" -mindepth 1 | wc -l)" 0

reset
stage_file a 0644 0:0
stage_file b 0644 0:0
rm "$scratch/b"
printf 'evil' >"$scratch/b"
status=0
link_set || status=$?
check 'rm plus create of a scratch name is refused' "$status" 1
check 'the first name was linked before the refusal' "${linked_names[*]}" a
unlink_published
check 'the first link is removed again after rm plus create' "$(find "$SECRETS_DIR" -mindepth 1 | wc -l)" 0

reset
swap_at="chown"
stage_file a 0600 "$SERVICE_UID:$SERVICE_UID"
check 'the file was swapped for a link during staging' "$swap_at" none
check 'a swapped-in link target keeps its owner' "$(stat -c %u:%g "$work/decoy")" 0:0
check 'a swapped-in link target keeps its mode' "$(stat -c %a "$work/decoy")" 644
check 'the original file got the owner' "$(stat -c %u:%g "$work/original")" "$SERVICE_UID:$SERVICE_UID"
check 'the original file got the mode' "$(stat -c %a "$work/original")" 600

reset
stage_file a 0644 0:0
stage_file b 0644 0:0
printf 'evil' >"$scratch/b.new"
mv "$scratch/b.new" "$scratch/b"
status=0
link_set || status=$?
check 'link_set refuses a swapped scratch name' "$status" 1
check 'the first name was linked' "${linked_names[*]}" a
unlink_published
check 'the first link is removed again' "$(find "$SECRETS_DIR" -mindepth 1 | wc -l)" 0

reset
stage_file a 0644 0:0
stage_file b 0644 0:0
rm "$scratch/b"
ln -s "$work/decoy" "$scratch/b"
status=0
link_set || status=$?
check 'link_set refuses a symlink in the scratch' "$status" 1
unlink_published

reset
stage_file a 0644 0:0
stage_file b 0644 0:0
link_set
check 'link_set publishes both names' "${linked_names[*]}" 'a b'

reset
printf 'x' >"$SECRETS_DIR/a"
chmod 0600 "$SECRETS_DIR/a"
status=0
(check_present a 2>"$work/err") || status=$?
check 'check_present accepts a single link' "$status" 0
ln "$SECRETS_DIR/a" "$work/second-name"
status=0
(check_present a 2>"$work/err") || status=$?
check 'check_present refuses a second hard link' "$status" 1
check 'the refusal names the file' "$(grep -c "$SECRETS_DIR/a has more than one hard link, remove it and rerun" "$work/err")" 1

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
