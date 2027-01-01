#!/bin/bash -p
# Usage: deploy/agent-linux/tests/docker-logs-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# R01CL5: checks of docker-logs.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with a stub systemctl that records every call.
# FILE_SCRIPT points the checks at a mutated copy, which must fail named checks; `mutants` runs the mutants and expects each to be caught.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_SCRIPT="${FILE_SCRIPT:-$AGENT_DIR/docker-logs.sh}"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

[ "$(id -u)" -eq 0 ] || { echo "docker-logs-test.sh needs root" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-docker-logs.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
chmod 0755 "$HARNESS"
readonly ROOT="$HARNESS/root"
readonly AGENT_CONF="$ROOT/etc/ostyr/linux.yaml"
readonly CALLS="$HARNESS/calls"
readonly AGENT_BASE=$'agent_file: /etc/ostyr/agent.yaml\njournal:\n  enabled: true\n'
readonly SECTION=$'docker_logs:\n  enabled: true\n  containers_dir: /var/lib/docker/containers\n'

make_root() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/etc/ostyr" "$ROOT/usr/bin" "$ROOT/run" "$ROOT/var/lib/docker/containers" "$ROOT/srv/other root/c"
    chmod -R 0755 "$ROOT"
    printf '%s' "$AGENT_BASE" >"$AGENT_CONF"
    : >"$CALLS"
    printf '#!/bin/bash\necho "systemctl $*" >>"%s"\n' "$CALLS" >"$ROOT/usr/bin/systemctl"
    chmod 0755 "$ROOT/usr/bin/systemctl"
}

run_script() {
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_SCRIPT" "$@" >"$HARNESS/last.out" 2>&1
}

untouched() {
    [ "$(cat "$AGENT_CONF")" = "${AGENT_BASE%$'\n'}" ]
}

first_run_writes_section() {
    make_root
    run_script && [ "$(cat "$AGENT_CONF")" = "${AGENT_BASE}${SECTION%$'\n'}" ] && grep -q 'message of every container' "$HARNESS/last.out" &&
        [ "$(tail -n 1 "$HARNESS/last.out")" = "docker-logs: to leave one service out, set docker_logs.exclude_names: [<Compose service>] in $AGENT_CONF (applied by live reload)" ]
}

no_directory_refused() {
    make_root
    rmdir "$ROOT/var/lib/docker/containers"
    ! run_script && grep -q 'Docker is not installed or uses another data root' "$HARNESS/last.out" && untouched && [ ! -e "$ROOT/run/ostyr-docker-logs" ]
}

rerun_changes_nothing() {
    make_root
    run_script || return 1
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    run_script && [ "$before" = "$(sha256sum <"$AGENT_CONF")" ] && [ ! -s "$CALLS" ] && grep -q 'was kept' "$HARNESS/last.out"
}

existing_section_kept() {
    make_root
    printf '%sdocker_logs:\n  enabled: false\n' "$AGENT_BASE" >"$AGENT_CONF"
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    run_script && [ "$before" = "$(sha256sum <"$AGENT_CONF")" ] && grep -q 'enabled: false' "$AGENT_CONF"
}

quoted_key_kept() {
    make_root
    printf '%s"docker_logs":\n  enabled: false\n' "$AGENT_BASE" >"$AGENT_CONF"
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    run_script && [ "$before" = "$(sha256sum <"$AGENT_CONF")" ]
}

custom_dir_written() {
    make_root
    mkdir -p "$ROOT/srv/docker/containers"
    run_script --containers-dir /srv/docker/containers && grep -qx '  containers_dir: /srv/docker/containers' "$AGENT_CONF"
}

refused_dir() {
    make_root
    case "$1" in /*) mkdir -p -- "$ROOT$1" 2>/dev/null || true ;; esac
    ! run_script --containers-dir "$1" && untouched && [ ! -e "$ROOT/run/ostyr-docker-logs" ]
}

refused_usage() {
    make_root
    ! run_script --containers-dir && ! run_script --containers-dir /a /b && ! run_script /var/lib/docker/containers && untouched
}

owner_mode_kept() {
    make_root
    chmod 0644 "$AGENT_CONF"
    chown 0:65534 "$AGENT_CONF"
    run_script && [ "$(stat -c '%a %u:%g' "$AGENT_CONF")" = "644 0:65534" ] && grep -q '^docker_logs:' "$AGENT_CONF"
}

lock_held_refused() {
    make_root
    mkdir -m 0700 "$ROOT/run/ostyr-docker-logs"
    (umask 077 && : >"$ROOT/run/ostyr-docker-logs/lock")
    exec 8>>"$ROOT/run/ostyr-docker-logs/lock"
    flock -n 8
    local status=0
    run_script || status=$?
    exec 8>&-
    [ "$status" -ne 0 ] && grep -q 'holds the lock' "$HARNESS/last.out" && untouched
}

lock_dir_open_refused() {
    make_root
    mkdir -m 0755 "$ROOT/run/ostyr-docker-logs"
    ! run_script && grep -q 'another user could take the lock' "$HARNESS/last.out" && untouched
}

two_runs_one_section() {
    make_root
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_SCRIPT" >"$HARNESS/a.out" 2>&1 &
    local first=$!
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_SCRIPT" >"$HARNESS/b.out" 2>&1 &
    local second=$!
    wait "$first" || true
    wait "$second" || true
    [ "$(grep -c '^docker_logs:' "$AGENT_CONF")" -eq 1 ] && [ -z "$(find "$ROOT/etc/ostyr" -name '.*' -type f)" ]
}

symlink_conf_refused() {
    make_root
    mv "$AGENT_CONF" "$HARNESS/real.yaml"
    ln -s "$HARNESS/real.yaml" "$AGENT_CONF"
    ! run_script && grep -q 'symbolic link' "$HARNESS/last.out" && [ "$(cat "$HARNESS/real.yaml")" = "${AGENT_BASE%$'\n'}" ]
}

no_daemon_json_touched() {
    make_root
    run_script && [ ! -e "$ROOT/etc/docker" ]
}

static_no_shell_c() {
    ! grep -Eq '(sh|bash)[ ]-c|eval ' "$FILE_SCRIPT"
}

static_shellcheck() {
    shellcheck -x "$FILE_SCRIPT" >"$HARNESS/last.out" 2>&1
}

not_root_refused() {
    make_root
    local status=0
    AGENT_INSTALL_ROOT="$ROOT" setpriv --reuid 65534 --regid 65534 --clear-groups "$FILE_SCRIPT" >"$HARNESS/last.out" 2>&1 || status=$?
    [ "$status" -ne 0 ] && grep -q 'run as root' "$HARNESS/last.out" && untouched && [ ! -e "$ROOT/run/ostyr-docker-logs" ]
}

conf_refused() {
    ! run_script && grep -q 'is not a regular root-owned file' "$HARNESS/last.out" && ! grep -rq 'docker_logs' "$ROOT/etc/ostyr"
}

conf_two_links_refused() {
    make_root
    ln "$AGENT_CONF" "$HARNESS/second-link.yaml"
    conf_refused
}

conf_wrong_owner_refused() {
    make_root
    chown 65534:0 "$AGENT_CONF"
    conf_refused
}

conf_group_writable_refused() {
    make_root
    chmod 0664 "$AGENT_CONF"
    conf_refused
}

conf_other_writable_refused() {
    make_root
    chmod 0646 "$AGENT_CONF"
    conf_refused
}

conf_not_regular_refused() {
    make_root
    rm -f "$AGENT_CONF"
    mknod "$AGENT_CONF" c 1 3
    chmod 0644 "$AGENT_CONF"
    conf_refused
}

conf_directory_not_directory_refused() {
    make_root
    rm -rf "$ROOT/etc/ostyr"
    : >"$ROOT/etc/ostyr"
    ! run_script && grep -q 'is not a root directory' "$HARNESS/last.out"
}

lock_dir_symlink_refused() {
    make_root
    mkdir -m 0700 "$HARNESS/elsewhere"
    ln -s "$HARNESS/elsewhere" "$ROOT/run/ostyr-docker-logs"
    ! run_script && grep -q 'is a symbolic link' "$HARNESS/last.out" && untouched && [ ! -e "$HARNESS/elsewhere/lock" ]
}

lock_file_symlink_refused() {
    make_root
    mkdir -m 0700 "$ROOT/run/ostyr-docker-logs"
    (umask 077 && : >"$HARNESS/elsewhere.lock")
    ln -s "$HARNESS/elsewhere.lock" "$ROOT/run/ostyr-docker-logs/lock"
    ! run_script && grep -q 'is a symbolic link' "$HARNESS/last.out" && untouched
}

lock_file_bad_refused() {
    make_root
    mkdir -m 0700 "$ROOT/run/ostyr-docker-logs"
    (umask 077 && : >"$ROOT/run/ostyr-docker-logs/lock")
    case "$1" in
        mode) chmod 0644 "$ROOT/run/ostyr-docker-logs/lock" ;;
        owner) chown 65534:0 "$ROOT/run/ostyr-docker-logs/lock" ;;
    esac
    ! run_script && grep -q 'is not a regular file owned by root with mode 600' "$HARNESS/last.out" && untouched
}

no_final_newline_gains_one() {
    make_root
    printf 'journal:\n  enabled: true' >"$AGENT_CONF"
    run_script && [ "$(cat "$AGENT_CONF")" = "journal:"$'\n'"  enabled: true"$'\n'"${SECTION%$'\n'}" ]
}

replaced_not_in_place() {
    make_root
    local before after
    before="$(stat -c %i "$AGENT_CONF")"
    run_script
    after="$(stat -c %i "$AGENT_CONF")"
    [ "$before" != "$after" ] && grep -q '^docker_logs:' "$AGENT_CONF"
}

long_dir_accepted() {
    make_root
    local name
    name="/$(printf 'a%.0s' {1..199})"
    mkdir -p "$ROOT$name"
    run_script --containers-dir "$name" && grep -qx "  containers_dir: $name" "$AGENT_CONF"
}

run_checks() {
    local value
    expect "a first run writes the section, the agent line stays, the privacy fact is printed" first_run_writes_section
    expect "no directory is refused by name and nothing is written" no_directory_refused
    expect "a rerun is byte-identical and calls no systemctl" rerun_changes_nothing
    expect "an existing section with enabled: false is kept" existing_section_kept
    expect "a quoted docker_logs key counts as the operator section" quoted_key_kept
    expect "a custom --containers-dir is written" custom_dir_written
    for value in '../x' '/a/../b' '/a/..' '-x' '/a/-x' 'relative/path' '/srv/other root/c' $'/a\nb' '/a;id' '/a$(id)' '/a b' '' "/$(printf 'a%.0s' {1..200})"; do
        expect "containers dir '${value//$'\n'/\\n}' is refused, nothing written" refused_dir "$value"
    done
    expect "a missing value or extra arguments are refused" refused_usage
    expect "linux.yaml keeps its owner and mode" owner_mode_kept
    expect "a held lock is refused by name" lock_held_refused
    expect "a lock directory another user could open is refused" lock_dir_open_refused
    expect "two concurrent runs leave one section and no temporary file" two_runs_one_section
    expect "a symlinked linux.yaml is refused and its target untouched" symlink_conf_refused
    expect "the Docker daemon configuration is never created" no_daemon_json_touched
    expect "a run by a user other than root is refused by name" not_root_refused
    expect "a linux.yaml with two links is refused" conf_two_links_refused
    expect "a linux.yaml with the wrong owner is refused" conf_wrong_owner_refused
    expect "a group-writable linux.yaml is refused" conf_group_writable_refused
    expect "an other-writable linux.yaml is refused" conf_other_writable_refused
    expect "a linux.yaml that is not a regular file is refused" conf_not_regular_refused
    expect "an /etc/ostyr that is not a directory is refused" conf_directory_not_directory_refused
    expect "a symlinked lock directory is refused" lock_dir_symlink_refused
    expect "a symlinked lock file is refused" lock_file_symlink_refused
    expect "a lock file with the wrong mode is refused" lock_file_bad_refused mode
    expect "a lock file with the wrong owner is refused" lock_file_bad_refused owner
    expect "a file with no final newline gains one before the section" no_final_newline_gains_one
    expect "linux.yaml is replaced by a new inode, never written in place" replaced_not_in_place
    expect "a containers dir of 200 bytes is accepted" long_dir_accepted
    expect "the script never uses a shell -c or eval" static_no_shell_c
    expect "shellcheck is clean" static_shellcheck
}

mutant_is_caught() {
    local name="$1" pattern="$2" replacement="$3"
    local copy="$HARNESS/mutant-$name.sh"
    sed "s@$pattern@$replacement@" "$AGENT_DIR/docker-logs.sh" >"$copy"
    if cmp -s "$copy" "$AGENT_DIR/docker-logs.sh"; then echo "mutant $name did not change the script" >&2; return 1; fi
    chmod 0755 "$copy"
    ! env "FILE_SCRIPT=$copy" "$TESTS_DIR/docker-logs-test.sh" >"$HARNESS/mutant-$name.out" 2>&1
}

if [ "${1:-}" = mutants ]; then
    expect "mutant: the existence check dropped is caught" mutant_is_caught no-exist '^\[ -d "\$DEST\$containers_dir" \] ||' ': ||'
    expect "mutant: an existing section overwritten is caught" mutant_is_caught overwrite 'if grep -Eq .*docker_logs.*; then' 'if false; then'
    expect "mutant: the dot-dot refusal dropped is caught" mutant_is_caught dotdot ' \&\& ! \[\[ "\$1" =~ \$DOTDOT_RE \]\]' ''
    expect "mutant: the leading dash refusal dropped is caught" mutant_is_caught dash ' \&\& \[\[ "\$1" != \*"/-"\* \]\]' ''
    expect "mutant: a restart on a no-op rerun is caught" mutant_is_caught restart '^echo "docker-logs: the message' '"$DEST/usr/bin/systemctl" restart x; echo "docker-logs: the message'
    expect "mutant: the way to leave a service out not printed is caught" mutant_is_caught no-exclude '^echo "docker-logs: to leave .*$' ':'
    expect "mutant: the lock dropped is caught" mutant_is_caught no-lock '^"\$FLOCK_PROGRAM" -n 9 ||' ': ||'
    expect "mutant: the linux.yaml chmod dropped is caught" mutant_is_caught no-chmod 'chmod "\$agent_mode" "\$new_agent_conf"' ':'
    expect "mutant: the root check dropped is caught" mutant_is_caught no-root '^\[ "\$(id -u)" -eq 0 \] ||' ': ||'
    expect "mutant: the link count check dropped is caught" mutant_is_caught no-links "\[ \"\$(stat -c '%u %h' \"\$1\")\" = \"0 1\" \]" '[ "$(stat -c %h "$1")" = "1" ]'
    expect "mutant: the owner check dropped is caught" mutant_is_caught no-owner "\[ \"\$(stat -c '%u %h' \"\$1\")\" = \"0 1\" \]" '[ "$(stat -c %u "$1")" = "0" ]'
    expect "mutant: the group and other write check dropped is caught" mutant_is_caught no-write 'eq 0 \]; } ||$' 'eq 0 ] || :; } ||'
    expect "mutant: the regular file check dropped is caught" mutant_is_caught no-regular '{ \[ -f "\$1" \] \&\& ' '{ '
    expect "mutant: the directory check dropped is caught" mutant_is_caught no-dir '{ \[ -d "\$1" \] \&\& ' '{ '
    expect "mutant: the lock directory link check dropped is caught" mutant_is_caught no-lockdir-link '^refuse_link "\$LOCK_DIR"$' ':'
    expect "mutant: the lock file link check dropped is caught" mutant_is_caught no-lockfile-link '^refuse_link "\$LOCK_FILE"$' ':'
    expect "mutant: the lock file owner and mode check dropped is caught" mutant_is_caught no-lockfile-mode '= "0:600" \]' '!= "" ]'
    expect "mutant: the final newline added dropped is caught" mutant_is_caught no-newline 'if \[ -n "\$(tail -c 1 "\$AGENT_CONF")" \]; then echo; fi;' ':;'
    expect "mutant: the replace in place is caught" mutant_is_caught in-place 'mv -fT "\$new_agent_conf" "\$AGENT_CONF"' 'cat "$new_agent_conf" >"$AGENT_CONF"'
    expect "mutant: the path length check dropped is caught" mutant_is_caught no-length '\[ "\${#1}" -le "\$MAX_PATH_BYTES" \] \&\& ' ''
    expect "mutant: the path length off by one is caught" mutant_is_caught length-off-by-one '-le "\$MAX_PATH_BYTES"' '-lt "$MAX_PATH_BYTES"'
else
    run_checks
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
