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
    run_script && [ "$(cat "$AGENT_CONF")" = "${AGENT_BASE}${SECTION%$'\n'}" ] && grep -q 'message of every container' "$HARNESS/last.out"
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

run_checks() {
    local value
    expect "a first run writes the section, the agent line stays, the privacy fact is printed" first_run_writes_section
    expect "no directory is refused by name and nothing is written" no_directory_refused
    expect "a rerun is byte-identical and calls no systemctl" rerun_changes_nothing
    expect "an existing section with enabled: false is kept" existing_section_kept
    expect "a quoted docker_logs key counts as the operator section" quoted_key_kept
    expect "a custom --containers-dir is written" custom_dir_written
    for value in '../x' '/a/../b' '/a/..' '-x' '/a/-x' 'relative/path' '/srv/other root/c' $'/a\nb' '/a;id' '/a$(id)' '/a b' ''; do
        expect "containers dir '${value//$'\n'/\\n}' is refused, nothing written" refused_dir "$value"
    done
    expect "a missing value or extra arguments are refused" refused_usage
    expect "linux.yaml keeps its owner and mode" owner_mode_kept
    expect "a held lock is refused by name" lock_held_refused
    expect "a lock directory another user could open is refused" lock_dir_open_refused
    expect "two concurrent runs leave one section and no temporary file" two_runs_one_section
    expect "a symlinked linux.yaml is refused and its target untouched" symlink_conf_refused
    expect "the Docker daemon configuration is never created" no_daemon_json_touched
    expect "the script never uses a shell -c or eval" static_no_shell_c
    expect "shellcheck is clean" static_shellcheck
}

mutant_is_caught() {
    local name="$1" pattern="$2" replacement="$3"
    local copy="$HARNESS/mutant-$name.sh"
    sed "s#$pattern#$replacement#" "$AGENT_DIR/docker-logs.sh" >"$copy"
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
    expect "mutant: the lock dropped is caught" mutant_is_caught no-lock '^"\$FLOCK_PROGRAM" -n 9 ||' ': ||'
    expect "mutant: the linux.yaml chmod dropped is caught" mutant_is_caught no-chmod 'chmod "\$agent_mode" "\$new_agent_conf"' ':'
else
    run_checks
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
