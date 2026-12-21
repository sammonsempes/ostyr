#!/bin/bash
# Usage: fetch-feeds-static-mutants.sh   (loads the two fetch-feeds checks of static-test.sh and runs them on mutated copies; each mutant must be refused)
root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d "$root/target/fetch-feeds-static.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/config"
failures=0
for name in fetch_feeds_cgroup_is_pinned fetch_feeds_sandbox_is_pinned fetch_feeds_is_pinned vuln_pins_lie_under_the_read_only_feeds_mount; do
    sed -n "/^${name}() {/,/^}/p" "$root/deploy/compose/tests/static-test.sh" >>"$work/functions.sh"
done
run() {
    local label="$1"
    (
        export COMPOSE_DIR="$work" CONFIG_DIR="$work/config"
        # shellcheck source=/dev/null
        source "$work/functions.sh"
        fetch_feeds_is_pinned && vuln_pins_lie_under_the_read_only_feeds_mount
    ) && result=pass || result=refused
    if [[ "$label" == unmutated && "$result" == pass ]] || [[ "$label" != unmutated && "$result" == refused ]]; then
        echo "ok: $label ($result)"
    else
        echo "FAIL: $label ($result)" >&2
        failures=$((failures + 1))
    fi
}
fresh() { cp "$root/deploy/compose/fetch-feeds.sh" "$work/fetch-feeds.sh"; cp "$root/deploy/compose/config/vuln.yaml" "$work/config/vuln.yaml"; cp "$root/deploy/compose/compose.yaml" "$work/compose.yaml"; }
fresh; run "unmutated"
fresh; sed -i 's|^    \[\[ "\$actual_md5" == "\$expected_md5" \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "md5 compare dropped"
fresh; sed -i 's|--max-redirs 0|--max-redirs 3|' "$work/fetch-feeds.sh"; run "redirects allowed"
fresh; sed -i 's|--tlsv1.2 --max-redirs 0|--tlsv1.2 -k --max-redirs 0|' "$work/fetch-feeds.sh"; run "-k added"
fresh; sed -i 's|^"\$FLOCK" -n .*$|true|' "$work/fetch-feeds.sh"; run "lock dropped"
fresh; sed -i 's|--reuid="\$FETCH_UID"|--reuid=0|' "$work/fetch-feeds.sh"; run "curl runs as root"
fresh; printf 'readonly EXTRA_URL=https://example.org/x\n' >>"$work/fetch-feeds.sh"; run "sixth URL const"
fresh; sed -i 's|^readonly KEV_URL=|KEV_URL=|' "$work/fetch-feeds.sh"; run "URL not a const"
fresh; sed -i 's| --max-time "\$max_time"||' "$work/fetch-feeds.sh"; run "max-time removed"
fresh; sed -i "s|^readonly EPSS_LOCATION_RE=.*\$|readonly EPSS_LOCATION_RE='^epss_scores-.*'|" "$work/fetch-feeds.sh"; run "EPSS location regex loosened"
fresh; sed -i '/^        \[\[ "\$digest" == "\$current_digest" \]\] || publish/{N;s/\(.*\)\n\(.*\)/\2\n\1/}' "$work/fetch-feeds.sh"; run "pin published before the archive"
fresh; printf '\n%s\n' 'root_read() { head -c 1 <"$STAGE_DIR/body"; }' >>"$work/fetch-feeds.sh"; run "root reads the stage"
fresh; printf '\n%s\n' 'root_test() { [[ -f "$STAGE_DIR/body" ]]; }' >>"$work/fetch-feeds.sh"; run "root tests a stage path"
fresh; sed -i 's|^            "\$SETSID" "\$SETPRIV"|            "$SETPRIV"|' "$work/fetch-feeds.sh"; run "setsid dropped"
fresh; sed -i 's|"\$TIMEOUT" -s KILL "\$seconds" ||' "$work/fetch-feeds.sh"; run "timeout dropped"
fresh; sed -i 's|ulimit -u "\$FETCH_PROCESS_LIMIT" ||' "$work/fetch-feeds.sh"; run "process limit dropped"
fresh; sed -i 's|^refuse_shared_uid .*$|true|' "$work/fetch-feeds.sh"; run "shared uid check dropped"
fresh; sed -i 's|sha256_file: /var/lib/ostyr-vuln-feeds/osv-debian.sha256|sha256_file: /var/lib/ostyr-vuln/osv-debian.sha256|' "$work/config/vuln.yaml"; run "pin in the writable state volume"
fresh; sed -i 's|sha256_file: /var/lib/ostyr-vuln-feeds/osv-ubuntu.sha256|sha256: "0000"|' "$work/config/vuln.yaml"; run "inline sha256 back"
fresh; sed -i 's|\./feeds:/var/lib/ostyr-vuln-feeds:ro|./feeds:/var/lib/ostyr-vuln-feeds|' "$work/compose.yaml"; run "feeds mount writable"
fresh; sed -i 's|ulimit -u "\$FETCH_PROCESS_LIMIT"|ulimit -S -u "$FETCH_PROCESS_LIMIT"|' "$work/fetch-feeds.sh"; run "hard limits dropped"
fresh; sed -i 's| --no-new-privs||g' "$work/fetch-feeds.sh"; run "no-new-privs dropped"
fresh; sed -i 's|^    if reap_leaf; then$|    if true; then|' "$work/fetch-feeds.sh"; run "cleanup removes the stage unconditionally"
fresh; sed -i 's|^readonly HEADER_CAP_BYTES=4096$|readonly HEADER_CAP_BYTES=60000|' "$work/fetch-feeds.sh"; run "header cap raised"
fresh; printf '\n%s\n' 'root_cat() { cat "$STAGE_DIR/headers"; }' >>"$work/fetch-feeds.sh"; run "root cats the stage"
fresh; printf '\n%s\n' 'root_grep() { grep -c x "$STAGE_DIR/headers"; }' >>"$work/fetch-feeds.sh"; run "root greps the stage"
fresh; sed -i 's|run_capped "\$HEADER_TIMEOUT_SECONDS" "\$DEV_NULL" "\$HEADERS_FILE" "\$HEADER_CAP_BYTES" "\$HEAD" -c "\$HEADER_CAP_BYTES" "\$STAGE_DIR/headers" \\|"$HEAD" -c "$HEADER_CAP_BYTES" "$STAGE_DIR/headers" >"$HEADERS_FILE" \\|' "$work/fetch-feeds.sh"; run "headers copied by root"
fresh; sed -i 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD" -c "\$ERROR_CAP_BYTES"/| "$HEAD" -c "$ERROR_CAP_BYTES"/' "$work/fetch-feeds.sh"; run "stderr reader timeout dropped"
fresh; sed -i 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD" -c "\$((cap + 1))"/| "$HEAD" -c "$((cap + 1))"/' "$work/fetch-feeds.sh"; run "body reader timeout dropped"
fresh; sed -i 's/^        cgroup_kill || true$/        true/' "$work/fetch-feeds.sh"; run "watchdog kill dropped"
fresh; sed -i 's/"\$TIMEOUT" -s KILL "\$PGREP_SECONDS" "\$PGREP"/"$PGREP"/' "$work/fetch-feeds.sh"; run "pgrep timeout dropped"
fresh; sed -i 's/clean "\$TIMEOUT" -s KILL "\$DOCKER_RELOAD_SECONDS" "\$DOCKER"/clean "$DOCKER"/' "$work/fetch-feeds.sh"; run "docker timeout dropped"
fresh; sed -i '/cgroup\.procs" || exit 1$/d' "$work/fetch-feeds.sh"; run "placement dropped"
fresh; sed -i 's|"\$BASHPID" >"\$CGROUP_LEAF|"$$" >"$CGROUP_LEAF|' "$work/fetch-feeds.sh"; run "placement by the root pid"
fresh; sed -i 's|cgroup\.procs" \|\| exit 1$|cgroup.procs"|' "$work/fetch-feeds.sh"; run "placement unchecked"
fresh; sed -i 's|^readonly CGROUP_FS_TYPE=cgroup2fs$|readonly CGROUP_FS_TYPE=tmpfs|' "$work/fetch-feeds.sh"; run "file system type changed"
fresh; sed -i 's|^readonly CGROUP_ROOT=/sys/fs/cgroup$|readonly CGROUP_ROOT=/run/cgroup|' "$work/fetch-feeds.sh"; run "cgroup root moved"
fresh; sed -i 's|^    \[\[ "\$type" == "\$CGROUP_FS_TYPE" \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "file system type unchecked"
fresh; sed -i 's|^    check_directory "\$CGROUP_PARENT" .*$|    true|' "$work/fetch-feeds.sh"; run "cgroup parent unchecked"
fresh; sed -i 's|^    \[\[ -e "\$CGROUP_LEAF/cgroup.kill" \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "cgroup.kill presence unchecked"
fresh; sed -i "s|^    grep -qx 'populated 0' .*\$|    true|" "$work/fetch-feeds.sh"; run "populated unchecked"
fresh; sed -i 's|^    leaf_gone \&\& ! fetch_uid_has_processes$|    leaf_gone|' "$work/fetch-feeds.sh"; run "processes outside the leaf unchecked"
fresh; sed -i 's|^    reap_leaf \|\| failed=1$|    true|' "$work/fetch-feeds.sh"; run "leaf not reaped after a child"
fresh; sed -i 's|^    new_leaf \|\| return 1$|    true|' "$work/fetch-feeds.sh"; run "no leaf per child"
fresh; printf '\n%s\n' 'sweep_kill() { kill -KILL -1; }' >>"$work/fetch-feeds.sh"; run "a kill of every process"
fresh; printf '\n%s\n' 'sweep_pkill() { pkill -KILL -u 61199; }' >>"$work/fetch-feeds.sh"; run "a pkill by uid"
fresh; sed -i 's| --ipc||' "$work/fetch-feeds.sh"; run "ipc namespace dropped"
fresh; sed -i 's| --propagation private||' "$work/fetch-feeds.sh"; run "propagation private dropped"
fresh; sed -i 's|size=\$SANDBOX_TMPFS_SIZE,||' "$work/fetch-feeds.sh"; run "tmpfs size dropped"
fresh; sed -i 's|nr_inodes=\$SANDBOX_TMPFS_INODES,||' "$work/fetch-feeds.sh"; run "tmpfs inodes dropped"
fresh; sed -i 's|^readonly SANDBOX_TARGETS=.*$|readonly SANDBOX_TARGETS=(/tmp /var/tmp /dev/shm)|' "$work/fetch-feeds.sh"; run "run lock not covered"
fresh; sed -i 's|^    \[\[ "\$(sandbox_mount_type "\$MQUEUE_TARGET")" == mqueue \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "mqueue type unchecked"
fresh; sed -i 's|^    sandbox_preflight \|\| return 1$|    true|' "$work/fetch-feeds.sh"; run "preflight dropped"
fresh; sed -i 's|^    \[\[ -z "\$unexpected" \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "unexpected writable directory ignored"
fresh; sed -i 's|^\[\[ "\${1:-}" != "\$SANDBOX_MODE" \]\] .*$|true|; s|^trap cleanup EXIT$|trap cleanup EXIT; [[ "${1:-}" != "$SANDBOX_MODE" ]] \|\| sandbox_child "$@" \|\| exit 1|' "$work/fetch-feeds.sh"; run "sandbox dispatch after the trap"
fresh; sed -i 's|^readonly UNSHARE=.*$|readonly UNSHARE=unshare|' "$work/fetch-feeds.sh"; run "unshare by name"
[[ "$failures" -eq 0 ]]
