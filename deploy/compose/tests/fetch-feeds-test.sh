#!/usr/bin/env bash
# Usage: sudo fetch-feeds-test.sh [mutants]
# Runs a copy of fetch-feeds.sh in a scratch directory under target/ against a stub curl (fixtures with and without a good x-goog-hash), a stub setpriv, a stub reload.sh and a scratch directory standing for the cgroup v2 root (stub mkdir, rmdir and tee).
# The read-only call of the sandbox is never made: a stub perl runs the program of the script with syscall() replaced by a double that edits a table standing for /proc/self/mountinfo, which the mount stub edits too.
# `STAMP_ONLY=1` stops after the checks of the stamp. `SANDBOX_ONLY=1` runs only the first runs, the error output cases and the sandbox cases. `mutants` runs the same checks against copies with one guard removed; each copy must fail at least one check.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$(dirname "$TESTS_DIR")/fetch-feeds.sh"
readonly TESTS_DIR SCRIPT
readonly FETCH_FEEDS_MUTANTS=(
    stamp_dropped
    stamp_after_a_failure
    stamp_before_the_lock
    stamp_follows_a_link
    stamp_failure_ignored
    md5_compare_dropped
    md5_header_optional
    status_unchecked
    symlink_destination_allowed
    lock_dropped
    rerun_rewrites
    cap_unchecked
    location_unchecked
    max_time_dropped
    location_loosened
    setsid_dropped
    lock_fd_inherited
    watchdog_dropped
    uid_check_dropped
    timeout_dropped
    cleanup_before_lock
    hard_limits_dropped
    no_new_privs_dropped
    cleanup_rm_unconditional
    placement_dropped
    placement_root_pid
    placement_unchecked
    leaf_kill_dropped
    leaf_kill_unchecked
    leaf_empty_unchecked
    leaf_rmdir_ignored
    leaf_reap_after_child_dropped
    new_stage_guard_dropped
    stale_leaf_kept
    mkdir_failure_ignored
    kill_file_check_dropped
    fs_type_unchecked
    parent_unchecked
    outside_check_dropped
    watchdog_kill_dropped
    header_cap_raised
    reader_timeout_dropped
    reader_grace_dropped
    pgrep_timeout_dropped
    reload_timeout_dropped
    reload_not_called
    reload_failure_ignored
    pgrep_timeout_masked
    sandbox_dropped
    ipc_dropped
    propagation_dropped
    mqueue_mount_dropped
    tmpfs_size_dropped
    tmpfs_inodes_dropped
    tmpfs_mount_unchecked
    mqueue_type_unchecked
    preflight_dropped
    preflight_times_1000
    perl_check_dropped
    readonly_call_dropped
    readonly_call_ignored
    readonly_die_dropped
    readonly_not_recursive
    readonly_after_private
    shared_check_dropped
    shared_master_ignored
    shared_reads_source
    shared_after_call
    namespaces_unreadable_ignored
    table_check_dropped
    table_check_preflight_only
    table_check_before_mqueue
    table_root_unchecked
    table_unknown_line_ignored
    table_superblock_read
    table_option_substring
    table_target_prefix
    table_target_unquoted
    table_unlisted_ignored
    table_count_any
    table_count_two
    table_count_none
    table_empty_accepted
    table_unreadable_ignored
    mounts_bound_dropped
    mounts_bound_boundary
    mounts_bound_times_1000
    stage_bind_dropped
    stage_remount_dropped
    stage_not_listed
    stage_bind_ignored
    stage_remount_ignored
    stage_remount_without_bind
    stage_after_preflight
    error_drop_removed
    error_drop_deadline_dropped
    error_drop_ends_early
    error_reader_ignored
    error_readers_ignored
    child_status_141_accepted
    child_status_137_accepted
    error_cap_times_1000
    dispatch_after_trap
    unshare_check_dropped
    mount_check_dropped
    lock_target_dropped
    unshare_cwd_kept
    sandbox_cwd_kept
    sandbox_cwd_unchecked
    new_namespace_unchecked
    key_symlink_allowed
    key_type_unchecked
    key_owner_unchecked
    key_links_unchecked
    key_owner_only_unchecked
    key_mode_unchecked
    key_size_unchecked
    key_nul_unchecked
    key_grammar_unchecked
    key_lf_kept
    secrets_mode_unchecked
    absent_key_refused
    politeness_dropped
    politeness_future_skips
    politeness_boundary
    header_line_unchecked
    otx_next_unchecked
    otx_limit_dropped
    otx_length_unchecked
    otx_has_next_dropped
    otx_expected_arg_dropped
    otx_verdict_unchecked
    otx_verdict_last_unchecked
    otx_verdict_more_as_last
    secrets_dir_after_absence
    secrets_missing_is_failure
    otx_page_cap_dropped
    otx_document_cap_dropped
    otx_deadline_dropped
    otx_deadline_not_applied
    otx_object_unchecked
    otx_date_unchecked
    curl_text_not_withheld
    descriptors_kept
    intel_sends_hup
    intel_unchanged_rewrites
    intel_pin_unchecked
    otx_key_header_dropped
    jq_absence_unchecked
    intel_dir_unchecked
    tf_shape_unchecked
    tf_start_unchecked
    tf_end_unchecked
    tf_entry_count_loosened
    tf_comment_allowed
    tf_shape_after_inflate
    tf_gzip_status_ignored
    tf_cap_times_1000
    tf_zip_cap_times_1000
    tf_max_time_times_1000
    tf_cap_message_other_value
    tf_cap_message_dropped
    tf_cap_message_always
    tf_header_unchecked
    tf_header_after_publish
    tf_publishes_the_zip
    tf_status_unchecked
    tf_stamp_before_publish
    tf_stamp_dropped
    tf_polite_name_urlhaus
    tf_display_url_with_key
    tf_absent_key_fails
    tf_key_failure_ignored
    tf_intel_dir_unchecked
    tf_file_destination_unchecked
    tf_pin_destination_unchecked
    tf_polite_dropped
    tf_download_status_ignored
)
readonly TF_ZIP_CAP=400000
readonly TF_CAP=300000
readonly SMALL_CAP=2048
readonly HANG_GUARD_SECONDS=300
readonly PAGED_HANG_GUARD_SECONDS=900
readonly CHILD_GUARD_SECONDS=60
readonly PAGED_TOTAL_SECONDS=600
readonly READER_GRACE=4
readonly MOUNTS_BOUND=8192

mutant_expression() {
    case "$1" in
    stamp_dropped) printf '%s' 's/^stamp_run || exit 1$/true/' ;;
    stamp_after_a_failure) printf '%s' 's/^if \[\[ "\$failures" -ne 0 \]\]; then$/stamp_run; &/' ;;
    stamp_before_the_lock) printf '%s' 's/^"\$FLOCK" -n .*$/stamp_run; &/' ;;
    stamp_follows_a_link) printf '%s' 's/>"\$STAMP_FILE\.new" && mv -fT -- "\$STAMP_FILE\.new" "\$STAMP_FILE"/>"$STAMP_FILE"/' ;;
    stamp_failure_ignored) printf '%s' 's/^stamp_run || exit 1$/stamp_run || true/' ;;
    md5_compare_dropped) printf '%s' 's/^    \[\[ "\$actual_md5" == "\$expected_md5" \]\] || .*$/    true/' ;;
    md5_header_optional) printf '%s' 's/\[\[ -n "\$tokens" \]\] || {.*$/true/; s/\[\[ "\${#md5s\[@\]}" -eq 1 \]\] || {.*$/true/; s/^    md5="\${md5s\[0\]}"$/    md5="${md5s[0]:-}"/' ;;
    status_unchecked) printf '%s' 's/^    \[\[ "\$lines" == 1 \]\] \&\& grep -qE .*$/    true/' ;;
    symlink_destination_allowed) printf '%s' 's/^    if \[\[ -e "\$1" || -L "\$1" \]\] \&\& ! check_file "\$1"; then$/    if false; then/' ;;
    lock_dropped) printf '%s' 's/^"\$FLOCK" -n .*$/true/' ;;
    rerun_rewrites) printf '%s' 's/^    if \[\[ "\$digest" == "\$current_digest" \&\& "\$digest" == "\$current_pin" \]\]; then$/    if false; then/; s/^    if \[\[ -f "\$destination" \]\] \&\& cmp -s .*$/    if false; then/' ;;
    cap_unchecked) printf '%s' 's/^    (( size <= cap )) || .*$/    true/' ;;
    location_unchecked) printf '%s' 's/^    \[\[ "\$count" == 1 \&\& "\$locations" =~ \$EPSS_LOCATION_RE \]\] || .*$/    true/' ;;
    max_time_dropped) printf '%s' 's/ --max-time "\$max_time"//' ;;
    location_loosened) printf '%s' "s/^readonly EPSS_LOCATION_RE=.*\$/readonly EPSS_LOCATION_RE='^epss_scores-.*'/" ;;
    setsid_dropped) printf '%s' 's/^            "\$SETSID" "\$SETPRIV"/            "$SETPRIV"/' ;;
    lock_fd_inherited) printf '%s' 's/^        exec {lock_descriptor}>&-$/        true/; s/(exec {lock_descriptor}>&-; /(/' ;;
    watchdog_dropped) printf '%s' 's/local budget=\$(( \$1 + WATCHDOG_GRACE_SECONDS ))/local budget=100000/' ;;
    placement_dropped) printf '%s' '/cgroup\.procs" || exit 1$/d' ;;
    placement_root_pid) printf '%s' 's/"\$BASHPID" >"\$CGROUP_LEAF/"$$" >"$CGROUP_LEAF/' ;;
    placement_unchecked) printf '%s' 's/cgroup\.procs" || exit 1$/cgroup.procs"/' ;;
    leaf_kill_dropped) printf '%s' 's/^    cgroup_kill || { complain "cannot write.*$/    true/' ;;
    leaf_kill_unchecked) printf '%s' 's/^    cgroup_kill || { complain "cannot write.*$/    cgroup_kill || true/' ;;
    leaf_empty_unchecked) printf '%s' "s/^    grep -qx 'populated 0' .*\$/    true/" ;;
    leaf_rmdir_ignored) printf '%s' 's/cgroup_empty \&\& "\$RMDIR" -- "\$CGROUP_LEAF" >"\$DEV_NULL" 2>&1;/cgroup_empty;/' ;;
    leaf_reap_after_child_dropped) printf '%s' 's/^    reap_leaf || failed=1$/    true/' ;;
    new_stage_guard_dropped) printf '%s' '/^new_stage() {$/{n;s/.*/    true/}' ;;
    stale_leaf_kept) printf '%s' '/^new_leaf() {$/{n;s/.*/    true/}' ;;
    mkdir_failure_ignored) printf '%s' 's/ || { complain "cannot create \$CGROUP_LEAF"; return 1; }/ || true/' ;;
    kill_file_check_dropped) printf '%s' 's/^    \[\[ -e "\$CGROUP_LEAF\/cgroup.kill" \]\] || .*$/    true/' ;;
    fs_type_unchecked) printf '%s' 's/^    \[\[ "\$type" == "\$CGROUP_FS_TYPE" \]\] || .*$/    true/' ;;
    parent_unchecked) printf '%s' 's/^    check_directory "\$CGROUP_PARENT" || .*$/    true/' ;;
    outside_check_dropped) printf '%s' 's/^    leaf_gone \&\& ! fetch_uid_has_processes$/    leaf_gone/' ;;
    watchdog_kill_dropped) printf '%s' 's/^        cgroup_kill || true$/        true/' ;;
    uid_check_dropped) printf '%s' 's/^refuse_shared_uid || exit 1$/true/' ;;
    timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$seconds" //' ;;
    cleanup_before_lock) printf '%s' 's/^prepare_lock || exit 1$/prepare_lock || exit 1; trap cleanup EXIT; prepare_directories || exit 1/' ;;
    hard_limits_dropped) printf '%s' 's/ulimit -u "\$FETCH_PROCESS_LIMIT" -f "\$HEADER_FSIZE_BLOCKS"/ulimit -S -u "$FETCH_PROCESS_LIMIT" -f "$HEADER_FSIZE_BLOCKS"/' ;;
    no_new_privs_dropped) printf '%s' 's/ --no-new-privs//g' ;;
    cleanup_rm_unconditional) printf '%s' 's/^    if reap_leaf; then$/    if true; then/' ;;
    reader_timeout_dropped) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD"/| "$HEAD"/g' ;;
    reader_grace_dropped) printf '%s' 's/^    reader_seconds=.*$/    reader_seconds=$seconds/' ;;
    pgrep_timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$PGREP_SECONDS" "\$PGREP"/"$PGREP"/' ;;
    reload_timeout_dropped) printf '%s' 's/clean "\$TIMEOUT" -s KILL "\$RELOAD_SECONDS" "\$RELOAD"/clean "$RELOAD"/' ;;
    reload_not_called) printf '%s' 's/"\$RELOAD" vuln/"$TRUE_BIN"/' ;;
    reload_failure_ignored) printf '%s' 's/ || { complain "reload.sh vuln failed.*$/ || true/' ;;
    pgrep_timeout_masked) printf '%s' 's/^    \[\[ "\$status" -ne 1 \]\]$/    [[ "$status" -eq 0 ]]/' ;;
    sandbox_dropped) printf '%s' 's/ "\$UNSHARE" --mount --ipc --propagation private -- "\$BASH_BIN" -p "\$SELF" "\$SANDBOX_MODE" -- \\$/ \\/; s/^            "\$SETSID"/            "$SETSID"/' ;;
    ipc_dropped) printf '%s' 's/--mount --ipc --propagation/--mount --propagation/' ;;
    propagation_dropped) printf '%s' 's/--ipc --propagation private -- "\$BASH_BIN"/--ipc -- "$BASH_BIN"/' ;;
    mqueue_mount_dropped) printf '%s' 's/^    "\$MOUNT" -n -t mqueue .*$/    true/' ;;
    tmpfs_size_dropped) printf '%s' 's/size=\$SANDBOX_TMPFS_SIZE,//' ;;
    tmpfs_inodes_dropped) printf '%s' 's/nr_inodes=\$SANDBOX_TMPFS_INODES,//' ;;
    tmpfs_mount_unchecked) printf '%s' 's/^        \[\[ "\$(sandbox_mount_type "\$target")" == tmpfs \]\] .*$/        true/' ;;
    mqueue_type_unchecked) printf '%s' 's/^    \[\[ "\$(sandbox_mount_type "\$MQUEUE_TARGET")" == mqueue \]\] .*$/    true/' ;;
    preflight_dropped) printf '%s' 's/^    sandbox_preflight || return 1$/    true/' ;;
    preflight_times_1000) printf '%s' 's/run_capped "\$PREFLIGHT_SECONDS"/run_capped "$((PREFLIGHT_SECONDS * 1000))"/' ;;
    perl_check_dropped) printf '%s' 's/ \&\& -x "\$PERL" \]\]/ ]]/' ;;
    readonly_call_dropped) printf '%s' '/^    clean "\$PERL" -e /d' ;;
    readonly_call_ignored) printf '%s' 's/^    clean "\$PERL" -e "\$READONLY_PROGRAM" || .*$/    clean "$PERL" -e "$READONLY_PROGRAM" || true/' ;;
    readonly_die_dropped) printf '%s' '/^readonly READONLY_PROGRAM=/s/ \$done == 0 or die .*$/'"'"'/' ;;
    readonly_not_recursive) printf '%s' '/^readonly READONLY_PROGRAM=/s/0x8000/0/' ;;
    readonly_after_private) printf '%s' '/^    clean "\$PERL" -e /{h;d};/^    "\$MOUNT" -n -t mqueue /{G}' ;;
    shared_check_dropped) printf '%s' 's/^    refuse_shared_mounts || return 1$/    true/' ;;
    shared_master_ignored) printf '%s' 's/^readonly SHARED_MOUNT_RE=.*$/readonly SHARED_MOUNT_RE=" (shared):"/' ;;
    shared_reads_source) printf '%s' 's/\[\[ ! "\${line%% - \*}" =~/[[ ! "$line" =~/' ;;
    shared_after_call) printf '%s' '/^    refuse_shared_mounts || return 1$/{h;d};/^    clean "\$PERL" -e /{G}' ;;
    namespaces_unreadable_ignored) printf '%s' 's/ || { complain "cannot read the mount namespaces.*$/ || true/' ;;
    table_check_dropped) printf '%s' 's/^    require_private_mounts "\${writable\[@\]}" || return 1$/    true/' ;;
    table_check_preflight_only) printf '%s' 's/^    require_private_mounts "\${writable\[@\]}" || return 1$/    [[ "${*: -1}" != "$TRUE_BIN" ]] || require_private_mounts "${writable[@]}" || return 1/' ;;
    table_check_before_mqueue) printf '%s' '/^    require_private_mounts "/d;s/^    "\$MOUNT" -n -t mqueue /    require_private_mounts "${writable[@]}" || return 1\n&/' ;;
    table_root_unchecked) printf '%s' 's/^    (( root_is_readonly == 1 )) || .*$/    true/' ;;
    table_unknown_line_ignored) printf '%s' 's/^        \[\[ "\$line" =~ \$MOUNT_LINE_RE \]\] || .*$/        [[ "$line" =~ $MOUNT_LINE_RE ]] || continue/' ;;
    table_superblock_read) printf '%s' 's/^        options="\${BASH_REMATCH\[2\]}"$/        options="${line##* }"/' ;;
    table_option_substring) printf '%s' 's/\[\[ ",\$options," == \*,ro,\* \]\]/[[ "$options" == *ro* ]]/' ;;
    table_target_prefix) printf '%s' 's/^        \[\[ "\$entry" != "\$wanted" \]\] || unlisted=0$/        [[ "$wanted" != "$entry"* ]] || unlisted=0/' ;;
    table_target_unquoted) printf '%s' 's/^        \[\[ "\$entry" != "\$wanted" \]\] || unlisted=0$/        [[ "$entry" != $wanted ]] || unlisted=0/' ;;
    table_unlisted_ignored) printf '%s' '/^            complain "a mount is still writable/,/^            return 1$/c\            true' ;;
    table_count_any) printf '%s' 's/^        (( count == 1 )) || .*$/        true/' ;;
    table_count_two) printf '%s' 's/^        (( count == 1 )) /        (( count >= 1 )) /' ;;
    table_count_none) printf '%s' 's/^        (( count == 1 )) /        (( count <= 1 )) /' ;;
    table_empty_accepted) printf '%s' 's/^    (( \${#mount_lines\[@\]} > 0 )) || .*$/    true/' ;;
    table_unreadable_ignored) printf '%s' 's/ <"\$MOUNTINFO" || .*$/ <"$MOUNTINFO" || true/' ;;
    mounts_bound_dropped) printf '%s' 's/^    (( \${#mount_lines\[@\]} <= MAX_MOUNTS )) || .*$/    true/' ;;
    mounts_bound_boundary) printf '%s' 's/^    (( \${#mount_lines\[@\]} <= MAX_MOUNTS )) /    (( ${#mount_lines[@]} < MAX_MOUNTS )) /' ;;
    mounts_bound_times_1000) printf '%s' 's/^readonly MAX_MOUNTS=8192$/readonly MAX_MOUNTS=8192000/' ;;
    stage_bind_dropped) printf '%s' '/^        "\$MOUNT" -n --bind /d;/^        "\$MOUNT" -n -o remount,bind,rw/d' ;;
    stage_remount_dropped) printf '%s' '/^        "\$MOUNT" -n -o remount,bind,rw/d' ;;
    stage_not_listed) printf '%s' '/^        writable+=("\$STAGE_DIR")$/d' ;;
    stage_bind_ignored) printf '%s' 's/^\(        "\$MOUNT" -n --bind "\$STAGE_DIR" "\$STAGE_DIR"\) || .*$/\1 || true/' ;;
    stage_remount_ignored) printf '%s' 's/^\(        "\$MOUNT" -n -o remount,bind,rw,nosuid,nodev,noexec none "\$STAGE_DIR"\) || .*$/\1 || true/' ;;
    stage_remount_without_bind) printf '%s' 's/remount,bind,rw/remount,rw/' ;;
    stage_after_preflight) printf '%s' '/^    new_stage || return 1$/{N;s/^\(    new_stage || return 1\)\n\(    sandbox_preflight || return 1\)$/\2\n\1/}' ;;
    error_drop_removed) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$TEE" -p "\$DEV_NULL" |/|/' ;;
    error_drop_deadline_dropped) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$TEE" -p/| "$TEE" -p/' ;;
    error_drop_ends_early) printf '%s' 's/"\$TEE" -p "\$DEV_NULL" |/"$TEE" "$DEV_NULL" |/' ;;
    error_reader_ignored) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$TEE" -p "\$DEV_NULL" |/| { "$TIMEOUT" -s KILL "$reader_seconds" "$TEE" -p "$DEV_NULL" || true; } |/' ;;
    error_readers_ignored) printf '%s' 's/| \("\$TIMEOUT" -s KILL "\$reader_seconds" "\$TEE" -p "\$DEV_NULL"\) | \("\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD" -c "\$ERROR_CAP_BYTES" >"\$ERROR_FILE"\); }/| { \1 || true; } | { \2 || true; }; }/' ;;
    child_status_141_accepted) printf '%s' 's/\[\[ "\${statuses\[0\]}" -eq 0 \&\&/[[ ( "${statuses[0]}" -eq 0 || "${statuses[0]}" -eq 141 ) \&\&/' ;;
    child_status_137_accepted) printf '%s' 's/\[\[ "\${statuses\[0\]}" -eq 0 \&\&/[[ ( "${statuses[0]}" -eq 0 || "${statuses[0]}" -eq 137 ) \&\&/' ;;
    error_cap_times_1000) printf '%s' 's/^readonly ERROR_CAP_BYTES=4096$/readonly ERROR_CAP_BYTES=4096000/' ;;
    dispatch_after_trap) printf '%s' 's/^\[\[ "\${1:-}" != "\$SANDBOX_MODE" \]\] .*$/true/; s/^trap cleanup EXIT$/trap cleanup EXIT; [[ "${1:-}" != "$SANDBOX_MODE" ]] || sandbox_child "$@" || exit 1/' ;;
    unshare_check_dropped) printf '%s' 's/\[\[ -x "\$UNSHARE" \&\& /[[ /' ;;
    mount_check_dropped) printf '%s' 's/ \&\& -x "\$MOUNT" \&\& / \&\& /' ;;
    lock_target_dropped) printf '%s' 's/^readonly SANDBOX_TARGETS=.*$/readonly SANDBOX_TARGETS=(\/tmp \/var\/tmp \/dev\/shm)/' ;;
    unshare_cwd_kept) printf '%s' '/^        cd \/ || exit 1$/d' ;;
    sandbox_cwd_kept) printf '%s' '/^    cd \/ || { complain "cannot enter/d' ;;
    sandbox_cwd_unchecked) printf '%s' 's/^    cd \/ || { complain "cannot enter.*$/    cd \/tmp || return 1/; /^    \[\[ "\$(pwd -P)" == \/ \]\].*$/d' ;;
    new_namespace_unchecked) printf '%s' '/^    \[\[ "\$own_namespace" != "\$first_namespace" \]\] || /d' ;;
    key_symlink_allowed) printf '%s' 's/^    \[\[ ! -L "\$file" \&\& "\$file" -ef "\$proc" \]\] .*$/    true/' ;;
    key_type_unchecked) printf '%s' 's/^    \[\[ -f "\$file" \]\] || { complain.*$/    true/' ;;
    key_owner_unchecked) printf '%s' 's/ \&\& "\$owner" == "\$OWNER_UID" \&\& "\$links" == 1 \]\]/ ]]/' ;;
    key_owner_only_unchecked) printf '%s' 's/ \&\& "\$owner" == "\$OWNER_UID"//' ;;
    key_links_unchecked) printf '%s' 's/ \&\& "\$links" == 1 \]\]/ ]]/' ;;
    key_mode_unchecked) printf '%s' 's/^    (( (8#\$mode \& KEY_MODE_REFUSED) == 0 )) .*$/    true/' ;;
    key_size_unchecked) printf '%s' 's/^    (( size >= 1 \&\& size <= KEY_READ_BYTES )) .*$/    true/' ;;
    key_nul_unchecked) printf '%s' 's/^    (( \${#text} == size )) .*$/    true/' ;;
    key_grammar_unchecked) printf '%s' 's/^    \[\[ "\$text" =~ \$KEY_RE \]\] .*$/    true/' ;;
    key_lf_kept) printf '%s' 's/^    \[\[ "\$text" != \*\$.\\n. \]\] .*$/    true/' ;;
    secrets_mode_unchecked) printf '%s' 's/ \&\& (( (8#\$secrets_mode \& SECRETS_MODE_REFUSED) == 0 )) \\$/ \\/' ;;
    absent_key_refused) printf '%s' 's/^    \[\[ -e "\$file" || -L "\$file" \]\] || return 2$/    [[ -e "$file" || -L "$file" ]] || return 1/' ;;
    politeness_dropped) printf '%s' 's/^    \[\[ -f "\$stamp" \&\& ! -L "\$stamp" \]\] || return 1$/    return 1/' ;;
    politeness_future_skips) printf '%s' 's/^    (( age >= 0 \&\& age < POLITE_SECONDS )) .*$/    (( age < POLITE_SECONDS )) || return 1/' ;;
    politeness_boundary) printf '%s' 's/^    (( age >= 0 \&\& age < POLITE_SECONDS )) /    (( age >= 0 \&\& age <= POLITE_SECONDS )) /' ;;
    header_line_unchecked) printf '%s' 's/^    grep -qxF -- "\$expected" <<<"\$text" .*$/    true/' ;;
    otx_next_unchecked) printf '%s' 's/elif \.\[0\]\.next == \$expected then "more"/elif true then "more"/' ;;
    otx_limit_dropped) printf '%s' 's/\[limit(2; inputs)\]/[inputs]/' ;;
    otx_length_unchecked) printf '%s' 's/if length != 1 then error("not exactly one JSON value") elif/if false then error("x") elif/' ;;
    otx_has_next_dropped) printf '%s' 's/elif (\.\[0\] | has("next") | not) then/elif false then/' ;;
    otx_expected_arg_dropped) printf '%s' 's/\.\[0\]\.next == \$expected then/.[0].next == "const" then/' ;;
    otx_verdict_unchecked) printf '%s' 's/^        elif \[\[ "\$verdict" == more \]\]; then$/        elif [[ -n "$verdict" ]]; then/' ;;
    otx_verdict_last_unchecked) printf '%s' 's/^        if \[\[ "\$verdict" == last \]\]; then$/        if [[ "$verdict" != more ]]; then/' ;;
    otx_verdict_more_as_last) printf '%s' 's/^        if \[\[ "\$verdict" == last \]\]; then$/        if [[ "$verdict" == last || "$verdict" == more ]]; then/' ;;
    secrets_dir_after_absence) printf '%s' 's/^    \[\[ -e "\$SECRETS_DIR" || -L "\$SECRETS_DIR" \]\] || return 2$/    [[ -e "$file" || -L "$file" ]] || return 2/' ;;
    secrets_symlink_allowed) printf '%s' '/^    \[\[ ! -L "\$SECRETS_DIR" \]\] || /d' ;;
    secrets_missing_is_failure) printf '%s' 's/^    \[\[ -e "\$SECRETS_DIR" || -L "\$SECRETS_DIR" \]\] || return 2$/    [[ -e "$SECRETS_DIR" || -L "$SECRETS_DIR" ]] || return 1/' ;;
    otx_page_cap_dropped) printf '%s' 's/^        elif (( page == MAX_OTX_PAGES )); then$/        elif false; then/' ;;
    otx_document_cap_dropped) printf '%s' 's/^        (( total + size + reserve <= OTX_DOCUMENT_CAP_BYTES )) .*$/        true/' ;;
    otx_deadline_dropped) printf '%s' 's/^    (( remaining > 0 )) .*$/    true/' ;;
    otx_deadline_not_applied) printf '%s' 's/^    printf .%s. "\$(( remaining < limit ? remaining : limit ))"$/    printf "%s" "$limit"/' ;;
    otx_object_unchecked) printf '%s' 's/elif (\.\[0\] | type) != "object" then error("not a page object")/elif false then error("not a page object")/' ;;
    otx_date_unchecked) printf '%s' 's/^    \[\[ "\$since" =~ \$OTX_SINCE_RE \]\] .*$/    true/' ;;
    curl_text_not_withheld) printf '%s' 's/^    if (( redact_errors == 1 )); then$/    if false; then/' ;;
    descriptors_kept) printf '%s' 's/^            (( number <= 2 )) || eval .*$/            true/' ;;
    intel_sends_hup) printf '%s' 's/^        say "\$file_name: written \$bytes bytes, sha256 \$digest"$/        changed=1/' ;;
    intel_unchanged_rewrites) printf '%s' 's/^    if \[\[ "\$digest" == "\$current_digest" \&\& "sha256 \$digest" == "\$current_pin" \]\]; then$/    if false; then/' ;;
    intel_pin_unchecked) printf '%s' 's/ \&\& "sha256 \$digest" == "\$current_pin" \]\]; then$/ ]]; then/' ;;
    otx_key_header_dropped) printf '%s' 's/^    \[\[ "\$1" != otx \]\] .*$/    true/' ;;
    jq_absence_unchecked) printf '%s' 's/^    \[\[ -x "\$JQ" \]\] .*$/    true/' ;;
    intel_dir_unchecked) printf '%s' 's/^    check_directory "\$INTEL_DIR" .*$/    true/' ;;
    tf_shape_unchecked) printf '%s' 's/^    \[\[ "\$start" == "\$ZIP_START_HEX" \&\& "\$end" =~ \$ZIP_END_RE \]\] .*$/    true/' ;;
    tf_start_unchecked) printf '%s' 's/\[\[ "\$start" == "\$ZIP_START_HEX" \&\& /[[ /' ;;
    tf_end_unchecked) printf '%s' 's/ \&\& "\$end" =~ \$ZIP_END_RE \]\]/ ]]/' ;;
    tf_entry_count_loosened) printf '%s' 's/^\(readonly ZIP_END_RE=.*\)01000100\[/\1[0-9a-f]{8}[/' ;;
    tf_comment_allowed) printf '%s' '/^readonly ZIP_END_RE=/s/}0000\$/}[0-9a-f]{4}$/' ;;
    tf_shape_after_inflate) printf '%s' '/^    require_single_member_zip threatfox.csv /{h;d};/^    unpack_threatfox "\$zip_copy" /{G}' ;;
    tf_gzip_status_ignored) printf '%s' 's/^    unpack_threatfox "\$zip_copy" "\$own_copy" || return 1$/    unpack_threatfox "$zip_copy" "$own_copy" || true/' ;;
    tf_cap_times_1000) printf '%s' 's/"\$THREATFOX_CAP_BYTES" "\$GZIP" -dc/"$((THREATFOX_CAP_BYTES * 1000))" "$GZIP" -dc/' ;;
    tf_zip_cap_times_1000) printf '%s' 's/"\$display_url" "\$THREATFOX_ZIP_CAP_BYTES"/"$display_url" "$((THREATFOX_ZIP_CAP_BYTES * 1000))"/' ;;
    tf_max_time_times_1000) printf '%s' 's/"\$THREATFOX_ZIP_CAP_BYTES" "\$THREATFOX_MAX_TIME_SECONDS"/"$THREATFOX_ZIP_CAP_BYTES" "$((THREATFOX_MAX_TIME_SECONDS * 1000))"/' ;;
    tf_cap_message_other_value) printf '%s' 's/passes its cap of \$THREATFOX_CAP_BYTES bytes/passes its cap of $THREATFOX_ZIP_CAP_BYTES bytes/' ;;
    tf_cap_message_dropped) printf '%s' 's/^        if (( size > THREATFOX_CAP_BYTES )); then$/        if false; then/' ;;
    tf_cap_message_always) printf '%s' 's/^        if (( size > THREATFOX_CAP_BYTES )); then$/        if true; then/' ;;
    tf_header_unchecked) printf '%s' '/^    require_header_line threatfox.csv /d' ;;
    tf_header_after_publish) printf '%s' '/^    require_header_line threatfox.csv /{h;d};/^    publish_intel threatfox.csv /{G}' ;;
    tf_publishes_the_zip) printf '%s' 's/^    publish_intel threatfox.csv threatfox.pin "\$own_copy"/    publish_intel threatfox.csv threatfox.pin "$zip_copy"/' ;;
    tf_status_unchecked) printf '%s' '/^    require_status 200 threatfox.csv /d' ;;
    tf_stamp_before_publish) printf '%s' '/^    stamp_success threatfox$/d;s/^    require_status 200 threatfox.csv || return 1$/&; stamp_success threatfox/' ;;
    tf_stamp_dropped) printf '%s' 's/^    stamp_success threatfox$/    true/' ;;
    tf_polite_name_urlhaus) printf '%s' 's/^    polite_skip threatfox /    polite_skip urlhaus /' ;;
    tf_display_url_with_key) printf '%s' 's/^    say "threatfox.csv: fetching \$display_url"$/    display_url="${THREATFOX_KEYED_URL\/\/@KEY@\/$key_text}"; say "threatfox.csv: fetching $display_url"/' ;;
    tf_absent_key_fails) printf '%s' '/^fetch_threatfox() {$/,/^}$/s/^    (( status != 2 )) || return 0$/    true/' ;;
    tf_key_failure_ignored) printf '%s' '/^fetch_threatfox() {$/,/^}$/s/^    (( status == 0 )) || return 1$/    true/' ;;
    tf_intel_dir_unchecked) printf '%s' '/^fetch_threatfox() {$/,/^}$/s/^    require_intel_dir || return 1$/    true/' ;;
    tf_file_destination_unchecked) printf '%s' 's/refuse_unsafe_destination "\$INTEL_DIR\/threatfox.csv" \&\& //' ;;
    tf_pin_destination_unchecked) printf '%s' 's/ \&\& refuse_unsafe_destination "\$INTEL_DIR\/threatfox.pin"//' ;;
    tf_polite_dropped) printf '%s' '/^    polite_skip threatfox /d' ;;
    tf_download_status_ignored) printf '%s' 's/ abusech "\$THREATFOX_KEYED_URL" || return 1$/ abusech "$THREATFOX_KEYED_URL" || true/' ;;
    header_cap_raised) printf '%s' 's/^readonly HEADER_CAP_BYTES=4096$/readonly HEADER_CAP_BYTES=60000/' ;;
    *) return 1 ;;
    esac
}

mutant_check() {
    case "$1" in
    stamp_dropped) printf '%s' 'a run without a failure writes its stamp' ;;
    stamp_after_a_failure) printf '%s' 'a failed step leaves the old stamp' ;;
    stamp_before_the_lock) printf '%s' 'a held lock leaves the old stamp' ;;
    stamp_follows_a_link) printf '%s' 'a stamp that is a link is replaced, never followed' ;;
    stamp_failure_ignored) printf '%s' 'a stamp that cannot be written: exit non-zero' ;;
    preflight_dropped) printf '%s' 'unshare failing: no feed was started' ;;
    preflight_times_1000) printf '%s' 'a preflight that hangs: exit non-zero' ;;
    perl_check_dropped) printf '%s' 'perl missing: named' ;;
    unshare_check_dropped) printf '%s' 'unshare missing: named' ;;
    mount_check_dropped) printf '%s' 'mount missing: named' ;;
    readonly_call_dropped | readonly_not_recursive | readonly_after_private | shared_reads_source | table_check_before_mqueue | stage_bind_dropped | stage_remount_dropped | stage_not_listed) printf '%s' 'first run exits 0' ;;
    readonly_call_ignored | readonly_die_dropped) printf '%s' 'a failing read-only call: named' ;;
    shared_check_dropped) printf '%s' 'a shared mount: named' ;;
    shared_master_ignored) printf '%s' 'a slave mount: named' ;;
    shared_after_call) printf '%s' 'a shared mount: the read-only call was never made' ;;
    new_namespace_unchecked) printf '%s' 'a sandbox mode outside a new mount namespace: the read-only call was never made' ;;
    namespaces_unreadable_ignored) printf '%s' 'an unreadable namespace of process 1: the read-only call was never made' ;;
    table_check_dropped) printf '%s' 'a call that succeeds and changes only /: exit non-zero' ;;
    table_check_preflight_only) printf '%s' 'a mount left writable for the later children only: exit 1' ;;
    table_root_unchecked) printf '%s' 'a table without /: exit non-zero' ;;
    table_unknown_line_ignored) printf '%s' 'a line of an unknown form: exit non-zero' ;;
    table_superblock_read) printf '%s' 'first run exits 0' ;;
    table_option_substring) printf '%s' 'an option that only holds the letters ro: exit non-zero' ;;
    table_target_prefix) printf '%s' 'a writable mount whose name starts like a private one: exit non-zero' ;;
    table_target_unquoted) printf '%s' 'a writable mount whose name is a pattern of a private one: exit non-zero' ;;
    table_unlisted_ignored) printf '%s' 'a mount left writable: exit non-zero' ;;
    table_count_any | table_count_none) printf '%s' 'a private mount that never appears: exit non-zero' ;;
    table_count_two) printf '%s' 'a second writable mount at /tmp: exit non-zero' ;;
    table_empty_accepted) printf '%s' 'an empty table before the call: the read-only call was never made' ;;
    table_unreadable_ignored) printf '%s' 'a table that cannot be read: named' ;;
    mounts_bound_dropped | mounts_bound_times_1000) printf '%s' 'one mount over the bound: exit non-zero' ;;
    mounts_bound_boundary) printf '%s' 'exactly the bound of mounts: exit 0' ;;
    stage_bind_ignored) printf '%s' 'a staging directory that cannot be bound: named' ;;
    stage_remount_ignored) printf '%s' 'a staging directory that stays read-only: named' ;;
    stage_remount_without_bind) printf '%s' 'no remount without bind (it would reach the host)' ;;
    stage_after_preflight) printf '%s' 'every child, the preflight included, binds the staging directory' ;;
    error_drop_removed | error_drop_ends_early) printf '%s' 'a child that floods its error output and succeeds: exit 0' ;;
    error_drop_deadline_dropped) printf '%s' 'every reader runs under a timeout' ;;
    error_reader_ignored) printf '%s' 'a failing reader of the error output: exit non-zero' ;;
    error_readers_ignored) printf '%s' 'a leftover that holds only the error output: the deadline of its reader is named' ;;
    child_status_141_accepted) printf '%s' 'a child ending 141: exit 1' ;;
    child_status_137_accepted) printf '%s' 'a child that writes errors for ever: ended at its own deadline' ;;
    error_cap_times_1000) printf '%s' 'a child that floods its error output and fails: the first 4096 bytes are shown' ;;
    absent_key_refused) printf '%s' 'a good secrets directory without the keys: exit 0' ;;
    otx_next_unchecked) printf '%s' 'an otx next on another host: named' ;;
    otx_limit_dropped) printf '%s' 'two objects then garbage: the third value is never read: the fixed jq text is shown' ;;
    otx_length_unchecked) printf '%s' 'two concatenated objects: exit non-zero' ;;
    otx_has_next_dropped) printf '%s' 'an object without next: exit non-zero' ;;
    otx_expected_arg_dropped | otx_verdict_more_as_last) printf '%s' 'otx is an array of the two pages' ;;
    otx_verdict_unchecked) printf '%s' 'an unknown verdict: named' ;;
    otx_verdict_last_unchecked) printf '%s' 'an unknown verdict: exit non-zero' ;;
    secrets_dir_after_absence) printf '%s' 'a secrets path that is a regular file: exit non-zero' ;;
    secrets_missing_is_failure) printf '%s' 'no secrets directory at all: exit 0' ;;
    otx_object_unchecked) printf '%s' 'a lone string: the fixed jq text is shown' ;;
    tf_shape_unchecked) printf '%s' 'threatfox two_gap: exit 1' ;;
    tf_start_unchecked) printf '%s' 'threatfox gz_ending_as_a_zip: exit 1' ;;
    tf_end_unchecked) printf '%s' 'threatfox trailing_junk: exit 1' ;;
    tf_entry_count_loosened) printf '%s' 'threatfox two_gap: exit 1' ;;
    tf_comment_allowed) printf '%s' 'threatfox comment_cut: exit 1' ;;
    tf_shape_after_inflate) printf '%s' 'threatfox two_gap: gzip never started' ;;
    tf_gzip_status_ignored) printf '%s' 'threatfox bad_crc: the old file stays' ;;
    tf_cap_times_1000) printf '%s' 'threatfox cap_plus_one: exit 1' ;;
    tf_zip_cap_times_1000) printf '%s' 'threatfox zip over its cap: named as a failed download' ;;
    tf_max_time_times_1000) printf '%s' 'the threatfox curl call carries its cap and its time' ;;
    tf_cap_message_other_value) printf '%s' 'threatfox bomb: the exact line' ;;
    tf_cap_message_dropped) printf '%s' 'threatfox bomb: the exact line' ;;
    tf_cap_message_always) printf '%s' 'threatfox bad_crc: the exact line' ;;
    tf_header_unchecked) printf '%s' 'threatfox symlink: exit 1' ;;
    tf_header_after_publish) printf '%s' 'threatfox symlink: the old file stays' ;;
    tf_publishes_the_zip) printf '%s' 'threatfox good: the published bytes are the member' ;;
    tf_status_unchecked) printf '%s' 'threatfox 404 with a good archive: exit 1' ;;
    tf_stamp_before_publish) printf '%s' 'threatfox two_gap: no stamp' ;;
    tf_stamp_dropped) printf '%s' 'threatfox good: a stamp' ;;
    tf_polite_name_urlhaus) printf '%s' 'a stamp of urlhaus never skips threatfox' ;;
    tf_display_url_with_key) printf '%s' 'no key in the output, the errors or a pin' ;;
    tf_absent_key_fails) printf '%s' 'an absent key skips the feed by name and the run exits 0' ;;
    tf_key_failure_ignored) printf '%s' 'a key with a quote and a second line: threatfox was not fetched' ;;
    tf_intel_dir_unchecked) printf '%s' 'no intel-feeds directory: threatfox was not fetched' ;;
    tf_file_destination_unchecked) printf '%s' 'threatfox file is a symlink: refused before the download' ;;
    tf_pin_destination_unchecked) printf '%s' 'threatfox pin is a symlink: refused before the download' ;;
    tf_polite_dropped) printf '%s' 'a stamp of threatfox skips threatfox alone' ;;
    tf_download_status_ignored) printf '%s' 'a threatfox download that fails after a whole archive: the old file stays' ;;
    *) printf '' ;;
    esac
}

mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
exec 3>&2
work="$(mktemp -d "${CARGO_TARGET_DIR:-$PWD/target}/fetch-feeds-test.XXXXXX")"
readonly work
trap 'if [[ -z "${KEEP:-}" ]]; then rm -rf "$work"; fi' EXIT
chmod 0755 "$work"
failures=0
: >"$work/caller-stdin"
python3 -I "$TESTS_DIR/make-threatfox-zips.py" "$work/threatfox"

check() {
    if [[ "$2" == "$3" ]]; then
        printf 'ok: %s\n' "$1"
    else
        printf 'FAIL: %s (got %s, want %s)\n' "$1" "$2" "$3" >&2
        if [[ -n "${DEBUG:-}" ]]; then tail -n 8 "$work/err.log" >&2; fi
        failures=$((failures + 1))
        [[ -z "${stop_at:-}" || ( "$stop_at" != any && "$stop_at" != "$1" ) ]] || exit 1
    fi
}

readonly NOW=1800000000
readonly ABUSECH_TEST_KEY=TESTKEYurl1
readonly OTX_TEST_KEY=TESTKEYotx1

write_keys() {
    local secrets="$work/compose/secrets"
    rm -rf "$secrets"
    mkdir -p "$secrets"
    chmod 0700 "$secrets"
    printf '%s\n' "$ABUSECH_TEST_KEY" >"$secrets/abusech_auth_key"
    printf '%s' "$OTX_TEST_KEY" >"$secrets/otx_api_key"
    chmod 0600 "$secrets/abusech_auth_key" "$secrets/otx_api_key"
}

age_stamps() {
    touch -d "@$((NOW - 1000))" "$work"/lock/last-*
}

intel_calls() {
    grep -l -e "$1" "$work/stubs/calls/"*.config 2>/dev/null | wc -l | tr -d ' '
}

feodo_calls() {
    grep -l -e feodotracker "$work/stubs/calls/"*.curl 2>/dev/null | wc -l | tr -d ' '
}

run_fresh() {
    rm -rf "$work/stubs/calls"
    status="$(run_script)"
}

key_refusal() {
    local label="$1" mode="$2" content="$3" reason="${4:-abusech_auth_key}" status
    write_keys
    printf '%s' "$content" >"$work/compose/secrets/abusech_auth_key"
    chmod "$mode" "$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "$label: exit non-zero" "$status" 1
    check "$label: named" "$(grep -c 'abusech_auth_key' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "$label: refused for its own reason" "$(grep -c -e "$reason" "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "$label: urlhaus was not fetched" "$(intel_calls urlhaus-api)" 0
    check "$label: threatfox was not fetched" "$(intel_calls threatfox-api)" 0
    check "$label: no byte of the key reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c LEAKMARK)" 0
    check "$label: the other intel feeds were still tried" "$(intel_calls otx.alienvault.com)" 2
}

otx_body() {
    printf '%s' "$1" >"$work/stubs/fixtures/otx.body.1"
}

otx_refusal() {
    local label="$1" reason="$2" body="$3" intel="$work/compose/intel-feeds" before
    before="$(sha256sum "$intel/otx.json" | cut -d' ' -f1)"
    otx_body "$body"
    age_stamps
    run_fresh
    check "$label: exit non-zero" "$status" 1
    check "$label: the page check is named" "$(grep -c 'is not one JSON object with a readable next field' "$work/err.log")" 1
    check "$label: the fixed jq text is shown" "$(grep -c -F -e "$reason" "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "$label: the old otx file stays" "$(sha256sum "$intel/otx.json" | cut -d' ' -f1)" "$before"
    check "$label: no temporary file is left" "$(find "$work/compose/feeds" "$intel" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "$label: the other intel feeds were still tried" "$(intel_calls urlhaus-api)$(feodo_calls)" 11
    check "$label: only page 1 was requested" "$(intel_calls otx.alienvault.com)" 1
    check "$label: no byte of a key or a page marker reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c -e TESTKEY -e LEAKMARK)" 0
}

secrets_refusal() {
    local label="$1"
    age_stamps
    run_fresh
    check "$label: exit non-zero" "$status" 1
    check "$label: named" "$(grep -c "secrets must be a root-owned directory" "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "$label: no keyed download" "$(intel_calls urlhaus-api)$(intel_calls threatfox-api)$(intel_calls otx.alienvault.com)" 000
    check "$label: no byte of a key reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c TESTKEY)" 0
    check "$label: the unkeyed feed was still tried" "$(feodo_calls)" 1
}

intel_first_run_checks() {
    local intel="$work/compose/intel-feeds" feeds="$work/compose/feeds" name
    check "feodo written" "$(sed -n 2p "$intel/feodo.csv" 2>/dev/null)" "$(sed -n 2p "$work/stubs/fixtures/feodo.body")"
    check "urlhaus written" "$(cat "$intel/urlhaus.csv" 2>/dev/null)" "$(cat "$work/stubs/fixtures/urlhaus.body")"
    check "threatfox written: the member of the archive, not the archive" "$(digest_of "$intel/threatfox.csv")" "$(digest_of "$work/threatfox/good.csv")"
    check "otx is an array of the two pages" "$(jq -c '[length, .[0].results[0].id, .[1].results[0].id]' "$intel/otx.json" 2>/dev/null)" '[2,"page1","page2"]'
    for name in feodo.csv urlhaus.csv threatfox.csv otx.json; do
        check "$name: the pin holds the sha256, the byte count and the time" "$(cat "$intel/${name%.*}.pin" 2>/dev/null)" \
            "$(printf 'sha256 %s\nbytes %s\nfetched 2027-01-15T08:00:00Z' "$(sha256sum "$intel/$name" | cut -d' ' -f1)" "$(stat -c %s "$intel/$name")")"
        check "$name: mode 0644" "$(stat -c %a "$intel/$name" 2>/dev/null)" 644
    done
    check "the otx curl calls carry the window and the page parameters, the key is a header of the config" \
        "$(cat "$work"/stubs/calls/*.config | grep -c -e '^url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=2026-12-16T08%3A00%3A00' -e "^header = \"X-OTX-API-KEY: $OTX_TEST_KEY\"\$")" 4
    check "the urlhaus config holds the key in its path" "$(grep -c -x "url = \"https://urlhaus-api.abuse.ch/v2/files/exports/$ABUSECH_TEST_KEY/recent.csv\"" "$work"/stubs/calls/*.config | awk -F: '{s += $2} END {print s}')" 1
    check "the threatfox config holds the key in its path" "$(cat "$work"/stubs/calls/*.config | grep -c -x "url = \"https://threatfox-api.abuse.ch/v2/files/exports/$ABUSECH_TEST_KEY/full.csv.zip\"")" 1
    check "the threatfox curl call carries its cap and its time" "$(grep -c -e "--max-filesize $TF_ZIP_CAP .*--max-time 30 " "$work/stubs/curl.log")" 1
    check "gzip got exactly -dc, once for epss and once for threatfox" "$(cat "$work"/stubs/calls/*.gzip | sort | uniq -c | tr -s ' ')" " 2 -dc"
    check "the jq arguments of the page checks were logged" "$(grep -c -e '--arg expected https://otx' "$work/stubs/jq.log" | awk '{print ($1 >= 1)}')" 1
    check "no key in any argument of curl, setpriv, timeout, unshare or jq" \
        "$(cat "$work/stubs/curl.log" "$work/stubs/setpriv.log" "$work/stubs/timeouts.log" "$work/stubs/unshare.log" "$work/stubs/jq.log" | grep -c -e TESTKEY)" 0
    check "no key in the output, the errors or a pin" "$(cat "$work/out.log" "$work/err.log" "$intel"/*.pin | grep -c -e TESTKEY)" 0
    check "the urlhaus line shows <key>" "$(grep -c -x -F 'fetch-feeds: urlhaus.csv: fetching https://urlhaus-api.abuse.ch/v2/files/exports/<key>/recent.csv' "$work/out.log")" 1
    check "the threatfox line shows <key>" "$(grep -c -x -F 'fetch-feeds: threatfox.csv: fetching https://threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip' "$work/out.log")" 1
    check "no keyed curl holds the key file or the config pipe's writer" "$(grep -c "$work/compose/secrets" "$work/stubs/fds.log")" 0
    check "the stages are gone" "$(test -e "$work/stage/stage" && echo kept || echo gone)" gone
    check "feeds and intel-feeds hold no temporary file" "$(find "$feeds" "$intel" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
}

digest_of() {
    sha256sum "$1" 2>/dev/null | cut -d' ' -f1
}

threatfox_run() {
    local intel="$work/compose/intel-feeds"
    printf 'old\n' >"$intel/threatfox.csv"
    printf 'old pin\n' >"$intel/threatfox.pin"
    age_stamps
    rm -f "$work/lock/last-threatfox"
    run_fresh
}

threatfox_refused() {
    local label="threatfox $1" line="$2" intel="$work/compose/intel-feeds"
    check "$label: exit 1" "$status" 1
    check "$label: the exact line" "$(grep -c -x -F "fetch-feeds: error: threatfox.csv: $line: the old file stays" "$work/err.log")" 1
    check "$label: the old file stays" "$(cat "$intel/threatfox.csv" "$intel/threatfox.pin" | tr '\n' ' ')" 'old old pin '
    check "$label: no temporary file is left" "$(find "$work/compose/feeds" "$intel" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "$label: no stamp" "$(test -e "$work/lock/last-threatfox" && echo stamp || echo none)" none
    check "$label: the other intel feeds were still tried" "$(feodo_calls)$(intel_calls urlhaus-api)$(intel_calls otx.alienvault.com)" 112
    check "$label: no key in a log" "$(cat "$work/out.log" "$work/err.log" | grep -c TESTKEY)" 0
}

threatfox_row() {
    local name="$1" outcome="$2" expected="$3" intel="$work/compose/intel-feeds"
    cp "$work/threatfox/$name.zip" "$work/stubs/fixtures/threatfox.body"
    threatfox_run
    case "$outcome" in
    publish)
        check "threatfox $name: exit 0" "$status" 0
        check "threatfox $name: the published bytes are the member" "$(digest_of "$intel/threatfox.csv")" "$(digest_of "$work/threatfox/$expected")"
        check "threatfox $name: the pin is over the CSV" "$(cat "$intel/threatfox.pin")" \
            "$(printf 'sha256 %s\nbytes %s\nfetched 2027-01-15T08:00:00Z' "$(digest_of "$work/threatfox/$expected")" "$(stat -c %s "$work/threatfox/$expected")")"
        check "threatfox $name: a stamp" "$(test -e "$work/lock/last-threatfox" && echo stamp || echo none)" stamp
        ;;
    shape)
        threatfox_refused "$name" 'the download is not a whole zip archive of exactly one member'
        check "threatfox $name: gzip never started" "$(find "$work/stubs/calls" -name '*.gzip' | wc -l | tr -d ' ')" 1
        ;;
    gzip) threatfox_refused "$name" 'the archive was not unpacked (gzip refused it, or its deadline passed)' ;;
    cap) threatfox_refused "$name" "the unpacked export passes its cap of $TF_CAP bytes" ;;
    header) threatfox_refused "$name" 'the expected header line is absent (an error page?)' ;;
    *) check "threatfox $name: a known outcome" "$outcome" known ;;
    esac
}

threatfox_destination() {
    local label="threatfox $1 is a $2" path="$work/compose/intel-feeds/threatfox.$3"
    age_stamps
    rm -f "$path" "$work/tf-victim"
    if [[ "$2" == FIFO ]]; then mkfifo "$path"; else ln -s "$work/tf-victim" "$path"; fi
    run_fresh
    check "$label: exit 1" "$status" 1
    check "$label: named" "$(grep -c "intel-feeds/threatfox.$3 is a symlink, not a regular file" "$work/err.log")" 1
    check "$label: refused before the download" "$(intel_calls threatfox-api)" 0
    check "$label: the target is never written" "$(test -e "$work/tf-victim" && echo written || echo absent)" absent
    rm -f "$path"
}

threatfox_cases() {
    local intel="$work/compose/intel-feeds" fixtures="$work/stubs/fixtures" status row rows name outcome expected hups before
    make_fixtures "$fixtures" threatfox
    age_stamps
    run_fresh
    check "the base threatfox run exits 0" "$status" 0
    mapfile -t rows <"$work/threatfox/rows.txt"
    check "the threatfox archives were made" "${#rows[@]}" 38
    for row in "${rows[@]}"; do
        read -r name outcome expected <<<"$row"
        [[ -z "${THREATFOX_ROWS:-}" || " $THREATFOX_ROWS " == *" $name "* ]] || continue
        threatfox_row "$name" "$outcome" "$expected"
    done

    cp "$work/threatfox/good.zip" "$fixtures/threatfox.body"
    printf 'HTTP/2 404 \r\n\r\n' >"$fixtures/threatfox.headers"
    threatfox_run
    check "threatfox 404 with a good archive: exit 1" "$status" 1
    check "threatfox 404 with a good archive: named" "$(grep -c -x -F 'fetch-feeds: error: threatfox.csv: the answer is not exactly one HTTP 200 status' "$work/err.log")" 1
    check "threatfox 404 with a good archive: the old file stays" "$(cat "$intel/threatfox.csv")" old
    cp "$fixtures/feodo.headers" "$fixtures/threatfox.headers"

    head -c $((TF_ZIP_CAP + 1)) /dev/zero >"$fixtures/threatfox.body"
    threatfox_run
    check "threatfox zip over its cap: exit 1" "$status" 1
    check "threatfox zip over its cap: named as a failed download" "$(grep -c -x -F 'fetch-feeds: error: download of https://threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip failed' "$work/err.log")" 1
    check "threatfox zip over its cap: the old file stays" "$(cat "$intel/threatfox.csv")" old
    cp "$work/threatfox/good.zip" "$fixtures/threatfox.body"

    : >"$fixtures/threatfox.fail"
    threatfox_run
    check "a failing threatfox download: exit 1" "$status" 1
    check "a failing threatfox download: named with the key replaced" "$(grep -c -F 'download of https://threatfox-api.abuse.ch/v2/files/exports/<key>/full.csv.zip failed' "$work/err.log")" 1
    check "a failing threatfox download: curl's own text never reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c TESTKEY)" 0
    check "a failing threatfox download: no stamp" "$(test -e "$work/lock/last-threatfox" && echo stamp || echo none)" none
    rm -f "$fixtures/threatfox.fail"

    : >"$fixtures/threatfox.short"
    threatfox_run
    check "a threatfox download that fails after a whole archive: exit 1" "$status" 1
    check "a threatfox download that fails after a whole archive: the old file stays" "$(cat "$intel/threatfox.csv")" old
    rm -f "$fixtures/threatfox.short"

    TEST_SMALL_SECONDS=3
    : >"$fixtures/gzip.hang"
    threatfox_run
    threatfox_refused "with a hanging gzip" 'the archive was not unpacked (gzip refused it, or its deadline passed)'
    rm -f "$fixtures/gzip.hang"
    TEST_SMALL_SECONDS=

    age_stamps
    touch -d "@$NOW" "$work/lock/last-urlhaus"
    run_fresh
    check "a stamp of urlhaus never skips threatfox" "$(grep -c 'urlhaus: skipped' "$work/out.log")$(intel_calls threatfox-api)" 11
    age_stamps
    touch -d "@$NOW" "$work/lock/last-threatfox"
    run_fresh
    check "a stamp of threatfox skips threatfox alone" "$(grep -c 'threatfox: skipped' "$work/out.log")$(intel_calls threatfox-api)$(intel_calls urlhaus-api)" 101

    hups="$(count_lines "$work/stubs/reload.log")"
    touch -d '2020-01-01 00:00:00' "$intel/threatfox.csv" "$intel/threatfox.pin"
    before="$(stat -c '%i %Y' "$intel/threatfox.csv" "$intel/threatfox.pin" | tr '\n' ' ')"
    age_stamps
    run_fresh
    check "an unchanged threatfox file: named" "$(grep -c 'threatfox.csv: unchanged' "$work/out.log")" 1
    check "an unchanged threatfox file and pin are not rewritten" "$(stat -c '%i %Y' "$intel/threatfox.csv" "$intel/threatfox.pin" | tr '\n' ' ')" "$before"
    printf 'old\n' >"$intel/threatfox.csv"
    age_stamps
    run_fresh
    check "a changed threatfox file is written" "$(grep -c 'threatfox.csv: written' "$work/out.log")" 1
    check "a threatfox change sends no SIGHUP" "$(count_lines "$work/stubs/reload.log")" "$hups"

    threatfox_destination file symlink csv
    threatfox_destination file FIFO csv
    threatfox_destination pin symlink pin
    threatfox_destination pin FIFO pin
    age_stamps
    run_fresh
    check "after the planted names are removed threatfox is published" "$status$(digest_of "$intel/threatfox.csv")" "0$(digest_of "$work/threatfox/good.csv")"
}

want() {
    [[ -z "${INTEL_SECTIONS:-}" || " $INTEL_SECTIONS " == *" $1 "* ]]
}

intel_prime() {
    if [[ -n "${INTEL_SECTIONS:-}" ]]; then
        make_fixtures "$work/stubs/fixtures" prime
        write_keys
        age_stamps
        run_fresh
        age_stamps
    fi
}

intel_cases() {
    local intel="$work/compose/intel-feeds" fixtures="$work/stubs/fixtures" status hups inode before old_urlhaus
    if want polite; then
        intel_prime
    make_fixtures "$fixtures" intelbase
    age_stamps
    run_fresh
    check "the base intel run exits 0" "$status" 0
    age_stamps
    hups="$(count_lines "$work/stubs/reload.log")"
    run_fresh
    check "an intel run with every feed unchanged exits 0" "$status" 0
    check "an unchanged intel file rewrites nothing" "$(grep -c -e 'feodo.csv: unchanged' -e 'urlhaus.csv: unchanged' -e 'threatfox.csv: unchanged' -e 'otx.json: unchanged' "$work/out.log")" 4
    check "an unchanged run sends no SIGHUP" "$(count_lines "$work/stubs/reload.log")" "$hups"
    check "an unchanged run still downloaded the keyed feeds (the stamps were old)" "$(intel_calls .)" 4

    printf 'changed\n' >"$fixtures/otx.tag"
    run_fresh
    check "politeness: a run right after a success skips the four feeds" "$(grep -c 'skipped, fetched 0 s ago' "$work/out.log")" 4
    check "politeness: no intel download" "$(intel_calls .)" 0
    check "politeness: exit 0" "$status" 0
    check "politeness: the old otx file stays" "$(jq -c '.[0].results[0].tag' "$intel/otx.json")" '"one"'
    age_stamps
    touch -d "@$((NOW - 299))" "$work/lock/last-feodo"
    touch -d "@$((NOW + 5000))" "$work/lock/last-otx"
    run_fresh
    check "politeness: 299 s old still skips" "$(grep -c 'feodo: skipped' "$work/out.log")" 1
    check "politeness: a stamp in the future never skips" "$(grep -c 'otx: skipped' "$work/out.log")" 0
    check "politeness: otx re-fetched, the changed file is written" "$(jq -c '.[0].results[0].tag' "$intel/otx.json")" '"changed"'
    check "an intel-only change sends no SIGHUP to vuln" "$(count_lines "$work/stubs/reload.log")" "$hups"
    touch -d "@$((NOW - 300))" "$work/lock/last-feodo"
    run_fresh
    check "politeness: 300 s old fetches again" "$(grep -c 'feodo.csv: unchanged' "$work/out.log")" 1

    make_fixtures "$fixtures" intelfeodo
    age_stamps
    inode="$(stat -c %i "$intel/feodo.csv")"
    before="$(cat "$intel/feodo.pin")"
    run_fresh
    check "a changed feodo file is written" "$(grep -c 'feodo.csv: written' "$work/out.log")" 1
    check "a changed feodo file has a new pin" "$(grep -c "^sha256 $(sha256sum "$intel/feodo.csv" | cut -d' ' -f1)\$" "$intel/feodo.pin")" 1
    check "the old pin differed" "$(test "$before" != "$(cat "$intel/feodo.pin")" && echo different)" different
    check "feodo is a real file, not the old inode" "$(test "$inode" != "$(stat -c %i "$intel/feodo.csv")" && echo new)" new

    printf 'sha256 0000\n' >"$intel/urlhaus.pin"
    inode="$(stat -c %i "$intel/urlhaus.csv")"
    age_stamps
    run_fresh
    check "a pin that differs is rewritten" "$(grep -c "^sha256 $(sha256sum "$intel/urlhaus.csv" | cut -d' ' -f1)\$" "$intel/urlhaus.pin")" 1
    check "a pin that differs: the unchanged file is not rewritten" "$(stat -c %i "$intel/urlhaus.csv")" "$inode"

    age_stamps
    rm -f "$work/compose/secrets/abusech_auth_key" "$work/compose/secrets/otx_api_key"
    run_fresh
    check "an absent key skips the feed by name and the run exits 0" "$status" 0
    check "an absent abusech key skips urlhaus by name" "$(grep -c "urlhaus.csv: skipped, .*abusech_auth_key is absent" "$work/out.log")" 1
    check "an absent abusech key skips threatfox by name" "$(grep -c "threatfox.csv: skipped, .*abusech_auth_key is absent" "$work/out.log")" 1
    check "an absent otx key skips otx by name" "$(grep -c "otx.json: skipped, .*otx_api_key is absent" "$work/out.log")" 1
    check "an absent key: no keyed download" "$(intel_calls .)" 0
    check "an absent key: the old files stay" "$(jq -c '.[0].results[0].tag' "$intel/otx.json")" '"one"'
    write_keys
    age_stamps

    fi
    if want keys; then
        intel_prime
    key_refusal "a key with a quote and a second line" 600 $'LEAKMARKa"\nurl = "x"\n' 'does not hold exactly one line'
    key_refusal "a key that is a -K style text" 600 $'LEAKMARK -K x\n' 'does not hold exactly one line'
    key_refusal "a key of 129 characters" 600 "$(head -c 129 /dev/zero | tr '\0' a)" 'does not hold exactly one line'
    key_refusal "a key of two lines" 600 $'LEAKMARKone\nLEAKMARKtwo\n' 'does not hold exactly one line'
    key_refusal "a key ending in CRLF" 600 $'LEAKMARKabc\r\n' 'does not hold exactly one line'
    key_refusal "a key with two final newlines" 600 $'LEAKMARKabc\n\n' 'does not hold exactly one line'
    key_refusal "an empty key" 600 '' 'is not a regular file owned by uid 0'
    key_refusal "a lone newline" 600 $'\n' 'does not hold exactly one line'
    key_refusal "a key readable by its group" 640 LEAKMARKabc 'gives rights to a group'
    key_refusal "a key readable by others" 604 LEAKMARKabc 'gives rights to a group'
    key_refusal "a key with an execute bit" 700 LEAKMARKabc 'gives rights to a group'
    key_refusal "a key with an underscore" 600 LEAKMARK_abc 'does not hold exactly one line'
    key_refusal "a key with a non-ASCII byte" 600 $'LEAKMARK\xc3\xa9' 'does not hold exactly one line'
    key_refusal "a key file of 300 bytes" 600 "LEAKMARK$(head -c 300 /dev/zero | tr '\0' a)" 'is empty or longer than 129 bytes'

    write_keys
    printf 'LEAKMARKab\0cd\n' >"$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "a key with a NUL byte: refused" "$status" 1
    check "a key with a NUL byte: refused for its own reason" "$(grep -c 'holds a byte the shell cannot keep' "$work/err.log")" 2
    check "a key with a NUL byte: urlhaus not fetched" "$(intel_calls urlhaus-api)" 0

    write_keys
    printf 'LEAKMARKabc\n' >"$work/secrets-target"
    chmod 600 "$work/secrets-target"
    rm -f "$work/compose/secrets/abusech_auth_key"
    ln -s "$work/secrets-target" "$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "a key file that is a symlink: refused" "$status" 1
    check "a key file that is a symlink: named" "$(grep -c 'abusech_auth_key is a symlink' "$work/err.log")" 2
    check "a key file that is a symlink: urlhaus not fetched" "$(intel_calls urlhaus-api)" 0
    rm -f "$work/compose/secrets/abusech_auth_key"
    ln -s "$work/nowhere" "$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "a dangling symlink is not an absent key: refused" "$status" 1
    write_keys
    ln "$work/compose/secrets/abusech_auth_key" "$work/compose/secrets/second-link"
    age_stamps
    run_fresh
    check "a key file with two links: refused" "$status" 1
    check "a key file with two links: named" "$(grep -c 'one link' "$work/err.log")" 2
    rm -f "$work/compose/secrets/second-link"
    write_keys
    rm -f "$work/compose/secrets/abusech_auth_key"
    mkfifo "$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "a FIFO as key file: refused without opening it" "$status" 1
    check "a FIFO as key file: named" "$(grep -c 'is not a regular file' "$work/err.log")" 2
    rm -f "$work/compose/secrets/abusech_auth_key"
    write_keys
    chown 65534:65534 "$work/compose/secrets/abusech_auth_key"
    age_stamps
    run_fresh
    check "a key file owned by another uid: refused" "$status" 1
    check "a key file owned by another uid: named" "$(grep -c 'owned by uid 0' "$work/err.log")" 2
    write_keys
    chmod 0750 "$work/compose/secrets"
    age_stamps
    run_fresh
    check "a secrets directory readable by its group: refused" "$status" 1
    check "a secrets directory readable by its group: no keyed download" "$(intel_calls .)" 0
    chmod 0700 "$work/compose/secrets"
    chown 65534:65534 "$work/compose/secrets"
    age_stamps
    run_fresh
    check "a secrets directory owned by another uid: refused" "$status" 1
    chown 0:0 "$work/compose/secrets"
    write_keys
    rm -rf "$work/compose/secrets"
    printf 'x\n' >"$work/compose/secrets"
    secrets_refusal "a secrets path that is a regular file"
    rm -f "$work/compose/secrets"
    write_keys
    mv "$work/compose/secrets" "$work/real-secrets"
    ln -s "$work/real-secrets" "$work/compose/secrets"
    secrets_refusal "a secrets path that is a symlink to a good directory"
    rm -f "$work/compose/secrets"
    ln -s secrets "$work/compose/secrets"
    secrets_refusal "a secrets path that is a symlink loop"
    rm -rf "$work/compose/secrets" "$work/real-secrets"
    write_keys
    chmod 0755 "$work/compose/secrets"
    secrets_refusal "a secrets directory with mode 0755"
    chmod 0700 "$work/compose/secrets"
    chown 1:1 "$work/compose/secrets"
    secrets_refusal "a secrets directory owned by uid 1"
    chown 0:0 "$work/compose/secrets"
    write_keys
    rm -f "$work/compose/secrets/otx_api_key"
    ln -s otx_api_key "$work/compose/secrets/otx_api_key"
    age_stamps
    run_fresh
    check "an otx key that is a symlink loop: refused" "$status" 1
    check "an otx key that is a symlink loop: named" "$(grep -c 'otx_api_key is not a regular file' "$work/err.log")" 1
    check "an otx key that is a symlink loop: the other feeds were still tried" "$(intel_calls urlhaus-api)$(feodo_calls)" 11
    rm -f "$work/compose/secrets/otx_api_key"
    ln -s "$work/nowhere" "$work/compose/secrets/otx_api_key"
    age_stamps
    run_fresh
    check "an otx key that is a dangling symlink: refused" "$status" 1
    check "an otx key that is a dangling symlink: named" "$(grep -c 'otx_api_key is not a regular file' "$work/err.log")" 1
    check "an otx key that is a dangling symlink: no byte of a key reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c TESTKEY)" 0
    check "an otx key that is a dangling symlink: the other feeds were still tried" "$(intel_calls urlhaus-api)$(feodo_calls)" 11
    write_keys
    rm -rf "$work/compose/secrets"
    age_stamps
    run_fresh
    check "no secrets directory at all: exit 0" "$status" 0
    check "no secrets directory: urlhaus skipped by name" "$(grep -c "urlhaus.csv: skipped, .*abusech_auth_key is absent" "$work/out.log")" 1
    check "no secrets directory: otx skipped by name" "$(grep -c "otx.json: skipped, .*otx_api_key is absent" "$work/out.log")" 1
    check "no secrets directory: no keyed download" "$(intel_calls urlhaus-api)$(intel_calls otx.alienvault.com)" 00
    mkdir "$work/compose/secrets"
    chmod 0700 "$work/compose/secrets"
    age_stamps
    run_fresh
    check "a good secrets directory without the keys: exit 0" "$status" 0
    check "a good secrets directory without the keys: the three keyed feeds skipped by name" "$(grep -c -e 'urlhaus.csv: skipped, .*abusech_auth_key is absent' -e 'threatfox.csv: skipped, .*abusech_auth_key is absent' -e 'otx.json: skipped, .*otx_api_key is absent' "$work/out.log")" 3
    write_keys

    fi
    if want fail; then
        intel_prime
    make_fixtures "$fixtures" intelfail
    age_stamps
    run_fresh
    old_urlhaus="$(cat "$intel/urlhaus.csv")"
    make_fixtures "$fixtures" intelfail2
    : >"$fixtures/urlhaus.fail"
    age_stamps
    run_fresh
    check "a failing urlhaus download: exit non-zero" "$status" 1
    check "a failing urlhaus download: named with the key replaced" "$(grep -c -F 'download of https://urlhaus-api.abuse.ch/v2/files/exports/<key>/recent.csv failed' "$work/err.log")" 1
    check "a failing urlhaus download: curl's own text, which holds the key, never reaches a log" "$(cat "$work/out.log" "$work/err.log" | grep -c TESTKEY)" 0
    check "a failing urlhaus download: the old file stays" "$(cat "$intel/urlhaus.csv")" "$old_urlhaus"
    check "a failing urlhaus download: the other feeds were tried" "$(grep -c -e 'feodo.csv: unchanged' -e 'feodo.csv: written' "$work/out.log")" 1
    rm -f "$fixtures/urlhaus.fail"

    make_fixtures "$fixtures" intelhtml
    printf '<html><body>Error</body></html>\n' >"$fixtures/urlhaus.body"
    printf '<html>x</html>\n' >"$fixtures/feodo.body"
    age_stamps
    run_fresh
    check "a 200 with an HTML page: exit non-zero" "$status" 1
    check "urlhaus HTML page: named" "$(grep -c 'urlhaus.csv: the expected header line is absent' "$work/err.log")" 1
    check "feodo HTML page: named" "$(grep -c 'feodo.csv: the expected header line is absent' "$work/err.log")" 1
    check "an HTML page never replaces a file" "$(grep -c -e '<html>' "$intel/urlhaus.csv" "$intel/feodo.csv" | awk -F: '{s += $2} END {print s}')" 0

    make_fixtures "$fixtures" intelstatus
    printf 'HTTP/2 429 \r\n\r\n' >"$fixtures/urlhaus.headers"
    printf 'HTTP/2 302 \r\nlocation: file:///etc/passwd\r\n\r\n' >"$fixtures/feodo.headers"
    printf 'HTTP/2 403 \r\n\r\n' >"$fixtures/otx.headers"
    age_stamps
    run_fresh
    check "a 429, a 302 and a 403: exit non-zero" "$status" 1
    check "a 429, a 302 and a 403: each is named" "$(grep -c -e 'urlhaus.csv: the answer is not exactly one HTTP 200 status' -e 'feodo.csv: the answer is not exactly one HTTP 200 status' -e 'otx.json: the answer is not exactly one HTTP 200 status' "$work/err.log")" 3

    fi
    if want otx; then
        intel_prime
    make_fixtures "$fixtures" intelnext
    : >"$fixtures/otx.nextwrong"
    age_stamps
    run_fresh
    check "an otx next on another host: exit non-zero" "$status" 1
    check "an otx next on another host: named" "$(grep -c -e 'unexpected next' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "an otx next on another host: the other host is never fetched" "$(intel_calls evil.example)" 0
    check "an otx next on another host: only page 1 was fetched" "$(intel_calls otx.alienvault.com)" 1
    rm -f "$fixtures/otx.nextwrong"
    : >"$fixtures/otx.nextnumber"
    age_stamps
    run_fresh
    check "an otx next that is a number: refused" "$status" 1
    rm -f "$fixtures/otx.nextnumber"
    GOOD='{"count":1,"next":null,"results":[{"id":"page1","tag":"one"}]}'
    NEXT='{"count":2,"next":"https://@TAIL@","results":[{"id":"page1","tag":"one"}]}'
    otx_refusal "two concatenated objects" 'not exactly one JSON value' "$GOOD$GOOD"
    otx_refusal "an array then a page" 'not exactly one JSON value' "[]$GOOD"
    otx_refusal "three objects" 'not exactly one JSON value' "$GOOD$GOOD$GOOD"
    otx_refusal "two objects then garbage: the third value is never read" 'not exactly one JSON value' "$GOOD$GOOD"garbage
    otx_refusal "an empty body" 'not exactly one JSON value' ''
    otx_refusal "a blank body" 'not exactly one JSON value' $'\n  \n'
    otx_refusal "a page then garbage" 'Invalid numeric literal' "$GOOD"garbage
    otx_refusal "a page then a bracket" "Unmatched ']'" "$GOOD]"
    otx_refusal "garbage then a page" 'Invalid numeric literal' garbage"$GOOD"
    otx_refusal "a page then a second page whose next is the expected one" 'not exactly one JSON value' "$NEXT$GOOD"
    otx_refusal "a lone string" 'not a page object' '"LEAKMARK"'
    otx_refusal "a lone true" 'not a page object' 'true'
    otx_refusal "a lone number" 'not a page object' '5'
    otx_refusal "an object without next" 'no next field' '{"count":1,"results":[]}'
    otx_refusal "a next of false" 'unexpected next' '{"next":false}'
    otx_refusal "an empty next" 'unexpected next' '{"next":""}'
    otx_refusal "a next that is a number" 'unexpected next' '{"next":7}'
    otx_refusal "a next that is an array" 'unexpected next' '{"next":["x"]}'
    otx_refusal "a next with a trailing LF" 'unexpected next' '{"next":"https://@TAIL@\n"}'
    otx_refusal "a next with a trailing CR" 'unexpected next' '{"next":"https://@TAIL@\r"}'
    otx_refusal "a next with a trailing NUL" 'unexpected next' '{"next":"https://@TAIL@\u0000"}'
    otx_refusal "a next with a trailing space" 'unexpected next' '{"next":"https://@TAIL@ "}'
    otx_refusal "a next with a trailing tab" 'unexpected next' '{"next":"https://@TAIL@\t"}'
    otx_refusal "a next with a leading space" 'unexpected next' '{"next":" https://@TAIL@"}'
    otx_refusal "a next in upper case" 'unexpected next' '{"next":"HTTPS://@TAIL@"}'
    otx_refusal "a next with an extra parameter" 'unexpected next' '{"next":"https://@TAIL@&x=1"}'
    otx_refusal "a next with another page number" 'unexpected next' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=@SINCE@&page=3"}'
    otx_refusal "a next with another parameter order" 'unexpected next' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?modified_since=@SINCE@&limit=50&page=2"}'
    otx_refusal "a next with a lower case percent encoding" 'unexpected next' '{"next":"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=2026-12-16T08%3a00%3a00&page=2"}'
    otx_refusal "a next with a fragment" 'unexpected next' '{"next":"https://@TAIL@#x"}'
    otx_refusal "a next with a userinfo" 'unexpected next' '{"next":"https://x@@TAIL@"}'
    otx_refusal "a next with a dot-dot" 'unexpected next' '{"next":"https://otx.alienvault.com/api/v1/../v1/pulses/subscribed?limit=50&modified_since=@SINCE@&page=2"}'
    otx_refusal "a next on a look-alike host" 'unexpected next' '{"next":"https://otx.alienvault.com.evil.example/api/v1/pulses/subscribed?limit=50&modified_since=@SINCE@&page=2"}'
    check "a refused next is never requested" "$(intel_calls evil.example)" 0
    otx_refusal "a marker as the next value" 'unexpected next' '{"next":"https://LEAKMARK.example/"}'
    otx_refusal "a marker as a key name" 'no next field' '{"LEAKMARK":1}'
    otx_refusal "a marker in the results beside a wrong next" 'unexpected next' '{"results":[{"LEAKMARK":"LEAKMARK"}],"next":"LEAKMARK"}'
    otx_refusal "a marker before a page" 'Invalid numeric literal' LEAKMARK"$GOOD"
    otx_refusal "a marker after a page" 'Invalid numeric literal' "$GOOD"LEAKMARK
    otx_refusal "a marker in a second value" 'not exactly one JSON value' "$GOOD"'{"LEAKMARK":"LEAKMARK"}'
    otx_refusal "a marker in a top-level array" 'not a page object' '["LEAKMARK"]'
    otx_refusal "a marker in an unterminated string" 'Unfinished string' '{"next":"LEAKMARK'
    otx_refusal "a marker before a bad escape" 'Invalid escape' '{"LEAKMARK":"LEAKMARK\q"}'
    otx_body '{"next":null,"LEAKMARK":"LEAKMARK","results":[{"id":"LEAKMARK"}]}'
    age_stamps
    run_fresh
    check "an accepted page holding a marker: exit 0" "$status" 0
    check "an accepted page holding a marker: it reaches no log and no pin" "$(cat "$work/out.log" "$work/err.log" "$intel"/*.pin | grep -c LEAKMARK)" 0
    otx_refusal "a duplicate next key whose last value is wrong" 'unexpected next' '{"next":null,"next":"https://evil.example/"}'
    otx_body '{"next":"https://evil.example/","next":null}'
    age_stamps
    run_fresh
    check "a duplicate next key whose last value is null: the last wins, the run ends" "$status" 0
    check "a duplicate next key: one page joined" "$(jq -c length "$intel/otx.json")" 1
    otx_body "   $GOOD   "$'\n'
    age_stamps
    run_fresh
    check "a page with spaces and a trailing LF around it: accepted" "$status" 0
    check "a page with spaces and a trailing LF: one page joined" "$(jq -c length "$intel/otx.json")" 1
    otx_body "$GOOD"$'\n'
    age_stamps
    run_fresh
    check "a single page with next null: accepted, one request" "$(jq -c length "$intel/otx.json")$(intel_calls otx.alienvault.com)" 11
    otx_body '{"next":"\u0068ttps://@TAIL@","results":[{"id":"page1"}]}'
    age_stamps
    run_fresh
    check "a next whose decoded text equals the expected one is accepted" "$status" 0
    check "a next written with an escape: both pages joined" "$(jq -c '[length, .[1].results[0].id]' "$intel/otx.json")" '[2,"page2"]'
    check "a next written with an escape: root fetched its own page 2 URL" \
        "$(grep -h '^url = ' "$work"/stubs/calls/*.config | grep -c -x -e 'url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=2026-12-16T08%3A00%3A00&page=2"')" 1
    check "a next written with an escape: no peer escape reaches a request" "$(cat "$work"/stubs/calls/*.config | grep -c -F '\u0068')" 0
    rm -f "$fixtures/otx.body.1"
    printf '#!/bin/bash\ncat >/dev/null\nprintf "weird\\n"\n' >"$work/stubs/jq-weird"
    chmod 0755 "$work/stubs/jq-weird"
    TEST_JQ="$work/stubs/jq-weird"
    age_stamps
    run_fresh
    check "an unknown verdict: exit non-zero" "$status" 1
    check "an unknown verdict: named" "$(grep -c 'is neither last nor more' "$work/err.log")" 1
    TEST_JQ=
    TEST_OTX_TOTAL=$PAGED_TOTAL_SECONDS
    TEST_HANG_GUARD=$PAGED_HANG_GUARD_SECONDS
    : >"$fixtures/otx.endless"
    age_stamps
    run_fresh
    check "an otx that never ends: refused at the page cap" "$(grep -c 'otx truncated at 20 pages' "$work/err.log")" 1
    check "an otx that never ends: twenty pages were fetched, no more" "$(intel_calls otx.alienvault.com)" 20
    check "an otx that never ends: the old file stays" "$(jq -c 'length' "$intel/otx.json")" 2
    rm -f "$fixtures/otx.endless" "$fixtures/otx.pages"
    printf '20\n' >"$fixtures/otx.pages"
    age_stamps
    run_fresh
    check "an otx with exactly twenty pages is accepted" "$status" 0
    check "an otx with twenty pages holds twenty pages" "$(jq -c 'length' "$intel/otx.json")" 20
    TEST_HANG_GUARD=
    TEST_OTX_TOTAL=
    rm -f "$fixtures/otx.pages"
    : >"$fixtures/otx.notobject"
    age_stamps
    run_fresh
    check "an otx page that is not an object: refused" "$status" 1
    check "an otx page that is not an object: named" "$(grep -c 'is not one JSON object with a readable next field' "$work/err.log")" 1
    rm -f "$fixtures/otx.notobject"
    : >"$fixtures/otx.null"
    age_stamps
    run_fresh
    check "an otx page that is JSON null (no .next error): refused" "$status" 1
    check "an otx page that is JSON null: named" "$(grep -c 'is not one JSON object with a readable next field' "$work/err.log")" 1
    rm -f "$fixtures/otx.null"
    : >"$fixtures/otx.html"
    age_stamps
    run_fresh
    check "an otx 200 with an HTML page: refused" "$status" 1
    rm -f "$fixtures/otx.html"

    fi
    if want caps; then
        intel_prime
    make_fixtures "$fixtures" intelcaps
    TEST_URLHAUS_CAP=$SMALL_CAP
    head -c $((SMALL_CAP + 100)) /dev/zero | tr '\0' 'a' >"$fixtures/urlhaus.body"
    age_stamps
    run_fresh
    check "a urlhaus body over its cap: refused and named" "$(grep -c 'over its cap' "$work/err.log")" 1
    TEST_URLHAUS_CAP=67108864
    : >"$fixtures/otx.big"
    printf '%s\n' $((SMALL_CAP + 100)) >"$fixtures/otx.big"
    TEST_OTX_PAGE_CAP=$SMALL_CAP
    age_stamps
    run_fresh
    check "an otx page over its cap: refused and named" "$(grep -c 'over its cap' "$work/err.log")" 1
    TEST_OTX_PAGE_CAP=8388608
    rm -f "$fixtures/otx.big"
    TEST_OTX_DOC_CAP=120
    before="$(cat "$intel/otx.json")"
    age_stamps
    run_fresh
    check "a joined otx document over its cap: refused and named" "$(grep -c 'the joined document would pass 120 bytes' "$work/err.log")" 1
    check "a joined otx document over its cap: the old file stays" "$(cat "$intel/otx.json")" "$before"
    TEST_OTX_DOC_CAP=67108864
    TEST_OTX_TOTAL=0
    age_stamps
    run_fresh
    check "an otx total deadline already passed: refused and named" "$(grep -c 'the total deadline of 0 s has passed' "$work/err.log")" 1
    check "an otx total deadline already passed: no page was fetched" "$(intel_calls otx.alienvault.com)" 0
    TEST_OTX_TOTAL=30
    TEST_OTX_PAGE=100
    age_stamps
    run_fresh
    check "every otx page is limited by the time left of the one deadline" "$(grep -h -o -e '--max-time [0-9]*' "$work/stubs/calls/"*.curl | sort -u | grep -c -e 'max-time 100')" 0
    TEST_OTX_TOTAL=
    TEST_OTX_PAGE=
    : >"$fixtures/date.junk"
    age_stamps
    run_fresh
    check "a date text that is not a plain UTC time: refused and named" "$(grep -c 'the date text is not a plain UTC time' "$work/err.log")" 1
    check "a date text that is not a plain UTC time: no otx download" "$(intel_calls otx.alienvault.com)" 0
    rm -f "$fixtures/date.junk"

    fi
    if want threatfox; then
        intel_prime
        threatfox_cases
    fi
    if want fds; then
        intel_prime
    make_fixtures "$fixtures" intelfds
    age_stamps
    : >"$work/leaked-fd"
    rm -rf "$work/stubs/calls"
    status="$( (exec 7>"$work/leaked-fd"; run_script) )"
    collect fds fds
    check "a descriptor the caller left open reaches no uid child" "$(grep -c -F "$work/leaked-fd" "$work/stubs/fds.log")" 0

    fi
    if want dir; then
        intel_prime
    rmdir "$intel" 2>/dev/null || rm -rf "$intel"
    age_stamps
    run_fresh
    check "no intel-feeds directory: exit non-zero" "$status" 1
    check "no intel-feeds directory: named" "$(grep -c 'intel-feeds must be a root-owned directory' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "no intel-feeds directory: threatfox was not fetched" "$(intel_calls threatfox-api)" 0
    check "no intel-feeds directory: the vuln feeds were still tried" "$(grep -c 'kev.json: ' "$work/out.log" | awk '{print ($1 >= 1)}')" 1
    mkdir -p "$intel"
    chmod 0755 "$intel"
    ln -s "$work/victim" "$intel/feodo.csv"
    age_stamps
    run_fresh
    check "a symlink at an intel file: refused" "$status" 1
    check "a symlink at an intel file: its target is never written" "$(test -e "$work/victim" && echo written || echo absent)" absent
    rm -f "$intel/feodo.csv"
    age_stamps
    run_fresh
    check "after the planted link is removed the run succeeds" "$status" 0
    TEST_JQ="$work/missing/jq"
    expect_refused_before_any_fetch "jq missing" "is missing (install the jq package): refusing to run"
    TEST_JQ=
    fi
}

md5_of() {
    openssl md5 -binary <"$1" | base64
}

make_fixtures() {
    local fixtures="$1"
    rm -rf "$fixtures"
    mkdir -p "$fixtures"
    local name
    for name in debian ubuntu; do
        printf 'archive-%s-%s\n' "$name" "$2" >"$fixtures/$name.body"
        printf 'HTTP/2 200 \r\ncontent-type: application/zip\r\nx-goog-hash: crc32c=RVRriQ==\r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$fixtures/$name.body")" >"$fixtures/$name.headers"
    done
    printf '{"vulnerabilities":[%s]}\n' "$2" >"$fixtures/kev.body"
    printf 'HTTP/2 200 \r\ncontent-type: application/json\r\n\r\n' >"$fixtures/kev.headers"
    : >"$fixtures/epss-redirect.body"
    printf 'HTTP/2 302 \r\nlocation: epss_scores-2026-12-18.csv.gz\r\n\r\n' >"$fixtures/epss-redirect.headers"
    printf '#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9 %s\n' "$2" | gzip -c >"$fixtures/epss-file.body"
    printf 'HTTP/2 200 \r\n\r\n' >"$fixtures/epss-file.headers"
    printf '# Feodo stub\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n"2026-01-01 00:00:00","198.51.100.1","443","online","2026-12-01","QakBot"\n# %s\n' "$2" >"$fixtures/feodo.body"
    printf '# URLhaus stub\n#\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"1","2026-12-21 08:00:00","http://203.0.113.1/x","online","2026-12-21 08:00:00","malware_download","t","https://urlhaus.example.test/url/1/","r"\n# %s\n' "$2" >"$fixtures/urlhaus.body"
    printf 'HTTP/2 200 \r\ncontent-type: text/plain\r\n\r\n' >"$fixtures/feodo.headers"
    cp "$fixtures/feodo.headers" "$fixtures/urlhaus.headers"
    cp "$fixtures/feodo.headers" "$fixtures/otx.headers"
    cp "$fixtures/feodo.headers" "$fixtures/threatfox.headers"
    cp "$work/threatfox/good.zip" "$fixtures/threatfox.body"
}

install_stubs() {
    local stubs="$1"
    mkdir -p "$stubs"
    cat >"$stubs/curl" <<'STUB'
#!/bin/bash
set -eu
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
arguments=("$@")
mkdir -p "$STUB_DIR/calls"
(
    printf '%s\n' "${arguments[*]}" >"$STUB_DIR/calls/$$.curl"
    for descriptor in /proc/self/fd/*; do readlink "$descriptor"; done >"$STUB_DIR/calls/$$.fds" || true
    readlink /proc/self/fd/0 >"$STUB_DIR/calls/$$.stdin" || true
    printf '%s %s\n' "$(awk '{print $6}' /proc/self/stat)" "$$" >"$STUB_DIR/calls/$$.session"
    printf '%s %s\n' "$(ulimit -H -u)" "$(ulimit -H -f)" >"$STUB_DIR/calls/$$.limits"
)
header_file="" url=""
for ((i = 0; i < ${#arguments[@]}; i++)); do
    case "${arguments[i]}" in
    --dump-header) header_file="${arguments[i + 1]}" ;;
    esac
    url="${arguments[i]}"
done
for argument in "${arguments[@]}"; do
    if [ "$argument" = --config ]; then
        cat >"$STUB_DIR/calls/$$.config"
        url="$(sed -n 's/^url = "\(.*\)"$/\1/p' "$STUB_DIR/calls/$$.config")"
    fi
done
case "$url" in
*feodotracker*) name=feodo ;;
*urlhaus-api*) name=urlhaus ;;
*threatfox-api*) name=threatfox ;;
*otx.alienvault.com*) name=otx ;;
*/Debian/all.zip) name=debian ;;
*/Ubuntu/all.zip) name=ubuntu ;;
*known_exploited*) name=kev ;;
*epss_scores-current*) name=epss-redirect ;;
*csv.gz) name=epss-file ;;
*) exit 22 ;;
esac
[ ! -e "$STUB_DIR/fixtures/$name.fail" ] || { echo "curl: (22) The requested URL returned error: 403 $url" >&2; exit 22; }
if [ "$name" = otx ]; then
    cp "$STUB_DIR/fixtures/otx.headers" "$header_file"
    page=1
    case "$url" in *"&page="*) page="${url##*&page=}" ;; esac
    since="${url#*modified_since=}"
    since="${since%%&*}"
    pages="$(cat "$STUB_DIR/fixtures/otx.pages" 2>/dev/null || echo 2)"
    tag="$(cat "$STUB_DIR/fixtures/otx.tag" 2>/dev/null || echo one)"
    if [ -e "$STUB_DIR/fixtures/otx.html" ]; then printf '<html>error</html>\n'; exit 0; fi
    if [ -e "$STUB_DIR/fixtures/otx.notobject" ]; then printf '[1]\n'; exit 0; fi
    if [ -e "$STUB_DIR/fixtures/otx.null" ]; then printf 'null\n'; exit 0; fi
    if [ -e "$STUB_DIR/fixtures/otx.big" ]; then head -c "$(cat "$STUB_DIR/fixtures/otx.big")" /dev/zero | tr '\0' a; exit 0; fi
    if [ "$page" -ge "$pages" ] && [ ! -e "$STUB_DIR/fixtures/otx.endless" ]; then next=null; else next="\"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=$since&page=$((page + 1))\""; fi
    if [ -e "$STUB_DIR/fixtures/otx.nextwrong" ]; then next='"https://evil.example/api/v1/pulses/subscribed?limit=50&page=2"'; fi
    if [ -e "$STUB_DIR/fixtures/otx.nextnumber" ]; then next=7; fi
    if [ -e "$STUB_DIR/fixtures/otx.body.$page" ]; then
        shopt -u patsub_replacement 2>/dev/null || true
        tail_text="otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=$since&page=$((page + 1))"
        body="$(cat "$STUB_DIR/fixtures/otx.body.$page"; printf x)"
        body="${body%x}"
        body="${body//@TAIL@/"$tail_text"}"
        body="${body//@SINCE@/"$since"}"
        printf '%s' "$body"
        exit 0
    fi
    printf '{"count":2,"next":%s,"results":[{"id":"page%s","tag":"%s"}]}\n' "$next" "$page" "$tag"
    exit 0
fi
cp "$STUB_DIR/fixtures/$name.headers" "$header_file"
if [ -e "$STUB_DIR/fixtures/$name.fifo" ]; then rm -f "$header_file"; mkfifo "$header_file"; fi
if [ -e "$STUB_DIR/fixtures/$name.leftover" ]; then sleep 20 & echo $! >>"$STUB_DIR/leftover.pids"; fi
if [ -e "$STUB_DIR/fixtures/$name.holdpipes" ]; then sleep 20 & echo $! >>"$STUB_DIR/leftover.pids"; fi
if [ -e "$STUB_DIR/fixtures/$name.pgrephang" ]; then : >"$STUB_DIR/fixtures/pgrep.hang"; fi
if [ -e "$STUB_DIR/fixtures/$name.stuck" ]; then sleep 20 >/dev/null 2>&1 </dev/null & echo $! >>"$STUB_DIR/leftover.pids"; fi
chunk="$(head -c 4096 /dev/zero | tr '\0' E)"
if [ -e "$STUB_DIR/fixtures/$name.flood" ] || [ -e "$STUB_DIR/fixtures/$name.floodfail" ]; then
    printf 'BEGINFLOOD' >&2
    for ((i = 0; i < 256; i++)); do printf '%s' "$chunk" >&2; done
    printf 'ENDFLOOD' >&2
fi
if [ -e "$STUB_DIR/fixtures/$name.floodfail" ]; then exit 3; fi
if [ -e "$STUB_DIR/fixtures/$name.floodforever" ]; then for ((i = 0; i >= 0; i++)); do printf '%s' "$chunk" >&2; done; fi
if [ -e "$STUB_DIR/fixtures/$name.holderr" ]; then sleep 20 >/dev/null </dev/null & echo $! >>"$STUB_DIR/leftover.pids"; fi
cat "$STUB_DIR/fixtures/$name.body"
if [ -e "$STUB_DIR/fixtures/$name.status141" ]; then exit 141; fi
if [ -e "$STUB_DIR/fixtures/$name.short" ]; then echo "curl: (18) transfer closed with outstanding read data remaining $url" >&2; exit 18; fi
STUB
    cat >"$stubs/jq" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.jq"
exec /usr/bin/jq "$@"
STUB
    cat >"$stubs/setpriv" <<'STUB'
#!/bin/bash
set -eu
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.setpriv"
pwd -P >"$STUB_DIR/calls/$$.setprivcwd"
while [[ "${1:-}" == --* ]]; do shift; done
exec "$@"
STUB
    cat >"$stubs/reload" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >>"$STUB_DIR/reload.log"
if [ -e "$STUB_DIR/fixtures/reload.refused" ]; then exit 1; fi
if [ -e "$STUB_DIR/fixtures/reload.hang" ]; then sleep 5; exit 0; fi
for descriptor in /proc/self/fd/*; do readlink "$descriptor"; done >>"$STUB_DIR/reload.fds" || true
STUB
    cat >"$stubs/mkdir" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
directory="${*: -1}"
if [ -e "$STUB_DIR/fixtures/mkdir.fail" ] && [ "${directory##*/}" = run ]; then exit 1; fi
/usr/bin/mkdir "$@" || exit 1
if [ "${directory##*/}" = run ]; then
    printf 'populated 0\n' >"$directory/cgroup.events"
    if [ -e "$STUB_DIR/fixtures/procs.unwritable" ]; then /usr/bin/mkdir "$directory/cgroup.procs"; else : >"$directory/cgroup.procs"; fi
    if [ ! -e "$STUB_DIR/fixtures/kill.absent" ]; then : >"$directory/cgroup.kill"; fi
fi
STUB
    cat >"$stubs/rmdir" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
directory="${*: -1}"
if [ -e "$STUB_DIR/fixtures/rmdir.busy" ]; then exit 1; fi
if [ -f "$directory/cgroup.procs" ]; then cat "$directory/cgroup.procs" >>"$STUB_DIR/procs.log"; fi
rm -rf "$directory"
STUB
    cat >"$stubs/tee" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$1" = -p ] && [ -e "$STUB_DIR/fixtures/tee.failerrors" ]; then /usr/bin/tee "$@"; exit 1; fi
if [ "$1" = -p ] || [ "$1" = /dev/null ]; then exec /usr/bin/tee "$@"; fi
file="$1"
if [ -e "$STUB_DIR/fixtures/tee.fail" ]; then exit 1; fi
cat >"$file"
printf 'write %s\n' "$file" >>"$STUB_DIR/tee.log"
if [ "${file##*/}" = cgroup.kill ]; then
    directory="${file%/*}"
    if [ -e "$STUB_DIR/fixtures/kill.always" ] || { [ -e "$STUB_DIR/fixtures/kill.ineffective" ] && [ -s "$STUB_DIR/leftover.pids" ]; }; then
        printf 'populated 1\n' >"$directory/cgroup.events"
    else
        if [ ! -e "$STUB_DIR/fixtures/kill.outside" ]; then
            for pid in $(cat "$STUB_DIR/leftover.pids" 2>/dev/null); do
                if kill -KILL "$pid" 2>/dev/null; then printf 'killed %s\n' "$pid" >>"$STUB_DIR/killed.log"; fi
            done
        fi
        printf 'populated 0\n' >"$directory/cgroup.events"
    fi
fi
STUB
    cat >"$stubs/unshare" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.unshare"
pwd -P >"$STUB_DIR/calls/$$.unsharecwd"
if [ -e "$STUB_DIR/fixtures/unshare.fail" ]; then echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1; fi
if [ "${*: -1}" = "$STUB_DIR/true" ]; then echo preflight >"$STUB_DIR/child.kind"; else echo fetch >"$STUB_DIR/child.kind"; fi
rm -f "$STUB_DIR/mountinfo"
if [ -e "$STUB_DIR/fixtures/mountinfo.base" ]; then cat "$STUB_DIR/fixtures/mountinfo.base" >"$STUB_DIR/mountinfo"; else cat "$STUB_DIR/mountinfo.default" >"$STUB_DIR/mountinfo"; fi
if [ -e "$STUB_DIR/fixtures/mountinfo.missing" ]; then rm -f "$STUB_DIR/mountinfo"; fi
position=0
for argument in "$@"; do
    position=$((position + 1))
    if [ "$argument" = -- ]; then break; fi
done
cd "$STUB_DIR"
if [ -e "$STUB_DIR/fixtures/unshare.nons" ]; then exec "${@:$((position + 1))}"; fi
exec /usr/bin/unshare --mount --propagation private -- "${@:$((position + 1))}"
STUB
    cat >"$stubs/mountinfo.default" <<'STUB'
22 1 252:1 / / rw,relatime - ext4 /dev/vda1 rw,errors=remount-ro
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
24 22 0:22 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=1024k
25 22 0:4 mnt:[4026532000] /run/snapd/ns/x.mnt rw - nsfs nsfs rw
26 22 0:30 / /srv/with\040space rw,relatime - ext4 /dev/vdb1 rw
27 22 0:31 / /srv/back\134slash ro,relatime - ext4 /dev/vdc1 rw
28 22 0:32 / /mnt/share rw,relatime - nfs4 master:/shared:1 rw,addr=192.0.2.1
29 22 0:33 / /mnt/stacked rw,relatime - tmpfs low rw
30 29 0:34 / /mnt/stacked rw,relatime - tmpfs high rw
STUB
    cat >"$stubs/mount" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
TABLE="$STUB_DIR/mountinfo"
target="${*: -1}"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$BASHPID.mount"
has() { [ -e "$STUB_DIR/fixtures/$1" ]; }
if has mount.fail && [ "$target" = /var/tmp ]; then exit 1; fi
if has mount.failmq && [ "$target" = /dev/mqueue ]; then exit 1; fi
if has mount.lost && [ "$target" = /run/lock ]; then exit 0; fi
case "$*" in
*remount*)
    if has mount.failremount; then exit 32; fi
    if has mount.lostremount; then exit 0; fi
    sed -i "s|^\([^ ]* [^ ]* [^ ]* [^ ]* $target \)[^ ]* |\1rw,nosuid,nodev,noexec,relatime |" "$TABLE"
    ;;
*--bind*)
    if has mount.failbind; then exit 32; fi
    printf '40 22 252:1 /stage %s %s - ext4 /dev/vda1 rw\n' "$target" "$(awk '$5 == "/" {print $6}' "$TABLE")" >>"$TABLE"
    ;;
*) printf '41 22 0:50 / %s rw,nosuid,nodev,noexec,relatime - %s %s rw\n' "$target" "$3" "$3" >>"$TABLE" ;;
esac
if [ "$target" = /dev/mqueue ]; then
    if has mountinfo.late; then cat "$STUB_DIR/fixtures/mountinfo.late" >>"$TABLE"; fi
    if has mountinfo.latefetch && [ "$(cat "$STUB_DIR/child.kind")" = fetch ]; then cat "$STUB_DIR/fixtures/mountinfo.latefetch" >>"$TABLE"; fi
    if has mountinfo.noroot; then sed -i '/^22 /d' "$TABLE"; fi
    if has mountinfo.emptied; then : >"$TABLE"; fi
    if has mountinfo.whole; then ln -sf "$STUB_DIR/fixtures/mountinfo.whole" "$TABLE"; fi
fi
exit 0
STUB
    cat >"$stubs/perl" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.perl"
env | grep -v -e '^PATH=' -e '^HOME=' -e '^PWD=' -e '^SHLVL=' -e '^_=' >"$STUB_DIR/calls/$$.perlenv"
case "$*" in *CORE*) echo 'the double refuses a program that can reach the real syscall' >&2; exit 65 ;; esac
if [ "$#" -ne 2 ] || [ "$1" != -e ]; then exit 64; fi
exec /usr/bin/perl "$STUB_DIR/syscall-double.pl" "$STUB_DIR" "$2" "$$"
STUB
    cat >"$stubs/syscall-double.pl" <<'STUB'
use strict;
my ($dir, $program, $id) = @ARGV;
sub flip {
    my ($recursive) = @_;
    open(my $in, '<', "$dir/mountinfo") or die "double: $!\n";
    my @lines = <$in>;
    close($in);
    for my $line (@lines) {
        my @fields = split(/ /, $line);
        $fields[5] =~ s/^rw/ro/ if $recursive || $fields[4] eq '/';
        $line = join(' ', @fields);
    }
    open(my $out, '>', "$dir/mountinfo") or die "double: $!\n";
    print $out @lines;
    close($out) or die "double: $!\n";
}
BEGIN {
    *CORE::GLOBAL::syscall = sub {
        my ($number, $directory, $path, $flags, $attributes, $size) = @_;
        my @values = unpack('Q*', $attributes);
        open(my $log, '>', "$dir/calls/$id.syscall") or die "double: $!\n";
        print $log "$number $directory $path $flags @values $size\n";
        close($log);
        if ($number != 442) { $! = 38; return -1; }
        if (-e "$dir/fixtures/perl.fail" || $size != 32 || "@values" ne '1 0 0 0') { $! = 22; return -1; }
        flip(($flags & 0x8000) && !-e "$dir/fixtures/perl.onlyroot");
        return 0;
    };
}
my $result = eval "$program; 1";
if (!$result) { print STDERR $@; exit 1; }
STUB
    cat >"$stubs/true" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/true.hang" ]; then exec sleep 900 </dev/null; fi
if [ -e "$STUB_DIR/fixtures/true.fail" ]; then exit 3; fi
exit 0
STUB
    cat >"$stubs/readlink" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/readlink.fail" ] && [ "${*: -1}" = /proc/1/ns/mnt ]; then exit 1; fi
exec /usr/bin/readlink "$@"
STUB
    cat >"$stubs/stat" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
target="${*: -1}"
case "$target" in
/dev/mqueue) if [ -e "$STUB_DIR/fixtures/stat.wrongmq" ]; then echo ext4; else echo mqueue; fi ;;
/tmp | /var/tmp | /dev/shm | /run/lock) if [ -e "$STUB_DIR/fixtures/stat.wrong" ]; then echo ext4; else echo tmpfs; fi ;;
*) exec /usr/bin/stat "$@" ;;
esac
STUB
    cat >"$stubs/gzip" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.gzip"
if [ -e "$STUB_DIR/fixtures/gzip.hang" ] && [ "$(head -c 2)" = PK ]; then sleep 20; fi
if [ -e "$STUB_DIR/fixtures/gzip.stuck" ]; then sleep 20 >/dev/null 2>&1 </dev/null & echo $! >>"$STUB_DIR/leftover.pids"; fi
exec /usr/bin/gzip "$@"
STUB
    cat >"$stubs/pgrep" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/pgrep.hang" ]; then
    for descriptor in /proc/self/fd/*; do number="${descriptor##*/}"; if [ "$number" -gt 2 ]; then eval "exec $number>&-"; fi; done
    sleep 5
    exit 1
fi
for pid in $(cat "$STUB_DIR/leftover.pids" 2>/dev/null); do
    state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
    if [ -n "$state" ] && [ "$state" != Z ]; then exit 0; fi
done
exit 1
STUB
    cat >"$stubs/getent" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/passwd.entry" ]; then exit 0; fi
exit 2
STUB
    cat >"$stubs/date" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
format="${*: -1}"
base=1800000000
case "$*" in
*"now - 30 days"*)
    if [ -e "$STUB_DIR/fixtures/date.junk" ]; then echo 'not a date'; exit 0; fi
    base=$((base - 2592000)) ;;
esac
exec /usr/bin/date -u -d "@$base" "$format"
STUB
    cat >"$stubs/timeout" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.timeout"
exec /usr/bin/timeout "$@"
STUB
    chmod 0755 "$stubs/timeout" "$stubs/curl" "$stubs/setpriv" "$stubs/reload" "$stubs/mkdir" "$stubs/rmdir" "$stubs/tee" "$stubs/gzip" "$stubs/pgrep" "$stubs/getent" "$stubs/date" "$stubs/unshare" "$stubs/mount" "$stubs/perl" "$stubs/true" "$stubs/readlink" "$stubs/stat" "$stubs/jq"
}

render_script() {
    local target="$1" mutant="${2:-}" stubs="$3"
    sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$work/compose\"|" \
        -e "s|^readonly LOCK_DIR=.*|readonly LOCK_DIR=$work/lock|" -e "s|^readonly LOCK_FILE=.*|readonly LOCK_FILE=$work/lock/lock|" \
        -e "s|^readonly STAGE_PARENT=.*|readonly STAGE_PARENT=$work/stage|" -e "s|^readonly STAGE_DIR=.*|readonly STAGE_DIR=$work/stage/stage|" -e "s|^readonly STAMP_FILE=.*|readonly STAMP_FILE=$work/stage/last-success|" \
        -e "s|^readonly FETCH_UID=.*|readonly FETCH_UID=0|" \
        -e "s|^readonly CURL=.*|readonly CURL=$stubs/curl|" -e "s|^readonly SETPRIV=.*|readonly SETPRIV=$stubs/setpriv|" \
        -e "s|^readonly RELOAD=.*|readonly RELOAD=$stubs/reload|" \
        -e "s|^readonly PGREP=.*|readonly PGREP=$stubs/pgrep|" -e "s|^readonly GETENT=.*|readonly GETENT=$stubs/getent|" \
        -e "s|^readonly SUBUID_FILE=.*|readonly SUBUID_FILE=$work/subuid|" -e "s|^readonly SUBGID_FILE=.*|readonly SUBGID_FILE=$work/subgid|" \
        -e "s|^readonly HEADERS_FILE=.*|readonly HEADERS_FILE=$work/lock/headers|" -e "s|^readonly ERROR_FILE=.*|readonly ERROR_FILE=$work/lock/errors|" \
        -e "s|^readonly HEADER_TIMEOUT_SECONDS=.*|readonly HEADER_TIMEOUT_SECONDS=\${TEST_HEADER_SECONDS:-30}|" -e "s|^readonly WATCHDOG_GRACE_SECONDS=.*|readonly WATCHDOG_GRACE_SECONDS=1|" \
        -e "s|^readonly OSV_MAX_TIME_SECONDS=.*|readonly OSV_MAX_TIME_SECONDS=\${TEST_OSV_SECONDS:-30}|" -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=\${TEST_SMALL_SECONDS:-30}|" \
        -e "s|^readonly CGROUP_WAIT_ATTEMPTS=.*|readonly CGROUP_WAIT_ATTEMPTS=3|" -e "s|^readonly CGROUP_WAIT_PAUSE_SECONDS=.*|readonly CGROUP_WAIT_PAUSE_SECONDS=0.05|" \
        -e "s|^readonly CGROUP_ROOT=.*|readonly CGROUP_ROOT=$work/cgroup|" -e "s|^readonly CGROUP_FS_TYPE=.*|readonly CGROUP_FS_TYPE=\${TEST_FS_TYPE:-$(stat -f -c %T "$work")}|" \
        -e "s|^readonly MKDIR=.*|readonly MKDIR=$stubs/mkdir|" -e "s|^readonly RMDIR=.*|readonly RMDIR=$stubs/rmdir|" -e "s|^readonly TEE=.*|readonly TEE=$stubs/tee|" \
        -e "s|^readonly PGREP_SECONDS=.*|readonly PGREP_SECONDS=\${TEST_PGREP_SECONDS:-30}|" -e "s|^readonly READER_GRACE_SECONDS=.*|readonly READER_GRACE_SECONDS=$READER_GRACE|" \
        -e "s|^readonly RELOAD_SECONDS=.*|readonly RELOAD_SECONDS=\${TEST_RELOAD_SECONDS:-30}|" -e "s|^readonly TIMEOUT=.*|readonly TIMEOUT=$stubs/timeout|" -e "s|^readonly GZIP=.*|readonly GZIP=$stubs/gzip|" \
        -e "s|^readonly UNSHARE=.*|readonly UNSHARE=$stubs/unshare|" -e "s|^readonly MOUNT=.*|readonly MOUNT=$stubs/mount|" \
        -e "s|^readonly PERL=.*|readonly PERL=$stubs/perl|" -e "s|^readonly STAT=.*|readonly STAT=$stubs/stat|" \
        -e "s|^readonly TRUE_BIN=.*|readonly TRUE_BIN=$stubs/true|" -e "s|^readonly READLINK=.*|readonly READLINK=$stubs/readlink|" \
        -e "s|^readonly MOUNTINFO=.*|readonly MOUNTINFO=$stubs/mountinfo|" -e "s|^readonly PREFLIGHT_SECONDS=.*|readonly PREFLIGHT_SECONDS=\${TEST_PREFLIGHT_SECONDS:-30}|" \
        -e "s|^readonly SANDBOX_OPTIONAL_TARGETS=.*|readonly SANDBOX_OPTIONAL_TARGETS=()|" \
        -e "s|^readonly OSV_CAP_BYTES=.*|readonly OSV_CAP_BYTES=\${TEST_OSV_CAP:-2147483648}|" \
        -e "s|^readonly DATE=.*|readonly DATE=$stubs/date|" -e "s|^readonly JQ=.*|readonly JQ=\${TEST_JQ:-/usr/bin/jq}|" \
        -e "s|^readonly URLHAUS_CAP_BYTES=.*|readonly URLHAUS_CAP_BYTES=\${TEST_URLHAUS_CAP:-67108864}|" -e "s|^readonly OTX_PAGE_CAP_BYTES=.*|readonly OTX_PAGE_CAP_BYTES=\${TEST_OTX_PAGE_CAP:-8388608}|" \
        -e "s|^readonly OTX_DOCUMENT_CAP_BYTES=.*|readonly OTX_DOCUMENT_CAP_BYTES=\${TEST_OTX_DOC_CAP:-67108864}|" -e "s|^readonly URLHAUS_MAX_TIME_SECONDS=.*|readonly URLHAUS_MAX_TIME_SECONDS=30|" \
        -e "s|^readonly THREATFOX_ZIP_CAP_BYTES=.*|readonly THREATFOX_ZIP_CAP_BYTES=\${TEST_THREATFOX_ZIP_CAP:-67108864}|" -e "s|^readonly THREATFOX_CAP_BYTES=.*|readonly THREATFOX_CAP_BYTES=\${TEST_THREATFOX_CAP:-134217728}|" \
        -e "s|^readonly THREATFOX_MAX_TIME_SECONDS=.*|readonly THREATFOX_MAX_TIME_SECONDS=30|" \
        -e "s|^readonly OTX_PAGE_SECONDS=.*|readonly OTX_PAGE_SECONDS=\${TEST_OTX_PAGE:-30}|" -e "s|^readonly OTX_TOTAL_SECONDS=.*|readonly OTX_TOTAL_SECONDS=\${TEST_OTX_TOTAL:-600}|" \
        -e "s|^readonly JQ_SECONDS=.*|readonly JQ_SECONDS=60|" \
        "$SCRIPT" >"$target"
    if ! grep -qxF "readonly STAMP_FILE=$work/stage/last-success" "$target" || ! grep -qxF "readonly PERL=$stubs/perl" "$target" || ! grep -qxF "readonly MOUNT=$stubs/mount" "$target" || ! grep -qxF "readonly UNSHARE=$stubs/unshare" "$target"; then
        printf 'FAIL: the rendered script would reach the real perl, mount, unshare or stamp: nothing was run\n' >&3
        exit 1
    fi
    if [[ -n "$mutant" ]]; then
        cp -- "$target" "$target.plain"
        sed -i -e "$(mutant_expression "$mutant")" "$target"
        if cmp -s "$target.plain" "$target"; then
            printf 'FAIL: mutant %s changed nothing\n' "$mutant" >&3
            exit 1
        fi
    fi
    chmod 0755 "$target"
}

run_script() {
    local exit_status=0
    (cd "$work" && env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 STUB_DIR="$work/stubs" TEST_OSV_CAP="${TEST_OSV_CAP:-2147483648}" TEST_URLHAUS_CAP="${TEST_URLHAUS_CAP:-67108864}" TEST_OTX_PAGE_CAP="${TEST_OTX_PAGE_CAP:-8388608}" \
        TEST_OTX_DOC_CAP="${TEST_OTX_DOC_CAP:-67108864}" TEST_OTX_PAGE="${TEST_OTX_PAGE:-30}" TEST_OTX_TOTAL="${TEST_OTX_TOTAL:-600}" TEST_JQ="${TEST_JQ:-$work/stubs/jq}" TEST_FS_TYPE="${TEST_FS_TYPE:-}" \
        TEST_THREATFOX_ZIP_CAP="$TF_ZIP_CAP" TEST_THREATFOX_CAP="$TF_CAP" \
        TEST_HEADER_SECONDS="${TEST_HEADER_SECONDS:-30}" TEST_OSV_SECONDS="${TEST_OSV_SECONDS:-30}" TEST_SMALL_SECONDS="${TEST_SMALL_SECONDS:-30}" TEST_PGREP_SECONDS="${TEST_PGREP_SECONDS:-30}" \
        TEST_RELOAD_SECONDS="${TEST_RELOAD_SECONDS:-30}" TEST_PREFLIGHT_SECONDS="${TEST_PREFLIGHT_SECONDS:-30}" timeout -s KILL "${TEST_HANG_GUARD:-$HANG_GUARD_SECONDS}" /bin/bash -p "$work/compose/fetch-feeds.sh") \
        >"$work/out.log" 2>"$work/err.log" <"$work/caller-stdin" || exit_status=$?
    printf '%s' "$exit_status"
}

collect() {
    cat "$work/stubs/calls/"*".$1" >"$work/stubs/$2.log" 2>/dev/null || : >"$work/stubs/$2.log"
}

count_lines() {
    if [[ -f "$1" ]]; then wc -l <"$1" | tr -d ' '; else printf 0; fi
}

plant_leaf() {
    mkdir -p "$work/cgroup/ostyr-fetch-feeds/run"
    printf 'populated %s\n' "$1" >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.events"
    : >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.procs"
    : >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.kill"
}

# killed_children <text>: how many children ended by KILL at their deadline, counted by the next line, which must hold the text that names the child.
killed_children() {
    grep -E -A1 'child or reader failed \(status 137, (0|137);' "$work/err.log" | grep -c -F -e "$1" || true
}

expect_refused_before_any_fetch() {
    local label="$1" message="$2" status curl_calls
    rm -rf "$work/stubs/calls" "$work/stubs/reload.log"
    status="$(run_script)"
    curl_calls="$({ find "$work/stubs/calls" -name '*.curl' 2>/dev/null || true; } | wc -l | tr -d ' ')"
    check "$label: exit non-zero" "$status" 1
    check "$label: named" "$(grep -c -F -e "$message" "$work/err.log")" 1
    check "$label: no download was attempted" "$curl_calls" 0
    check "$label: no feed was started" "$(grep -c 'fetching' "$work/out.log")" 0
}

readonly_calls() {
    find "$work/stubs/calls" -name '*.perl' 2>/dev/null | wc -l | tr -d ' '
}

late_mount_refused() {
    local label="$1" line="$2" message="$3" file="$work/stubs/fixtures/mountinfo.late"
    printf '%s\n' "$line" >"$file"
    expect_refused_before_any_fetch "$label" "$message"
    rm -f "$file"
}

whole_table() {
    local whole="$work/stubs/fixtures/mountinfo.whole"
    { cat "$work/final-table"; seq 1 "$(($1 - $(wc -l <"$work/final-table")))" | sed 's|.*|50 22 0:60 / /mnt/fill& ro - tmpfs fill rw|'; } >"$whole"
    check "the table of $1 mounts was made" "$(wc -l <"$whole" | tr -d ' ')" "$1"
}

# stamp_checks: the watch of the platform services reads the date of the file, so a run that failed must not touch it.
stamp_checks() {
    local stamp="$work/stage/last-success" victim="$work/stamp-victim"
    cp "$work/stubs/reload.log" "$work/reload.before"
    check "a run without a failure writes its stamp" "$(grep -cxE '[0-9]{8}T[0-9]{6}Z' "$stamp" 2>/dev/null || true) $(stat -c %u:%h "$stamp" 2>/dev/null)" "1 0:1"
    echo old >"$stamp"
    exec 8>"$work/lock/lock"
    flock -n 8
    status="$(run_script)"
    exec 8>&-
    check "a held lock leaves the old stamp" "$status $(cat "$stamp")" "1 old"
    rm "$work/compose/feeds/kev.json"
    : >"$work/stubs/fixtures/reload.refused"
    status="$(run_script)"
    rm -f "$work/stubs/fixtures/reload.refused"
    check "a failed step leaves the old stamp" "$status $(cat "$stamp")" "1 old"
    echo victim >"$victim"
    ln -sf "$victim" "$stamp"
    ln -s "$victim" "$stamp.new"
    status="$(run_script)"
    check "a stamp that is a link is replaced, never followed" "$status $(cat "$victim") $(stat -c %F "$stamp")" "0 victim regular file"
    rm "$stamp"
    mkdir -p "$stamp/kept"
    status="$(run_script)"
    check "a stamp that cannot be written: exit non-zero" "$status" 1
    check "a stamp that cannot be written: named" "$(grep -c 'last-success cannot be written' "$work/err.log")" 1
    rm -r "$stamp" "$victim"
    status="$(run_script)"
    mv "$work/reload.before" "$work/stubs/reload.log"
}

sandbox_refusals() {
    local fixtures="$work/stubs/fixtures"
    make_fixtures "$fixtures" sandbox
    : >"$fixtures/unshare.fail"
    expect_refused_before_any_fetch "unshare failing" "unshare failed: Operation not permitted"
    rm -f "$fixtures/unshare.fail"
    sed -i "s|^readonly UNSHARE=.*|readonly UNSHARE=$work/missing/unshare|" "$work/compose/fetch-feeds.sh"
    expect_refused_before_any_fetch "unshare missing" "is missing: cannot create a private mount and IPC namespace for uid"
    sed -i "s|^readonly UNSHARE=.*|readonly UNSHARE=$work/stubs/unshare|" "$work/compose/fetch-feeds.sh"
    : >"$fixtures/unshare.nons"
    expect_refused_before_any_fetch "a sandbox mode outside a new mount namespace" "the sandbox mode runs outside a new mount namespace: refusing to run"
    check "a sandbox mode outside a new mount namespace: the read-only call was never made" "$(readonly_calls)" 0
    rm -f "$fixtures/unshare.nons"
    : >"$fixtures/mount.fail"
    expect_refused_before_any_fetch "a failing tmpfs mount" "cannot mount a private tmpfs over /var/tmp: refusing to run"
    rm -f "$fixtures/mount.fail"
    : >"$fixtures/mount.failmq"
    expect_refused_before_any_fetch "a failing mqueue mount" "cannot mount a private mqueue over /dev/mqueue: refusing to run"
    rm -f "$fixtures/mount.failmq"
    : >"$fixtures/stat.wrong"
    expect_refused_before_any_fetch "a target that is not a tmpfs after the mount" "is not a private tmpfs after the mount: refusing to run"
    rm -f "$fixtures/stat.wrong"
    : >"$fixtures/stat.wrongmq"
    expect_refused_before_any_fetch "a mqueue that is not an mqueue after the mount" "is not a private mqueue after the mount: refusing to run"
    rm -f "$fixtures/stat.wrongmq"
    sed -i "s|^readonly PERL=.*|readonly PERL=$work/missing/perl|" "$work/compose/fetch-feeds.sh"
    expect_refused_before_any_fetch "perl missing" "missing/perl is missing: cannot create a private mount and IPC namespace for uid"
    sed -i "s|^readonly PERL=.*|readonly PERL=$work/stubs/perl|" "$work/compose/fetch-feeds.sh"
    sed -i "s|^readonly MOUNT=.*|readonly MOUNT=$work/missing/mount|" "$work/compose/fetch-feeds.sh"
    expect_refused_before_any_fetch "mount missing" "or $work/stubs/perl is missing: cannot create a private mount and IPC namespace for uid"
    sed -i "s|^readonly MOUNT=.*|readonly MOUNT=$work/stubs/mount|" "$work/compose/fetch-feeds.sh"
    : >"$fixtures/readlink.fail"
    expect_refused_before_any_fetch "an unreadable namespace of process 1" "cannot read the mount namespaces: refusing to run"
    check "an unreadable namespace of process 1: the read-only call was never made" "$(readonly_calls)" 0
    rm -f "$fixtures/readlink.fail"
    sed '1s| - | shared:1 - |' "$work/stubs/mountinfo.default" >"$fixtures/mountinfo.base"
    expect_refused_before_any_fetch "a shared mount" "a mount of the sandbox is still tied to the host, refusing to run: 22 1 252:1 / / rw,relatime shared:1"
    check "a shared mount: the read-only call was never made" "$(readonly_calls)" 0
    sed '2s| - | master:7 - |' "$work/stubs/mountinfo.default" >"$fixtures/mountinfo.base"
    expect_refused_before_any_fetch "a slave mount" "a mount of the sandbox is still tied to the host, refusing to run: 23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime master:7"
    : >"$fixtures/mountinfo.base"
    expect_refused_before_any_fetch "an empty table before the call" "mountinfo is empty: refusing to run"
    check "an empty table before the call: the read-only call was never made" "$(readonly_calls)" 0
    rm -f "$fixtures/mountinfo.base"
    : >"$fixtures/mountinfo.missing"
    expect_refused_before_any_fetch "a table that cannot be read" "cannot read $work/stubs/mountinfo: refusing to run"
    rm -f "$fixtures/mountinfo.missing"
    : >"$fixtures/perl.fail"
    expect_refused_before_any_fetch "a failing read-only call" "mount_setattr: Invalid argument?fetch-feeds: error: cannot make every mount of the sandbox read-only: refusing to run"
    rm -f "$fixtures/perl.fail"
    : >"$fixtures/perl.onlyroot"
    expect_refused_before_any_fetch "a call that succeeds and changes only /" "a mount is still writable in the sandbox, refusing to run: /proc"
    rm -f "$fixtures/perl.onlyroot"
    late_mount_refused "a mount left writable" '60 22 0:70 / /srv/left rw,relatime - ext4 /dev/vdd1 rw' "a mount is still writable in the sandbox, refusing to run: /srv/left"
    late_mount_refused "a writable mount on a read-only file system" '60 22 0:70 / /srv/left rw,relatime - ext4 /dev/vdd1 ro' "a mount is still writable in the sandbox, refusing to run: /srv/left"
    late_mount_refused "a mount stacked on a read-only one" '60 22 0:70 / /mnt/stacked rw,relatime - tmpfs top rw' "a mount is still writable in the sandbox, refusing to run: /mnt/stacked"
    late_mount_refused "a writable mount whose name starts like a private one" '60 22 0:70 / /tmpx rw,relatime - ext4 /dev/vdd1 rw' "a mount is still writable in the sandbox, refusing to run: /tmpx"
    late_mount_refused "a writable mount whose name is a pattern of a private one" '60 22 0:70 / /[t]mp rw,relatime - ext4 /dev/vdd1 rw' "a mount is still writable in the sandbox, refusing to run: /[t]mp"
    late_mount_refused "a writable mount with a space in its name" '60 22 0:70 / /tmp\040x rw,relatime - ext4 /dev/vdd1 rw' 'a mount is still writable in the sandbox, refusing to run: /tmp\040x'
    late_mount_refused "a writable mount with a backslash in its name" '60 22 0:70 / /srv/a\134b rw,relatime - ext4 /dev/vdd1 rw' 'a mount is still writable in the sandbox, refusing to run: /srv/a\134b'
    late_mount_refused "a writable mount with a line feed in its name" '60 22 0:70 / /tmp\012 rw,relatime - ext4 /dev/vdd1 rw' 'a mount is still writable in the sandbox, refusing to run: /tmp\012'
    late_mount_refused "a writable mount with a digit after its space" '60 22 0:70 / /mnt/a\0401 rw,relatime - ext4 /dev/vdd1 rw' 'a mount is still writable in the sandbox, refusing to run: /mnt/a\0401'
    late_mount_refused "a writable mount with an unprintable name" $'60 22 0:70 / /srv/weird\001dir rw,relatime - ext4 /dev/vdd1 rw' 'a mount is still writable in the sandbox, refusing to run: /srv/weird?dir'
    late_mount_refused "an option that only holds the letters ro" '60 22 0:70 / /srv/left rw,prorata - ext4 /dev/vdd1 rw' "a mount is still writable in the sandbox, refusing to run: /srv/left"
    late_mount_refused "a second writable mount at /tmp" '60 22 0:70 / /tmp rw,relatime - ext4 /dev/vdd1 rw' "the private mount over /tmp is seen writable 2 times, not once: refusing to run"
    late_mount_refused "a second writable mount at the staging directory" "60 22 0:70 / $work/stage/stage rw,relatime - ext4 /dev/vdd1 rw" "the private mount over $work/stage/stage is seen writable 2 times, not once: refusing to run"
    late_mount_refused "a line of an unknown form" 'garbage' "holds a line of an unknown form: refusing to run"
    : >"$fixtures/mountinfo.noroot"
    expect_refused_before_any_fetch "a table without /" "holds no read-only entry for /: refusing to run"
    rm -f "$fixtures/mountinfo.noroot"
    : >"$fixtures/mountinfo.emptied"
    expect_refused_before_any_fetch "an empty table after the mounts" "mountinfo is empty: refusing to run"
    rm -f "$fixtures/mountinfo.emptied"
    : >"$fixtures/mount.lost"
    expect_refused_before_any_fetch "a private mount that never appears" "the private mount over /run/lock is seen writable 0 times, not once: refusing to run"
    rm -f "$fixtures/mount.lost"
    check "a clean run before the bound: exit 0" "$(run_script)" 0
    cp "$work/stubs/mountinfo" "$work/final-table"
    whole_table $((MOUNTS_BOUND + 1))
    expect_refused_before_any_fetch "one mount over the bound" "holds more than $MOUNTS_BOUND mounts: refusing to run"
    whole_table "$MOUNTS_BOUND"
    check "exactly the bound of mounts: exit 0" "$(run_script)" 0
    rm -f "$fixtures/mountinfo.whole"
    : >"$fixtures/mount.failbind"
    expect_refused_before_any_fetch "a staging directory that cannot be bound" "cannot bind the staging directory in the sandbox: refusing to run"
    rm -f "$fixtures/mount.failbind"
    : >"$fixtures/mount.failremount"
    expect_refused_before_any_fetch "a staging directory that stays read-only" "cannot make the staging directory writable in the sandbox: refusing to run"
    rm -f "$fixtures/mount.failremount"
    : >"$fixtures/mount.lostremount"
    expect_refused_before_any_fetch "a remount that succeeds and does nothing" "the private mount over $work/stage/stage is seen writable 0 times, not once: refusing to run"
    rm -f "$fixtures/mount.lostremount"
    printf '%s\n' '60 22 0:70 / /srv/later rw,relatime - ext4 /dev/vdd1 rw' >"$fixtures/mountinfo.latefetch"
    rm -rf "$work/stubs/calls"
    check "a mount left writable for the later children only: exit 1" "$(run_script)" 1
    check "a mount left writable for the later children only: named" "$(grep -c 'refusing to run: /srv/later' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a mount left writable for the later children only: the feeds were tried and no curl ran" \
        "$(grep -c 'kev.json: fetching' "$work/out.log")$(find "$work/stubs/calls" -name '*.curl' | wc -l | tr -d ' ')" 10
    rm -f "$fixtures/mountinfo.latefetch"
    : >"$fixtures/true.fail"
    expect_refused_before_any_fetch "a preflight that fails" "cannot be made: refusing to run"
    rm -f "$fixtures/true.fail"
    TEST_PREFLIGHT_SECONDS=$CHILD_GUARD_SECONDS
    : >"$fixtures/true.hang"
    expect_refused_before_any_fetch "a preflight that hangs" "cannot be made: refusing to run"
    check "a preflight that hangs: ended at its own deadline" "$(killed_children 'cannot be made: refusing to run')" 1
    TEST_PREFLIGHT_SECONDS=
    rm -f "$fixtures/true.hang"
    check "a clean table lets the run through" "$(run_script)" 0
}

error_output_cases() {
    local fixtures="$work/stubs/fixtures" feeds="$work/compose/feeds" status old_kev shown pid
    make_fixtures "$fixtures" errorflood
    : >"$fixtures/kev.flood"
    status="$(run_script)"
    check "a child that floods its error output and succeeds: exit 0" "$status" 0
    check "a child that floods its error output and succeeds: the feed is written" "$(cat "$feeds/kev.json")" "$(cat "$fixtures/kev.body")"
    rm -f "$fixtures/kev.flood"
    old_kev="$(cat "$feeds/kev.json")"
    printf '{"vulnerabilities":["never"]}\n' >"$fixtures/kev.body"
    : >"$fixtures/kev.floodfail"
    status="$(run_script)"
    shown="$(sed -n 's/^fetch-feeds: error: child or reader failed (status 3, 0; 124 or 137 is a deadline): //p' "$work/err.log")"
    check "a child that floods its error output and fails: exit 1" "$status" 1
    check "a child that floods its error output and fails: the first 4096 bytes are shown" "${#shown}/${shown:0:12}/$(grep -c ENDFLOOD "$work/err.log")" "4096/BEGINFLOODEE/0"
    check "a child that floods its error output and fails: the old file stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$fixtures/kev.floodfail"
    : >"$fixtures/kev.status141"
    status="$(run_script)"
    check "a child ending 141: exit 1" "$status" 1
    check "a child ending 141: named" "$(grep -c 'child or reader failed (status 141, 0;' "$work/err.log")" 1
    check "a child ending 141: the old file stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$fixtures/kev.status141"
    : >"$fixtures/tee.failerrors"
    expect_refused_before_any_fetch "a failing reader of the error output" "child or reader failed (status 1, 0;"
    rm -f "$fixtures/tee.failerrors"
    TEST_SMALL_SECONDS=$CHILD_GUARD_SECONDS
    : >"$fixtures/kev.floodforever"
    status="$(run_script)"
    check "a child that writes errors for ever: exit 1" "$status" 1
    check "a child that writes errors for ever: ended at its own deadline" "$(killed_children 'known_exploited_vulnerabilities.json failed')" 1
    check "a child that writes errors for ever: the next feed is still tried" "$(grep -c 'epss.csv: fetching' "$work/out.log")" 1
    rm -f "$fixtures/kev.floodforever"
    TEST_SMALL_SECONDS=2
    : >"$fixtures/kev.holderr"
    : >"$fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a leftover that holds only the error output: exit 1" "$status" 1
    check "a leftover that holds only the error output: the deadline of its reader is named" "$(grep -cE 'child or reader failed \(status (124|137), ' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leftover that holds only the error output: the old file stays" "$(cat "$feeds/kev.json")" "$old_kev"
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$fixtures/kev.holderr" "$fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    TEST_SMALL_SECONDS=
    status="$(run_script)"
    check "after the error floods the next run succeeds" "$status" 0
}

run_all() {
    local mutant="${1:-}" status
    rm -rf "$work/compose" "$work/lock" "$work/stage" "$work/stubs" "$work/subuid" "$work/subgid" "$work/cgroup"
    mkdir -p "$work/compose/feeds" "$work/compose/intel-feeds" "$work/compose/secrets" "$work/cgroup"
    chmod 0755 "$work/compose/feeds" "$work/compose/intel-feeds"
    chmod 0700 "$work/compose/secrets"
    write_keys
    install_stubs "$work/stubs"
    render_script "$work/compose/fetch-feeds.sh" "$mutant" "$work/stubs"
    make_fixtures "$work/stubs/fixtures" one
    local feeds="$work/compose/feeds"

    status="$(run_script)"
    check "first run exits 0" "$status" 0
    check "debian archive written" "$(cat "$feeds/osv-debian.zip" 2>/dev/null)" "$(cat "$work/stubs/fixtures/debian.body")"
    check "debian pin is the sha256 of the written file" "$(cat "$feeds/osv-debian.sha256" 2>/dev/null)" "$(sha256sum "$feeds/osv-debian.zip" | cut -d' ' -f1)"
    check "ubuntu pin is the sha256 of the written file" "$(cat "$feeds/osv-ubuntu.sha256" 2>/dev/null)" "$(sha256sum "$feeds/osv-ubuntu.zip" | cut -d' ' -f1)"
    check "kev written" "$(cat "$feeds/kev.json" 2>/dev/null)" "$(cat "$work/stubs/fixtures/kev.body")"
    check "epss gunzipped" "$(sed -n 2p "$feeds/epss.csv" 2>/dev/null)" "cve,epss,percentile"
    check "archive mode 0644" "$(stat -c %a "$feeds/osv-debian.zip" 2>/dev/null)" 644
    check "no temporary file left" "$(find "$feeds" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "reload.sh called once, for vuln alone" "$(cat "$work/stubs/reload.log" 2>/dev/null || true)" vuln
    collect curl curl
    collect fds fds
    collect stdin stdin
    collect session session
    collect limits limits
    collect setpriv setpriv
    check "curl starts with --disable" "$(awk '{print $1}' "$work/stubs/curl.log" | sort -u | tr '\n' ' ')" "--disable "
    check "every curl call refuses redirects and plain http" "$(grep -c -e '--proto =https --tlsv1.2 --max-redirs 0' "$work/stubs/curl.log")" "$(count_lines "$work/stubs/curl.log")"
    check "kev call sends the browser agent" "$(grep -c -e '--user-agent Mozilla' "$work/stubs/curl.log")" 1
    check "every curl call has a --max-time" "$(grep -c -e '--max-time [0-9]' "$work/stubs/curl.log")" "$(count_lines "$work/stubs/curl.log")"
    check "no curl call inherits the lock descriptor" "$(grep -c "$work/lock/lock" "$work/stubs/fds.log")" 0
    check "reload.sh does not inherit the lock descriptor" "$(grep -c "$work/lock/lock" "$work/stubs/reload.fds")" 0
    check "every curl call without a key reads /dev/null" "$(grep -c -x /dev/null "$work/stubs/stdin.log")" "$(( $(count_lines "$work/stubs/stdin.log") - 4 ))"
    check "the four keyed downloads read their config from a pipe" "$(grep -c '^pipe:' "$work/stubs/stdin.log")" 4
    check "every curl call is a session leader" "$(awk '$1 == $2' "$work/stubs/session.log" | wc -l | tr -d ' ')" "$(count_lines "$work/stubs/session.log")"

    check "every uid child has the hard limits (processes, file size)" "$(sort -u "$work/stubs/limits.log")" "64 64"
    check "every setpriv call drops groups, capabilities and privileges" "$(grep -c -e '--clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs' "$work/stubs/setpriv.log")" "$(count_lines "$work/stubs/setpriv.log")"
    check "every child is written to the leaf's cgroup.procs by its own subshell (one pid each, the pid of its timeout)" \
        "$(while read -r pid; do grep -c 'setsid' "$work/stubs/calls/$pid.timeout" 2>/dev/null || true; done <"$work/stubs/procs.log" | sort -u | tr '\n' ' ')" "1 "
    check "no leaf is left" "$(find "$work/cgroup" -mindepth 2 | wc -l | tr -d ' ')" 0

    collect timeout timeouts
    collect unshare unshare
    collect jq jq
    intel_first_run_checks
    local child_min child_max reader_min reader_max
    child_min="$(grep -F 'setsid' "$work/stubs/timeouts.log" | awk '{print $3}' | sort -n | head -n 1)"
    child_max="$(grep -F 'setsid' "$work/stubs/timeouts.log" | awk '{print $3}' | sort -n | tail -n 1)"
    reader_min="$(awk '$4 ~ /\/(head|tee)$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | head -n 1)"
    reader_max="$(awk '$4 ~ /\/(head|tee)$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | tail -n 1)"
    check "every reader deadline is its child's max-time plus the grace (min)" "$reader_min" "$((child_min + READER_GRACE))"
    check "every reader deadline is its child's max-time plus the grace (max)" "$reader_max" "$((child_max + READER_GRACE))"
    check "every reader runs under a timeout" "$(awk '$4 ~ /\/(head|tee)$/' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')" "$(( $(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l) * 3 ))"

    local placed_pid placed_count placed_ok=0 children
    children="$(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')"
    for placed_pid in $(cat "$work/stubs/procs.log" 2>/dev/null); do
        placed_count="$(grep -c 'setsid' "$work/stubs/calls/$placed_pid.timeout" 2>/dev/null || true)"
        placed_ok=$((placed_ok + ${placed_count:-0}))
    done
    check "every pid written to the leaf is the pid of a uid child's timeout" "$placed_ok" "$children"
    check "one pid is written per uid child" "$(count_lines "$work/stubs/procs.log")" "$(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')"
    check "the leaf is killed once per uid child and once at the start probe" "$(grep -c 'cgroup.kill' "$work/stubs/tee.log")" "$((children + 1))"

    collect unshare unshare
    collect unsharecwd unsharecwd
    collect setprivcwd setprivcwd
    check "every unshare starts from the root directory, not the caller's" "$(sort -u "$work/stubs/unsharecwd.log" | tr '\n' ' ')" "/ "
    check "every uid child runs from the root directory" "$(sort -u "$work/stubs/setprivcwd.log" | tr '\n' ' ')" "/ "
    collect mount mount
    local all_children_namespaced
    all_children_namespaced="$(grep -c -x -e '--mount --ipc --propagation private -- /bin/bash -p .*/compose/fetch-feeds.sh --sandbox-child -- /usr/bin/setsid .*setpriv .*' "$work/stubs/unshare.log" 2>/dev/null || true)"
    check "every uid child (preflight included) runs through unshare --mount --ipc --propagation private" "$all_children_namespaced" "$children"
    check "no uid child is started outside the sandbox mode" "$(count_lines "$work/stubs/unshare.log")" "$children"
    check "every child mounts a capped tmpfs over each of the four targets" "$(grep -c -x -e '-n -t tmpfs -o size=64m,nr_inodes=4096,mode=1777,nosuid,nodev,noexec tmpfs /\(tmp\|var/tmp\|dev/shm\|run/lock\)' "$work/stubs/mount.log")" "$((children * 4))"
    check "every child mounts a private mqueue" "$(grep -c -x -e '-n -t mqueue -o nosuid,nodev,noexec mqueue /dev/mqueue' "$work/stubs/mount.log")" "$children"
    collect syscall syscall
    collect perlenv perlenv
    check "every child makes one read-only call: number 442, the root directory, recursive, read-only and nothing else, size 32" "$(sort "$work/stubs/syscall.log" | uniq -c | tr -s ' ')" " $children 442 -100 / 32768 1 0 0 0 32"
    check "the read-only call gets no variable of the environment but PATH and HOME" "$(count_lines "$work/stubs/perlenv.log")" 0
    check "every child, the preflight included, binds the staging directory" "$(grep -c -x -e "-n --bind $work/stage/stage $work/stage/stage" "$work/stubs/mount.log")" "$children"
    check "every child makes that bind alone writable" "$(grep -c -x -e "-n -o remount,bind,rw,nosuid,nodev,noexec none $work/stage/stage" "$work/stubs/mount.log")" "$children"
    check "no remount without bind (it would reach the host)" "$(grep remount "$work/stubs/mount.log" | grep -v -c -e 'remount,bind,')" 0

    local inode_before
    inode_before="$(stat -c %i "$feeds/osv-debian.zip" 2>/dev/null)"
    status="$(run_script)"
    check "rerun exits 0" "$status" 0
    check "rerun rewrites nothing" "$(stat -c %i "$feeds/osv-debian.zip" 2>/dev/null)" "$inode_before"
    check "rerun sends no second SIGHUP" "$(count_lines "$work/stubs/reload.log")" 1
    stamp_checks
    [[ -z "${STAMP_ONLY:-}" ]] || return 0
    if [[ -n "${INTEL_ONLY:-}${INTEL_SECTIONS:-}" ]]; then
        intel_cases
        return 0
    fi

    if [[ -n "${SANDBOX_ONLY:-}" ]]; then
        error_output_cases
        sandbox_refusals
        return 0
    fi

    make_fixtures "$work/stubs/fixtures" two
    printf 'corrupt\n' >"$work/stubs/fixtures/debian.body"
    local old_debian new_ubuntu
    old_debian="$(cat "$feeds/osv-debian.zip")"
    status="$(run_script)"
    check "corrupted archive: exit non-zero" "$status" 1
    check "corrupted archive: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"
    check "corrupted archive: old pin stays" "$(cat "$feeds/osv-debian.sha256")" "$(sha256sum "$feeds/osv-debian.zip" | cut -d' ' -f1)"
    check "corrupted archive: named error" "$(grep -c 'differs from x-goog-hash' "$work/err.log")" 1
    new_ubuntu="$(cat "$feeds/osv-ubuntu.zip")"
    check "corrupted archive: the other feeds were still tried" "$new_ubuntu" "$(cat "$work/stubs/fixtures/ubuntu.body")"
    check "corrupted archive: SIGHUP for the others" "$(count_lines "$work/stubs/reload.log")" 2

    make_fixtures "$work/stubs/fixtures" three
    printf 'HTTP/2 200 \r\ncontent-type: application/zip\r\n\r\n' >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "missing x-goog-hash: exit non-zero" "$status" 1
    check "missing x-goog-hash: named error" "$(grep -c 'no x-goog-hash header' "$work/err.log")" 1
    check "missing x-goog-hash: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" four
    printf 'HTTP/2 302 \r\nlocation: https://evil.example/all.zip\r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "redirect for an archive: exit non-zero" "$status" 1
    check "redirect for an archive: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" five
    printf 'HTTP/2 302 \r\nlocation: https://evil.example/x.csv.gz\r\n\r\n' >"$work/stubs/fixtures/epss-redirect.headers"
    local old_epss
    old_epss="$(cat "$feeds/epss.csv")"
    status="$(run_script)"
    check "epss redirect to another host: exit non-zero" "$status" 1
    check "epss redirect to another host: old file stays" "$(cat "$feeds/epss.csv")" "$old_epss"

    make_fixtures "$work/stubs/fixtures" fiveb
    printf 'HTTP/2 302 \r\nlocation: epss_scores-anything.csv.gz\r\n\r\n' >"$work/stubs/fixtures/epss-redirect.headers"
    status="$(run_script)"
    check "epss redirect to an undated name: exit non-zero" "$status" 1
    check "epss redirect to an undated name: old file stays" "$(cat "$feeds/epss.csv")" "$old_epss"

    make_fixtures "$work/stubs/fixtures" six
    rm -f "$feeds/osv-ubuntu.zip"
    ln -s "$work/victim" "$feeds/osv-ubuntu.zip"
    status="$(run_script)"
    check "symlink at a feed path: exit non-zero" "$status" 1
    check "symlink at a feed path: target never written" "$(test -e "$work/victim" && echo written || echo absent)" absent
    rm -f "$feeds/osv-ubuntu.zip"

    make_fixtures "$work/stubs/fixtures" seven
    : >"$work/stubs/fixtures/kev.fail"
    status="$(run_script)"
    check "a failed download: exit non-zero" "$status" 1
    rm -f "$work/stubs/fixtures/kev.fail"

    make_fixtures "$work/stubs/fixtures" eight
    TEST_OSV_CAP=$SMALL_CAP
    head -c $((SMALL_CAP + 100)) /dev/zero | tr '\0' 'a' >"$work/stubs/fixtures/debian.body"
    printf 'HTTP/2 200 \r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "a body over the cap: exit non-zero" "$status" 1
    check "a body over the cap: named" "$(grep -c 'over its cap' "$work/err.log")" 1
    TEST_OSV_CAP=2147483648

    make_fixtures "$work/stubs/fixtures" nine
    mkdir -p "$work/lock" "$work/stage/stage"
    : >"$feeds/.fetch-feeds.keep"
    : >"$work/stage/stage/marker"
    (
        exec 8>"$work/lock/lock"
        flock -n 8
        status="$(run_script)"
        printf '%s' "$status" >"$work/locked.status"
    )
    check "a concurrent run is refused" "$(cat "$work/locked.status")" 1
    check "a concurrent run is named" "$(grep -c 'holds' "$work/err.log")" 1
    check "a refused run deletes no temporary file" "$(test -e "$feeds/.fetch-feeds.keep" && echo kept || echo deleted)" kept
    check "a refused run deletes no stage" "$(test -e "$work/stage/stage/marker" && echo kept || echo deleted)" kept
    rm -f "$feeds/.fetch-feeds.keep"

    local old_kev
    TEST_HEADER_SECONDS=1
    make_fixtures "$work/stubs/fixtures" ten
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.fifo"
    status="$(run_script)"
    check "a FIFO at headers: exit non-zero" "$status" 1
    check "a FIFO at headers: named" "$(grep -c 'headers of .* could not be read' "$work/err.log")" 1
    check "a FIFO at headers: old file stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kev.fifo"
    status="$(run_script)"
    check "after a FIFO the lock is free again" "$status" 0
    TEST_HEADER_SECONDS=

    TEST_SMALL_SECONDS=2
    make_fixtures "$work/stubs/fixtures" eleven
    : >"$work/stubs/fixtures/kev.leftover"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a child left holding the pipe: the run ends" "$status" 0
    check "a child left holding the pipe: it was killed by the leaf write" "$(count_lines "$work/stubs/killed.log" | awk '{print ($1 >= 1)}')" 1
    check "a child left holding the pipe: none is left" "$("$work/stubs/pgrep" >/dev/null && echo alive || echo gone)" gone
    rm -f "$work/stubs/fixtures/kev.leftover"
    TEST_SMALL_SECONDS=

    make_fixtures "$work/stubs/fixtures" twelve
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a child that survives the kill: exit non-zero" "$status" 1
    check "a child that survives the kill: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a child that survives the kill: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a child that survives the kill: the stage is kept, not removed" "$(test -e "$work/stage/stage/headers" && echo kept || echo removed)" kept
    check "a child that survives the kill: the populated leaf stays" "$(test -d "$work/cgroup/ostyr-fetch-feeds/run" && echo kept || echo removed)" kept
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a populated leaf the next run kills, removes it and succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" lastchild
    old_epss="$(cat "$feeds/epss.csv")"
    : >"$work/stubs/fixtures/gzip.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a leftover of the last child of a feed that the kill does not empty: exit non-zero" "$status" 1
    check "a leftover of the last child of a feed: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leftover of the last child of a feed: the feed is not published" "$(cat "$feeds/epss.csv")" "$old_epss"
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/gzip.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after it the next run kills the leaf and succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" stopper
    : >"$work/stubs/fixtures/kev.stuck"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a stopper left in the leaf is killed by the root write: the feed succeeds" "$status" 0
    check "a stopper left in the leaf: it was killed" "$(count_lines "$work/stubs/killed.log" | awk '{print ($1 >= 1)}')" 1
    check "a stopper left in the leaf: kev written" "$(cat "$feeds/kev.json")" "$(cat "$work/stubs/fixtures/kev.body")"
    check "a stopper left in the leaf: no leaf is left" "$(find "$work/cgroup" -mindepth 2 | wc -l | tr -d ' ')" 0
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/leftover.pids"

    make_fixtures "$work/stubs/fixtures" staleleaf
    plant_leaf 1
    : >"$work/stubs/fixtures/kill.always"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a populated leaf at start that stays populated: exit non-zero" "$status" 1
    check "a populated leaf at start: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a populated leaf at start: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    check "a populated leaf at start: the old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kill.always"
    status="$(run_script)"
    check "a populated leaf at start that the kill empties: the run succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" outside
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.outside"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a process of the uid outside the leaf: exit non-zero" "$status" 1
    check "a process of the uid outside the leaf: named" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a process of the uid outside the leaf: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a process of the uid outside the leaf: it is never killed by the script" "$(count_lines "$work/stubs/killed.log")" 0
    status="$(run_script)"
    check "a process of the uid outside the leaf at start: refused" "$status" 1
    check "a process of the uid outside the leaf at start: named" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a process of the uid outside the leaf at start: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.outside" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a process outside the leaf is gone the run succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" cgrouprefusals
    TEST_FS_TYPE=hybrid
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a host without cgroup v2: refused" "$status" 1
    check "a host without cgroup v2: named" "$(grep -c 'is not a cgroup v2 mount' "$work/err.log")" 1
    check "a host without cgroup v2: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    TEST_FS_TYPE=
    : >"$work/stubs/fixtures/mkdir.fail"
    status="$(run_script)"
    check "a leaf that cannot be made: refused" "$status" 1
    check "a leaf that cannot be made: named" "$(grep -c 'cannot create .*/run' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leaf that cannot be made: no feed was written" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/mkdir.fail"
    : >"$work/stubs/fixtures/kill.absent"
    status="$(run_script)"
    check "a leaf without cgroup.kill: refused" "$status" 1
    check "a leaf without cgroup.kill: named" "$(grep -c 'has no cgroup.kill' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leaf without cgroup.kill: no feed was written" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kill.absent"
    : >"$work/stubs/fixtures/tee.fail"
    status="$(run_script)"
    check "a cgroup.kill that cannot be written: exit non-zero" "$status" 1
    check "a cgroup.kill that cannot be written: named" "$(grep -c 'cannot write .*cgroup.kill' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a cgroup.kill that cannot be written: the old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/tee.fail"
    : >"$work/stubs/fixtures/rmdir.busy"
    status="$(run_script)"
    check "a leaf that cannot be removed: exit non-zero" "$status" 1
    check "a leaf that cannot be removed: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    rm -f "$work/stubs/fixtures/rmdir.busy"
    status="$(run_script)"
    check "after a leaf that could not be removed the next run succeeds" "$status" 0
    : >"$work/stubs/fixtures/procs.unwritable"
    local curl_before
    curl_before="$(ls "$work/stubs/calls/"*.curl 2>/dev/null | wc -l | tr -d ' ')"
    status="$(run_script)"
    check "a cgroup.procs that cannot be written: exit non-zero" "$status" 1
    check "a cgroup.procs that cannot be written: no uid child ran" "$(ls "$work/stubs/calls/"*.curl 2>/dev/null | wc -l | tr -d ' ')" "$curl_before"
    rm -f "$work/stubs/fixtures/procs.unwritable"
    status="$(run_script)"
    check "after a cgroup.procs that could not be written the next run succeeds" "$status" 0
    chmod 0777 "$work/cgroup/ostyr-fetch-feeds"
    status="$(run_script)"
    check "a group or other writable cgroup parent: refused" "$status" 1
    check "a group or other writable cgroup parent: named" "$(grep -c 'is not a root-owned directory' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    chmod 0700 "$work/cgroup/ostyr-fetch-feeds"

    TEST_SMALL_SECONDS=2
    make_fixtures "$work/stubs/fixtures" held
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.holdpipes"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a survivor holding the pipes: the run ends and fails" "$status" 1
    check "a survivor holding the pipes: the reader deadline is named" "$(grep -cE 'child or reader failed \(status [0-9]+, (124|137)' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a survivor holding the pipes: the old feed is byte-identical" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a survivor holding the pipes: no temporary file left" "$(find "$feeds" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "a survivor holding the pipes: the next feed is still tried" "$(grep -c 'epss.csv: fetching' "$work/out.log")" 1
    check "a survivor holding the pipes: the next feed fails by name" "$(grep -c 'fetch_epss failed' "$work/err.log")" 1
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.holdpipes" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a held pipe the lock is free again" "$status" 0
    TEST_SMALL_SECONDS=

    TEST_SMALL_SECONDS=2
    make_fixtures "$work/stubs/fixtures" heldkilled
    : >"$work/stubs/fixtures/kev.holdpipes"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a survivor holding the pipes is killed by the leaf write: the feed succeeds" "$status" 0
    check "a survivor holding the pipes is killed by the leaf write: kev written" "$(cat "$feeds/kev.json")" "$(cat "$work/stubs/fixtures/kev.body")"
    rm -f "$work/stubs/fixtures/kev.holdpipes" "$work/stubs/leftover.pids"
    TEST_SMALL_SECONDS=


    TEST_PGREP_SECONDS=1
    make_fixtures "$work/stubs/fixtures" pgreph
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.pgrephang"
    status="$(run_script)"
    check "a stopped pgrep counts as unsettled: exit non-zero" "$status" 1
    check "a stopped pgrep: failed by name" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a stopped pgrep: old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/pgrep.hang" "$work/stubs/fixtures/kev.pgrephang"
    status="$(run_script)"
    check "after a stopped pgrep the lock is free again" "$status" 0
    TEST_PGREP_SECONDS=

    TEST_RELOAD_SECONDS=1
    make_fixtures "$work/stubs/fixtures" reloadh
    : >"$work/stubs/fixtures/reload.hang"
    status="$(run_script)"
    check "a stopped reload: exit non-zero" "$status" 1
    check "a stopped reload: named" "$(grep -c 'reload.sh vuln failed' "$work/err.log")" 1
    rm -f "$work/stubs/fixtures/reload.hang"
    TEST_RELOAD_SECONDS=

    make_fixtures "$work/stubs/fixtures" reloadr
    : >"$work/stubs/fixtures/reload.refused"
    status="$(run_script)"
    check "a refused reload: exit non-zero" "$status" 1
    check "a refused reload: named" "$(grep -c 'reload.sh vuln failed' "$work/err.log")" 1
    rm -f "$work/stubs/fixtures/reload.refused"

    make_fixtures "$work/stubs/fixtures" twelvec
    old_debian="$(cat "$feeds/osv-debian.zip")"
    local long_header
    long_header="$(head -c 5000 /dev/zero | tr '\0' a)"
    printf 'HTTP/2 200 \r\nx-padding: %s\r\nx-goog-hash: md5=%s\r\n\r\n' "$long_header" "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "headers over their cap lose the md5: exit non-zero" "$status" 1
    check "headers over their cap: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" thirteen
    : >"$work/stubs/fixtures/passwd.entry"
    status="$(run_script)"
    check "a uid with a passwd entry is refused" "$status" 1
    check "a uid with a passwd entry: named" "$(grep -c 'is dedicated to this script' "$work/err.log")" 1
    rm -f "$work/stubs/fixtures/passwd.entry"
    printf 'someone:0:65536\n' >"$work/subuid"
    status="$(run_script)"
    check "a uid inside a subuid range is refused" "$status" 1
    rm -f "$work/subuid"

    chmod 0777 "$feeds"
    status="$(run_script)"
    check "a world-writable feeds directory is refused" "$status" 1
    chmod 0755 "$feeds"

    error_output_cases
    intel_cases
    sandbox_refusals
}

if [[ "${1:-}" == mutants ]]; then
    survivors=0
    for mutant in "${FETCH_FEEDS_MUTANTS[@]}"; do
        [[ -z "${ONLY_MUTANT:-}" || " $ONLY_MUTANT " == *" $mutant "* ]] || continue
        failures=0
        meant="$(mutant_check "$mutant")"
        stop_at="${meant:-any}"
        (run_all "$mutant") >"$work/mutant.log" 2>&1 || true
        if [[ -n "$meant" ]]; then
            line="$(grep -m1 -F "FAIL: $meant (got" "$work/mutant.log" || true)"
        else
            line="$(grep -m1 '^FAIL' "$work/mutant.log" || true)"
        fi
        if [[ -z "$line" ]]; then
            printf 'SURVIVED: %s%s\n' "$mutant" "${meant:+ (the check \"$meant\" did not fail)}" >&2
            survivors=$((survivors + 1))
        else
            printf 'killed: %s by %s\n' "$mutant" "$(cut -c1-130 <<<"$line")"
        fi
    done
    [[ "$survivors" -eq 0 ]]
else
    run_all
    [[ "$failures" -eq 0 ]]
fi
