#!/usr/bin/env bash
# Usage: lab/tests/windows-under-wine.sh [crate...]
# Runs cargo test for the Windows GNU target under Wine for every crate with Windows-specific code (or the crates given), one summary line each.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly ROOT
readonly TARGET="x86_64-pc-windows-gnu"
readonly CRATE_TIMEOUT="${WINE_CRATE_TIMEOUT:-1500}"
readonly LOG_DIR="$ROOT/target/wine-logs"

export PATH="$HOME/.cargo/bin:$PATH"
readonly BASE_PREFIX="${WINEPREFIX:-$ROOT/target/wine-prefix}"
readonly RUN_PREFIX="$ROOT/target/wine-run-$$"
export WINEPREFIX="$RUN_PREFIX"
export WINEDEBUG=-all
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine64

cd "$ROOT" || exit 1
mkdir -p "$LOG_DIR"

reap_wine() {
    local status=$?
    trap - EXIT
    "$ROOT/lab/tests/wine-reap.sh" "$RUN_PREFIX" || status=1
    rm -rf "$RUN_PREFIX"
    exit "$status"
}
trap reap_wine EXIT
if [ -d "$BASE_PREFIX" ]; then
    cp -a "$BASE_PREFIX" "$RUN_PREFIX"
fi

if ! command -v wine64 >/dev/null; then
    echo "windows-under-wine.sh: wine64 missing, run lab/setup-wine.sh" >&2
    exit 1
fi

if [ "$#" -gt 0 ]; then
    crates=("$@")
else
    mapfile -t crates < <(grep -rl 'cfg(windows)\|cfg(not(unix))\|target_os = "windows"' crates/*/src crates/*/tests | cut -d/ -f2 | sort -u)
fi

readonly SKIPS=(
    "sys-windows|an_ancestor_that_only_carries_a_mark_is_accepted|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_marked_ancestor_the_user_owns_is_still_judged|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_marked_directory_of_the_file_is_refused|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|an_ancestor_that_is_a_link_a_junction_or_a_mounted_volume_is_refused|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|the_root_of_the_volume_is_judged_too|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|the_directory_opened_for_deletion_by_another_is_refused|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_dangling_symlink_at_the_name_is_refused_and_creates_nothing_outside|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_built_in_account_name_is_refused_by_name|Wine has no built-in Guest account (the lab proves it)"
    "sys-windows|a_clean_machine_reads_absent_and_releases_nothing|Wine has no filtering engine (FwpmEngineOpen0 answers 1764)"
    "sys-windows|a_junction_in_the_path_is_refused_at_its_component|junctions cannot be created"
    "sys-windows|a_junction_at_an_entry_name_is_refused_as_a_reparse_point|junctions cannot be created"
    "sys-windows|a_protected_leaf_under_the_default_ancestors_is_accepted|C:\\ is user-owned and icacls is missing"
    "sys-windows|a_parent_keeping_its_inherited_creator_owner_grant_is_refused_by_name|C:\\ is user-owned and icacls is missing"
    "sys-windows|a_locked_parent_owned_by_the_process_user_is_refused_by_name|C:\\ is user-owned and icacls is missing"
    "sys-windows|an_ancestor_the_user_controls_is_refused_by_name_before_the_spool_directory|C:\\ is user-owned and icacls is missing"
    "sys-windows|a_protected_directory_is_created_judged_and_reused|C:\\ is user-owned under Wine"
    "sys-windows|an_existing_directory_with_inherited_grants_is_refused_and_never_fixed|Wine's ProgramData grants no Users entry"
    "sys-windows|a_directory_that_gained_a_writer_is_refused_by_the_judge_and_by_the_rename|C:\\ is user-owned under Wine"
    "sys-windows|a_hostile_name_is_refused_before_any_call_and_nothing_moves|C:\\ is user-owned under Wine"
    "sys-windows|the_created_file_holds_the_fixed_descriptor|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|an_inheritable_users_read_entry_on_the_directory_never_reaches_the_file|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_directory_that_users_can_write_is_refused|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_second_create_is_refused_and_the_first_file_is_kept|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_bad_name_is_refused_before_any_io|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_disposition_set_removes_the_file_when_the_handle_drops|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_disposition_cleared_keeps_the_file|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_delete_by_handle_leaves_no_name_when_it_returns|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|the_link_count_follows_a_hard_link|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|an_expiry_open_of_a_held_file_is_in_use|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|an_expiry_open_of_a_missing_name_is_absent|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|an_expiry_open_of_a_file_symlink_is_refused_and_its_target_kept|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|an_expiry_open_of_a_directory_is_refused|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_create_over_a_dangling_symlink_makes_no_target_file|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_file_marked_for_deletion_is_denied_by_name|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_junction_or_a_directory_at_the_name_is_never_followed_or_replaced|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|the_held_directory_cannot_be_renamed_away_and_replaced_by_a_junction|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|a_handle_of_another_directory_is_refused|C:\\ is user-owned under Wine"
    "sys-windows|a_junction_in_the_directory_path_is_refused|C:\\ is user-owned under Wine"
    "sys-windows|a_reparse_point_or_a_directory_as_an_entry_is_refused|C:\\ is user-owned under Wine"
    "sys-windows|a_missing_source_and_a_same_name_are_named_without_a_path|C:\\ is user-owned under Wine"
    "sys-windows|a_running_image_is_renamed_and_replaced|C:\\ is user-owned under Wine"
    "sys-windows|an_existing_target_is_replaced|C:\\ is user-owned under Wine"
    "sys-windows|a_new_executable_is_created_once_with_the_explicit_descriptor_and_no_sharing|C:\\ is user-owned under Wine"
    "sys-windows|a_hostile_or_taken_name_creates_nothing|C:\\ is user-owned under Wine"
    "sys-windows|a_directory_that_gained_a_writer_creates_no_executable|C:\\ is user-owned under Wine"
    "sys-windows|an_executable_is_installed_once_with_the_program_dacl|C:\\ is user-owned under Wine"
    "sys-windows|a_service_is_registered_once_and_an_executable_others_can_write_is_refused|C:\\ is user-owned under Wine and it has no SCM"
    "sys-windows|an_identical_judged_target_is_reused_and_other_bytes_are_refused_untouched|C:\\ is user-owned under Wine"
    "sys-windows|identical_bytes_under_a_wrong_dacl_are_refused|C:\\ is user-owned under Wine"
    "sys-windows|identical_bytes_behind_a_reparse_point_are_refused|C:\\ is user-owned under Wine"
    "sys-windows|a_target_grown_far_past_the_bound_is_refused_without_reading_it_whole|C:\\ is user-owned under Wine"
    "sys-windows|a_judged_target_cannot_be_written_or_renamed_before_its_bytes_are_read|C:\\ is user-owned under Wine"
    "sys-windows|identical_bytes_behind_a_second_name_of_a_file_users_can_write_are_refused|C:\\ is user-owned under Wine"
    "sys-windows|a_target_is_never_read_again_by_path_after_it_is_judged|C:\\ is user-owned under Wine and subst needs a real drive map"
    "sys-windows|a_microsoft_file_is_judged_on_its_primary_signer_and_a_pinned_root|Wine has no Microsoft-signed executable"
    "sys-windows|the_shell_runs_inside_a_job_with_the_fixed_limits|Wine reports no job limits"
    "sys-windows|grandchildren_are_gone_after_the_close|tasklist is missing under Wine"
    "sys-windows|the_job_carries_the_kill_on_close_limit_and_no_breakaway|Wine reports no job limits"
    "sys-windows|the_environment_is_exactly_the_given_list|Wine adds its own variables to every process"
    "sys-windows|a_wait_for_exit_is_cut_to_the_cap|Wine's ping -t ends at once"
    "sys-windows|a_read_of_a_silent_running_child_ends_at_its_deadline|Wine's ping -t ends at once"
    "sys-windows|sixty_spawns_against_concurrent_sibling_commands_never_hang|Wine cmd.exe spawns are too slow for the hang guard"
    "sys-windows|a_reader_blocked_in_a_read_ends_with_the_close|Wine's pseudo-console delivers no output"
    "sys-windows|a_shell_computes_a_sum_and_the_result_is_read_back|Wine's pseudo-console delivers no output"
    "sys-windows|the_code_and_ok_match|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|ok_alone_is_a_mismatch|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|a_wrong_code_a_prefix_and_a_longer_text_are_mismatches|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|cancel_gives_cancel_even_with_the_code_typed|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|closing_the_window_is_a_cancel|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|a_dialog_nobody_answers_ends_by_itself_unanswered|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|the_right_code_typed_but_never_confirmed_is_never_read_after_the_deadline|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|a_timer_message_with_another_id_does_not_end_the_dialog|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|a_context_menu_open_at_the_deadline_does_not_keep_the_dialog_alive|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|the_right_code_with_a_menu_open_at_the_deadline_is_a_timeout|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "sys-windows|a_keyboard_move_loop_open_at_the_deadline_does_not_keep_the_dialog_alive|Wine has no display driver here (nodrv_CreateWindow), so no dialog can be created"
    "agent-channel|the_real_workspace_enables_the_feature_only_through_dev_dependencies|Wine cannot run the host cargo (windows-latest runs it)"
    "agent-channel|a_whole_fetch_ends_well_in_a_directory_judged_by_production|C:\\ is user-owned under Wine and the judge refuses its directories"
    "sys-windows|the_shell_environment_is_exactly_the_fixed_list|Wine's pseudo-console delivers no output"
    "sys-windows|a_duplicated_pipe_end_cannot_hang_the_close|Wine's pseudo-console delivers no output"
    "sys-windows|a_breakaway_from_inside_the_session_is_refused|Wine's pseudo-console delivers no output"
    "sys-windows|the_shell_does_not_inherit_a_handle_of_its_parent|Wine's pseudo-console delivers no output"
    "sys-windows|the_entry_point_refuses_a_shell_of_another_user|needs SYSTEM with SeAssignPrimaryTokenPrivilege and a real pseudo-console (the lab proves it)"
    "sys-windows|a_resize_flood_against_a_stalled_console_cannot_hang_the_close|Wine lacks ResizePseudoConsole (E_NOTIMPL)"
    "sys-windows|the_filter_manager_lists_loaded_minifilters_with_altitudes_and_their_instances|Wine aborts on the unimplemented fltlib.dll FilterInstanceFindFirst"
    "sys-windows|a_filter_that_is_not_loaded_is_named_and_a_bad_name_is_refused|Wine aborts on the unimplemented fltlib.dll FilterInstanceFindFirst"
    "sys-windows|the_system_volume_is_a_fixed_volume_with_a_drive_letter_and_a_device|Wine has no C: volume GUID mount"
    "sys-windows|a_registry_key_is_read_consistently_with_types_subkeys_and_owner|Wine has no EventLog service key with a Windows owner and ACL"
    "sys-windows|sizes_and_inputs_outside_the_bounds_are_refused_by_name|Wine lacks ResizePseudoConsole (E_NOTIMPL)"
    "sys-windows|an_installer_shaped_key_and_trusted_file_are_read_through_their_judged_handle|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_one_byte_over_the_cap_is_refused_by_name|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_readable_by_users_everyone_or_authenticated_users_is_refused_as_a_read|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_an_untrusted_principal_can_write_or_take_is_refused_as_an_entry|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_that_inherits_a_users_read_from_its_directory_is_refused_as_a_read|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_owned_by_the_process_user_is_refused_by_name|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_trusted_file_a_user_can_write_or_own_is_refused_but_a_read_grant_is_accepted|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_symlink_to_a_good_key_is_refused_as_a_reparse_point|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_reached_through_a_junction_is_refused_at_the_junction|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_key_in_a_directory_a_user_can_rename_is_refused_by_the_walk|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_device_name_or_a_stream_as_the_leaf_is_refused_before_any_open|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|the_returned_handle_is_the_judged_one_and_blocks_a_writer_while_it_is_held|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_directory_is_refused_as_a_file|icacls is missing and C:\\ is user-owned under Wine"
    "sys-windows|a_file_held_open_for_writing_is_in_use_and_a_missing_one_is_an_open_failure|icacls is missing and C:\\ is user-owned under Wine"
    "agent-command|a_judged_load_notes_the_digest_until_users_can_write_the_file|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_real_calls_count_two_starts_then_roll_back_the_third_by_two_renames_in_a_judged_directory|C:\\ is user-owned under Wine"
    "agent-windows|a_users_writable_switch_in_a_locked_directory_is_refused|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|both_platform_opens_accept_an_installer_shaped_file|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_written_handoff_holds_the_fixed_descriptor_and_its_three_lines|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|an_inheritable_users_read_entry_on_the_directory_never_reaches_the_handoff|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_production_sweep_removes_a_stale_handoff_in_the_production_directory|C:\\ is user-owned under Wine, the production directory cannot be judged"
    "agent-windows|a_directory_that_users_can_write_is_refused_and_nothing_is_written|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_second_write_is_busy_and_expiry_removes_only_its_own_session|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_file_the_reader_holds_is_in_use|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_junction_at_the_name_is_never_followed_written_through_or_expired|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_second_hard_link_makes_the_file_not_ours|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_trusted_open_refuses_a_user_writable_file_in_a_locked_directory|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_secret_open_refuses_a_key_users_can_read_where_the_trusted_open_accepts_it|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_status_read_accepts_an_installer_shaped_settings_file|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_status_read_refuses_a_user_writable_settings_file_in_a_locked_directory|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|the_production_rounds_spool_a_host_metrics_line_through_serve_rounds|icacls is missing and C:\\ is user-owned under Wine, the production state directory ACL cannot be judged"
    "agent-windows|the_production_admin_env_judges_the_settings_read|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_lock_file_owned_by_the_runner_account_is_refused_at_start|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_release_on_an_installer_site_without_a_lock_is_refused_and_creates_no_lock|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_change_on_an_installer_site_replaces_through_the_judged_directory|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_junction_at_the_overlay_is_refused_and_never_replaced_through|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_junction_as_the_version_directory_is_refused_by_the_judged_replace|icacls is missing and C:\\ is user-owned under Wine"
    "agent-windows|a_sparse_file_is_never_read|Wine fsutil has no sparse command (the lab proves it, Wine files are sparse anyway)"
    "core-audit|example_binary_reports_errors_with_a_failure_code|Wine cannot spawn cargo run --example (Os code 6, Invalid handle)"
    "core-config|example_binary_reports_errors_with_a_failure_code|Wine cannot spawn cargo run --example (Os code 6, Invalid handle)"
    "core-config|example_binary_prints_display_and_exits_non_zero|Wine cannot spawn cargo run --example (Os code 6, Invalid handle)"
    "sys-windows|a_critical_system_process_is_never_killed|Wine runs no csrss.exe and aborts on the unimplemented IsProcessCritical"
    "sys-windows|a_matching_process_is_killed_and_the_wait_saw_it_end|Wine aborts on the unimplemented kernel32 IsProcessCritical"
    "sys-windows|the_agent_process_is_refused|Wine aborts on the unimplemented kernel32 IsProcessCritical"
)

readonly CLIPPY_CRATES=(sys-windows agent-windows agent-channel agent-command)
failed_total=0
clippy_args=()
for crate in "${CLIPPY_CRATES[@]}"; do clippy_args+=(-p "$crate"); done
clippy_log="$LOG_DIR/clippy.log"
if cargo clippy --all-targets --target "$TARGET" "${clippy_args[@]}" -- -D warnings >"$clippy_log" 2>&1; then
    echo "clippy ($TARGET, ${CLIPPY_CRATES[*]}): passed"
else
    echo "clippy ($TARGET, ${CLIPPY_CRATES[*]}): failed ($(grep -m1 -A1 -E '^(error|warning)' "$clippy_log" | tr '\n' ' '), see $clippy_log)"
    failed_total=$((failed_total + 1))
fi
readonly UNJUDGED_NAMES=(client_config plain_readers load_agent_file keys_loader open_keys_engine)
alone_log="$LOG_DIR/agent-windows-alone.log"
tree_log="$LOG_DIR/agent-windows-tree.log"
if cargo check --locked --target "$TARGET" -p agent-windows --lib --bins >"$alone_log" 2>&1 \
    && cargo clippy --locked --all-targets --target "$TARGET" -p agent-windows -- -D warnings >>"$alone_log" 2>&1 \
    && cargo clippy --locked --target "$TARGET" -p agent-channel --lib -- -D warnings >>"$alone_log" 2>&1 \
    && cargo clippy --locked --target "$TARGET" -p agent-command --lib -- -D warnings >>"$alone_log" 2>&1 \
    && cargo tree --locked -e normal,build --target "$TARGET" -p agent-windows -f '{p} {f}' >"$tree_log" 2>>"$alone_log" \
    && [ "$(grep -c 'unjudged-files' "$tree_log")" -eq 0 ]; then
    echo "agent-windows alone and the featureless libraries ($TARGET): passed (resolved tree names no unjudged-files)"
else
    echo "agent-windows alone and the featureless libraries ($TARGET): failed ($(grep -m1 -A1 -E '^(error|warning)' "$alone_log" | tr '\n' ' ')$(grep -m1 'unjudged-files' "$tree_log" 2>/dev/null | sed 's/^/resolved tree names unjudged-files: /'), see $alone_log)"
    failed_total=$((failed_total + 1))
fi

probe_dir="$ROOT/target/unjudged-probe"
probe_log="$LOG_DIR/unjudged-probe.log"
rm -rf "$probe_dir"
mkdir -p "$probe_dir/src"
cp "$ROOT/Cargo.lock" "$probe_dir/Cargo.lock"
cat >"$probe_dir/Cargo.toml" <<PROBE
[package]
name = "unjudged-probe"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
agent-channel = { path = "$ROOT/crates/agent-channel" }
agent-command = { path = "$ROOT/crates/agent-command" }

[workspace]
PROBE
cat >"$probe_dir/src/lib.rs" <<'PROBE'
pub fn probe_client_config() {
    agent_channel::tls::client_config();
}

pub fn probe_plain_readers() {
    agent_channel::tls::plain_readers();
}

pub fn probe_load_agent_file() {
    agent_channel::agent_app::load_agent_file();
}

pub fn probe_keys_loader() {
    agent_command::keys::keys_loader();
}

pub fn probe_open_keys_engine() {
    agent_command::keys::open_keys_engine();
}
PROBE
(cd "$probe_dir" && cargo check --offline --target "$TARGET") >"$probe_log" 2>&1
probe_errors=$(grep -cE '^error\[E04(25|32)\]' "$probe_log")
probe_missing=""
for name in "${UNJUDGED_NAMES[@]}"; do
    grep -qE "^error\[E0425\]: cannot find function \`$name\` in module" "$probe_log" || probe_missing="$probe_missing $name"
done
if [ "$probe_errors" -eq 5 ] && [ -z "$probe_missing" ]; then
    echo "unjudged probe ($TARGET): passed (exactly five names refused, one error each)"
else
    echo "unjudged probe ($TARGET): failed ($probe_errors errors, not refused:$probe_missing, see $probe_log)"
    failed_total=$((failed_total + 1))
fi

for crate in "${crates[@]}"; do
    log="$LOG_DIR/$crate.log"
    skip_args=()
    skip_note=""
    stale=""
    for entry in "${SKIPS[@]}"; do
        IFS='|' read -r skip_crate skip_name skip_reason <<<"$entry"
        if [ "$skip_crate" = "$crate" ]; then
            skip_args+=(--skip "$skip_name")
            skip_note="$skip_note${skip_note:+; }$skip_name, $skip_reason"
            grep -rqE "fn $skip_name\(" "crates/$crate/tests" || stale="$stale $skip_name"
        fi
    done
    if [ -n "$stale" ]; then
        echo "$crate: failed (stale skip entry matching no test:$stale)"
        failed_total=$((failed_total + 1))
        continue
    fi
    timeout "$CRATE_TIMEOUT" cargo test --no-fail-fast --target "$TARGET" -p "$crate" -- "${skip_args[@]}" >"$log" 2>&1
    status=$?
    failing=$(grep -E '^test .* \.\.\. FAILED$' "$log" | sed 's/^test \(.*\) \.\.\. FAILED$/\1/' | tr '\n' ' ')
    if ! grep -q '^test result:' "$log"; then
        echo "$crate: not runnable (exit $status: $(grep -m1 -E '^(error|Error)|timed out' "$log" || echo "see $log"))"
        failed_total=$((failed_total + 1))
    elif [ "$status" -eq 0 ] && grep -q '^test result: ok' "$log" && ! grep -q '^test result: FAILED' "$log" && [ -z "$failing" ]; then
        if [ "${#skip_args[@]}" -gt 0 ]; then
            echo "$crate: passed ($((${#skip_args[@]} / 2)) skipped under Wine: $skip_note)"
        else
            echo "$crate: passed"
        fi
    else
        echo "$crate: failed (exit $status: $failing)"
        failed_total=$((failed_total + 1))
    fi
done
echo "windows-under-wine.sh: ${#crates[@]} crates, $failed_total not passed"
[ "$failed_total" -eq 0 ]
