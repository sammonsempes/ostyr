#!/usr/bin/env bash
# shellcheck disable=SC2154,SC2016
# Sourced by restore-run-test.sh mutants: each mutated copy of restore.sh must fail the check named for it, run alone.
run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated text
    [[ -z "${RESTORE_TEST_ONLY:-}" || "$name" =~ $RESTORE_TEST_ONLY ]] || return 0
    count=$((count + 1))
    text="$(<"$COMPOSE_DIR/restore.sh")"
    if [[ "${text#*"$old"}" == *"$old"* ]]; then
        printf 'FAIL mutant %s: the text to mutate is in the script more than once\n' "$name"
        failures=$((failures + 1))
        return 0
    fi
    mutated="$work/$name"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/restore.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif RESTORE_TEST_RIG="$rig" RESTORE_TEST_CHECK="$check" RESTORE_TEST_SCRIPT="$mutated" "$TESTS_DIR/restore-run-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep '^     ' "$mutated.log" | tail -n 1 | cut -c 6-180)"
    fi
}

count=0
setup
run_mutant loss_unsaid whole_restore '    say "- all events and all measurements are lost, those before the backup too: no backup holds them"' '    true'
run_mutant loss_of_the_events_since_only whole_restore 'are lost, those before the backup too: no backup' 'since the backup are lost: no backup'
run_mutant rust_always_asked way $'    if [ "$from_source" -eq 0 ] && [ "${sizes[-1]}" -eq 0 ]' $'    [ -x "$CARGO_FILE" ] || fail "the Rust toolchain of root is not installed: build.sh needs it"\n    if [ "$from_source" -eq 0 ] && [ "${sizes[-1]}" -eq 0 ]'
run_mutant rust_never_asked way '    [ -x "$CARGO_FILE" ] || fail "the Rust' '    true || fail "the Rust'
run_mutant patch_not_read way ' && [ "${sizes[-1]}" -eq 0 ]' ''
run_mutant fit_always_true way '&& run_script take-images.sh --check >/dev/null; then' '&& { run_script take-images.sh --check >/dev/null || true; }; then'
run_mutant from_source_ignored way '        "$SOURCE_FLAG") from_source=1 ;;' '        "$SOURCE_FLAG") ;;'
run_mutant ways_swapped way $'make_images() {\n    if [ "$from_source" -eq 1 ]' $'make_images() {\n    if [ "$from_source" -eq 0 ]'
run_mutant way_unsaid way '        say "the programs come from the published images"' '        true'
run_mutant other_commit_shown way '        say "the programs come from the published images"
        return
    fi' '        say "the programs come from the published images"
        return
    fi
    cat "$ERRORS_FILE" >&2 || true'
run_mutant pull_dropped order $'    pull_images\n' ''
run_mutant pull_after_the_marker failed_pull $'    pull_images\n    open_file\n    check_contents\n    refuse_existing\n    write_marker\n' $'    open_file\n    check_contents\n    refuse_existing\n    write_marker\n    pull_images\n'
run_mutant pull_failure_ignored failed_pull '|| failed $? "the images cannot be taken' '|| true "the images cannot be taken'
run_mutant images_failure_ignored failures '|| failed $? "the images cannot be put in place"' '|| true'
run_mutant images_before_init order $'    run_init\n    make_images\n' $'    make_images\n    run_init\n'
run_mutant images_room_unchecked space '        need "$root" "$IMAGES_BYTES"' '        true'
run_mutant build_room_for_images space $'    if [ "$from_source" -eq 1 ]; then\n        need "$REPO_DIR"' $'    if true; then\n        need "$REPO_DIR"'
run_mutant containers_ignored existing 'for kind in containers volumes networks' 'for kind in volumes networks'
run_mutant volumes_ignored existing 'for kind in containers volumes networks' 'for kind in containers networks'
run_mutant networks_ignored existing 'for kind in containers volumes networks' 'for kind in containers volumes'
run_mutant unlabelled_volume_ignored existing ' && bounded docker "${1%s}" ls -q --filter name=^ostyr_' ''
run_mutant secrets_there_ignored existing '[ ! -e "$SECRETS_DIR" ] && [ ! -L "$SECRETS_DIR" ] ||' 'true ||'
run_mutant secrets_link_ignored existing '[ ! -e "$SECRETS_DIR" ] && [ ! -L "$SECRETS_DIR" ] ||' '[ ! -e "$SECRETS_DIR" ] ||'
run_mutant marker_there_ignored existing '[ ! -e "$MARKER_FILE" ] && [ ! -L "$MARKER_FILE" ] ||' 'true ||'
run_mutant existing_seen_after_the_key existing $'restore_all() {\n    refuse_existing\n' $'restore_all() {\n'
run_mutant place_unchecked place $'    refuse_backup_place\n    refuse_unsafe' $'    refuse_unsafe'
run_mutant place_after_the_emptying place $'    refuse_backup_place\n    refuse_unsafe' $'    install -d -m 0700 -- "$STATE_DIR" "$WORK_DIR"\n    empty_work\n    refuse_backup_place\n    refuse_unsafe'
run_mutant place_clone_forgotten place 'for place in "$REPO_DIR" "$(realpath' 'for place in "$(realpath'
run_mutant place_state_forgotten place 'for place in "$REPO_DIR" "$(realpath -m -- "$STATE_DIR")"; do' 'for place in "$REPO_DIR"; do'
run_mutant place_by_its_text place 'real="$(realpath -e -- "$backup_path" 2>/dev/null)"' 'real="$backup_path"'
run_mutant place_beside_refused place '[[ $real != "$place"/* ]]' '[[ $real != "$place"* ]]'
run_mutant discard_of_another_clone discard '[ "$begun_in" = "$COMPOSE_DIR" ] ||' 'true ||'
run_mutant clone_line_unchecked discard '[[ $begun_in == "clone "* && ${begun_in#clone } =~ $PATH_RE ]] ||' 'true ||'
run_mutant margin_x1000 caller 'MOST_MARGIN=899' 'MOST_MARGIN=899000'
run_mutant margin_form_unchecked caller '[[ ${2:-} =~ $MARGIN_RE ]] &&' 'true &&'
run_mutant start_with_more caller $'        [ $# -eq 1 ] || fail "$USAGE"\n' ''
run_mutant lock_not_taken caller 'flock -n 8 ||' 'true ||'
run_mutant clone_files_unchecked odd_clone '[ -z "$odd" ] || fail' 'true || fail'
run_mutant clone_mode_unchecked odd_clone ' -o -perm /022' ''
run_mutant watch_check_dropped odd_clone '    run_script stack-watch.sh --check >/dev/null || failed $? "stack-watch.sh refuses this clone: nothing was changed"' '    true'
run_mutant other_recipient_accepted recipient 'cmp -s - "$RECIPIENT_FILE" || fail' 'cmp -s - "$RECIPIENT_FILE" || true || fail'
run_mutant recipient_never_written recipient '        write_recipient=1' '        write_recipient=0'
run_mutant recipient_replaced recipient '    refuse_unsafe_destination "$RECIPIENT_FILE" ||' $'    write_recipient=1; return\n    refuse_unsafe_destination "$RECIPIENT_FILE" ||'
run_mutant clone_changes_ignored commit '[ "$found" != "$wanted  -" ] || return 0' 'return 0'
run_mutant other_commit_accepted commit 'if [ "$head" != "$clone_base" ] && [ "$head" != "${facts[clone_head]}" ]; then' 'if false; then'
run_mutant compared_at_the_base_only commit '[ "$found" != "$wanted  -" ] || return 0' '[ "$found" != "$wanted  -" ] && [ "$head" = "$clone_base" ] || return 0'
run_mutant index_dropped commit 'apply --index $PATCH_FILE' 'apply $PATCH_FILE'
run_mutant override_accepted commit '{ [ ! -e "$name" ] && [ ! -L "$name" ]; } ||' 'true ||'
run_mutant age_unlimited age 'AGE_SECONDS=604800' 'AGE_SECONDS=604800000'
run_mutant age_of_five_days age 'AGE_SECONDS=604800' 'AGE_SECONDS=432000'
run_mutant future_unlimited age 'AHEAD_SECONDS=300' 'AHEAD_SECONDS=300000'
run_mutant age_always_accepted age '[ "$accept_age" -eq 1 ]' 'true'
run_mutant images_ignored images '[ "$accept_images" -eq 1 ] ||' 'true ||'
run_mutant bridges_warned_of addresses 'elif [[ ! ${BASH_REMATCH[1]} =~ $BRIDGE_RE ]]; then' 'else'
run_mutant old_address_unsaid addresses '|| say "WARNING: the old server had' '|| true "WARNING: the old server had'
run_mutant name_unchecked addresses 'elif ! is_own "$leads"; then' 'elif false; then'
run_mutant room_unchecked space '(( free >= needed[$device] )) ||' 'true ||'
run_mutant room_not_summed space '$((${needed[$device]:-0} + $2))' '$(($2))'
run_mutant other_volumes_accepted volumes '[ "${names[*]}" = "$listed secrets.tar config.tar clone.patch" ] ||' 'true ||'
run_mutant exit_codes_ignored opening '[ "$(cat "$WORK_DIR/codes")" = "0 0" ] ||' 'true ||'
run_mutant opened_member_unchecked opening '&& [ "$(bounded sha256sum <"$path")" = "${digests[i]}  -" ] ||' '||'
run_mutant opened_size_and_member_unchecked opening '[ ! -L "$path" ] && [ -f "$path" ] && [ "$(stat -c %h:%s "$path")" = "1:${sizes[i]}" ] && [ "$(bounded sha256sum <"$path")" = "${digests[i]}  -" ] ||' 'true ||'
run_mutant opened_file_unchecked opening '[ "$(cat "$WORK_DIR/digest")" = "$file_digest  -" ] ||' 'true ||'
run_mutant inner_unchecked inner '&& ! grep -qavE "^[$2][rwxsStT-]{9} $INNER_FACTS_RE($3)\$" "$WORK_DIR/listing"' ''
run_mutant way_up_accepted inner " && ! grep -qaE '^[^l].*/\.\.(/|\$)' \"\$WORK_DIR/listing\"" ''
run_mutant inner_links_accepted inner "check_inner config.tar d- " "check_inner config.tar dhl- "
run_mutant secret_links_accepted inner "check_inner secrets.tar d- " "check_inner secrets.tar dhl- "
run_mutant devices_accepted inner 'dhlps- ' 'dhlpsc- '
run_mutant other_names_accepted inner "d- 'compose" "d- '.*|compose"
run_mutant ledger_unchecked ledger 'grep -aE "$LEDGER_LINE_RE" "$WORK_DIR/issued"' 'cat "$WORK_DIR/issued"'
run_mutant ledger_skips_unsaid ledger '[ -z "$odd" ] || say' 'true || say'
run_mutant ledger_x1000 ledger 'LEDGER_BYTES=1048576' 'LEDGER_BYTES=1048576000'
run_mutant ledger_of_a_user ledger "LEDGER_LISTED_RE='^-[rwx-]{9} 0/0 " "LEDGER_LISTED_RE='^-[rwx-]{9} [0-9]+/[0-9]+ "
run_mutant restored_as_postgres order 'pg_restore -U "$2"' 'pg_restore -U postgres'
run_mutant owner_kept order ' --no-owner --exit-on-error' ' --exit-on-error'
run_mutant repaired_as_postgres order 'psql -X -q -At -U ostyr_service' 'psql -X -q -At -U postgres'
run_mutant started_before_the_repair order $'    restore_databases\n    repair\n' $'    restore_databases\n    bounded "${COMPOSE[@]}" up -d\n    repair\n'
run_mutant start_not_written_down order $'        echo running >>"$MARKER_FILE" || fail "the marker cannot be written"\n' ''
run_mutant volumes_not_emptied whole_restore 'bounded find "${path:?}" -mindepth 1 -delete ||' 'true ||'
run_mutant config_not_replaced whole_restore '    rm -rf -- "${COMPOSE_DIR:?}/config" "${COMPOSE_DIR:?}/compose.yaml"' '    true'
run_mutant owners_lost whole_restore 'tar -x -p --same-owner' 'tar -x -p --no-same-owner'
run_mutant key_kept_in_a_file whole_restore 'recipient="$(printf' 'printf "%s\n" "$key" >"$STATE_DIR/k"; recipient="$(printf'
run_mutant init_change_ignored init '[ "$before" = "$after" ] ||' 'true ||'
run_mutant init_mode_ignored init '%p %y %U:%G:%m %l' '%p %y %l'
run_mutant init_lock_counted init 'bounded find secrets config compose.yaml ! -path secrets/.lock -printf' 'bounded find secrets config compose.yaml -printf'
run_mutant words_of_the_command_shown failures '    say "error: $2$limit"' '    say "error: $2$limit $(cat "$ERRORS_FILE" 2>/dev/null)"'
run_mutant killed_is_a_limit failures '[ "$1" -eq 137 ] && ! remaining;' '[ "$1" -eq 137 ];'
run_mutant left_running failures '[ -z "$stage" ] || [ "$stage" = kept ] || stop_stack' 'true'
run_mutant clear_copies_left failures '    empty_work || { say "error: $WORK_DIR could' '    true || { say "error: $WORK_DIR could'
run_mutant answer_ignored question 'ask_word yes "Start the platform now? Type yes: " ||' 'ask_word yes "Start the platform now? Type yes: " || true ||'
run_mutant no_terminal_is_yes question 'say "there is no terminal to ask at"; return 1;' 'say "there is no terminal to ask at"; return 0;'
run_mutant early_words_answer question 'for ((count = 0; count < PASTE_LINES; count++)); do' 'for ((count = 0; count < 0; count++)); do'
run_mutant identifier_ignored identifier '[ "$found" = "$restore_id" ]' 'true'
run_mutant empty_identifier_accepted identifier '[ "$found" = "$restore_id" ]' '[ "${found:-$restore_id}" = "$restore_id" ]'
run_mutant answer_of_the_old_ignored old_platform '|| fail "the old platform still answers at $address' '|| true "the old platform still answers at $address'
run_mutant probe_silent old_platform '        ! bounded "$CURL" -q' '        true || bounded "$CURL" -q'
run_mutant name_not_probed old_platform 'for address in $leads "${old_addresses[@]}"; do' 'for address in "${old_addresses[@]}"; do'
run_mutant probes_x1000 old_platform 'PROBES=8' 'PROBES=8000'
run_mutant probe_after_the_mark old_platform $'    refuse_old_platform\n    if [ "$has_run" -eq 0 ]; then' $'    if [ "$has_run" -eq 0 ]; then echo running >>"$MARKER_FILE"; fi\n    refuse_old_platform\n    if [ "$has_run" -eq 0 ]; then'
run_mutant discard_after_a_start failed_start '[ "$has_run" -eq 0 ] || fail "the restored' 'true || fail "the restored'
run_mutant discard_of_a_running_platform discard $'    [ -z "$found" ] || fail "services of a platform run: nothing was changed"\n' ''
run_mutant discard_without_a_marker discard '|| fail "no restore was begun on this server: nothing was changed"' '|| return 0'
run_mutant marker_line_unchecked discard '            fail "$MARKER_FILE holds a line that this script does not write: nothing was changed"' '            true'
run_mutant marker_owner_unchecked discard '[ "$(stat -c %u:%a:%h "$MARKER_FILE")" = 0:600:1 ]' 'true'
run_mutant every_volume_removed discard 'for name in "${volumes[@]}"; do' 'for name in "${volumes[@]}" notours; do'
run_mutant not_ready_accepted failed_start '    wait_job || fail "the platform is not ready' '    wait_job || true "the platform is not ready'
run_mutant stop_after_a_late_failure later_failures '    stage=kept' '    true'
run_mutant marker_left_at_the_end later_failures $'    rm -f -- "$MARKER_FILE"\n    stage=kept' $'    stage=kept'
run_mutant watch_failure_ignored later_failures '|| failed $? "the platform runs, but stack-watch.sh failed: run it again"' '|| true'
run_mutant feeds_step_dropped order $'    run_script feeds-timer.sh || failed' $'    true || failed'
run_mutant backup_step_dropped order $'    done\n    install_backup\n' $'    done\n'
run_mutant backup_before_the_feeds order $'    phase "timer of the feeds" "$AFTER_SECONDS"\n' $'    phase "timer of the feeds" "$AFTER_SECONDS"\n    install_backup\n'
run_mutant lock_kept_for_the_backup failed_start $'    exec 8>&-\n    start_job clean' '    start_job clean'
run_mutant feeds_failure_ignored later_failures '|| failed $? "the platform runs, but the step feeds failed' '|| true "the platform runs, but the step feeds failed'
run_mutant backup_failure_ignored later_failures '    wait_job || fail "the platform runs, but the step backup failed' '    wait_job || true "the platform runs, but the step backup failed'
run_mutant left_with_clear_copies left_run '    [ "$entered" -eq 0 ] || leave || status=1' '    true'
printf '%s mutants run\n' "$count"
rm -rf -- "${work:?}"
