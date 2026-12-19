#!/bin/bash -p
# Usage: deploy/agent-linux/tests/suricata-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# R01N: checks of suricata.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with stub suricata, suricata-update, apt-get and systemctl, and a stock-shaped
# suricata.yaml. FILE_SCRIPT points the checks at a mutated copy, which must fail named checks; `mutants` runs the mutants and expects each to be caught.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_SCRIPT="${FILE_SCRIPT:-$AGENT_DIR/suricata.sh}"
readonly STOCK="$TESTS_DIR/fixtures/suricata-stock.yaml"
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

[ "$(id -u)" -eq 0 ] || { echo "suricata-test.sh needs root" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-suricata.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
chmod 0755 "$HARNESS"
readonly ROOT="$HARNESS/root"
readonly CONF="$ROOT/etc/suricata/suricata.yaml"
readonly AGENT_CONF="$ROOT/etc/ostyr/linux.yaml"
readonly EVE="$ROOT/var/log/suricata/eve.json"
readonly CALLS="$HARNESS/calls"
readonly AGENT_BASE=$'agent_file: /etc/ostyr/agent.yaml\njournal:\n  enabled: true\n'

make_root() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/etc/suricata" "$ROOT/etc/ostyr" "$ROOT/usr/bin" "$ROOT/var/log/suricata" "$ROOT/sys/class/net/eth0" "$ROOT/var/lib/suricata/rules" "$ROOT/run"
    chmod -R 0755 "$ROOT"
    cp "$STOCK" "$CONF"
    chmod 0644 "$CONF"
    printf '%s' "$AGENT_BASE" >"$AGENT_CONF"
    : >"$CALLS"
    cat >"$ROOT/usr/bin/suricata" <<STUB
#!/bin/bash
echo "suricata \$*" >>"$CALLS"
[ ! -f "$HARNESS/t-fails" ]
STUB
    cat >"$ROOT/usr/bin/suricata-update" <<STUB
#!/bin/bash
echo "suricata-update \$*" >>"$CALLS"
if [ -f "$HARNESS/update-fails" ]; then
    echo 'alert ip any any -> any any (msg:"SURICATA built-in"; sid:1;)' >"$ROOT/var/lib/suricata/rules/suricata.rules"
    case "\$*" in *--fail*) exit 1 ;; esac
    exit 0
fi
echo 'alert ip any any -> any any (msg:"ET TEST rule"; sid:2;)' >"$ROOT/var/lib/suricata/rules/suricata.rules"
STUB
    cat >"$ROOT/usr/bin/systemctl" <<STUB
#!/bin/bash
echo "systemctl \$*" >>"$CALLS"
case "\$1" in restart|start) touch "$HARNESS/running"; date -u '+%a %Y-%m-%d %H:%M:%S UTC' >"$HARNESS/started" ;; esac
[ "\$1" != show ] || { cat "$HARNESS/started" 2>/dev/null || true; exit 0; }
[ "\$1" != is-active ] || [ -f "$HARNESS/running" ]
STUB
    chmod 0755 "$ROOT/usr/bin/suricata" "$ROOT/usr/bin/suricata-update" "$ROOT/usr/bin/systemctl"
    rm -f "$HARNESS/t-fails" "$HARNESS/update-fails" "$HARNESS/running" "$HARNESS/started"
}

run_script() {
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_SCRIPT" "$@" >"$HARNESS/last.out" 2>&1
}

digests() {
    sha256sum "$CONF" "$AGENT_CONF"
}

good_run() {
    make_root
    run_script --interface eth0
}

refused_interface() {
    make_root
    ! run_script --interface "$1" && [ ! -s "$CALLS" ] && cmp -s "$CONF" "$STOCK"
}

conf_is_edited() {
    good_run &&
        grep -qx '  - interface: eth0' "$CONF" && grep -qx '  - interface: default' "$CONF" &&
        grep -qx '        - alert:' "$CONF" && ! grep -Eq '^        - (frame|anomaly|http|dns|tls|flow|stats)' "$CONF" &&
        grep -qx '      filemode: 640' "$CONF" && [ "$(grep -c '^      filemode:' "$CONF")" -eq 1 ] &&
        grep -qx '  - stats:' "$CONF" && grep -qx 'rule-files:' "$CONF" && cmp -s "$CONF.ostyr-orig" "$STOCK"
}

agent_section_added() {
    good_run && [ "$(tail -n 3 "$AGENT_CONF")" = $'suricata:\n  enabled: true\n  eve_path: /var/log/suricata/eve.json' ] &&
        head -n 3 "$AGENT_CONF" | cmp -s - <(printf '%s' "$AGENT_BASE")
}

rerun_changes_nothing() {
    good_run || return 1
    local before
    before="$(digests)"
    : >"$CALLS"
    touch "$HARNESS/running"
    run_script --interface eth0 && [ "$before" = "$(digests)" ] && ! grep -q 'systemctl restart' "$CALLS" && ! grep -q '^suricata-update' "$CALLS"
}

operator_section_kept() {
    make_root
    printf '%ssuricata:\n  enabled: false\n  eve_path: /srv/other/eve.json\n' "$AGENT_BASE" >"$AGENT_CONF"
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    run_script --interface eth0 && [ "$before" = "$(sha256sum <"$AGENT_CONF")" ] && grep -q 'was kept' "$HARNESS/last.out"
}

failed_test_leaves_original() {
    make_root
    touch "$HARNESS/t-fails"
    ! run_script --interface eth0 && cmp -s "$CONF" "$STOCK" && [ ! -e "$CONF.ostyr-orig" ] && cmp -s <(printf '%s' "$AGENT_BASE") "$AGENT_CONF" &&
        [ -z "$(find "$ROOT/etc/suricata" -name '.*' -type f)" ]
}

failed_update_named() {
    make_root
    rm -f "$ROOT/var/lib/suricata/rules/suricata.rules"
    touch "$HARNESS/update-fails"
    ! run_script --interface eth0 && grep -q 'suricata-update failed' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

failed_update_exit_zero_named() {
    make_root
    rm -f "$ROOT/var/lib/suricata/rules/suricata.rules"
    touch "$HARNESS/update-fails"
    ! run_script --interface eth0 && grep -q 'suricata-update failed' "$HARNESS/last.out" && [ ! -e "$ROOT/var/lib/suricata/rules/suricata.rules" ] &&
        grep -q 'suricata-update --fail' "$CALLS" && cmp -s "$CONF" "$STOCK"
}

no_et_rule_named() {
    make_root
    rm -f "$ROOT/var/lib/suricata/rules/suricata.rules"
    sed -i 's/--fail\*) exit 1/--fail\*) exit 0/' "$ROOT/usr/bin/suricata-update"
    touch "$HARNESS/update-fails"
    ! run_script --interface eth0 && grep -q 'wrote no ET Open rule' "$HARNESS/last.out" && [ ! -e "$ROOT/var/lib/suricata/rules/suricata.rules" ]
}

builtin_only_rules_refetched() {
    make_root
    echo 'alert ip any any -> any any (msg:"SURICATA built-in"; sid:1;)' >"$ROOT/var/lib/suricata/rules/suricata.rules"
    run_script --interface eth0 && grep -q 'suricata-update --fail' "$CALLS" && grep -q 'msg:"ET ' "$ROOT/var/lib/suricata/rules/suricata.rules"
}

agent_conf_owner_mode_kept() {
    make_root
    chmod 0600 "$AGENT_CONF"
    chown 0:65534 "$AGENT_CONF"
    run_script --interface eth0 && [ "$(stat -c '%a %u:%g' "$AGENT_CONF")" = "600 0:65534" ] && grep -q '^suricata:' "$AGENT_CONF"
}

suricata_conf_mode_kept() {
    make_root
    chmod 0600 "$CONF"
    run_script --interface eth0 && [ "$(stat -c %a "$CONF")" = 600 ]
}

quoted_key_kept() {
    make_root
    printf '%s"suricata":\n  enabled: false\n' "$AGENT_BASE" >"$AGENT_CONF"
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    run_script --interface eth0 && [ "$before" = "$(sha256sum <"$AGENT_CONF")" ]
}

lock_held_refused() {
    make_root
    mkdir -m 0700 "$ROOT/run/ostyr-suricata"
    (umask 077 && : >"$ROOT/run/ostyr-suricata/lock")
    exec 8>>"$ROOT/run/ostyr-suricata/lock"
    flock -n 8
    local status=0
    run_script --interface eth0 || status=$?
    exec 8>&-
    [ "$status" -ne 0 ] && grep -q 'holds the lock' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

lock_dir_open_refused() {
    make_root
    mkdir -m 0755 "$ROOT/run/ostyr-suricata"
    ! run_script --interface eth0 && grep -q 'another user could take the lock' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

lock_file_open_refused() {
    make_root
    mkdir -m 0700 "$ROOT/run/ostyr-suricata"
    (umask 022 && : >"$ROOT/run/ostyr-suricata/lock")
    ! run_script --interface eth0 && grep -q 'is not a regular file owned by root with mode 600' "$HARNESS/last.out"
}

lock_created_private() {
    good_run && [ "$(stat -c '%u:%a' "$ROOT/run/ostyr-suricata" "$ROOT/run/ostyr-suricata/lock" | tr '\n' ' ')" = "0:700 0:600 " ]
}

restart_after_fetch() {
    make_root
    : >"$HARNESS/running"
    run_script --interface eth0 && : >"$CALLS" || return 1
    echo 'alert ip any any -> any any (msg:"SURICATA built-in"; sid:1;)' >"$ROOT/var/lib/suricata/rules/suricata.rules"
    echo 'Thu 2099-01-01 00:00:10 UTC' >"$HARNESS/started"
    run_script --interface eth0 && grep -q '^suricata-update' "$CALLS" && grep -q 'systemctl restart' "$CALLS"
}

modes_kept_0644_0640() {
    make_root
    chmod 0644 "$AGENT_CONF"
    chmod 0640 "$CONF"
    run_script --interface eth0 && [ "$(stat -c %a "$AGENT_CONF")" = 644 ] && [ "$(stat -c %a "$CONF")" = 640 ] && grep -q '^suricata:' "$AGENT_CONF"
}

restart_when_conf_newer_than_service() {
    good_run || return 1
    touch -d '1990-01-01 00:00:00 UTC' "$ROOT/var/lib/suricata/rules/suricata.rules"
    echo 'Sat 2000-01-01 00:00:00 UTC' >"$HARNESS/started"
    : >"$CALLS"
    run_script --interface eth0 && grep -q 'systemctl restart' "$CALLS"
}

restart_when_rules_newer_than_service() {
    good_run || return 1
    touch -d '1990-01-01 00:00:00 UTC' "$CONF" "$ROOT/var/lib/suricata/rules/suricata.rules"
    echo 'Sat 2000-01-01 00:00:00 UTC' >"$HARNESS/started"
    : >"$CALLS"
    run_script --interface eth0 && ! grep -q 'systemctl restart' "$CALLS" || return 1
    touch -d '2001-01-01 00:00:00 UTC' "$ROOT/var/lib/suricata/rules/suricata.rules"
    run_script --interface eth0 && grep -q 'systemctl restart' "$CALLS"
}

restart_when_start_time_unknown() {
    good_run || return 1
    : >"$HARNESS/started"
    : >"$CALLS"
    run_script --interface eth0 && grep -q 'systemctl restart' "$CALLS"
}

symlink_conf_refused() {
    make_root
    mv "$CONF" "$HARNESS/real.yaml"
    ln -s "$HARNESS/real.yaml" "$CONF"
    ! run_script --interface eth0 && grep -q 'symbolic link' "$HARNESS/last.out" && cmp -s "$HARNESS/real.yaml" "$STOCK"
}

symlink_eve_refused() {
    make_root
    echo secret >"$HARNESS/target"
    ln -s "$HARNESS/target" "$EVE"
    chmod 0600 "$HARNESS/target"
    ! run_script --interface eth0 && [ "$(stat -c %a "$HARNESS/target")" = 600 ] && cmp -s "$CONF" "$STOCK"
}

eve_mode_set() {
    make_root
    : >"$EVE"
    chmod 0666 "$EVE"
    run_script --interface eth0 && [ "$(stat -c '%a %U' "$EVE")" = "640 root" ]
}

no_eve_content_printed() {
    make_root
    echo 'SECRET-EVE-LINE' >"$EVE"
    run_script --interface eth0 && ! grep -q SECRET-EVE-LINE "$HARNESS/last.out"
}

run_as_refused() {
    make_root
    printf 'run-as:\n  user: suricata\n' >>"$CONF"
    ! run_script --interface eth0 && grep -q 'run-as' "$HARNESS/last.out" && [ ! -e "$CONF.ostyr-orig" ]
}

unknown_layout_refused() {
    make_root
    printf 'outputs: []\n' >"$CONF"
    ! run_script --interface eth0 && grep -q 'no af-packet' "$HARNESS/last.out"
}

unknown_interface_refused() {
    make_root
    ! run_script --interface eth9 && grep -q 'no network interface' "$HARNESS/last.out"
}

usage_refused() {
    make_root
    ! run_script && ! run_script --interface && ! run_script --interface eth0 extra && ! run_script eth0
}

service_started() {
    good_run && grep -q 'systemctl enable suricata.service' "$CALLS" && grep -q 'systemctl restart suricata.service' "$CALLS"
}

static_no_shell_c() {
    ! grep -Eq '(sh|bash)[ ]-c|eval ' "$FILE_SCRIPT"
}

static_programs_are_consts() {
    grep -q '^readonly APT_GET_PROGRAM="\$DEST/usr/bin/apt-get"$' "$FILE_SCRIPT" && grep -q '^readonly SURICATA_PROGRAM="\$DEST/usr/bin/suricata"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SYSTEMCTL_PROGRAM="\$DEST/usr/bin/systemctl"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SURICATA_UPDATE_PROGRAM="\$DEST/usr/bin/suricata-update"$' "$FILE_SCRIPT" &&
        ! grep -v '^readonly\|^#' "$FILE_SCRIPT" | grep -Eq '/usr/bin/(apt-get|suricata|systemctl|suricata-update)'
}

static_shellcheck() {
    shellcheck -x "$FILE_SCRIPT" >"$HARNESS/last.out" 2>&1
}

run_checks() {
    local name
    expect "a good run edits suricata.yaml: interface, alert only, filemode, original kept" conf_is_edited
    expect "a good run adds the agent suricata section and keeps the other lines" agent_section_added
    expect "a rerun on a running service changes no file, restarts nothing, fetches no rules" rerun_changes_nothing
    expect "an operator suricata section is kept byte for byte" operator_section_kept
    expect "a failed suricata -T leaves the original and no temporary file" failed_test_leaves_original
    expect "a failed suricata-update is named and changes nothing" failed_update_named
    expect "a fetch that exits 0 with built-in rules only is named, the file removed, --fail passed" failed_update_exit_zero_named
    expect "built-in rules without an ET rule are refused even when the tool exits 0" no_et_rule_named
    expect "a rules file holding built-in rules only is fetched again" builtin_only_rules_refetched
    expect "linux.yaml keeps its owner and mode" agent_conf_owner_mode_kept
    expect "suricata.yaml keeps its mode" suricata_conf_mode_kept
    expect "a quoted suricata key counts as the operator section" quoted_key_kept
    expect "a held lock is refused by name" lock_held_refused
    expect "a lock directory another user could open is refused by name" lock_dir_open_refused
    expect "a lock file with another mode is refused by name" lock_file_open_refused
    expect "the lock directory is 0700 and the lock 0600, root" lock_created_private
    expect "a restart follows a fresh rules fetch" restart_after_fetch
    expect "linux.yaml 0644 and suricata.yaml 0640 are kept" modes_kept_0644_0640
    expect "a conf newer than the service start restarts it" restart_when_conf_newer_than_service
    expect "a rules file newer than the service start restarts it" restart_when_rules_newer_than_service
    expect "an unreadable service start time restarts it" restart_when_start_time_unknown
    expect "a symlinked suricata.yaml is refused and its target untouched" symlink_conf_refused
    expect "a symlinked eve.json is refused and its target untouched" symlink_eve_refused
    expect "an existing eve.json gets mode 640 root" eve_mode_set
    expect "the eve.json content is never printed" no_eve_content_printed
    expect "a run-as setting is refused by name" run_as_refused
    expect "an unknown suricata.yaml layout is refused by name" unknown_layout_refused
    expect "an interface that does not exist is refused" unknown_interface_refused
    expect "a missing or extra argument is refused" usage_refused
    expect "the service is enabled and restarted when the file changed" service_started
    for name in ';id' '$(id)' '-x' 'a b' 'ETH0' '..' 'a/b' 'abcdefghijklmnop' ''; do
        expect "interface '$name' is refused before any call" refused_interface "$name"
    done
    expect "the script never uses a shell -c or eval" static_no_shell_c
    expect "every program is a readonly const" static_programs_are_consts
    expect "shellcheck is clean" static_shellcheck
}

mutant_is_caught() {
    local name="$1" pattern="$2" replacement="$3"
    local copy="$HARNESS/mutant-$name.sh"
    sed "s#$pattern#$replacement#" "$AGENT_DIR/suricata.sh" >"$copy"
    if cmp -s "$copy" "$AGENT_DIR/suricata.sh"; then echo "mutant $name did not change the script" >&2; return 1; fi
    chmod 0755 "$copy"
    ! env "FILE_SCRIPT=$copy" "$TESTS_DIR/suricata-test.sh" >"$HARNESS/mutant-$name.out" 2>&1
}

if [ "${1:-}" = mutants ]; then
    expect "mutant: the interface grammar check dropped is caught" mutant_is_caught grammar '^\[\[ "\$interface" =~ \$INTERFACE_RE \]\] \&\&' '[[ -n "$interface" ]] \&\&'
    expect "mutant: the operator section overwritten is caught" mutant_is_caught overwrite 'if grep -Eq .*suricata.*; then' 'if false; then'
    expect "mutant: the suricata -T check dropped is caught" mutant_is_caught no-test 'if ! "\$SURICATA_PROGRAM" -T' 'if false \&\& ! "$SURICATA_PROGRAM" -T'
    expect "mutant: the eve.json symlink refusal dropped is caught" mutant_is_caught eve-link '^refuse_link "\$EVE_FILE"' ':'
    expect "mutant: the conf symlink refusal dropped is caught" mutant_is_caught conf-link '^check_root_file "\$CONF"' ':'
    expect "mutant: the filemode line dropped is caught" mutant_is_caught filemode 'print "      filemode: " mode; next' 'next'
    expect "mutant: the alert-only filter dropped is caught" mutant_is_caught alert-only 'keep = (name == "alert")' 'keep = 1'
    expect "mutant: --fail dropped is caught" mutant_is_caught no-fail '"\$SURICATA_UPDATE_PROGRAM" --fail' '"$SURICATA_UPDATE_PROGRAM"'
    expect "mutant: the ET rule check dropped is caught" mutant_is_caught no-et "has_et_rules || {" 'false || {'
    expect "mutant: the lock dropped is caught" mutant_is_caught no-lock '^"\$FLOCK_PROGRAM" -n 9 ||' ': ||'
    expect "mutant: the lock directory mode check dropped is caught" mutant_is_caught lock-mode '= "0:700" \]' '!= "x" ]'
    expect "mutant: the restart after a fetch dropped is caught" mutant_is_caught no-fetch-restart ' || \[ "\$rules_fetched" = true \]' ''
    expect "mutant: the linux.yaml chmod dropped is caught" mutant_is_caught no-agent-chmod 'chmod "\$agent_mode" "\$new_agent_conf"' ':'
    expect "mutant: the suricata.yaml chmod dropped is caught" mutant_is_caught no-conf-chmod 'chmod "\$conf_mode" "\$new_conf"' ':'
    expect "mutant: the mtime restart dropped is caught" mutant_is_caught no-mtime ' || file_newer_than_service "\$CONF"' ''
    expect "mutant: the rules mtime restart dropped is caught" mutant_is_caught no-rules-mtime ' || file_newer_than_service "\$RULES_FILE"' ''
    expect "mutant: the rules fetch on every run is caught" mutant_is_caught always-update 'if ! has_et_rules; then' 'if true; then'
else
    run_checks
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
