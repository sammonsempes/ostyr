#!/bin/bash -p
# Usage: deploy/agent-linux/tests/suricata-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# R01N: checks of suricata.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with stub suricata, suricata-update, apt-get and systemctl, and a stock-shaped
# suricata.yaml. R01CL3H: the stub logrotate prints a canned report on stderr, as the real tool does, without our pattern line while the rule is absent, taken from the real tool (3.21; 3.22, whose pattern line differs; 3.19, which lacks ignoreduplicates). FILE_SCRIPT points the checks at a mutated copy, which must fail named checks; `mutants` runs the mutants and expects each to be caught.
# R01IN5D: the stub suricata reads rule-files as the real one does (6.0.1, 7.0.3, 7.0.10: one missing file refuses the whole test); suricata-debian11.yaml and suricata-debian13.yaml are the
# files of the packages 1:6.0.1-3+deb11u1 and 1:7.0.10-1+deb13u4 without any comment. CHECK_ONLY runs one named check, FAIL_FAST stops at the first red one. In a lab VM only: an empty prefix in a mutant acts on the real root.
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
    if [ -n "${CHECK_ONLY:-}" ] && [[ $description != "$CHECK_ONLY:"* ]]; then return 0; fi
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
        if [ -n "${FAIL_FAST:-}" ]; then exit 1; fi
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
readonly RULES_DIR="$ROOT/etc/logrotate.d"
readonly PACKAGE_RULE="$RULES_DIR/suricata"
readonly LOG_RULE="$RULES_DIR/ostyr-suricata"
readonly REPORT="$HARNESS/report"
readonly PROBE_LINE='        /usr/bin/systemctl kill --signal=CONT suricata.service'
readonly REOPEN_LINE='        /usr/bin/systemctl kill --signal=HUP suricata.service'
readonly PATTERN_LINE='rotating pattern: /var/log/suricata/eve.json  weekly (14 rotations)'
readonly PATTERN_LINE_322='rotating pattern: /var/log/suricata/eve.json weekly empty log files are not rotated, log files >= 104857600 are rotated earlier, (14 rotations), old logs are removed'
readonly WARNING_TAIL="Ostyr's rule is not installed; if that rule uses copytruncate, alerts are lost at each rotation and not counted"
readonly LEFTOVERS=(/etc/suricata/.suricata.yaml.Ab12cd /etc/suricata/.suricata.yaml.Ab12cd.update /etc/suricata/.suricata-test.xY34zz /etc/suricata/suricata.yaml.ostyr-orig.new
    /etc/ostyr/.ostyr-suricata.Q1w2e3 /etc/ostyr/.linux.yaml.9aB8c7)
readonly OWNER_FILES=(/etc/suricata/.suricata.yaml.Ab12cde /etc/suricata/my.suricata.yaml.Ab12cd /etc/suricata/suricata.yaml.ostyr-orig.new2 /etc/logrotate.d/ostyr-suricata.bak
    /etc/logrotate.d/my-ostyr-suricata /etc/ostyr/.linux.yaml.old /etc/ostyr/linux.yaml.Ab12cd /etc/ostyr/.linux.yaml.Ab12cd.update /etc/suricata/local.yaml)
readonly UNSURE_FILES=(/etc/suricata/.suricata.yaml.backup /etc/suricata/.suricata.yaml.202612.update /etc/ostyr/.linux.yaml.202612 /etc/ostyr/.linux.yaml.BACKUP)
# The names of the table, one level below each of its three directories.
readonly NESTED_FILES=(/etc/logrotate.d/sub/ostyr-suricata /etc/suricata/sub/.suricata.yaml.Ab12cd /etc/ostyr/sub/.linux.yaml.Ab12cd)
readonly AGENT_BASE=$'agent_file: /etc/ostyr/agent.yaml\njournal:\n  enabled: true\n'

expected_rule() {
    cat <<RULE
# Written by suricata.sh: a rerun replaces this file. To use your own rule, edit /etc/logrotate.d/suricata and run suricata.sh again.
/var/log/suricata/eve.json {
    ignoreduplicates
    weekly
    maxsize 100M
    rotate 14
    nodateext
    missingok
    notifempty
    nocopytruncate
    create
    compress
    delaycompress
    prerotate
$PROBE_LINE
    endscript
    postrotate
$REOPEN_LINE
    endscript
}
RULE
}

report_ours() {
    printf '%s\n' 'reading config file ostyr-suricata' 'reading config file suricata' \
        'suricata:1 ignore duplicate log entry for /var/log/suricata/eve.json' "$PATTERN_LINE" >"$REPORT"
}

report_other_before() {
    printf '%s\n' 'reading config file local-ids' 'reading config file ostyr-suricata' \
        'error: ostyr-suricata:2 duplicate log entry for /var/log/suricata/eve.json' 'error: found error in file ostyr-suricata, skipping' \
        'error: suricata:1 duplicate log entry for /var/log/suricata/eve.json' 'error: found error in file suricata, skipping' \
        'rotating pattern: /var/log/suricata/eve.json  after 1 days (4 rotations)' "$PATTERN_LINE" 'No logs found. Rotation not needed.' >"$REPORT"
}

report_other_ignoring() {
    printf '%s\n' 'reading config file local-ids' 'ostyr-suricata:2 ignore duplicate log entry for /var/log/suricata/eve.json' \
        'suricata:1 ignore duplicate log entry for /var/log/suricata/eve.json' "$PATTERN_LINE" >"$REPORT"
}

report_319() {
    printf '%s\n' "error: ostyr-suricata:3 unknown option 'ignoreduplicates' -- ignoring line" \
        'error: suricata:1 duplicate log entry for /var/log/suricata/eve.json' 'error: found error in file suricata, skipping' "$PATTERN_LINE" >"$REPORT"
}

report_other_after() {
    printf '%s\n' 'suricata:1 ignore duplicate log entry for /var/log/suricata/eve.json' 'reading config file zz-late' \
        'zz-late:1 ignore duplicate log entry for /var/log/suricata/eve.json' "$PATTERN_LINE" >"$REPORT"
}

report_of_322() {
    sed -i -e "s#^rotating pattern: .* weekly (14 rotations)\$#$PATTERN_LINE_322#" \
        -e 's#^\(rotating pattern: .*eve.json\)  after 1 days (4 rotations)$#\1 after 1 days empty log files are rotated, (4 rotations), old logs are removed#' "$REPORT"
}

record_package_rule() {
    printf ' /etc/suricata/suricata.yaml 0123456789abcdef0123456789abcdef\n /etc/logrotate.d/suricata %s\n' "$(md5sum <"$PACKAGE_RULE" | cut -d ' ' -f 1)" >"$HARNESS/conffiles"
}

make_root() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/etc/suricata" "$ROOT/etc/ostyr" "$ROOT/usr/bin" "$ROOT/usr/sbin" "$RULES_DIR" "$ROOT/var/log/suricata" "$ROOT/sys/class/net/eth0" "$ROOT/var/lib/suricata/rules" "$ROOT/run"
    chmod -R 0755 "$ROOT"
    cp "$STOCK" "$CONF"
    chmod 0644 "$CONF"
    printf '%s' "$AGENT_BASE" >"$AGENT_CONF"
    : >"$CALLS"
    cat >"$ROOT/usr/bin/suricata" <<STUB
#!/bin/bash
echo "suricata \$*" >>"$CALLS"
[ ! -f "$HARNESS/t-fails" ] || exit 1
status=0
for file in \$(awk '
    /^default-rule-path:/ { path = \$2; gsub(/"/, "", path) }
    /^[^ #-]/ { on = /^rule-files:/ }
    on && /^rule-files: *\\[/ { gsub(/^rule-files:|[][,]/, ""); for (i = 1; i <= NF; i++) names[++count] = \$i; next }
    on && /^ *- / { names[++count] = \$2 }
    END { for (i = 1; i <= count; i++) print names[i] ~ /^\\// ? names[i] : path "/" names[i] }' "\$3"); do
    file="\$(tr -s / <<<"\$file")"
    if [ -e "$ROOT\$file" ]; then echo "loaded \$file" >>"$CALLS"; else echo "Warning: detect: No rule files match the pattern \$file"; status=1; fi
done
exit "\$status"
STUB
    cat >"$ROOT/usr/bin/suricata-update" <<STUB
#!/bin/bash
if [ "\$*" = --help ]; then if [ -f "$HARNESS/update-121" ]; then echo '[--no-test] [--no-merge]'; else echo '[--no-test] [--offline] [--fail]'; fi; exit 0; fi
echo "suricata-update \$*" >>"$CALLS"
if [ -f "$HARNESS/update-121" ] && [ "\$#" -ne 0 ]; then echo 'suricata-update: error: unrecognized arguments: --fail' >&2; exit 2; fi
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
    cat >"$ROOT/usr/sbin/logrotate" <<STUB
#!/bin/bash
echo "logrotate \$*" >>"$CALLS"
echo "parent \$(tr '\\0' ' ' </proc/\$PPID/cmdline)" >>"$CALLS"
[ ! -e "$EVE" ] || echo "eve.json seen" >>"$CALLS"
if [ -f "$LOG_RULE" ]; then cat "$REPORT" >&2; else grep -v '^rotating pattern: /var/log/suricata/eve[.]json  *weekly ' "$REPORT" >&2; fi
exit "\$(cat "$HARNESS/logrotate-status")"
STUB
    cat >"$ROOT/usr/bin/dpkg-query" <<STUB
#!/bin/bash
echo "dpkg-query \$*" >>"$CALLS"
cat "$HARNESS/conffiles"
STUB
    printf '/var/log/suricata/*.log\n/var/log/suricata/*.json\n{\n\trotate 14\n\tmissingok\n\tcompress\n\tcopytruncate\n}\n' >"$PACKAGE_RULE"
    record_package_rule
    report_ours
    echo 0 >"$HARNESS/logrotate-status"
    chmod 0755 "$ROOT/usr/bin/suricata" "$ROOT/usr/bin/suricata-update" "$ROOT/usr/bin/systemctl" "$ROOT/usr/sbin/logrotate" "$ROOT/usr/bin/dpkg-query"
    rm -f "$HARNESS/t-fails" "$HARNESS/update-fails" "$HARNESS/update-121" "$HARNESS/running" "$HARNESS/started"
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
    mkdir -p "$ROOT/sys/class/net/$1"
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

rule_withdrawn() {
    [ ! -e "$LOG_RULE" ] && [ ! -L "$LOG_RULE" ]
}

rule_kept_for_operator() {
    run_script --interface eth0 && rule_withdrawn && grep -q "^warning: log rotation: $1.*, $WARNING_TAIL\$" "$HARNESS/last.out"
}

log_rule_installed() {
    good_run && cmp -s "$LOG_RULE" <(expected_rule) && [ "$(stat -c '%a %u:%g %h' "$LOG_RULE")" = "644 0:0 1" ] &&
        ! grep -q 'warning: log rotation' "$HARNESS/last.out"
}

log_rule_report_322() {
    make_root
    report_of_322
    grep -qxF "$PATTERN_LINE_322" "$REPORT" && run_script --interface eth0 && cmp -s "$LOG_RULE" <(expected_rule) && ! grep -q 'warning: log rotation' "$HARNESS/last.out"
}

log_rule_report_319() {
    make_root
    report_319
    echo 1 >"$HARNESS/logrotate-status"
    rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_rerun_changes_nothing() {
    good_run || return 1
    local before
    touch -d '2000-01-01 UTC' "$LOG_RULE" || return 1
    before="$(stat -c '%i %Y %Z' "$LOG_RULE")"
    : >"$CALLS"
    run_script --interface eth0 && [ "$before" = "$(stat -c '%i %Y %Z' "$LOG_RULE")" ] && ! grep -q 'systemctl restart' "$CALLS"
}

log_rule_rerun_keeps_eve_lines() {
    make_root
    printf 'first alert\nsecond alert\n' >"$EVE"
    run_script --interface eth0 && run_script --interface eth0 && cmp -s "$EVE" <(printf 'first alert\nsecond alert\n')
}

log_rule_mode_restored() {
    good_run && chmod 0600 "$LOG_RULE" && run_script --interface eth0 && [ "$(stat -c %a "$LOG_RULE")" = 644 ]
}

log_rule_package_file_untouched() {
    make_root
    local before
    before="$(stat -c '%i %Y %Z' "$PACKAGE_RULE") $(sha256sum <"$PACKAGE_RULE")"
    run_script --interface eth0 && [ "$before" = "$(stat -c '%i %Y %Z' "$PACKAGE_RULE") $(sha256sum <"$PACKAGE_RULE")" ]
}

log_rule_operator_edit_kept() {
    good_run && [ -f "$LOG_RULE" ] || return 1
    sed -i 's/rotate 14/rotate 30/' "$PACKAGE_RULE"
    rule_kept_for_operator '.*differs from the package' && grep -q 'rotate 30' "$PACKAGE_RULE"
}

log_rule_no_dpkg_record_kept() {
    good_run && [ -f "$LOG_RULE" ] || return 1
    echo ' /etc/suricata/suricata.yaml 0123456789abcdef0123456789abcdef' >"$HARNESS/conffiles"
    rule_kept_for_operator '.*differs from the package' || return 1
    record_package_rule
    run_script --interface eth0 && [ -f "$LOG_RULE" ] || return 1
    printf '#!/bin/bash\ncat "%s"\nexit 1\n' "$HARNESS/conffiles" >"$ROOT/usr/bin/dpkg-query"
    rule_kept_for_operator '.*differs from the package' || return 1
    rm "$ROOT/usr/bin/dpkg-query"
    rule_kept_for_operator '.*differs from the package'
}

log_rule_package_file_absent() {
    make_root
    rm "$PACKAGE_RULE"
    run_script --interface eth0 && cmp -s "$LOG_RULE" <(expected_rule)
}

log_rule_other_file_before() {
    good_run || return 1
    report_other_before
    echo 1 >"$HARNESS/logrotate-status"
    rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_other_file_before_322() {
    good_run || return 1
    report_other_before
    report_of_322
    echo 1 >"$HARNESS/logrotate-status"
    grep -qxF "$PATTERN_LINE_322" "$REPORT" && rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_other_file_before_without_pattern() {
    make_root
    report_other_before
    sed -i '/weekly (14 rotations)/d' "$REPORT"
    echo 1 >"$HARNESS/logrotate-status"
    rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_other_file_ignoring() {
    make_root
    report_other_ignoring
    rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_other_file_after() {
    make_root
    report_other_after
    rule_kept_for_operator 'logrotate sees two rules for eve.json'
}

log_rule_other_error_ignored() {
    make_root
    printf '%s\n' 'error: nginx:3 unknown option' 'error: rsyslog:1 duplicate log entry for /var/log/syslog' >>"$REPORT"
    echo 1 >"$HARNESS/logrotate-status"
    run_script --interface eth0 && [ -f "$LOG_RULE" ]
}

not_read_with() {
    make_root
    sed -i '/weekly (14 rotations)/d' "$REPORT"
    printf '%s\n' "$1" >>"$REPORT"
    ! run_script --interface eth0 && rule_withdrawn && grep -q 'logrotate does not use .*/ostyr-suricata, .*rule was removed' "$HARNESS/last.out"
}

log_rule_not_read() {
    not_read_with 'No logs found. Rotation not needed.' && not_read_with 'rotating pattern: /var/log/suricata/eve.json  weekly (4 rotations)' &&
        not_read_with 'rotating pattern: /var/log/suricata/eve.json  after 1 days (14 rotations)' &&
        not_read_with 'rotating pattern: /var/log/suricata/eve2json  weekly (14 rotations)' &&
        not_read_with 'considering rotating pattern: /var/log/suricata/eve.json  weekly (14 rotations)'
}

log_rule_check_timed_out() {
    make_root
    echo 124 >"$HARNESS/logrotate-status"
    ! run_script --interface eth0 && rule_withdrawn && grep -q 'gave no answer in 60 seconds, .*rule was removed' "$HARNESS/last.out"
}

log_rule_check_is_bounded() {
    good_run && grep -qxF "logrotate -d $ROOT/etc/logrotate.conf" "$CALLS" &&
        grep -qxF "parent /usr/bin/timeout 60 $ROOT/usr/sbin/logrotate -d $ROOT/etc/logrotate.conf " "$CALLS"
}

log_rule_eve_made_for_the_check() {
    good_run && grep -qx 'eve.json seen' "$CALLS" && [ "$(stat -c '%a %u:%g %s' "$EVE")" = "640 0:0 0" ]
}

log_rule_link_refused() {
    make_root
    echo untouched >"$HARNESS/target"
    ln -s "$HARNESS/target" "$LOG_RULE"
    ! run_script --interface eth0 && grep -q 'ostyr-suricata is a symbolic link' "$HARNESS/last.out" && [ -L "$LOG_RULE" ] && [ "$(cat "$HARNESS/target")" = untouched ]
}

log_rule_hard_link_refused() {
    make_root
    echo untouched >"$HARNESS/target"
    ln "$HARNESS/target" "$LOG_RULE"
    ! run_script --interface eth0 && grep -q 'ostyr-suricata is not a regular root-owned file' "$HARNESS/last.out" && [ "$(cat "$HARNESS/target")" = untouched ]
}

log_rule_open_mode_refused() {
    good_run && chmod 0664 "$LOG_RULE" && ! run_script --interface eth0 && grep -q 'ostyr-suricata is not a regular root-owned file' "$HARNESS/last.out" &&
        [ "$(stat -c %a "$LOG_RULE")" = 664 ]
}

log_rule_open_directory_refused() {
    make_root
    chmod 0775 "$RULES_DIR"
    ! run_script --interface eth0 && grep -q 'logrotate.d is not a root directory' "$HARNESS/last.out" && rule_withdrawn
}

log_rule_temporary_outside() {
    good_run && touch -d '2000-01-01 UTC' "$RULES_DIR" && run_script --interface eth0 && [ "$(stat -c %Y "$RULES_DIR")" = "$(date -d '2000-01-01 UTC' +%s)" ]
}

log_rule_no_logrotate() {
    make_root
    rm "$ROOT/usr/sbin/logrotate"
    run_script --interface eth0 && rule_withdrawn && grep -q '^warning: log rotation: .*/usr/sbin/logrotate is missing, eve.json grows without limit$' "$HARNESS/last.out"
}

log_rule_report_never_printed() {
    make_root
    echo 'MARKER-REPORT-LINE' >>"$REPORT"
    run_script --interface eth0 && ! grep -q MARKER-REPORT-LINE "$HARNESS/last.out"
}

log_rule_real_tool() {
    good_run || return 1
    local real="$HARNESS/real"
    mkdir -p "$real"
    echo '{}' >"$real/eve.json"
    sed "s#^/var/log/suricata/#$real/#" "$LOG_RULE" >"$real/rule"
    chmod 0644 "$real/rule"
    /usr/sbin/logrotate -d -s "$real/state" "$real/rule" >"$real/report" 2>&1 || return 1
    ! grep '^error' "$real/report" || return 1
    make_root
    sed "s#$real/#/var/log/suricata/#g" "$real/report" >"$REPORT"
    run_script --interface eth0 && cmp -s "$LOG_RULE" <(expected_rule)
}

use_conf() {
    make_root
    cp "$TESTS_DIR/fixtures/suricata-debian$1.yaml" "$CONF"
    mkdir -p "$ROOT/etc/suricata/rules"
}

rules_list() {
    awk '/^[^ #-]/ { on = /^rule-files:/ } on' "$CONF"
}

rules_debian11_entry() {
    use_conf 11
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - /var/lib/suricata/rules/suricata.rules' ] && grep -qx 'default-rule-path: /etc/suricata/rules' "$CONF" &&
        grep -qx 'loaded /var/lib/suricata/rules/suricata.rules' "$CALLS" && ! grep -q 'warning: rule-files' "$HARNESS/last.out"
}

rules_debian11_local_kept() {
    use_conf 11
    sed -i 's/^  - suricata.rules$/  - local.rules\n  - suricata.rules # ET Open/' "$CONF"
    echo local >"$ROOT/etc/suricata/rules/local.rules"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - local.rules\n  - /var/lib/suricata/rules/suricata.rules # ET Open' ] &&
        [ "$(grep '^loaded ' "$CALLS")" = $'loaded /etc/suricata/rules/local.rules\nloaded /var/lib/suricata/rules/suricata.rules' ] && grep -qx 'default-rule-path: /etc/suricata/rules' "$CONF"
}

rules_debian11_lost_local_refused() {
    use_conf 11
    sed -i 's/^  - suricata.rules$/  - local.rules\n  - suricata.rules/' "$CONF"
    cp "$CONF" "$HARNESS/before.yaml"
    ! run_script --interface eth0 && grep -q 'No rule files match the pattern /etc/suricata/rules/local.rules' "$HARNESS/last.out" && cmp -s "$CONF" "$HARNESS/before.yaml"
}

rules_debian11_rerun() {
    use_conf 11
    run_script --interface eth0 || return 1
    local before
    before="$(digests)"
    : >"$CALLS"
    run_script --interface eth0 && [ "$before" = "$(digests)" ] && ! grep -q 'systemctl restart' "$CALLS"
}

rules_found_kept() {
    use_conf 11
    echo own >"$ROOT/etc/suricata/rules/suricata.rules"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - suricata.rules' ] && grep -qx 'loaded /etc/suricata/rules/suricata.rules' "$CALLS" || return 1
    sed -i 's#^default-rule-path: .*#default-rule-path: "/etc/suricata/rules/"   \# mine#' "$CONF"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - suricata.rules' ]
}

rules_debian13_kept() {
    use_conf 13
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - suricata.rules' ] && grep -qx 'default-rule-path: /var/lib/suricata/rules' "$CONF" &&
        grep -qx 'loaded /var/lib/suricata/rules/suricata.rules' "$CALLS"
}

rules_last_path_wins() {
    use_conf 13
    sed -i 's#^default-rule-path: .*#&\ndefault-rule-path: /etc/suricata/rules#' "$CONF"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - /var/lib/suricata/rules/suricata.rules' ]
}

rules_other_shapes() {
    use_conf 11
    sed -i -e 's/^rule-files:$/rule-files: \&mine/' -e 's/^  - suricata.rules$/- suricata.rules\n- my-suricata.rules/' "$CONF"
    echo mine >"$ROOT/etc/suricata/rules/my-suricata.rules"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files: &mine\n- /var/lib/suricata/rules/suricata.rules\n- my-suricata.rules' ]
}

rules_other_lists_kept() {
    use_conf 11
    printf 'other-list:\n  - suricata.rules\n' >>"$CONF"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - /var/lib/suricata/rules/suricata.rules' ] &&
        [ "$(tail -n 2 "$CONF")" = $'other-list:\n  - suricata.rules' ]
}

rules_unknown_list_refused() {
    use_conf 11
    sed -i -e '/^  - suricata.rules$/d' -e 's/^rule-files:$/rule-files: [ suricata.rules ]/' "$CONF"
    cp "$CONF" "$HARNESS/before.yaml"
    ! run_script --interface eth0 && grep -q 'suricata -T refused' "$HARNESS/last.out" && cmp -s "$CONF" "$HARNESS/before.yaml"
}

rules_two_lists_refused() {
    local key
    for key in 'rule-files:' 'rule-files :'; do
        use_conf 11
        printf '%s\n  - local.rules\n' "$key" >>"$CONF"
        cp "$CONF" "$HARNESS/before.yaml"
        ! run_script --interface eth0 && grep -q 'names rule-files twice' "$HARNESS/last.out" && cmp -s "$CONF" "$HARNESS/before.yaml" || return 1
    done
}

rules_unnamed_warned() {
    use_conf 11
    sed -i 's/^  - suricata.rules$/  - local.rules\n  # - suricata.rules/' "$CONF"
    echo local >"$ROOT/etc/suricata/rules/local.rules"
    run_script --interface eth0 && [ "$(rules_list)" = $'rule-files:\n  - local.rules\n  # - suricata.rules' ] &&
        grep -q '^warning: rule-files of .* does not name suricata.rules' "$HARNESS/last.out"
}

rules_relative_path_refused() {
    local value
    for value in rules '/etc/suricata/my rules' '/etc/suricata/rules;x'; do
        use_conf 11
        sed -i "s#^default-rule-path: .*#default-rule-path: $value#" "$CONF"
        cp "$CONF" "$HARNESS/before.yaml"
        ! run_script --interface eth0 && grep -q 'default-rule-path of suricata.yaml is not a plain absolute path' "$HARNESS/last.out" &&
            cmp -s "$CONF" "$HARNESS/before.yaml" || return 1
    done
}

rules_old_update_tool() {
    use_conf 11
    touch "$HARNESS/update-121"
    run_script --interface eth0 && grep -qx 'suricata-update ' "$CALLS" && ! grep -q -e 'suricata-update --fail' "$CALLS" || return 1
    use_conf 11
    touch "$HARNESS/update-121" "$HARNESS/update-fails"
    cp "$CONF" "$HARNESS/before.yaml"
    ! run_script --interface eth0 && grep -q 'wrote no ET Open rule' "$HARNESS/last.out" && [ ! -e "$ROOT/var/lib/suricata/rules/suricata.rules" ] && cmp -s "$CONF" "$HARNESS/before.yaml"
}

# Every entry below the scratch root but for the lock, with its type, owner, mode, times and content.
tree() {
    (cd "$ROOT" && find . -path ./run/ostyr-suricata -prune -o -path ./run -o -printf '%y %U:%G %m %n %i %T@ %C@ %l %p\n' | sort && find . -path ./run -prune -o -type f -print0 | sort -z | xargs -0 sha256sum)
}

names() {
    (cd "$ROOT" && find . -path ./run/ostyr-suricata -prune -o -printf '%y %U:%G %m %p\n' | sort)
}

plant_leftovers() {
    local path
    for path in "${LEFTOVERS[@]}"; do (umask 077 && echo left >"$ROOT$path"); done
}

uninstall_removes_all() {
    make_root
    : >"$EVE"
    chmod 0640 "$EVE"
    names >"$HARNESS/names-before"
    run_script --interface eth0 && [ -f "$LOG_RULE" ] && grep -q '^suricata:' "$AGENT_CONF" || return 1
    cp "$CONF" "$HARNESS/conf-installed"
    plant_leftovers
    : >"$CALLS"
    run_script --uninstall && cmp -s <(printf '%s' "$AGENT_BASE") "$AGENT_CONF" && [ ! -s "$CALLS" ] || return 1
    names | grep -v -e ' ./etc/suricata/suricata.yaml.ostyr-orig$' -e ' ./var/lib/suricata/rules/suricata.rules$' | cmp -s - "$HARNESS/names-before" || return 1
    cmp -s "$CONF" "$HARNESS/conf-installed" && cmp -s "$CONF.ostyr-orig" "$STOCK" && [ -f "$ROOT/var/lib/suricata/rules/suricata.rules" ] &&
        [ "$(grep -c '^removed: ' "$HARNESS/last.out")" -eq "$((${#LEFTOVERS[@]} + 2))" ]
}

uninstall_second_run() {
    good_run && run_script --uninstall || return 1
    local before
    before="$(tree)"
    run_script --uninstall && [ "$before" = "$(tree)" ] && grep -qx 'suricata: nothing to remove' "$HARNESS/last.out" && ! grep -q '^removed: ' "$HARNESS/last.out" || return 1
    make_root
    before="$(tree)"
    run_script --uninstall && [ "$before" = "$(tree)" ] && grep -qx 'suricata: nothing to remove' "$HARNESS/last.out" && ! grep -q 'ostyr-orig' "$HARNESS/last.out"
}

uninstall_prints_commands() {
    good_run && run_script --uninstall && grep -qxF "kept: the suricata package, its rules, its logs, its service, and $CONF as it is now" "$HARNESS/last.out" &&
        grep -qF ": sudo cp -p $CONF.ostyr-orig $CONF && sudo systemctl restart suricata" "$HARNESS/last.out" &&
        grep -qx 'to stop Suricata: sudo systemctl disable --now suricata' "$HARNESS/last.out" && ! grep -q 'nothing to remove' "$HARNESS/last.out"
}

uninstall_without_agent() {
    good_run && rm "$AGENT_CONF" && run_script --uninstall && [ ! -e "$LOG_RULE" ] && [ ! -e "$AGENT_CONF" ] || return 1
    good_run && rm -r "$ROOT/etc/ostyr" && run_script --uninstall && [ ! -e "$LOG_RULE" ] && [ ! -e "$ROOT/etc/ostyr" ] || return 1
    good_run && rm -r "$ROOT/etc/suricata" && run_script --uninstall && [ ! -e "$LOG_RULE" ] && ! grep -q '^suricata:' "$AGENT_CONF"
}

section_kept() {
    good_run || return 1
    printf '%s%b' "$AGENT_BASE" "$1" >"$AGENT_CONF"
    cp -p "$AGENT_CONF" "$HARNESS/agent-before"
    run_script --uninstall && cmp -s "$AGENT_CONF" "$HARNESS/agent-before" && grep -q "^kept: the suricata section of $AGENT_CONF" "$HARNESS/last.out" && [ ! -e "$LOG_RULE" ] && ! grep -q 'nothing to remove' "$HARNESS/last.out"
}

uninstall_edited_section_kept() {
    local ours='suricata:\n  enabled: true\n  eve_path: /var/log/suricata/eve.json\n'
    section_kept 'suricata:\n  enabled: false\n  eve_path: /var/log/suricata/eve.json\n' && section_kept 'suricata:\n  enabled: true\n  eve_path: /srv/eve.json\n' &&
        section_kept "$ours  max_line: 5\n" && section_kept "$ours\n# mine\n  max_line: 5\n" && section_kept "$ours${ours}" && section_kept "\"suricata\":\n  enabled: true\n" &&
        section_kept 'suricata: \n  enabled: true\n  eve_path: /var/log/suricata/eve.json\n' && section_kept 'suricata:\r\n  enabled: true\r\n  eve_path: /var/log/suricata/eve.json\r\n' &&
        section_kept 'suricata\t:\n  enabled: false\n' && section_kept "$ours\tmax_line: 5\n"
}

uninstall_section_in_the_middle() {
    good_run || return 1
    printf '# mine\npackages:\n  enabled: true\n' >>"$AGENT_CONF"
    chmod 0600 "$AGENT_CONF"
    chown 0:65534 "$AGENT_CONF"
    run_script --uninstall && cmp -s "$AGENT_CONF" <(printf '%s# mine\npackages:\n  enabled: true\n' "$AGENT_BASE") && [ "$(stat -c '%a %u:%g' "$AGENT_CONF")" = '600 0:65534' ]
}

uninstall_owner_files_kept() {
    good_run || return 1
    local path
    for path in "${OWNER_FILES[@]}" "${UNSURE_FILES[@]}" "${NESTED_FILES[@]}"; do mkdir -p "$(dirname "$ROOT$path")" && echo mine >"$ROOT$path" || return 1; done
    run_script --uninstall || return 1
    for path in "${OWNER_FILES[@]}" "${UNSURE_FILES[@]}" "${NESTED_FILES[@]}"; do [ "$(cat "$ROOT$path")" = mine ] || return 1; done
    for path in "${UNSURE_FILES[@]}"; do grep -qF "kept: $ROOT$path may be a copy of yours" "$HARNESS/last.out" || return 1; done
}

# refused_plant <what> <path>: something else than our file at one path of the table stops the run before any change.
refused_plant() {
    good_run || return 1
    local target="$HARNESS/outside/$RANDOM" before path="$ROOT$2"
    mkdir -p "$HARNESS/outside"
    echo untouched >"$target"
    rm -f "$path"
    case "$1" in
        link) ln -s "$target" "$path" ;;
        dangling) ln -s "$HARNESS/nowhere" "$path" ;;
        hard) ln "$target" "$path" ;;
        directory) mkdir "$path" && echo mine >"$path/file" ;;
        owner) echo mine >"$path" && chown 65534 "$path" ;;
        open) echo mine >"$path" && chmod 0666 "$path" ;;
    esac
    before="$(tree)"
    ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -qF "$path is " "$HARNESS/last.out" && [ "$(cat "$target")" = untouched ]
}

uninstall_planted_refused() {
    local kind path
    for kind in link dangling hard directory owner open; do
        for path in /etc/logrotate.d/ostyr-suricata /etc/ostyr/linux.yaml "${LEFTOVERS[@]}"; do refused_plant "$kind" "$path" || return 1; done
    done
}

uninstall_directory_refused() {
    local directory before
    for directory in logrotate.d suricata ostyr; do
        good_run || return 1
        mv "$ROOT/etc/$directory" "$ROOT/etc/real"
        ln -s real "$ROOT/etc/$directory"
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "etc/$directory is a symbolic link" "$HARNESS/last.out" || return 1
        good_run && chmod 0775 "$ROOT/etc/$directory" || return 1
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "etc/$directory is not a root directory" "$HARNESS/last.out" || return 1
        good_run && chown 65534 "$ROOT/etc/$directory" || return 1
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "etc/$directory is not a root directory" "$HARNESS/last.out" || return 1
    done
}

backup_kept_on_second_change() {
    good_run && cmp -s "$CONF.ostyr-orig" "$STOCK" || return 1
    mkdir -p "$ROOT/sys/class/net/eth1"
    run_script --interface eth1 && grep -qx '  - interface: eth1' "$CONF" && cmp -s "$CONF.ostyr-orig" "$STOCK"
}

uninstall_lock_held() {
    good_run || return 1
    local status=0 before
    before="$(tree)"
    exec 8>>"$ROOT/run/ostyr-suricata/lock"
    flock -n 8
    run_script --uninstall || status=$?
    exec 8>&-
    [ "$status" -eq 1 ] && grep -q 'holds the lock' "$HARNESS/last.out" && [ "$before" = "$(tree)" ]
}

uninstall_usage_refused() {
    make_root
    local before
    before="$(tree)"
    ! run_script --uninstall --purge && ! run_script --purge && ! run_script --uninstall --uninstall && ! run_script --interface --uninstall && ! run_script --uninstall eth0 &&
        ! run_script --uninstall --interface eth0 && [ "$before" = "$(tree)" ] && [ ! -e "$ROOT/run/ostyr-suricata" ]
}

# run_cut <sed program> <argument>...: the script, made to kill itself where the program says. What it leaves has a fixed ending of mixed characters:
# a random one of a single kind (about 1 in 90) is rightly kept as the owner's, and the check would then fail by chance.
run_cut() {
    local program="$1" copy="$HARNESS/cut.sh" fixed="$HARNESS/fixed.sh"
    shift
    sed 's/^    created="\$(mktemp .*)"$/&\n    mv "$created" "${created%??????}Zz9Xy${#temporary_files[@]}"; created="${created%??????}Zz9Xy${#temporary_files[@]}"/' \
        "$FILE_SCRIPT" >"$fixed"
    sed -E "$program" "$fixed" >"$copy"
    chmod 0755 "$copy"
    ! cmp -s "$fixed" "$FILE_SCRIPT" && ! cmp -s "$copy" "$fixed" && ! AGENT_INSTALL_ROOT="$ROOT" "$copy" "$@" >"$HARNESS/cut.out" 2>&1
}

uninstall_cut_finished() {
    local program
    for program in 's/^            place_agent_conf /            kill -9 $$; &/' 's/^            section="\$\(agent_section\)"/            kill -9 $$; &/' 's/^        rm -f -- "\$path"$/&; kill -9 $$/' \
        's/^    name_kept "\$section" .*/    kill -9 $$/'; do
        good_run && plant_leftovers && run_cut "$program" --uninstall && run_script --uninstall && cmp -s <(printf '%s' "$AGENT_BASE") "$AGENT_CONF" && nothing_left || return 1
        good_run && plant_leftovers && run_cut "$program" --uninstall && run_script --interface eth0 && [ -f "$LOG_RULE" ] && [ "$(grep -c '^suricata:' "$AGENT_CONF")" -eq 1 ] || return 1
    done
}

nothing_left() {
    [ -z "$(find "$ROOT/etc" \( -name '.*' -o -name '*ostyr-suricata*' -o -name '*.new' \) -print)" ]
}

# An installation killed just before each of its renames, and while a program runs, then removed.
uninstall_after_killed_install() {
    local program
    for program in 's/^( *)place_agent_conf "\$MADE_TEMPORARY"$/\1kill -9 $$/' 's/mv -T "\$CONF_BACKUP.new" .*/kill -9 $$; }/' 's/^    chmod 0644 "\$MADE_TEMPORARY"$/    kill -9 $$/' \
        's/^    mv -fT "\$new_conf" "\$CONF"$/    kill -9 $$/' 's/^    rm -f "\$new_conf.update"$/    kill -9 $$/'; do
        make_root
        run_cut "$program" --interface eth0 && ! nothing_left && run_script --uninstall && nothing_left && cmp -s <(printf '%s' "$AGENT_BASE") "$AGENT_CONF" || return 1
    done
}

# A file that comes back while the run removes: the script is made to put it back itself.
uninstall_read_back() {
    good_run || return 1
    local copy="$HARNESS/comes-back.sh" status=0
    sed 's/^        echo "removed: \$path"$/&; : >"$path"/' "$FILE_SCRIPT" >"$copy"
    chmod 0755 "$copy"
    AGENT_INSTALL_ROOT="$ROOT" "$copy" --uninstall >"$HARNESS/last.out" 2>&1 || status=$?
    [ "$status" -eq 1 ] && grep -q "still there: $LOG_RULE" "$HARNESS/last.out"
}

uninstall_then_install() {
    good_run || return 1
    local before
    before="$(digests) $(sha256sum <"$LOG_RULE")"
    run_script --uninstall && run_script --interface eth0 && [ "$before" = "$(digests) $(sha256sum <"$LOG_RULE")" ]
}

# Every temporary name of the script has its line in the table REMOVED.
uninstall_table_is_complete() {
    local directory name found=0
    for name in $(sed -nE 's/^ *make_temporary "\$([A-Z_]+)" ([a-z.-]+)$/\1:\2/p' "$FILE_SCRIPT" | sort -u); do
        directory="${name%%:*}"
        name="${name#*:}"
        grep -qF "    \"\$$directory\" \"[.]${name//./[.]}[.]\$RANDOM_RE" "$FILE_SCRIPT" || return 1
        found=$((found + 1))
    done
    [ "$found" -eq 4 ] && [ "$(grep -cE '(^|[^_a-z])make_temporary ' "$FILE_SCRIPT")" -eq "$(grep -cE '^ *make_temporary "\$[A-Z_]+" [a-z.-]+$' "$FILE_SCRIPT")" ] && [ "$(grep -c 'mktemp "' "$FILE_SCRIPT")" -eq 1 ]
}

static_no_shell_c() {
    ! grep -Eq '(sh|bash)[ ]-c|eval ' "$FILE_SCRIPT"
}

static_programs_are_consts() {
    grep -q '^readonly APT_GET_PROGRAM="\$DEST/usr/bin/apt-get"$' "$FILE_SCRIPT" && grep -q '^readonly SURICATA_PROGRAM="\$DEST/usr/bin/suricata"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SYSTEMCTL_PROGRAM="\$DEST/usr/bin/systemctl"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SURICATA_UPDATE_PROGRAM="\$DEST/usr/bin/suricata-update"$' "$FILE_SCRIPT" &&
        grep -q '^readonly LOGROTATE_PROGRAM="\$DEST/usr/sbin/logrotate"$' "$FILE_SCRIPT" && grep -q '^readonly DPKG_QUERY_PROGRAM="\$DEST/usr/bin/dpkg-query"$' "$FILE_SCRIPT" &&
        grep -q '^readonly TIMEOUT_PROGRAM=/usr/bin/timeout$' "$FILE_SCRIPT" &&
        [ -z "$(grep -v '^readonly\|^#' "$FILE_SCRIPT" | grep -vxF -e "$PROBE_LINE" -e "$REOPEN_LINE" |
            grep -E '/usr/s?bin/(apt-get|suricata|systemctl|suricata-update|logrotate|dpkg-query|timeout)')" ]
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
    expect "log_rule_installed: the rename rule is the fixed text, 0644 root" log_rule_installed
    expect "log_rule_report_322: the report of logrotate 3.22 is accepted" log_rule_report_322
    expect "log_rule_report_319: logrotate 3.18 and 3.19 lack ignoreduplicates, the package's rule stays and the run says so" log_rule_report_319
    expect "log_rule_rerun_changes_nothing: a rerun keeps the rule file and restarts nothing" log_rule_rerun_changes_nothing
    expect "log_rule_rerun_keeps_eve_lines: the lines of eve.json survive the install and a rerun" log_rule_rerun_keeps_eve_lines
    expect "log_rule_mode_restored: a narrower mode is set back to 0644" log_rule_mode_restored
    expect "log_rule_package_file_untouched: the package's rule file is never written" log_rule_package_file_untouched
    expect "log_rule_operator_edit_kept: an edited package rule wins, Ostyr's rule is removed and the run says so" log_rule_operator_edit_kept
    expect "log_rule_no_dpkg_record_kept: no dpkg record of the package rule counts as an edit" log_rule_no_dpkg_record_kept
    expect "log_rule_package_file_absent: a deleted package rule is no operator rule" log_rule_package_file_absent
    expect "log_rule_other_file_before: a rule that sorts first wins and is named (real report)" log_rule_other_file_before
    expect "log_rule_other_file_before_322: the same with the report of logrotate 3.22" log_rule_other_file_before_322
    expect "log_rule_other_file_before_without_pattern: the same when the report lacks our pattern line" log_rule_other_file_before_without_pattern
    expect "log_rule_other_file_ignoring: a rule that sorts first with ignoreduplicates wins and is named" log_rule_other_file_ignoring
    expect "log_rule_other_file_after: a rule that sorts after is named" log_rule_other_file_after
    expect "log_rule_other_error_ignored: another file's error changes nothing" log_rule_other_error_ignored
    expect "log_rule_not_read: a rule logrotate does not use is a named failure and is removed" log_rule_not_read
    expect "log_rule_check_timed_out: a check that times out is a named failure and the rule is removed" log_rule_check_timed_out
    expect "log_rule_check_is_bounded: the check runs under timeout with the constant" log_rule_check_is_bounded
    expect "log_rule_eve_made_for_the_check: an absent eve.json is made root 0640 before the check" log_rule_eve_made_for_the_check
    expect "log_rule_link_refused: a symbolic link at the rule is refused" log_rule_link_refused
    expect "log_rule_hard_link_refused: a hard link at the rule is refused" log_rule_hard_link_refused
    expect "log_rule_open_mode_refused: a group-writable rule is refused, never repaired" log_rule_open_mode_refused
    expect "log_rule_open_directory_refused: a group-writable logrotate.d is refused" log_rule_open_directory_refused
    expect "log_rule_temporary_outside: no temporary file is made in logrotate.d" log_rule_temporary_outside
    expect "log_rule_no_logrotate: a host without logrotate gets the warning" log_rule_no_logrotate
    expect "log_rule_report_never_printed: the logrotate report is never printed" log_rule_report_never_printed
    expect "log_rule_real_tool: the host's real logrotate accepts the rule" log_rule_real_tool
    expect "rules_debian11_entry: on Debian 11 the entry becomes the absolute path, default-rule-path stays" rules_debian11_entry
    expect "rules_debian11_local_kept: local.rules stays first and both files are loaded" rules_debian11_local_kept
    expect "rules_debian11_lost_local_refused: a local.rules that is not there is refused by name, nothing changed" rules_debian11_lost_local_refused
    expect "rules_debian11_rerun: a rerun on Debian 11 changes nothing" rules_debian11_rerun
    expect "rules_found_kept: a suricata.rules found through default-rule-path keeps its entry" rules_found_kept
    expect "rules_debian13_kept: the file of Debian 13 keeps its entry on a first run" rules_debian13_kept
    expect "rules_last_path_wins: the last default-rule-path is the one that counts" rules_last_path_wins
    expect "rules_other_shapes: an anchor and a list at column 0 are read, a longer name is another entry" rules_other_shapes
    expect "rules_other_lists_kept: a list under another key keeps its suricata.rules" rules_other_lists_kept
    expect "rules_unknown_list_refused: a list on one line is refused, nothing changed" rules_unknown_list_refused
    expect "rules_two_lists_refused: a second rule-files is refused by name, nothing changed" rules_two_lists_refused
    expect "rules_unnamed_warned: a list without suricata.rules is kept, with a warning" rules_unnamed_warned
    expect "rules_relative_path_refused: a relative default-rule-path is refused by name" rules_relative_path_refused
    expect "rules_old_update_tool: suricata-update 1.2.1 is called without --fail, a failed fetch is still named" rules_old_update_tool
    expect "uninstall_removes_all: exactly what the script placed is gone" uninstall_removes_all
    expect "uninstall_second_run: a second run, and one on a machine never set up, change nothing" uninstall_second_run
    expect "uninstall_prints_commands: the two commands of the quickstart are printed" uninstall_prints_commands
    expect "uninstall_without_agent: linux.yaml, /etc/ostyr or /etc/suricata may be gone" uninstall_without_agent
    expect "uninstall_edited_section_kept: a section that is not byte for byte ours is kept and named" uninstall_edited_section_kept
    expect "uninstall_section_in_the_middle: only our three lines go, owner and mode stay" uninstall_section_in_the_middle
    expect "uninstall_owner_files_kept: files with other names stay, the doubtful ones are named" uninstall_owner_files_kept
    expect "uninstall_planted_refused: a link, a second name, a directory, another owner or an open mode at each path is refused, nothing changed" uninstall_planted_refused
    expect "uninstall_directory_refused: a linked or open directory is refused, nothing changed" uninstall_directory_refused
    expect "backup_kept_on_second_change: a second change never overwrites suricata.yaml.ostyr-orig" backup_kept_on_second_change
    expect "uninstall_lock_held: refused while another run holds the lock, nothing changed" uninstall_lock_held
    expect "uninstall_usage_refused: any other argument is refused before the lock" uninstall_usage_refused
    expect "uninstall_cut_finished: a removal killed at each step is finished by the same command, or by an installation" uninstall_cut_finished
    expect "uninstall_after_killed_install: what a killed installation leaves is removed" uninstall_after_killed_install
    expect "uninstall_read_back: a file still there at the end is named and the run fails" uninstall_read_back
    expect "uninstall_then_install: an installation after a removal gives the same files" uninstall_then_install
    expect "uninstall_table_is_complete: every temporary name of the script is in the table" uninstall_table_is_complete
    expect "the script never uses a shell -c or eval" static_no_shell_c
    expect "static_programs_are_consts: every program is a readonly const" static_programs_are_consts
    expect "shellcheck is clean" static_shellcheck
}

mutant_is_caught() {
    local name="$1" pattern="$2" replacement="$3"
    local copy="$HARNESS/mutant-$name.sh"
    sed "s#$pattern#$replacement#" "$AGENT_DIR/suricata.sh" >"$copy"
    if cmp -s "$copy" "$AGENT_DIR/suricata.sh"; then echo "mutant $name did not change the script" >&2; return 1; fi
    bash -n "$copy" || return 1
    chmod 0755 "$copy"
    ! env FAIL_FAST=1 "FILE_SCRIPT=$copy" "$TESTS_DIR/suricata-test.sh" >"$HARNESS/mutant-$name.out" 2>&1 && grep '^FAIL ' "$HARNESS/mutant-$name.out" | sed 's/^/     red: /'
}

rule_mutant() {
    local name="$1" check="$2" copy="$HARNESS/mutant-$1.sh"
    shift 2
    sed "$@" "$AGENT_DIR/suricata.sh" >"$copy"
    if cmp -s "$copy" "$AGENT_DIR/suricata.sh"; then echo "mutant $name did not change the script" >&2; return 1; fi
    bash -n "$copy" || return 1
    chmod 0755 "$copy"
    if env "CHECK_ONLY=$check" "FILE_SCRIPT=$copy" "$TESTS_DIR/suricata-test.sh" >"$HARNESS/mutant-$name.out" 2>&1; then return 1; fi
    grep "^FAIL $check:" "$HARNESS/mutant-$name.out" | sed 's/^/     red: /'
}

expect_rule_mutant() {
    expect "mutant $1 is caught by $2" rule_mutant "$@"
}

if [ "${1:-}" = mutants ]; then
    expect "mutant: the interface grammar check dropped is caught" mutant_is_caught grammar '\[\[ "\$interface" =~ \$INTERFACE_RE \]\] \&\&' '[[ -n "$interface" ]] \&\&'
    expect "mutant: the operator section overwritten is caught" mutant_is_caught overwrite 'if grep -Eq .*suricata.*; then' 'if false; then'
    expect "mutant: the suricata -T check dropped is caught" mutant_is_caught no-test 'if ! "\$SURICATA_PROGRAM" -T' 'if false \&\& ! "$SURICATA_PROGRAM" -T'
    expect "mutant: the eve.json symlink refusal dropped is caught" mutant_is_caught eve-link '^refuse_link "\$EVE_FILE"' ':'
    expect "mutant: the conf symlink refusal dropped is caught" mutant_is_caught conf-link '^check_root_file "\$CONF"' ':'
    expect "mutant: the filemode line dropped is caught" mutant_is_caught filemode 'print "      filemode: " mode; next' 'next'
    expect "mutant: the alert-only filter dropped is caught" mutant_is_caught alert-only 'keep = (name == "alert")' 'keep = 1'
    expect "mutant: --fail dropped is caught" mutant_is_caught no-fail 'strict=(--fail)' 'strict=()'
    expect "mutant: the ET rule check dropped is caught" mutant_is_caught no-et "has_et_rules || {" 'false || {'
    expect "mutant: the lock dropped is caught" mutant_is_caught no-lock '^"\$FLOCK_PROGRAM" -n 9 ||' ': ||'
    expect "mutant: the lock directory mode check dropped is caught" mutant_is_caught lock-mode '= "0:700" \]' '!= "x" ]'
    expect "mutant: the restart after a fetch dropped is caught" mutant_is_caught no-fetch-restart ' || \[ "\$rules_fetched" = true \]' ''
    expect "mutant: the linux.yaml chmod dropped is caught" mutant_is_caught no-agent-chmod 'chmod "\$(stat -c %a "\$AGENT_CONF")" "\$1"' ':'
    expect "mutant: the suricata.yaml chmod dropped is caught" mutant_is_caught no-conf-chmod 'chmod "\$conf_mode" "\$new_conf"' ':'
    expect "mutant: the mtime restart dropped is caught" mutant_is_caught no-mtime ' || file_newer_than_service "\$CONF"' ''
    expect "mutant: the rules mtime restart dropped is caught" mutant_is_caught no-rules-mtime ' || file_newer_than_service "\$RULES_FILE"' ''
    expect "mutant: the rules fetch on every run is caught" mutant_is_caught always-update 'if ! has_et_rules; then' 'if true; then'
    expect_rule_mutant no-ignoreduplicates log_rule_installed '/^    ignoreduplicates$/d'
    expect_rule_mutant copytruncate log_rule_installed 's/^    nocopytruncate$/    copytruncate/'
    expect_rule_mutant create-root log_rule_installed 's/^    create$/    create 0640 root root/'
    expect_rule_mutant no-delaycompress log_rule_installed '/^    delaycompress$/d'
    expect_rule_mutant no-prerotate log_rule_installed '/^    prerotate$/,/^    endscript$/d'
    expect_rule_mutant no-postrotate log_rule_installed '/^    postrotate$/,/^    endscript$/d'
    expect_rule_mutant probe-is-hup log_rule_installed 's/--signal=CONT/--signal=HUP/'
    expect_rule_mutant reopen-is-cont log_rule_installed 's/--signal=HUP/--signal=CONT/'
    expect_rule_mutant rotate-14000 log_rule_installed 's/^    rotate 14$/    rotate 14000/'
    expect_rule_mutant maxsize-100G log_rule_installed 's/^    maxsize 100M$/    maxsize 100G/'
    expect_rule_mutant probe-or-true log_rule_installed 's/--signal=CONT suricata.service$/& || true/'
    expect_rule_mutant reopen-or-true log_rule_installed 's/--signal=HUP suricata.service$/& || true/'
    expect_rule_mutant digest-equal log_rule_operator_edit_kept 's/^    \[ -z "\$recorded" \] || .*/    [ -z "$recorded" ]/'
    expect_rule_mutant no-record-is-unchanged log_rule_no_dpkg_record_kept 's/\[ -z "\$recorded" \] || //; s/\[ "\$recorded" != /[ -n "$recorded" ] \&\& &/'
    expect_rule_mutant dpkg-failure-is-unchanged log_rule_no_dpkg_record_kept 's/print \$2 }'\'')\" || return 0/print $2 }'\'')\" || return 1/'
    expect_rule_mutant no-duplicate-check log_rule_other_file_before 's/if named_twice "\$report"; then/if false; then/'
    expect_rule_mutant duplicate-errors-only log_rule_other_file_after 's/!\/^suricata:\[0-9\]+ ignore \//\/^error:\//'
    expect_rule_mutant duplicate-any-ignore log_rule_other_file_ignoring 's/!\/^suricata:/!\/^[a-z-]+:/'
    expect_rule_mutant pattern-check-first log_rule_other_file_before_without_pattern 's/^    if named_twice "\$report"; then/    grep -aqE "$LOG_RULE_PATTERN" <<<"$report" || withdraw_rule "logrotate does not use $LOG_RULE"\n&/'
    expect_rule_mutant no-pattern-check log_rule_not_read 's/elif ! grep -aqE "\$LOG_RULE_PATTERN".*/elif false; then/'
    expect_rule_mutant pattern-of-321-only log_rule_report_322 's/ +weekly \.\*\[(\]14/  weekly [(]14/'
    expect_rule_mutant pattern-any-count log_rule_not_read 's/\[(\]14 rotations\[)\]/rotations[)]/'
    expect_rule_mutant pattern-any-period log_rule_not_read 's/ +weekly \.\*/ .*/'
    expect_rule_mutant pattern-any-character log_rule_not_read '/^readonly LOG_RULE_PATTERN/s/\[\.\]/./'
    expect_rule_mutant pattern-not-anchored log_rule_not_read "s/^readonly LOG_RULE_PATTERN='^/readonly LOG_RULE_PATTERN='/"
    expect_rule_mutant operator-rule-left log_rule_operator_edit_kept '/^keep_operator_rule/,/^}/{/rm -f/d}'
    expect_rule_mutant rule-left-when-not-read log_rule_not_read '/^withdraw_rule/,/^}/{/rm -f/d}'
    expect_rule_mutant rule-left-on-timeout log_rule_check_timed_out 's/then withdraw_rule "logrotate -d gave/then fail "logrotate -d gave/'
    expect_rule_mutant timeout-status-ignored log_rule_check_timed_out 's/^readonly TIMED_OUT_STATUS=124/readonly TIMED_OUT_STATUS=125/'
    expect_rule_mutant temporary-in-logrotate-d log_rule_temporary_outside 's/make_temporary "\$AGENT_CONF_DIR" ostyr-suricata/make_temporary "$LOGROTATE_DIR" ostyr-suricata/'
    expect_rule_mutant no-rule-chmod log_rule_installed 's/^    chmod 0644 "\$MADE_TEMPORARY"/    :/'
    expect_rule_mutant always-moved log_rule_rerun_changes_nothing 's/^    if ! cmp -s "\$MADE_TEMPORARY" "\$LOG_RULE" ||/    if true ||/'
    expect_rule_mutant mode-not-compared log_rule_mode_restored 's/ || \[ "\$(stat -c %a "\$LOG_RULE")" != 644 \]//'
    expect_rule_mutant no-file-check log_rule_link_refused 's/then check_root_file "\$LOG_RULE"; fi/then :; fi/'
    expect_rule_mutant no-directory-check log_rule_open_directory_refused 's/^    check_root_dir "\$LOGROTATE_DIR"/    :/'
    expect_rule_mutant step-dropped log_rule_installed 's/else install_log_rule; fi/else :; fi/'
    expect_rule_mutant no-timeout log_rule_check_is_bounded 's/"\$TIMEOUT_PROGRAM" "\$LOGROTATE_SECONDS" //'
    expect_rule_mutant timeout-x1000 log_rule_check_is_bounded 's/^readonly LOGROTATE_SECONDS=60/readonly LOGROTATE_SECONDS=60000/'
    expect_rule_mutant no-eve-for-the-check log_rule_eve_made_for_the_check 's/(umask 027 \&\& : >>"\$EVE_FILE")/:/'
    expect_rule_mutant warning-dropped log_rule_operator_edit_kept '/if that rule uses copytruncate/s#>&2#>/dev/null#'
    expect_rule_mutant report-printed log_rule_report_never_printed 's/^    if named_twice "\$report"; then/    echo "$report"\n&/'
    expect_rule_mutant eve-always-truncated log_rule_rerun_keeps_eve_lines 's/^    if \[ -d "\$LOG_DIR" \] && \[ ! -e "\$EVE_FILE" \]; then .*/    if [ -d "$LOG_DIR" ]; then (umask 027 \&\& : >"$EVE_FILE"); fi/'
    expect_rule_mutant stderr-not-read log_rule_installed 's# 2>&1 </dev/null)"# </dev/null)"#'
    expect_rule_mutant stderr-dropped log_rule_installed 's# 2>&1 </dev/null)"# 2>/dev/null </dev/null)"#'
    expect_rule_mutant place-after-check log_rule_installed -e '/^    place_log_rule$/d' -e 's/^    report="\$("\$TIMEOUT_PROGRAM".*/&\n    place_log_rule/'
    expect_rule_mutant text-to-rule-direct log_rule_rerun_changes_nothing 's/^    log_rule_text >"\$MADE_TEMPORARY"$/&\n    cp "$MADE_TEMPORARY" "$LOG_RULE"/'
    expect_rule_mutant third-systemctl static_programs_are_consts 's#^echo "suricata: interface=#/usr/bin/systemctl daemon-reload || true\n&#'
    expect_rule_mutant existence-unchecked rules_found_kept 's/^    if \[ -n "\$directory" \] \&\& \[ -e .*/    :/'
    expect_rule_mutant existence-always rules_debian11_entry 's/^    if \[ -n "\$directory" \] \&\& \[ -e .*/    return 0/'
    expect_rule_mutant every-entry-changed rules_debian11_local_kept '/^        in_list \&\& /s/suricata\[[.]\]rules/[^ ]+/g'
    expect_rule_mutant path-changed-instead rules_debian11_entry 's/^        in_list \&\& .*/        \/^default-rule-path:\/ { print "default-rule-path: \/var\/lib\/suricata\/rules"; next }/'
    expect_rule_mutant entry-anywhere rules_other_shapes 's/^\(        in_list .*\)- *\[ \\t\]+suricata/\1.*suricata/; s/\[ \\t\]\*-\[ \\t\]+suricata/.*suricata/'
    expect_rule_mutant first-path-wins rules_last_path_wins 's/^    awk '"'"'\/^default-rule-path\[ \\t\]\*:\/ {/    awk '"'"'\/^default-rule-path[ \\t]*:\/ \&\& path == "" {/'
    expect_rule_mutant quotes-kept rules_found_kept "/END { print path }/s/ | tr -d .*/"'/'
    expect_rule_mutant relative-path-read rules_relative_path_refused 's/^    \[ -z "\$directory" \] || .*/    :/'
    expect_rule_mutant second-list-accepted rules_two_lists_refused '/++rule_lists == 2/d'
    expect_rule_mutant unnamed-not-warned rules_unnamed_warned '/^    echo "warning: rule-files/s/echo/:/'
    expect_rule_mutant always-strict rules_old_update_tool 's/ || strict=()$/ || :/'
    expect_rule_mutant et-check-dropped rules_old_update_tool 's/^    has_et_rules || { rm/    true || { rm/'
    expect_rule_mutant rule-not-removed uninstall_removes_all "/^    \"\\\$LOGROTATE_DIR\" 'ostyr-suricata'\$/d"
    expect_rule_mutant leftover-conf uninstall_removes_all '/^    "\$CONF_DIR" "\[.\]suricata\[.\]yaml/d'
    expect_rule_mutant leftover-update uninstall_removes_all 's/^\(    "\$CONF_DIR" .*\)(\[.\]update)?"$/\1"/'
    expect_rule_mutant leftover-test uninstall_removes_all '/^    "\$CONF_DIR" "\[.\]suricata-test/d'
    expect_rule_mutant leftover-backup uninstall_removes_all "/^    \"\\\$CONF_DIR\" 'suricata/d"
    expect_rule_mutant leftover-rule uninstall_removes_all '/^    "\$AGENT_CONF_DIR" "\[.\]ostyr-suricata/d'
    expect_rule_mutant leftover-agent uninstall_removes_all '/^    "\$AGENT_CONF_DIR" "\[.\]linux/d'
    expect_rule_mutant backup-put-back uninstall_removes_all 's/^    name_kept "\$section" .*/&\n    cp -p "$CONF_BACKUP" "$CONF"/'
    expect_rule_mutant service-stopped uninstall_removes_all 's/^    name_kept "\$section" .*/&\n    "$SYSTEMCTL_PROGRAM" stop "$SERVICE_NAME"/'
    expect_rule_mutant section-left uninstall_removes_all 's/^        section="\$(agent_section)"$/        section=absent/'
    expect_rule_mutant nothing-never-said uninstall_second_run '/nothing to remove" ;;$/s/echo/:/'
    expect_rule_mutant second-run-rewrites uninstall_second_run 's/^    name_kept "\$section" .*/&\n    touch "$AGENT_CONF"/'
    expect_rule_mutant commands-dropped uninstall_prints_commands '/^        echo "to put back/s/echo/:/'
    expect_rule_mutant stop-command-dropped uninstall_prints_commands '/^    echo "to stop Suricata/s/echo/:/'
    expect_rule_mutant agent-conf-needed uninstall_without_agent 's/^    if is_present "\$AGENT_CONF"; then/    if true; then/'
    expect_rule_mutant agent-dir-needed uninstall_without_agent 's/^\[ "\$uninstall" = true \] || check_root_dir "\$AGENT_CONF_DIR"/check_root_dir "$AGENT_CONF_DIR"/'
    expect_rule_mutant section-not-compared uninstall_edited_section_kept '/^            for (i = 1; i <= count; i++) if/d'
    expect_rule_mutant lines-below-not-seen uninstall_edited_section_kept '/^            if (line\[i\] ~/d'
    expect_rule_mutant comment-ends-section uninstall_edited_section_kept 's/^            for (i = first + count; .*/            i = first + count/'
    expect_rule_mutant two-keys-accepted uninstall_edited_section_kept 's/^            ours = keys == 1$/            ours = keys >= 1/'
    expect_rule_mutant kept-section-unnamed uninstall_edited_section_kept '/^    if \[ "\$1" = other \]/d'
    expect_rule_mutant one-line-too-many uninstall_section_in_the_middle 's/^readonly AGENT_SECTION_LINES=3/readonly AGENT_SECTION_LINES=4/'
    expect_rule_mutant no-section-chown uninstall_section_in_the_middle 's/^    chown "\$(stat -c %u:%g "\$AGENT_CONF")" "\$1"/    :/'
    expect_rule_mutant any-ending uninstall_owner_files_kept "s/^readonly RANDOM_RE=.*/readonly RANDOM_RE='[A-Za-z0-9]+'/"
    expect_rule_mutant name-not-anchored uninstall_owner_files_kept 's/-regex "\.\*\/(\$/-regex ".*($/'
    expect_rule_mutant doubtful-removed uninstall_owner_files_kept "s/^readonly OWNER_NAME_RE=.*/readonly OWNER_NAME_RE='none'/"
    expect_rule_mutant doubtful-unnamed uninstall_owner_files_kept '/^    for path in \$2; do echo/d'
    expect_rule_mutant files-not-checked uninstall_planted_refused 's/^    for path in \$found; do check_root_file "\$path"; done/    :/'
    expect_rule_mutant agent-conf-not-checked uninstall_planted_refused 's/^        check_root_file "\$AGENT_CONF"$/        :/'
    expect_rule_mutant check-while-removing uninstall_planted_refused -e 's/^    for path in \$found; do check_root_file "\$path"; done/    :/' -e 's/^        rm -f -- "\$path"$/        check_root_file "$path"; &/'
    expect_rule_mutant links-not-counted uninstall_planted_refused "s/\"\\\$(stat -c '%u %h' \"\\\$1\")\" = \"0 1\"/\"\\\$(stat -c '%u' \"\\\$1\")\" = 0/"
    expect_rule_mutant directories-not-checked uninstall_directory_refused 's/^        if is_present "\${REMOVED\[i\]}"; then check_root_dir .*/        :/'
    expect_rule_mutant uninstall-before-lock uninstall_lock_held 's/^exec 9>>"\$LOCK_FILE"/if [ "$uninstall" = true ]; then uninstall_all; exit 0; fi\n&/'
    expect_rule_mutant extra-argument-accepted uninstall_usage_refused 's/^if \[ "\$#" -eq 1 \] \&\& \[ "\$1" = "--uninstall" \]/if [ "${1:-}" = "--uninstall" ]/'
    expect_rule_mutant section-through-the-file uninstall_cut_finished 's/^            sed "\$section,.* >"\$MADE_TEMPORARY"$/            cp "$AGENT_CONF" "$MADE_TEMPORARY"; sed -i "$((section + 1)),$((section + 2))d" "$AGENT_CONF"; kill -9 $$/'
    expect_rule_mutant leftover-update-kept uninstall_after_killed_install 's/^\(    "\$CONF_DIR" .*\)(\[.\]update)?"$/\1"/'
    expect_rule_mutant read-back-dropped uninstall_read_back 's/^    \[ -z "\$found" \] || fail "still there.*/    :/'
    expect_rule_mutant directory-owner uninstall_directory_refused '/^check_root_dir/,/^}/s/\[ "\$(stat -c %u "\$1")" -eq 0 \] \&\& //'
    expect_rule_mutant deep-find uninstall_owner_files_kept 's/ -maxdepth 1 -regextype/ -regextype/'
    expect_rule_mutant backup-twice backup_kept_on_second_change 's/^    \[ -e "\$CONF_BACKUP" \] || {/    true \&\& {/'
    expect_rule_mutant nothing-always uninstall_edited_section_kept 's/) \[ -n "\$found" \] || echo/) echo/'
    expect_rule_mutant kept-line-dropped uninstall_prints_commands '/^    echo "kept: the suricata package/d'
    expect_rule_mutant owner-update-ending uninstall_owner_files_kept '/^readonly OWNER_NAME_RE/s/(\[\.\]update)?//'
    expect_rule_mutant section-tab-key uninstall_edited_section_kept '/keys++; first/s/\[ \\t\]\*:/ *:/'
    expect_rule_mutant section-tab-below uninstall_edited_section_kept 's/if (line\[i\] ~ \/^\[ \\t\]\//if (line[i] ~ \/^ \//'
    expect_rule_mutant list-any-key rules_other_lists_kept 's/^        in_list \&\& /        /'
    expect_rule_mutant list-never-ends rules_other_lists_kept 's/in_list = \/^rule-files\[ \\t\]\*:\/ }/if (\/^rule-files[ \\t]*:\/) in_list = 1 }/'
    expect_rule_mutant path-any-character rules_relative_path_refused "s/^readonly RULE_PATH_RE=.*/readonly RULE_PATH_RE='^\\/'/"
    expect_rule_mutant comment-silences-warning rules_unnamed_warned "s/'^\[^#\]\*suricata/'suricata/"
    expect_rule_mutant second-list-spaced rules_two_lists_refused '/rule_lists == 2/s/\[ \\t\]\*:/:/'
    expect_rule_mutant table-misses-a-name uninstall_table_is_complete 's/^    make_temporary "\$CONF_DIR" suricata.yaml$/    make_temporary "$CONF_DIR" suricata-more/'
else
    run_checks
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
