#!/bin/bash -p
# Usage: deploy/agent-linux/suricata.sh --interface <name>      (as root, on the endpoint, after install.sh with a bundle)
#        deploy/agent-linux/suricata.sh --uninstall
# R01N: installs Suricata from the distribution (apt) when absent, points af-packet at <name>, keeps only the `alert` type in eve-log (the agent spools alert only),
# sets the eve.json filemode to 640, runs suricata-update once for the ET Open rules, enables suricata.service and turns the agent's `suricata` section on in
# /etc/ostyr/linux.yaml (an operator's existing section is kept). Suricata keeps running as root: the agent refuses an eve.json owned by another user.
# The new configuration is built beside suricata.yaml, checked with `suricata -T`, and only then moved over it; the original is kept once as suricata.yaml.ostyr-orig.
# The service restarts when the file changed in this run or is newer than the service's ActiveEnterTimestamp (the running config may differ). One flock, in a root-only 0700 directory under /run, serialises runs.
# The service also restarts when this run wrote a new rules file (the running Suricata would not load it), or when the rules file is newer than the service start (a restart that failed after an earlier fetch).
# R01CL3H: /etc/logrotate.d/ostyr-suricata renames eve.json (the package's rule copies and truncates it, which loses alerts); an operator's rule wins and is named.
# R01IN5D: on Debian 11 default-rule-path is not where suricata-update writes: the entry suricata.rules of rule-files then becomes the absolute path, nothing else changes.
# --uninstall removes what this script placed (the table REMOVED, and its own section of linux.yaml), never the package, its rules, its logs or suricata.yaml.
# A rerun changes nothing. AGENT_INSTALL_ROOT (default empty) prefixes every destination, for the test only. The EVE content is never read or printed here.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

readonly USAGE="usage: suricata.sh --uninstall | --interface <name> (letters, digits, . _ -, at most 15 bytes, no leading -)"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly APT_GET_PROGRAM="$DEST/usr/bin/apt-get"
readonly SURICATA_PROGRAM="$DEST/usr/bin/suricata"
readonly SYSTEMCTL_PROGRAM="$DEST/usr/bin/systemctl"
readonly SURICATA_UPDATE_PROGRAM="$DEST/usr/bin/suricata-update"
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly LOGROTATE_PROGRAM="$DEST/usr/sbin/logrotate"
readonly DPKG_QUERY_PROGRAM="$DEST/usr/bin/dpkg-query"
readonly TIMEOUT_PROGRAM=/usr/bin/timeout
readonly LOGROTATE_SECONDS=60
readonly TIMED_OUT_STATUS=124
readonly SERVICE_NAME=suricata.service
readonly CONF_DIR="$DEST/etc/suricata"
readonly CONF="$CONF_DIR/suricata.yaml"
readonly CONF_BACKUP="$CONF.ostyr-orig"
readonly LOG_DIR="$DEST/var/log/suricata"
readonly EVE_FILE="$LOG_DIR/eve.json"
readonly RULES_NAME=suricata.rules
readonly RULES_TEXT="/var/lib/suricata/rules/$RULES_NAME"
readonly RULES_FILE="$DEST$RULES_TEXT"
readonly RULE_PATH_RE='^/[A-Za-z0-9._/-]*$'
readonly AGENT_CONF_DIR="$DEST/etc/ostyr"
readonly AGENT_CONF="$AGENT_CONF_DIR/linux.yaml"
readonly LOCK_DIR="$DEST/run/ostyr-suricata"
readonly LOCK_FILE="$LOCK_DIR/lock"
readonly NET_DIR="$DEST/sys/class/net"
readonly INTERFACE_RE='^[a-z0-9._-]{1,15}$'
readonly EVE_PATH_TEXT=/var/log/suricata/eve.json
readonly EVE_MODE=640
readonly AGENT_SECTION=$'suricata:\n  enabled: true\n  eve_path: '"$EVE_PATH_TEXT"
readonly AGENT_SECTION_LINES=3
readonly TEST_LOG_LINES=5
readonly LOGROTATE_CONF="$DEST/etc/logrotate.conf"
readonly LOGROTATE_DIR="$DEST/etc/logrotate.d"
readonly PACKAGE_RULE="$LOGROTATE_DIR/suricata"
readonly PACKAGE_RULE_TEXT=/etc/logrotate.d/suricata
readonly LOG_RULE="$LOGROTATE_DIR/ostyr-suricata"
readonly LOG_RULE_PATTERN='^rotating pattern: /var/log/suricata/eve[.]json +weekly .*[(]14 rotations[)]'
readonly RANDOM_RE='[A-Za-z0-9]{6}'
# The one table of what --uninstall removes: a directory, then the expression of the whole name. The first line is what a run places, the others what a killed run leaves.
readonly REMOVED=(
    "$LOGROTATE_DIR" 'ostyr-suricata'
    "$CONF_DIR" "[.]suricata[.]yaml[.]$RANDOM_RE([.]update)?"
    "$CONF_DIR" "[.]suricata-test[.]$RANDOM_RE"
    "$CONF_DIR" 'suricata[.]yaml[.]ostyr-orig[.]new'
    "$AGENT_CONF_DIR" "[.]ostyr-suricata[.]$RANDOM_RE"
    "$AGENT_CONF_DIR" "[.]linux[.]yaml[.]$RANDOM_RE"
)
# An ending of one kind of character (.linux.yaml.backup, .linux.yaml.202612) is more likely the owner's than one of mktemp (1 in 90): kept and named.
readonly OWNER_NAME_RE='.*/[.][a-z.-]+[.]([a-z]{6}|[A-Z]{6}|[0-9]{6})([.]update)?'
temporary_files=()
rules_fetched=false
MADE_TEMPORARY=""

fail() {
    echo "agent-linux-suricata: $1" >&2
    exit 1
}

cleanup() {
    local file
    for file in "${temporary_files[@]}"; do rm -f -- "$file"; done
}
trap cleanup EXIT

uninstall=false
interface=""
if [ "$#" -eq 1 ] && [ "$1" = "--uninstall" ]; then uninstall=true; elif [ "$#" -eq 2 ] && [ "$1" = "--interface" ]; then interface="$2"; else fail "$USAGE"; fi
if [ "$uninstall" = false ]; then
    [[ "$interface" =~ $INTERFACE_RE ]] && [ "${interface#-}" = "$interface" ] && [ "$interface" != . ] && [ "$interface" != .. ] ||
        fail "the interface name is outside the grammar: $USAGE"
fi
[ "$(id -u)" -eq 0 ] || fail "run as root"
[ "$uninstall" = true ] || [ -d "$NET_DIR/$interface" ] || fail "no network interface named $interface"

is_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

refuse_link() {
    if [ -L "$1" ]; then fail "$1 is a symbolic link"; fi
}

check_root_file() {
    refuse_link "$1"
    { [ -f "$1" ] && [ "$(stat -c '%u %h' "$1")" = "0 1" ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ]; } ||
        fail "$1 is not a regular root-owned file with one link, closed to group and other writes"
}

check_root_dir() {
    refuse_link "$1"
    { [ -d "$1" ] && [ "$(stat -c %u "$1")" -eq 0 ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ]; } ||
        fail "$1 is not a root directory closed to group and other writes"
}

make_temporary() {
    local created
    created="$(mktemp "$1/.$2.XXXXXX")"
    temporary_files+=("$created")
    MADE_TEMPORARY="$created"
}

# place_agent_conf <new content>: linux.yaml by a rename, with the owner and the mode it had; the agent reloads it by itself.
place_agent_conf() {
    chmod "$(stat -c %a "$AGENT_CONF")" "$1"
    chown "$(stat -c %u:%g "$AGENT_CONF")" "$1"
    mv -fT "$1" "$AGENT_CONF"
}

# own_files [find test...]: the paths of REMOVED that exist, one per line (no expression admits a newline).
own_files() {
    local i
    for ((i = 0; i < ${#REMOVED[@]}; i += 2)); do
        if [ -d "${REMOVED[i]}" ]; then find "${REMOVED[i]}" -mindepth 1 -maxdepth 1 -regextype posix-extended -regex ".*/(${REMOVED[i + 1]})" "$@"; fi
    done
}

# absent, other, or the number of the first line of our own section: one `suricata` key, exactly our lines, and nothing of the owner's below them.
agent_section() {
    awk -v section="$AGENT_SECTION" -v count="$AGENT_SECTION_LINES" '
        /^["'"'"']?suricata["'"'"']?[ \t]*:/ { keys++; first = NR }
        { line[NR] = $0 }
        END {
            split(section, wanted, "\n")
            ours = keys == 1
            for (i = 1; i <= count; i++) if (line[first + i - 1] != wanted[i]) ours = 0
            for (i = first + count; i <= NR && line[i] ~ /^[ \t]*(#|$)/; i++);
            if (line[i] ~ /^[ \t]/) ours = 0
            print keys == 0 ? "absent" : ours ? first : "other"
        }
    ' "$AGENT_CONF"
}

# name_kept <section> <files that may be the owner's>
name_kept() {
    local path
    if [ "$1" = other ]; then echo "kept: the suricata section of $AGENT_CONF is not the one of this script: remove it yourself if the agent must not read Suricata any more"; fi
    for path in $2; do echo "kept: $path may be a copy of yours: look at it and remove it yourself"; done
    echo "kept: the suricata package, its rules, its logs, its service, and $CONF as it is now"
    if [ -f "$CONF_BACKUP" ]; then
        echo "to put back the configuration from before (drops every change made to it since): sudo cp -p $CONF_BACKUP $CONF && sudo systemctl restart suricata"
    fi
    echo "to stop Suricata: sudo systemctl disable --now suricata"
}

# Everything is checked before the first change. No step depends on another: a run that was cut is finished by the same command.
uninstall_all() {
    local i path found unsure section=absent
    for ((i = 0; i < ${#REMOVED[@]}; i += 2)); do
        if is_present "${REMOVED[i]}"; then check_root_dir "${REMOVED[i]}"; fi
    done
    found="$(own_files ! -regex "$OWNER_NAME_RE")"
    unsure="$(own_files -regex "$OWNER_NAME_RE")"
    for path in $found; do check_root_file "$path"; done
    if is_present "$AGENT_CONF"; then
        check_root_file "$AGENT_CONF"
        section="$(agent_section)"
    fi
    case "$section" in
        absent | other) [ -n "$found" ] || echo "suricata: nothing to remove" ;;
        *)
            make_temporary "$AGENT_CONF_DIR" linux.yaml
            sed "$section,$((section + AGENT_SECTION_LINES - 1))d" "$AGENT_CONF" >"$MADE_TEMPORARY"
            place_agent_conf "$MADE_TEMPORARY"
            section="$(agent_section)"
            [ "$section" = absent ] || fail "a suricata section is still in $AGENT_CONF"
            echo "removed: the suricata section of $AGENT_CONF (the agent applies it by live reload)"
            ;;
    esac
    for path in $found; do
        rm -f -- "$path"
        echo "removed: $path"
    done
    found="$(own_files ! -regex "$OWNER_NAME_RE")"
    [ -z "$found" ] || fail "still there: $found"
    name_kept "$section" "$unsure"
}

[ "$uninstall" = true ] || check_root_dir "$AGENT_CONF_DIR"
refuse_link "$LOCK_DIR"
if [ ! -e "$LOCK_DIR" ]; then mkdir -m 0700 -- "$LOCK_DIR"; fi
{ [ -d "$LOCK_DIR" ] && [ "$(stat -c %u:%a "$LOCK_DIR")" = "0:700" ]; } ||
    fail "$LOCK_DIR is not a directory owned by root with mode 700, another user could take the lock: remove it and run again"
refuse_link "$LOCK_FILE"
if [ ! -e "$LOCK_FILE" ]; then (umask 077 && : >"$LOCK_FILE"); fi
{ [ -f "$LOCK_FILE" ] && [ "$(stat -c %u:%a "$LOCK_FILE")" = "0:600" ]; } || fail "$LOCK_FILE is not a regular file owned by root with mode 600"
exec 9>>"$LOCK_FILE"
"$FLOCK_PROGRAM" -n 9 || fail "another suricata.sh run holds the lock $LOCK_FILE (a run that stopped earlier may already have installed suricata)"
if [ "$uninstall" = true ]; then
    uninstall_all
    exit 0
fi
check_root_file "$AGENT_CONF"

if [ ! -x "$SURICATA_PROGRAM" ]; then
    [ -x "$APT_GET_PROGRAM" ] || fail "suricata is not installed and $APT_GET_PROGRAM is not executable: install suricata by hand"
    DEBIAN_FRONTEND=noninteractive "$APT_GET_PROGRAM" update -qq || fail "apt-get update failed"
    DEBIAN_FRONTEND=noninteractive "$APT_GET_PROGRAM" install -y -qq suricata || fail "apt-get install suricata failed"
    [ -x "$SURICATA_PROGRAM" ] || fail "$SURICATA_PROGRAM is missing after the installation"
fi

check_root_dir "$CONF_DIR"
check_root_file "$CONF"
refuse_link "$LOG_DIR"
refuse_link "$EVE_FILE"

render_conf() {
    awk -v iface="$interface" '
        function fail_awk(text) { print "agent-linux-suricata: " text > "/dev/stderr"; failed = 1 }
        /^[^ #]/ {
            top = $0
            sub(/:.*/, "", top)
            in_eve = 0
            in_types = 0
        }
        top == "run-as" && /^run-as:/ { fail_awk("suricata.yaml sets run-as: the agent refuses an eve.json owned by another user, remove it") }
        /^rule-files[ \t]*:/ && ++rule_lists == 2 { fail_awk("suricata.yaml names rule-files twice, Suricata reads the last one only: keep one") }
        /^default-log-dir:/ { print "default-log-dir: /var/log/suricata/"; dir_done = 1; next }
        top == "af-packet" && !iface_done && /^ *- interface:/ {
            prefix = $0
            sub(/interface:.*/, "interface: ", prefix)
            print prefix iface
            iface_done = 1
            next
        }
        top == "outputs" && /^  - / {
            in_eve = ($0 ~ /^  - eve-log:/)
            in_types = 0
            if (in_eve) eve_seen++
        }
        in_eve && /^      types:/ { in_types = 1; print; next }
        in_eve && !in_types && /^      filemode:/ { next }
        in_eve && !in_types && /^      enabled:/ { print "      enabled: yes"; next }
        in_eve && !in_types && /^      filetype:/ { print "      filetype: regular"; next }
        in_eve && !in_types && /^      filename:/ { print "      filename: eve.json"; print "      filemode: " mode; next }
        in_eve && in_types && /^        - [A-Za-z0-9_-]+/ {
            name = $0
            sub(/^        - /, "", name)
            sub(/[^A-Za-z0-9_-].*$/, "", name)
            keep = (name == "alert")
            if (keep) alert_seen++
        }
        in_eve && in_types && !/^        / && !/^ *#/ && !/^$/ { in_types = 0 }
        in_eve && in_types && !keep { next }
        { print }
        END {
            if (!iface_done) fail_awk("no af-packet interface entry found in suricata.yaml")
            if (!dir_done) fail_awk("no default-log-dir found in suricata.yaml")
            if (eve_seen < 1) fail_awk("no eve-log output found in suricata.yaml")
            if (alert_seen < 1) fail_awk("no alert type found in eve-log")
            exit failed
        }' mode="$EVE_MODE" "$CONF"
}

conf_mode="$(stat -c %a "$CONF")"
make_temporary "$CONF_DIR" suricata.yaml
new_conf="$MADE_TEMPORARY"
render_conf >"$new_conf" || fail "suricata.yaml has a layout this script does not edit, suricata.yaml is unchanged (suricata may already be installed)"

has_et_rules() {
    [ -f "$RULES_FILE" ] && grep -q 'msg:"ET ' "$RULES_FILE"
}

# suricata-update 1.2.1 (Debian 11) has no --fail and ends 0 when the fetch fails: has_et_rules is then the only judge.
fetch_rules() {
    local -a strict=(--fail)
    grep -q -e '--fail' <<<"$("$SURICATA_UPDATE_PROGRAM" --help 2>&1)" || strict=()
    "$SURICATA_UPDATE_PROGRAM" "${strict[@]}" >"$1" 2>&1
}

if ! has_et_rules; then
    temporary_files+=("$new_conf.update")
    fetch_rules "$new_conf.update" || {
        tail -n "$TEST_LOG_LINES" "$new_conf.update" >&2
        rm -f "$new_conf.update" "$RULES_FILE"
        fail "suricata-update failed (network fetch of the ET Open rules), suricata.yaml is unchanged"
    }
    rm -f "$new_conf.update"
    has_et_rules || { rm -f "$RULES_FILE"; fail "suricata-update wrote no ET Open rule (the fetch did not happen), rules file removed, run again"; }
    rules_fetched=true
fi

# Where Suricata looks for an entry of rule-files that is not absolute. The last default-rule-path wins, as in Suricata.
rule_directory() {
    awk '/^default-rule-path[ \t]*:/ { path = $0; sub(/^[^:]*:[ \t]*/, "", path); sub(/[ \t]+(#.*)?$/, "", path) } END { print path }' "$new_conf" | tr -d "\"'"
}

# Only the entry changes, never default-rule-path: the owner's own files of rule-files are found through it.
name_rules_file() {
    local directory
    directory="$(rule_directory)"
    [ -z "$directory" ] || [[ $directory =~ $RULE_PATH_RE ]] || fail "default-rule-path of suricata.yaml is not a plain absolute path, suricata.yaml is unchanged"
    if [ -n "$directory" ] && [ -e "$DEST$directory/$RULES_NAME" ]; then return 0; fi
    make_temporary "$CONF_DIR" suricata.yaml
    awk -v rules="$RULES_TEXT" '
        /^[^ \t#-]/ { in_list = /^rule-files[ \t]*:/ }
        in_list && /^[ \t]*-[ \t]+suricata[.]rules([ \t]+#.*)?[ \t]*$/ { sub(/suricata[.]rules/, rules) }
        { print }' "$new_conf" >"$MADE_TEMPORARY"
    new_conf="$MADE_TEMPORARY"
}

name_rules_file
if ! grep -Eq '^[^#]*suricata[.]rules' "$new_conf"; then
    echo "warning: rule-files of $CONF does not name $RULES_NAME: the ET Open rules in $RULES_TEXT may not be loaded" >&2
fi
chmod "$conf_mode" "$new_conf"
make_temporary "$CONF_DIR" suricata-test
test_log="$MADE_TEMPORARY"
if ! "$SURICATA_PROGRAM" -T -c "$new_conf" >"$test_log" 2>&1; then
    tail -n "$TEST_LOG_LINES" "$test_log" >&2
    fail "suricata -T refused the new configuration, $CONF is unchanged"
fi

conf_changed=false
if ! cmp -s "$new_conf" "$CONF"; then
    [ -e "$CONF_BACKUP" ] || { cp -p "$CONF" "$CONF_BACKUP.new" && mv -T "$CONF_BACKUP.new" "$CONF_BACKUP"; }
    mv -fT "$new_conf" "$CONF"
    conf_changed=true
fi
chown root:root "$CONF"

if [ -d "$LOG_DIR" ]; then
    check_root_dir "$LOG_DIR"
    if [ -e "$EVE_FILE" ]; then
        [ -f "$EVE_FILE" ] || fail "$EVE_FILE is not a regular file"
        chown root:root "$EVE_FILE"
        chmod "0$EVE_MODE" "$EVE_FILE"
    fi
fi

if grep -Eq "^[\"']?suricata[\"']? *:" "$AGENT_CONF"; then
    echo "agent settings: the existing suricata section of $AGENT_CONF was kept (check its eve_path is $EVE_PATH_TEXT)"
else
    make_temporary "$AGENT_CONF_DIR" linux.yaml
    { cat "$AGENT_CONF"; if [ -n "$(tail -c 1 "$AGENT_CONF")" ]; then echo; fi; printf '%s\n' "$AGENT_SECTION"; } >"$MADE_TEMPORARY"
    place_agent_conf "$MADE_TEMPORARY"
    echo "agent settings: suricata section added to $AGENT_CONF (the agent applies it by live reload)"
fi

file_newer_than_service() {
    local started started_epoch
    [ -f "$1" ] || return 1
    started="$("$SYSTEMCTL_PROGRAM" show --property=ActiveEnterTimestamp --value "$SERVICE_NAME")"
    started_epoch="$(date -d "$started" +%s)" || return 0
    [ "$(stat -c %Y "$1")" -gt "$started_epoch" ]
}

if [ -x "$SYSTEMCTL_PROGRAM" ]; then
    "$SYSTEMCTL_PROGRAM" enable "$SERVICE_NAME" >/dev/null 2>&1 || fail "systemctl enable $SERVICE_NAME failed"
    if [ "$conf_changed" = true ] || [ "$rules_fetched" = true ] || ! "$SYSTEMCTL_PROGRAM" is-active --quiet "$SERVICE_NAME" || file_newer_than_service "$CONF" || file_newer_than_service "$RULES_FILE"; then
        "$SYSTEMCTL_PROGRAM" reset-failed "$SERVICE_NAME" || echo "note: systemctl reset-failed $SERVICE_NAME failed" >&2
        "$SYSTEMCTL_PROGRAM" restart "$SERVICE_NAME" || fail "systemctl restart $SERVICE_NAME failed, see journalctl -u suricata"
    fi
    "$SYSTEMCTL_PROGRAM" is-active --quiet "$SERVICE_NAME" || fail "$SERVICE_NAME is not active, see journalctl -u suricata"
fi

log_rule_text() {
    cat <<'RULE'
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
        /usr/bin/systemctl kill --signal=CONT suricata.service
    endscript
    postrotate
        /usr/bin/systemctl kill --signal=HUP suricata.service
    endscript
}
RULE
}

package_rule_changed() {
    local recorded
    [ -e "$PACKAGE_RULE" ] || return 1
    recorded="$("$DPKG_QUERY_PROGRAM" -W -f="\${Conffiles}\n" suricata 2>/dev/null | awk -v path="$PACKAGE_RULE_TEXT" '$1 == path { print $2 }')" || return 0
    [ -z "$recorded" ] || [ "$recorded" != "$(md5sum <"$PACKAGE_RULE" | cut -d ' ' -f 1)" ]
}

keep_operator_rule() {
    rm -f -- "$LOG_RULE"
    echo "warning: log rotation: $1, Ostyr's rule is not installed; if that rule uses copytruncate, alerts are lost at each rotation and not counted" >&2
}

withdraw_rule() {
    rm -f -- "$LOG_RULE"
    fail "log rotation: $1, Ostyr's rule was removed and eve.json keeps the package's rule"
}

named_twice() {
    awk '/duplicate log entry for \/var\/log\/suricata\/eve[.]json$/ && !/^suricata:[0-9]+ ignore / { found = 1 } END { exit !found }' <<<"$1"
}

place_log_rule() {
    make_temporary "$AGENT_CONF_DIR" ostyr-suricata
    log_rule_text >"$MADE_TEMPORARY"
    chmod 0644 "$MADE_TEMPORARY"
    if ! cmp -s "$MADE_TEMPORARY" "$LOG_RULE" || [ "$(stat -c %a "$LOG_RULE")" != 644 ]; then mv -fT "$MADE_TEMPORARY" "$LOG_RULE"; fi
}

install_log_rule() {
    local report status=0
    if [ -d "$LOG_DIR" ] && [ ! -e "$EVE_FILE" ]; then (umask 027 && : >>"$EVE_FILE"); fi
    place_log_rule
    report="$("$TIMEOUT_PROGRAM" "$LOGROTATE_SECONDS" "$LOGROTATE_PROGRAM" -d "$LOGROTATE_CONF" 2>&1 </dev/null)" || status=$?
    if [ "$status" -eq "$TIMED_OUT_STATUS" ]; then withdraw_rule "logrotate -d gave no answer in $LOGROTATE_SECONDS seconds"; fi
    if named_twice "$report"; then
        keep_operator_rule "logrotate sees two rules for eve.json (logrotate -d $LOGROTATE_CONF names the files)"
    elif ! grep -aqE "$LOG_RULE_PATTERN" <<<"$report"; then
        withdraw_rule "logrotate does not use $LOG_RULE"
    else
        echo "log rotation: $LOG_RULE renames eve.json weekly, or at the daily run once it is over 100M; 14 files kept"
    fi
}

if [ ! -x "$LOGROTATE_PROGRAM" ]; then
    echo "warning: log rotation: $LOGROTATE_PROGRAM is missing, eve.json grows without limit" >&2
else
    check_root_dir "$LOGROTATE_DIR"
    if [ -e "$LOG_RULE" ] || [ -L "$LOG_RULE" ]; then check_root_file "$LOG_RULE"; fi
    if package_rule_changed; then keep_operator_rule "$PACKAGE_RULE differs from the package's file"; else install_log_rule; fi
fi

echo "suricata: interface=$interface alert-only eve=$EVE_PATH_TEXT mode=$EVE_MODE (Suricata keeps running as root, as the agent requires)"
