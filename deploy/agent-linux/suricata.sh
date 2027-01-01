#!/bin/bash -p
# Usage: deploy/agent-linux/suricata.sh --interface <name>      (as root, on the endpoint, after install.sh with a bundle)
#        deploy/agent-linux/suricata.sh --uninstall
# R01N: installs Suricata from the distribution (apt) when absent, points af-packet at <name>, keeps only the `alert` type in eve.json (the agent spools alert only),
# sets the eve.json filemode to 640, has the ET Open rules downloaded when none is there, enables suricata.service and turns the agent's `suricata` section on in
# /etc/ostyr/linux.yaml (an operator's existing section is kept). Suricata keeps running as root: the agent refuses an eve.json owned by another user.
# The new configuration is built beside suricata.yaml, checked with `suricata -T`, and only then moved over it; the original is kept once as suricata.yaml.ostyr-orig.
# The service restarts when the file changed in this run or is newer than the service's ActiveEnterTimestamp (the running config may differ). One flock, in a root-only 0700 directory under /run, serialises runs.
# The service also restarts when this run wrote a new rules file (the running Suricata would not load it), or when the rules file is newer than the service start (a restart that failed after an earlier fetch).
# R01CL3H: /etc/logrotate.d/ostyr-suricata renames eve.json (the package's rule copies and truncates it, which loses alerts); an operator's rule wins and is named.
# R01IN5D: on Debian 11 default-rule-path is not where suricata-update writes: the entry suricata.rules of rule-files then becomes the absolute path, nothing else changes.
# R01AV8A: ostyr-suricata-rules.timer refreshes the rules every day (the job: rules_job_text). The rights of a rule are pinned in suricata.yaml (pin_rule_rights).
# R01AV8A cycle 3: the download runs as a user without rights, and each rule is judged alone: what is not surely understood is left out, and counted.
# R01AV8D: this script never runs suricata-update: on a machine without ET rules it leaves a request (first-fetch) and starts the same job, in the same sandbox (first_fetch).
# R01AZ5: one line in /etc/suricata/disable.conf turns the SURICATA STREAM rules off: one large upload made 61 700 of these lines, and the alerts of attacks waited behind them.
# R01LG4B: a second output, eve-flow.json, gives the agent the addresses the machine talks to (its section remote_addresses). It is a feed, not an archive: ostyr-suricata-flow.timer rotates it
# every minute and switches it off while the disk is nearly full (flow_job_text). stream.memcap follows the memory of the machine: a flood that fills it hides who opened a connection.
# --uninstall removes what this script placed (the table REMOVED, its own sections of linux.yaml and the flow output), never the package, its rules, its logs or the rest of suricata.yaml.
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
readonly JOURNALCTL_PROGRAM="$DEST/usr/bin/journalctl"
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly LOGROTATE_PROGRAM="$DEST/usr/sbin/logrotate"
readonly DPKG_QUERY_PROGRAM="$DEST/usr/bin/dpkg-query"
readonly DF_PROGRAM="$DEST/usr/bin/df"
readonly FINDMNT_PROGRAM="$DEST/usr/bin/findmnt"
readonly TIMEOUT_PROGRAM=/usr/bin/timeout
readonly LOGROTATE_SECONDS=60
readonly TIMED_OUT_STATUS=124
readonly SERVICE_NAME=suricata.service
readonly CONF_DIR="$DEST/etc/suricata"
readonly CONF="$CONF_DIR/suricata.yaml"
readonly CONF_BACKUP="$CONF.ostyr-orig"
readonly LOG_DIR="$DEST/var/log/suricata"
readonly EVE_FILE="$LOG_DIR/eve.json"
readonly FLOW_NAME=eve-flow.json
readonly FLOW_FILE="$LOG_DIR/$FLOW_NAME"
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
readonly FLOW_PATH_TEXT=/var/log/suricata/eve-flow.json
readonly REMOTE_SECTION=$'remote_addresses:\n  enabled: true\n  eve_path: '"$FLOW_PATH_TEXT"
# The flow output of suricata.yaml. A block with this very filename line is taken as ours, whatever else it says, and never rewritten.
readonly FLOW_BLOCK=$'  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: eve-flow.json\n      filemode: 640\n      types:\n        - flow'
readonly FLOW_LINE='      filename: eve-flow.json'
readonly AGENT_PROGRAM="$DEST/usr/local/bin/ostyr-agent-linux"
readonly AGENT_SERVICE=ostyr-agent-linux.service
readonly PROC_DIR="$DEST/proc"
readonly PROBE_SECONDS=20
readonly PROBE_BYTES=4096
# 2 GB free, below which the flow output is not switched on, nor left on by its job.
readonly FLOW_FREE_KB=2097152
# stream.memcap by the memory of the machine, measured under a flood (README): <at least this many MB> <value>, the first that holds.
readonly MEMCAPS=(3072 512mb 1536 256mb 0 64mb)
readonly TEST_LOG_LINES=5
# The whole start of a line that suricata -T -v prints, version 6 or 7.
readonly TEST_LINE_START='^([0-9/]+ -- [0-9:]+ - <(Info|Warning)> - (\[ERRCODE: [A-Z_0-9()]+\] - )?|(Info|Warning): detect: )'
readonly LOGROTATE_CONF="$DEST/etc/logrotate.conf"
readonly LOGROTATE_DIR="$DEST/etc/logrotate.d"
readonly PACKAGE_RULE="$LOGROTATE_DIR/suricata"
readonly PACKAGE_RULE_TEXT=/etc/logrotate.d/suricata
readonly LOG_RULE="$LOGROTATE_DIR/ostyr-suricata"
readonly FLOW_RULE="$AGENT_CONF_DIR/suricata-flow.logrotate"
readonly LOG_RULE_PATTERN='^rotating pattern: /var/log/suricata/eve[.]json +weekly .*[(]14 rotations[)]'
readonly UNIT_DIR="$DEST/etc/systemd/system"
readonly JOB_DIR="$DEST/usr/local/sbin"
readonly JOB="$JOB_DIR/ostyr-suricata-rules"
readonly JOB_SERVICE=ostyr-suricata-rules.service
readonly JOB_TIMER=ostyr-suricata-rules.timer
readonly FETCH_SERVICE=ostyr-suricata-rules-fetch.service
readonly FLOW_JOB="$JOB_DIR/ostyr-suricata-flow"
readonly FLOW_SERVICE=ostyr-suricata-flow.service
readonly FLOW_TIMER=ostyr-suricata-flow.timer
readonly FLOW_STATE_DIR="$DEST/var/lib/ostyr-suricata-flow"
readonly STATE_DIR="$DEST/var/lib/ostyr-suricata-rules"
readonly UPDATED_FILE="$STATE_DIR/updated"
readonly RULES_COPY="$STATE_DIR/previous.rules"
readonly FIRST_FETCH="$STATE_DIR/first-fetch"
readonly LOCK_SECONDS=60
readonly DISABLE_LIST="$CONF_DIR/disable.conf"
readonly DISABLE_LIST_BYTES=1048576
readonly STREAM_LINE='re:msg:"SURICATA STREAM\s'
readonly STREAM_LINE_RE='^re:msg:"SURICATA STREAM\\s$'
readonly RANDOM_RE='[A-Za-z0-9]{6}'
# The one table of what --uninstall removes: a directory, then the expression of the whole name. The first line is what a run places, the others what a killed run leaves.
readonly REMOVED=(
    "$LOGROTATE_DIR" 'ostyr-suricata'
    "$CONF_DIR" "[.]suricata[.]yaml[.]$RANDOM_RE([.]update)?"
    "$CONF_DIR" "[.]suricata-test[.]$RANDOM_RE"
    "$CONF_DIR" 'suricata[.]yaml[.]ostyr-orig[.]new'
    "$AGENT_CONF_DIR" "[.]ostyr-suricata[.]$RANDOM_RE"
    "$AGENT_CONF_DIR" "[.]linux[.]yaml[.]$RANDOM_RE"
    "$CONF_DIR" "[.]disable[.]conf[.]$RANDOM_RE"
    "$AGENT_CONF_DIR" 'suricata-flow[.]logrotate'
    "$UNIT_DIR" 'ostyr-suricata-(rules([.]timer|(-fetch)?[.]service)|flow[.](timer|service))'
    "$JOB_DIR" 'ostyr-suricata-(rules|flow)'
    "$FLOW_STATE_DIR" 'logrotate[.]status([.]tmp)?'
    "$LOG_DIR" 'eve-flow[.]json([.]1)?'
    "$STATE_DIR" '(updated|previous[.]rules)([.]new)?|accept-fewer|first-fetch|fetch-input[.]tar|fetched[.]rules'
    "${RULES_FILE%/*}" 'suricata[.]rules[.]ostyr-new'
    "$DEST/var/lib/systemd/timers" 'stamp-ostyr-suricata-rules[.]timer'
)
# An ending of one kind of character (.linux.yaml.backup, .linux.yaml.202612) is more likely the owner's than one of mktemp (1 in 90): kept and named.
readonly OWNER_NAME_RE='.*/[.][a-z.-]+[.]([a-z]{6}|[A-Z]{6}|[0-9]{6})([.]update)?'
temporary_files=()
rules_fetched=false
list_changed=false
job_changed=false
flow_on=false
remote_known=false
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
    { [[ "$interface" =~ $INTERFACE_RE ]] && [ "${interface#-}" = "$interface" ] && [ "$interface" != . ] && [ "$interface" != .. ]; } ||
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

# is_flow_stopper <path>: the null device that the job of the flow output puts in place of the file while the disk is nearly full.
is_flow_stopper() {
    [ ! -L "$1" ] && [ -c "$1" ] && [ "$(stat -c '%u %t:%T' "$1")" = "0 1:3" ]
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

# place_list <new content>: disable.conf by a rename, with the owner and the mode it had.
place_list() {
    chmod "$(stat -c %a "$DISABLE_LIST")" "$1"
    chown "$(stat -c %u:%g "$DISABLE_LIST")" "$1"
    mv -fT "$1" "$DISABLE_LIST"
}

# own_files [find test...]: the paths of REMOVED that exist, one per line (no expression admits a newline).
own_files() {
    local i
    for ((i = 0; i < ${#REMOVED[@]}; i += 2)); do
        if [ -d "${REMOVED[i]}" ]; then find "${REMOVED[i]}" -mindepth 1 -maxdepth 1 -regextype posix-extended -regex ".*/(${REMOVED[i + 1]})" "$@"; fi
    done
}

# agent_section <key> <our lines>: absent, other, or the number of the first line of our own section: one such key, exactly our lines, and nothing of the owner's below them.
agent_section() {
    awk -v key="$1" -v section="$2" -v count="$AGENT_SECTION_LINES" '
        $0 ~ "^[\"'"'"']?" key "[\"'"'"']?[ \t]*:" { keys++; first = NR }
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

# remove_stream_line: our line of disable.conf, and the file when nothing else is in it. A list that had no newline at its end gets none back.
remove_stream_line() {
    make_temporary "$CONF_DIR" disable.conf
    if [ -n "$(tail -c 1 "$DISABLE_LIST")" ] && [ "$(tail -n 1 "$DISABLE_LIST")" = "$STREAM_LINE" ]; then
        head -c "-$((${#STREAM_LINE} + 1))" "$DISABLE_LIST" >"$MADE_TEMPORARY"
    else
        sed "/$STREAM_LINE_RE/d" "$DISABLE_LIST" >"$MADE_TEMPORARY"
    fi
    if [ -s "$MADE_TEMPORARY" ]; then place_list "$MADE_TEMPORARY"; else rm -f -- "$DISABLE_LIST" "$MADE_TEMPORARY"; fi
    echo "removed: the line of the SURICATA STREAM rules in $DISABLE_LIST (they come back at the next suricata-update)"
}

# without_flow_output: suricata.yaml without the blocks named eve-flow.json, of each only its own lines.
without_flow_output() {
    awk -v line="$FLOW_LINE" '
        FNR == 1 { pass++; block = 0; inside = 0 }
        /^  - eve-log:/ { block++; inside = 1 }
        inside && !/^  - eve-log:/ && !/^    / { inside = 0 }
        pass == 1 { if (inside && $0 == line) ours[block] = 1; next }
        inside && (block in ours) { next }
        { print }' "$CONF" "$CONF"
}

# remove_flow_output: before its timer goes, or the file would grow without a bound. Suricata opens its outputs at a start only.
remove_flow_output() {
    make_temporary "$CONF_DIR" suricata.yaml
    without_flow_output >"$MADE_TEMPORARY"
    [ -s "$MADE_TEMPORARY" ] || fail "$CONF holds nothing but the output $FLOW_NAME, it is unchanged"
    chmod "$(stat -c %a "$CONF")" "$MADE_TEMPORARY"
    chown "$(stat -c %u:%g "$CONF")" "$MADE_TEMPORARY"
    mv -fT "$MADE_TEMPORARY" "$CONF"
    echo "removed: the output $FLOW_NAME of $CONF"
}

# stop_flow_output: a run cut between the new file and the restart is finished here, a Suricata that still writes the file is restarted too.
stop_flow_output() {
    if [ -f "$CONF" ] && grep -qxF "$FLOW_LINE" "$CONF"; then remove_flow_output; elif ! is_present "$FLOW_FILE" && ! is_present "$UNIT_DIR/$FLOW_TIMER"; then return 0; fi
    if [ -x "$SYSTEMCTL_PROGRAM" ] && "$SYSTEMCTL_PROGRAM" is-active --quiet "$SERVICE_NAME"; then
        "$SYSTEMCTL_PROGRAM" restart "$SERVICE_NAME" || fail "systemctl restart $SERVICE_NAME failed, see journalctl -u suricata"
    fi
    if [ -x "$SYSTEMCTL_PROGRAM" ] && is_present "$UNIT_DIR/$FLOW_TIMER"; then
        "$SYSTEMCTL_PROGRAM" disable --now "$FLOW_TIMER" >/dev/null 2>&1 || fail "systemctl disable --now $FLOW_TIMER failed"
        "$SYSTEMCTL_PROGRAM" stop "$FLOW_SERVICE" >/dev/null 2>&1 || fail "systemctl stop $FLOW_SERVICE failed"
    fi
    if is_flow_stopper "$FLOW_FILE"; then rm -f -- "$FLOW_FILE"; fi
}

# remove_job: the timer first, so that nothing starts while the files go. A copy of the rules is there only when a refresh was cut: it is the good one.
remove_job() {
    if [ -x "$SYSTEMCTL_PROGRAM" ] && is_present "$UNIT_DIR/$JOB_TIMER"; then
        "$SYSTEMCTL_PROGRAM" disable --now "$JOB_TIMER" >/dev/null 2>&1 || fail "systemctl disable --now $JOB_TIMER failed"
    fi
    if [ -x "$SYSTEMCTL_PROGRAM" ] && is_present "$UNIT_DIR/$FETCH_SERVICE"; then
        "$SYSTEMCTL_PROGRAM" stop "$FETCH_SERVICE" >/dev/null 2>&1 || fail "systemctl stop $FETCH_SERVICE failed"
    fi
    if [ -f "$RULES_COPY" ] && [ -d "${RULES_FILE%/*}" ]; then
        cp -p "$RULES_COPY" "$RULES_FILE.ostyr-new"
        mv -fT "$RULES_FILE.ostyr-new" "$RULES_FILE"
        echo "a refresh of the rules was cut: the rules from before it are back in $RULES_FILE"
    fi
}

# name_kept <suricata section> <remote_addresses section> <files that may be the owner's>
name_kept() {
    local path
    if [ "$1" = other ]; then echo "kept: the suricata section of $AGENT_CONF is not the one of this script: remove it yourself if the agent must not read Suricata any more"; fi
    if [ "$2" = other ]; then echo "kept: the remote_addresses section of $AGENT_CONF is not the one of this script: remove it yourself, nothing writes its file any more"; fi
    for path in $3; do echo "kept: $path may be a copy of yours: look at it and remove it yourself"; done
    echo "kept: the suricata package, its rules, its logs, its service, and $CONF as it is now"
    if [ -f "$CONF_BACKUP" ]; then
        echo "to put back the configuration from before (drops every change made to it since): sudo cp -p $CONF_BACKUP $CONF && sudo systemctl restart suricata"
    fi
    echo "to stop Suricata: sudo systemctl disable --now suricata"
}

# remove_section <first line> <key> <our lines>
remove_section() {
    make_temporary "$AGENT_CONF_DIR" linux.yaml
    sed "$1,$(($1 + AGENT_SECTION_LINES - 1))d" "$AGENT_CONF" >"$MADE_TEMPORARY"
    place_agent_conf "$MADE_TEMPORARY"
    [ "$(agent_section "$2" "$3")" = absent ] || fail "a $2 section is still in $AGENT_CONF"
    echo "removed: the $2 section of $AGENT_CONF (the agent applies it by live reload)"
}

# Everything is checked before the first change. No step depends on another: a run that was cut is finished by the same command.
uninstall_all() {
    local i path found unsure section=absent remote=absent stream_line=false units=false
    for ((i = 0; i < ${#REMOVED[@]}; i += 2)); do
        if is_present "${REMOVED[i]}"; then check_root_dir "${REMOVED[i]}"; fi
    done
    found="$(own_files ! -regex "$OWNER_NAME_RE")"
    unsure="$(own_files -regex "$OWNER_NAME_RE")"
    for path in $found; do is_flow_stopper "$path" || check_root_file "$path"; done
    if [ -e "$CONF" ] && grep -qxF "$FLOW_LINE" "$CONF"; then check_root_file "$CONF"; fi
    if is_present "$AGENT_CONF"; then
        check_root_file "$AGENT_CONF"
        section="$(agent_section suricata "$AGENT_SECTION")"
        remote="$(agent_section remote_addresses "$REMOTE_SECTION")"
    fi
    if [ -f "$DISABLE_LIST" ] && grep -aqxF "$STREAM_LINE" "$DISABLE_LIST"; then
        check_root_file "$DISABLE_LIST"
        stream_line=true
    fi
    if grep -q "^$UNIT_DIR/" <<<"$found"; then units=true; fi
    if [ -z "$found" ] && [ "$stream_line" = false ] && [[ ! "$section$remote" =~ [0-9] ]]; then echo "suricata: nothing to remove"; fi
    # The section of the agent first: with its file gone the agent would tell that lines are missing.
    if [[ "$remote" =~ ^[0-9]+$ ]]; then remove_section "$remote" remote_addresses "$REMOTE_SECTION"; fi
    stop_flow_output
    remove_job
    if [ "$stream_line" = true ]; then remove_stream_line; fi
    if [[ "$section" =~ ^[0-9]+$ ]]; then
        section="$(agent_section suricata "$AGENT_SECTION")"
        remove_section "$section" suricata "$AGENT_SECTION"
        section=absent
    fi
    for path in $found; do
        rm -f -- "$path"
        echo "removed: $path"
    done
    for path in "$STATE_DIR" "$FLOW_STATE_DIR"; do if [ -d "$path" ] && [ ! -L "$path" ]; then rmdir --ignore-fail-on-non-empty -- "$path"; fi; done
    if [ "$units" = true ] && [ -x "$SYSTEMCTL_PROGRAM" ]; then "$SYSTEMCTL_PROGRAM" daemon-reload || fail "systemctl daemon-reload failed"; fi
    found="$(own_files ! -regex "$OWNER_NAME_RE")"
    [ -z "$found" ] || fail "still there: $found"
    name_kept "$section" "$remote" "$unsure"
}

# take_lock <option of flock>...
take_lock() {
    refuse_link "$LOCK_DIR"
    if [ ! -e "$LOCK_DIR" ]; then mkdir -m 0700 -- "$LOCK_DIR"; fi
    { [ -d "$LOCK_DIR" ] && [ "$(stat -c %u:%a "$LOCK_DIR")" = "0:700" ]; } ||
        fail "$LOCK_DIR is not a directory owned by root with mode 700, another user could take the lock: remove it and run again"
    refuse_link "$LOCK_FILE"
    if [ ! -e "$LOCK_FILE" ]; then (umask 077 && : >"$LOCK_FILE"); fi
    { [ -f "$LOCK_FILE" ] && [ "$(stat -c %u:%a "$LOCK_FILE")" = "0:600" ]; } || fail "$LOCK_FILE is not a regular file owned by root with mode 600"
    exec 9>>"$LOCK_FILE"
    "$FLOCK_PROGRAM" "$@" 9 || fail "another suricata.sh run, or a refresh of the rules, holds the lock $LOCK_FILE: run again in some minutes (a run that stopped earlier may already have installed suricata)"
}

[ "$uninstall" = true ] || check_root_dir "$AGENT_CONF_DIR"
take_lock -n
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

check_files() {
    check_root_file "$AGENT_CONF"
    check_root_dir "$CONF_DIR"
    check_root_file "$CONF"
    refuse_link "$LOG_DIR"
    if [ -d "$LOG_DIR" ]; then check_root_dir "$LOG_DIR"; fi
    refuse_link "$EVE_FILE"
    refuse_link "$FLOW_FILE"
    if [ -e "$FLOW_FILE" ] && ! is_flow_stopper "$FLOW_FILE"; then check_root_file "$FLOW_FILE"; fi
}
check_files

# knows_remote <agent program>: asked with a settings file that has the section and names an agent file that is not there. An agent reads the settings first: one that does not know the section refuses it,
# one that does stops at the missing file, before it opens or writes anything.
knows_remote() {
    local work="$LOCK_DIR/probe" said
    rm -rf --one-file-system -- "$work"
    mkdir -m 0700 -- "$work"
    printf 'agent_file: %s\nexport_path: %s\ncursor_file: %s\naudit_file: %s\n%s\n' "$work/none/agent.yaml" "$work/none/export" "$work/none/cursor" "$work/none/audit" "$REMOTE_SECTION" >"$work/linux.yaml"
    said="$("$TIMEOUT_PROGRAM" "$PROBE_SECONDS" /usr/bin/env -i "$1" "$work/linux.yaml" 2>&1 </dev/null | head -c "$PROBE_BYTES" | tr -d '\000')" || true
    rm -rf --one-file-system -- "$work"
    [[ "$said" == *"$work/none/agent.yaml: "* ]]
}

running_agent() {
    if [ -x "$SYSTEMCTL_PROGRAM" ]; then "$SYSTEMCTL_PROGRAM" show --property=MainPID --value "$AGENT_SERVICE" 2>/dev/null || true; fi
}

# remote_reader: whether the installed agent, and the one that runs, know the section. An agent that does not would refuse every later change of its settings.
remote_reader() {
    local pid
    if [ ! -x "$AGENT_PROGRAM" ]; then
        echo "remote addresses: not switched on: $AGENT_PROGRAM is not there; install the agent, then run this script again"
        return 0
    fi
    if ! knows_remote "$AGENT_PROGRAM"; then
        echo "remote addresses: not switched on: the installed agent does not know the section remote_addresses; update it (install.sh), then run this script again"
        return 0
    fi
    pid="$(running_agent)"
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && [ -e "$PROC_DIR/$pid/exe" ] && ! knows_remote "$PROC_DIR/$pid/exe"; then
        echo "remote addresses: not switched on: the agent that runs is older than its program; restart it (install.sh --restart-running), then run this script again"
        return 0
    fi
    remote_known=true
}

free_kb() {
    "$DF_PROGRAM" -k --output=avail -- "$LOG_DIR" | tail -n 1 | tr -d ' '
}

# decide_flow: an output that is there stays, and keeps its timer; a new one needs a reader, a rotation and room on the disk.
decide_flow() {
    remote_reader
    if grep -qxF "$FLOW_LINE" "$CONF"; then flow_on=true; return 0; fi
    if [ "$remote_known" = false ]; then return 0; fi
    if [ ! -x "$LOGROTATE_PROGRAM" ] || [ ! -x "$SYSTEMCTL_PROGRAM" ]; then
        echo "remote addresses: not switched on: without $LOGROTATE_PROGRAM and $SYSTEMCTL_PROGRAM nothing would bound $FLOW_PATH_TEXT"
    elif [ ! -d "$LOG_DIR" ] || [ "$(free_kb)" -lt "$FLOW_FREE_KB" ]; then
        echo "remote addresses: not switched on: $LOG_DIR is not there or has less than 2 GB free; make room, then run this script again"
    elif "$FINDMNT_PROGRAM" -nro OPTIONS -T "$LOG_DIR" | tr ',' '\n' | grep -qx nodev; then
        echo "remote addresses: not switched on: the file system of $LOG_DIR is mounted with nodev, and the flow output could not be stopped there when the disk fills"
    else
        flow_on=true
    fi
}
decide_flow

# leave_out_stream_rules: before any fetch. The list is the owner's: one line at its end, nothing else.
leave_out_stream_rules() {
    if ! is_present "$DISABLE_LIST"; then
        make_temporary "$CONF_DIR" disable.conf
        printf '%s\n' "$STREAM_LINE" >"$MADE_TEMPORARY"
        chmod 0644 "$MADE_TEMPORARY"
        mv -fT "$MADE_TEMPORARY" "$DISABLE_LIST"
        list_changed=true
        return 0
    fi
    check_root_file "$DISABLE_LIST"
    [ "$(stat -c %s "$DISABLE_LIST")" -le "$DISABLE_LIST_BYTES" ] || fail "$DISABLE_LIST is larger than $DISABLE_LIST_BYTES bytes, nothing is changed"
    if grep -aqxF "$STREAM_LINE" "$DISABLE_LIST"; then return 0; fi
    make_temporary "$CONF_DIR" disable.conf
    if [ -n "$(tail -c 1 "$DISABLE_LIST")" ]; then
        { cat "$DISABLE_LIST"; printf '\n%s' "$STREAM_LINE"; } >"$MADE_TEMPORARY"
    else
        { cat "$DISABLE_LIST"; printf '%s\n' "$STREAM_LINE"; } >"$MADE_TEMPORARY"
    fi
    place_list "$MADE_TEMPORARY"
    list_changed=true
}

if [ -x "$SURICATA_UPDATE_PROGRAM" ]; then
    leave_out_stream_rules
else
    echo "warning: $SURICATA_UPDATE_PROGRAM is missing: no daily refresh of the rules is installed, and the SURICATA STREAM rules are left as they are" >&2
fi

# The job, with fixed paths: AGENT_INSTALL_ROOT is written into its ROOT line at the installation, and its environment changes nothing.
rules_job_text() {
    cat <<'JOB' | sed "s#^readonly ROOT=\$#readonly ROOT=$DEST#"
#!/bin/bash -p
# Written by suricata.sh: a rerun replaces this file. ostyr-suricata-rules.service runs it once a day; by hand: systemctl start ostyr-suricata-rules.service
# Order: fetch (in a unit of its own, as a user without rights), take its one file, write the set line by line, suricata -T, count, copy of the old set, place, reload, line of the log, date.
# The copy is there only while a run is not finished: a run that finds one puts it back first.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

readonly ROOT=
readonly SYSTEMCTL_PROGRAM="$ROOT/usr/bin/systemctl"
readonly SURICATA_UPDATE_PROGRAM="$ROOT/usr/bin/suricata-update"
readonly SURICATA_PROGRAM="$ROOT/usr/bin/suricata"
readonly SLEEP_PROGRAM="$ROOT/usr/bin/sleep"
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly RULES_DIR="$ROOT/var/lib/suricata/rules"
readonly RULES="$RULES_DIR/suricata.rules"
readonly CONF="$ROOT/etc/suricata/suricata.yaml"
readonly LOG="$ROOT/var/log/suricata/suricata.log"
readonly UPDATE_DIR="$ROOT/var/lib/suricata/update"
readonly STATE_DIR="$ROOT/var/lib/ostyr-suricata-rules"
readonly FETCH_SERVICE=ostyr-suricata-rules-fetch.service
readonly SETTINGS_DIR="$ROOT/etc/suricata"
# systemd opens both for the download, as root: its user has no other way in or out.
readonly FETCH_INPUT="$STATE_DIR/fetch-input.tar"
readonly FETCHED="$STATE_DIR/fetched.rules"
readonly FETCHED_BYTES=268435456
readonly COPY="$STATE_DIR/previous.rules"
readonly UPDATED="$STATE_DIR/updated"
readonly ACCEPT="$STATE_DIR/accept-fewer"
readonly REQUEST="$STATE_DIR/first-fetch"
readonly LOCK_DIR="$ROOT/run/ostyr-suricata"
readonly LOCK_SECONDS=60
readonly LOAD_ATTEMPTS=60
readonly LOAD_PAUSE_SECONDS=5
readonly SHOWN_LINES=5
readonly SHOWN_BYTES=300
readonly SHOWN_LEFT_OUT=5
readonly LEFT_OUT_SHARE=10
readonly ON='^(alert|drop|reject|pass) '
# Suricata reads 8191 bytes of a line and takes the rest for the next one.
readonly LINE_BYTES=8000
# The lists of suricata-update: <name>.conf in $SETTINGS_DIR, or where <name>-conf of update.yaml says.
readonly LISTS=(disable enable modify drop)
# What a rule may not do, for a suricata.yaml that does not say it yet, and for Suricata 6, whose own file has no such lines.
readonly PINS=(--set datasets.rules.allow-absolute-filenames=false --set datasets.rules.allow-write=false --set security.lua.allow-rules=false)
# What a rule may not name: these run a program, write, read a file, change packets or make Suricata look away. Suricata reads an option after a parenthesis, a semicolon or a blank.
readonly FORBIDDEN='[(; \t](luajit|luaxform|lua|dataset|datarep|filemd5|filesha1|filesha256|filestore|replace|bypass|config)[ \t]*[:;]'
# The whole start of a line of Suricata 6 or 7: the text of a downloaded rule, quoted in an error line, cannot pass for one.
readonly LOG_START='^(\[[0-9]+ - [A-Za-z0-9#._-]+\] [0-9: -]+ (Info|Notice): detect: |[0-9/]+ -- [0-9:]+ - <(Info|Notice)> - )'
loaded=0
touched=false
placed=false
first=false
failed=0
ending="the old rules are kept"
lift="if you want that: touch $ACCEPT && systemctl start ostyr-suricata-rules.service"

fail() {
    echo "suricata rules: $1" >&2
    exit 1
}

check_dir() {
    { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" -eq 0 ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ]; } || fail "$1 is not a root directory closed to group and other writes"
}

check_file() {
    { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u %h' "$1")" = "0 1" ]; } || fail "$1 is not a regular root-owned file with one link"
}

is_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

# copy_whole <from> <to> <temporary name>: the name <to> is the old file or the whole new one, also after a power cut. Whatever stands at either name gives way.
copy_whole() {
    rm -rf --one-file-system -- "$3"
    cp -p -- "$1" "$3"
    sync -- "$3"
    if [ -d "$2" ] && [ ! -L "$2" ]; then rm -rf --one-file-system -- "$2"; fi
    mv -fT -- "$3" "$2"
    sync -- "${2%/*}"
}

count_lines() {
    if [ -f "$2" ]; then grep -acE "$1" "$2" || true; else echo 0; fi
}

# reload_state <size of the log before>: nothing, "started", or "done <rules loaded>" for the first whole reload after that size. A log that shrank was rotated.
reload_state() {
    local from="$1"
    [ -f "$LOG" ] || return 0
    if [ "$(stat -c %s "$LOG")" -lt "$from" ]; then from=0; fi
    tail -c "+$((from + 1))" "$LOG" | { grep -aE "$LOG_START(rule reload (starting|complete)|[0-9]+ rule files processed[.] [0-9]+ rules successfully loaded)" || true; } |
        awk '/rule reload starting/ && !ended { state = "started"; rules = 0 }
            /successfully loaded/ && state == "started" { rules = $0; sub(/ rules successfully loaded.*/, "", rules); sub(/.* /, "", rules) }
            /rule reload complete/ && state == "started" { state = "done " rules; ended = 1 }
            END { print state }'
}

# load_rules: the exit code of a reload proves nothing, and just after a start Suricata does not take one yet: ask until the log says that one began.
load_rules() {
    local size=0 state="" i
    if [ -f "$LOG" ]; then size="$(stat -c %s "$LOG")"; fi
    for ((i = 0; i < LOAD_ATTEMPTS; i++)); do
        if [ -z "$state" ]; then "$SYSTEMCTL_PROGRAM" reload suricata.service >/dev/null 2>&1 || true; fi
        state="$(reload_state "$size")"
        if [ "${state%% *}" = "done" ]; then
            loaded="${state#* }"
            return 0
        fi
        "$SLEEP_PROGRAM" "$LOAD_PAUSE_SECONDS"
    done
    return 1
}

# keep_old <reason>: the old rules back in the file, and in Suricata when it may run others. The copy stays until they are.
keep_old() {
    if [ -f "$COPY" ]; then copy_whole "$COPY" "$RULES" "$RULES.ostyr-new"; elif [ "$placed" = true ]; then rm -f -- "$RULES"; fi
    if [ "$touched" = true ]; then load_rules || fail "$1; the old rules are back in the file, but Suricata did not say that it loaded them"; fi
    rm -f -- "$COPY"
    fail "$1; $ending"
}

# show_lines: standard input, bounded, without the addresses and the headers of a source: they hold the key of a paid one.
show_lines() {
    cut -c "1-$SHOWN_BYTES" | tr -cd '[:print:]\n' | sed -E 's#[A-Za-z]+://[^ ]*#<address>#g; s#(http-header).*#\1 <not shown>#' >&2
}

show_output() {
    tail -n "$SHOWN_LINES" "$1" | show_lines
}

# show_cause <output of suricata-update>: its end, then the line that says why: a file it could not open, or the first error.
show_cause() {
    show_output "$1"
    { grep -am 1 'Failed to open ' "$1" || grep -aEm 1 'Error|error|Exception' "$1" || grep -am 1 'Failed to fetch' "$1" || true; } | show_lines
}

# check_own_paths <update.yaml>: each file of rules and each list it names is there and readable by this user. suricata-update goes on without a list, or with an empty directory, that it cannot read: rules that the owner
# has switched off came back on. A pattern is left to suricata-update, which names it.
check_own_paths() {
    local path
    local -a paths
    mapfile -t paths < <(sed -nE "s,^[[:blank:]]*(-|[\"']?(local|(disable|enable|modify|drop)-conf)[\"']?[[:blank:]]*:)[[:blank:]]*[\"']?(/[^\"'#]*[^\"'#[:blank:]])[\"']?[[:blank:]]*(#.*)?\$,\4,p" "$1")
    for path in "${paths[@]}"; do
        if [[ $path != *[*?[]* ]] && [ -n "$(find -L "$path" ! -readable -print -quit 2>&1)" ]; then fail "update.yaml names $path: it is not there, or a user without rights cannot read it, as the download must"; fi
    done
}

# fetch_set <private directory>: the only call of suricata-update, in $FETCH_SERVICE, as a user that systemd makes for the run and that owns nothing. Standard input is the tar of the job,
# standard output the one file it reads. All the rest stays in the private /tmp of the unit, and goes with it.
# --now: suricata-update asks the source, whatever it has stored. --no-test: Suricata 6 runs the Lua of a rule while it tests, so its test comes after our look at the rules.
# --no-reload: the job reloads. suricata-update 1.2.1 (Debian 11) has no --fail and ends 0 when the fetch fails, and each version goes on without a local file it cannot open: only the text tells.
fetch_set() {
    local -a arguments=(--now --no-test --no-reload -D "$1/data" -o "$1/rules")
    local list settings="$1/in/suricata" output="$1/output"
    { mkdir -- "$1/in" "$1/data" "$1/rules" && tar -xf - -C "$1/in" --no-same-owner --no-same-permissions && mv -- "$1/in/update" "$1/data/update"; } ||
        fail "the settings of the download cannot be read"
    if grep -q -e '--fail' <<<"$("$SURICATA_UPDATE_PROGRAM" --help 2>&1)"; then arguments+=(--fail); fi
    if [ -f "$settings/update.yaml" ]; then
        check_own_paths "$settings/update.yaml"
        arguments+=(-c "$settings/update.yaml")
    fi
    for list in "${LISTS[@]}"; do
        if [ -f "$settings/$list.conf" ] && ! grep -qsE "^[\"']?$list-conf[\"']?[[:blank:]]*:" "$settings/update.yaml"; then arguments+=("--$list-conf" "$settings/$list.conf"); fi
    done
    if ! "$SURICATA_UPDATE_PROGRAM" "${arguments[@]}" >"$output" 2>&1 </dev/null || grep -aqE 'Failed to (fetch|open) ' "$output"; then
        show_cause "$output"
        exit 1
    fi
    { [ -f "$1/rules/suricata.rules" ] && [ ! -L "$1/rules/suricata.rules" ]; } || fail "suricata-update wrote no file of rules"
    cat -- "$1/rules/suricata.rules"
}

clear_fetch() {
    rm -rf --one-file-system -- "$FETCH_INPUT" "$FETCHED"
}

# prepare_fetch: a tar that only root and the download read, with the owner's settings of suricata-update: some hold the key of a paid source. A fetch that outlived a killed run is stopped first.
prepare_fetch() {
    local name input="$work/input"
    "$SYSTEMCTL_PROGRAM" stop "$FETCH_SERVICE" >/dev/null 2>&1 || true
    clear_fetch && mkdir -p -- "$input/update/cache" "$input/suricata" &&
        { [ ! -d "$UPDATE_DIR/sources" ] || cp -rL -- "$UPDATE_DIR/sources" "$input/update/sources"; } &&
        { [ ! -f "$UPDATE_DIR/cache/index.yaml" ] || cp -- "$UPDATE_DIR/cache/index.yaml" "$input/update/cache/index.yaml"; } || return 1
    for name in update.yaml "${LISTS[@]/%/.conf}"; do
        if [ -f "$SETTINGS_DIR/$name" ]; then cp -- "$SETTINGS_DIR/$name" "$input/suricata/$name" || return 1; fi
    done
    (umask 077 && tar -cf "$FETCH_INPUT" -C "$input" --mode=u+rwX .) && rm -rf -- "$input"
}

# write_set: $new from the download, only the lines that are surely understood; the others are left out. Every rule placed is an alert: one drop with noalert ends the look at each connection it matches,
# also in a Suricata that only listens, and silenced all the other rules. First line printed: lines on, lines left out, drop rules written as alert. Then the first of these: number and reason, never the text.
write_set() {
    : >"$new"
    tr '\000' '\001' <"$work/fetched" | awk -v new="$new" -v most="$LINE_BYTES" -v shown="$SHOWN_LEFT_OUT" -v forbidden="$FORBIDDEN" '
        function leave(reason) { if (++left <= shown) told = told "\n" "line " NR ": " reason }
        function balanced(field, i, depth, c) {
            for (i = 1; i <= length(field); i++) {
                c = substr(field, i, 1)
                if (c == "[") depth++
                if (c == "]" && --depth < 0) return 0
            }
            return depth == 0
        }
        /^#/ || /^$/ { next }
        { on++; turned = sub(/^drop /, "alert ") }
        /[^\t -~]/ { leave("a character that is not printable ASCII"); next }
        length($0) > most { leave("longer than " most " bytes"); next }
        !/^alert / { leave("does not start with alert or drop"); next }
        !/^[a-z]+ +[a-z0-9_.-]+ +[][A-Za-z0-9_$!,.:\/-]+ +[][A-Za-z0-9_$!,.:\/-]+ +(->|<>) +[][A-Za-z0-9_$!,.:\/-]+ +[][A-Za-z0-9_$!,.:\/-]+ +[(]/ { leave("the part before the parenthesis is not understood"); next }
        !/[)]$/ { leave("does not end with a parenthesis"); next }
        {
            split($0, part, / +/)
            if (!(balanced(part[3]) && balanced(part[4]) && balanced(part[6]) && balanced(part[7]))) { leave("a bracket is not closed"); next }
            if (tolower($0) ~ forbidden) { leave("an option that no rule may use"); next }
            print >new
            drops += turned
        }
        END { print on + 0, left + 0, drops + 0 told }'
}

# too_many <lines left out>: the bound, unless the owner lifted it for this run.
too_many() {
    [ $(($1 * LEFT_OUT_SHARE)) -gt "$on" ] && [ ! -e "$ACCEPT" ]
}

# test_set: Suricata judges the whole. A rule it does not know makes suricata -T end 1, and the service runs with the others: then the line of its own log counts them.
test_set() {
    local status=0 line
    "$SURICATA_PROGRAM" -T -l "$work" -c "$CONF" "${PINS[@]}" -S "$new" >"$work/output" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then return 0; fi
    if [ "$status" -ne 1 ]; then return 1; fi
    line="$(grep -saoE "${LOG_START}[0-9]+ rule files processed[.] [0-9]+ rules successfully loaded, [0-9]+ rules failed" "$work/suricata.log" | tail -n 1)" || return 1
    line="${line#*processed. }"
    failed="${line#*loaded, }"
    failed="${failed%% *}"
    [ "$failed" -gt 0 ] && [ $((${line%% *} * 2)) -ge "$written" ]
}

if [ "${1:-}" = fetch ]; then
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    export HOME="$work"
    cd "$work"
    fetch_set "$work"
    exit 0
fi

check_dir "$LOCK_DIR"
if [ -L "$LOCK_DIR/lock" ]; then fail "$LOCK_DIR/lock is a symbolic link"; fi
exec 9>>"$LOCK_DIR/lock"
chmod 0600 "$LOCK_DIR/lock"
"$FLOCK_PROGRAM" -w "$LOCK_SECONDS" 9 || fail "suricata.sh or another refresh holds the lock since $LOCK_SECONDS seconds"
check_dir "$STATE_DIR"
check_dir "$RULES_DIR"
work="$(mktemp -d)"
new="$work/suricata.rules"
trap 'rm -rf -- "$work"; clear_fetch' EXIT
# systemctl stop sends TERM more than once, also to the rm of the line above: without the inner trap both files of the download stayed, and one holds the owner's settings.
trap 'trap "" TERM; exit 1' TERM

if [ -f "$COPY" ] && [ ! -L "$COPY" ]; then
    check_file "$COPY"
    echo "suricata rules: a run was cut, the rules from before it are put back"
    copy_whole "$COPY" "$RULES" "$RULES.ostyr-new"
    touched=true
elif is_present "$COPY"; then
    echo "suricata rules: $COPY is not a file of rules: removed"
    rm -rf --one-file-system -- "$COPY"
fi
if is_present "$RULES"; then check_file "$RULES"; fi
previous="$(count_lines "$ON.*msg:\"ET " "$RULES")"

# The request of suricata.sh, on a machine that has no ET rule and whose Suricata cannot run yet: this run ends once the file is placed. It counts once, and only there.
if is_present "$REQUEST"; then
    if [ -f "$REQUEST" ] && [ ! -L "$REQUEST" ] && [ "$(stat -c '%u %h %a' "$REQUEST")" = "0 1 600" ] && [ "$previous" -eq 0 ]; then first=true; fi
    rm -rf --one-file-system -- "$REQUEST"
fi
if [ "$first" = true ]; then
    ending="no rule is placed"
    lift="if you want that: touch $ACCEPT, then run suricata.sh again"
else
    "$SYSTEMCTL_PROGRAM" is-active --quiet suricata.service || fail "Suricata does not run: nothing is fetched"
fi

prepare_fetch || keep_old "the settings of suricata-update cannot be copied"
fetch_ended=true
"$SYSTEMCTL_PROGRAM" start "$FETCH_SERVICE" >/dev/null 2>&1 || fetch_ended=false
# It comes back when the last process of the download is gone: nobody writes in the file any more.
"$SYSTEMCTL_PROGRAM" stop "$FETCH_SERVICE" >/dev/null 2>&1 || keep_old "the download cannot be stopped"
[ "$fetch_ended" = true ] || keep_old "suricata-update failed"
if [ ! -f "$FETCHED" ] || [ -L "$FETCHED" ]; then keep_old "the download left no file of rules"; fi
head -c "$((FETCHED_BYTES + 1))" -- "$FETCHED" >"$work/fetched" || keep_old "the new set cannot be read"
clear_fetch
[ "$(stat -c %s "$work/fetched")" -le "$FETCHED_BYTES" ] || keep_old "the new set is larger than $FETCHED_BYTES bytes"
told="$(write_set)" || keep_old "the new set cannot be read"
read -r on left drops <<<"$told"
written=$((on - left))
if [ "$left" -gt 0 ]; then echo "suricata rules: $left of $on lines are left out, the first: $(tail -n +2 <<<"$told" | paste -sd ';' | sed 's/;/; /g')"; fi
if [ "$drops" -gt 0 ]; then echo "suricata rules: $drops drop rules are written as alert"; fi
if too_many "$left"; then keep_old "$left of the $on lines that are on would be left out, more than one in $LEFT_OUT_SHARE; $lift"; fi
if ! test_set; then
    show_output "$work/output"
    keep_old "suricata -T refuses the new set"
fi
if [ "$failed" -gt 0 ]; then echo "suricata rules: Suricata does not load $failed of the $written others"; fi
if too_many "$((left + failed))"; then keep_old "Suricata would not load $((left + failed)) of the $on lines that are on, more than one in $LEFT_OUT_SHARE; $lift"; fi
fetched="$(count_lines "$ON.*msg:\"ET " "$new")"
[ "$fetched" -gt 0 ] || keep_old "the new set holds no ET rule that is on"
if [ -e "$ACCEPT" ]; then previous=0; fi
[ $((fetched * 2)) -ge "$previous" ] ||
    keep_old "the new set holds $fetched ET rules that are on, fewer than half of the $previous before; $lift"

if [ "$first" = true ]; then
    copy_whole "$new" "$RULES" "$RULES.ostyr-new"
    rm -f -- "$COPY"
    echo "suricata rules: a first set is placed, $fetched ET rules on"
    exit 0
fi
if [ "$touched" = false ] && [ -e "$RULES" ]; then copy_whole "$RULES" "$COPY" "$COPY.new"; fi
placed=true
copy_whole "$new" "$RULES" "$RULES.ostyr-new"
touched=true
load_rules || keep_old "no line of this reload in $LOG"
wanted="$(count_lines "$ON" "$RULES")"
if [ "$previous" -gt "$wanted" ]; then wanted="$previous"; fi
{ [ "$loaded" -gt 0 ] && [ $((loaded * 2)) -ge "$wanted" ]; } || keep_old "Suricata loaded $loaded rules, fewer than half of $wanted"

rm -f -- "$COPY" "$ACCEPT" "$UPDATED.new"
date +%s >"$UPDATED.new"
chmod 0644 "$UPDATED.new"
mv -fT -- "$UPDATED.new" "$UPDATED"
echo "suricata rules: refreshed, $fetched ET rules on, $loaded rules loaded"
JOB
}

# The sandbox of both services: nothing is writable but what each one says. A place that all may write (/dev/shm, /run/lock) counts too: a file left there served a later step.
# On systemd 255 and 257 /sys stays writable for root: the download is not root, and the job runs nothing of the archive. MemoryMax and LimitFSIZE bound a source that sends for ever.
sandbox_text() {
    cat <<'UNIT'
ProtectSystem=strict
ProtectHome=read-only
ReadOnlyPaths=/run
TemporaryFileSystem=/dev/shm:ro /dev/mqueue:ro
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
LimitFSIZE=512M
MemoryMax=3G
MemorySwapMax=0
OOMScoreAdjust=500
Nice=10
UNIT
}

job_service_text() {
    cat <<'UNIT'
# Written by suricata.sh: a rerun replaces this file.
[Unit]
Description=Ostyr: refresh the rules of Suricata
Wants=network-online.target
After=network-online.target suricata.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ostyr-suricata-rules
TimeoutStartSec=15min
StateDirectory=ostyr-suricata-rules
StateDirectoryMode=0755
RuntimeDirectory=ostyr-suricata
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ReadWritePaths=/var/lib/suricata
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
UNIT
    sandbox_text
}

# The download, apart: a user without rights, whom systemd makes for the run. It writes in its private /tmp only; the job's two files are opened by systemd, before the user changes.
fetch_service_text() {
    cat <<'UNIT'
# Written by suricata.sh: a rerun replaces this file. Only ostyr-suricata-rules.service starts it, and judges what it leaves.
[Unit]
Description=Ostyr: download the rules of Suricata, as a user without rights
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ostyr-suricata-rules fetch
TimeoutStartSec=10min
DynamicUser=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
RemoveIPC=yes
StandardInput=file:/var/lib/ostyr-suricata-rules/fetch-input.tar
StandardOutput=file:/var/lib/ostyr-suricata-rules/fetched.rules
StandardError=journal
UNIT
    sandbox_text
}

job_timer_text() {
    cat <<'UNIT'
# Written by suricata.sh: a rerun replaces this file.
[Unit]
Description=Ostyr: refresh the rules of Suricata every day

[Timer]
OnCalendar=daily
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
}

# place_job_file <file> <mode>: the content of standard input, only when it differs. job_changed tells.
place_job_file() {
    if is_present "$1"; then check_root_file "$1"; fi
    make_temporary "$AGENT_CONF_DIR" ostyr-suricata
    cat >"$MADE_TEMPORARY"
    chmod "$2" "$MADE_TEMPORARY"
    if cmp -s "$MADE_TEMPORARY" "$1" && [ "0$(stat -c %a "$1")" = "$2" ]; then return 0; fi
    mv -fT "$MADE_TEMPORARY" "$1"
    job_changed=true
}

# The rule of the flow file, outside /etc/logrotate.d: the daily run of logrotate is too rare for it. No compression: at 1 GB a minute it would not end in time.
flow_rule_text() {
    cat <<'RULE'
# Written by suricata.sh: a rerun replaces this file. ostyr-suricata-flow.service runs it every minute.
/var/log/suricata/eve-flow.json {
    size 50M
    rotate 1
    nodateext
    missingok
    notifempty
    nocopytruncate
    create
    nocompress
    prerotate
        /usr/bin/systemctl kill --signal=CONT suricata.service
    endscript
    postrotate
        /usr/bin/systemctl kill --signal=HUP suricata.service
    endscript
}
RULE
}

# The job of the flow file. The stopper is a null device in place of the file: Suricata goes on, its alerts too, without a restart, and the agent, which reads a regular file only, tells the platform
# that lines are missing. A link to /dev/null would not do: Suricata sets the mode of what it opens, and the machine's /dev/null would become 0640.
flow_job_text() {
    cat <<'JOB' | sed "s#^readonly ROOT=\$#readonly ROOT=$DEST#"
#!/bin/bash -p
# Written by suricata.sh: a rerun replaces this file. ostyr-suricata-flow.service runs it once a minute.
# eve-flow.json is a feed of the agent: over 50 MB it is renamed to eve-flow.json.1, whose former content goes. With less than 2 GB free it is switched off, with 3 GB on again.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 027

readonly ROOT=
readonly SYSTEMCTL_PROGRAM="$ROOT/usr/bin/systemctl"
readonly LOGROTATE_PROGRAM="$ROOT/usr/sbin/logrotate"
readonly DF_PROGRAM="$ROOT/usr/bin/df"
readonly LOG_DIR="$ROOT/var/log/suricata"
readonly FLOW="$LOG_DIR/eve-flow.json"
readonly STOPPER="$LOG_DIR/.eve-flow.stopper"
readonly RULE="$ROOT/etc/ostyr/suricata-flow.logrotate"
readonly STATUS="$ROOT/var/lib/ostyr-suricata-flow/logrotate.status"
readonly STOP_KB=2097152
readonly BACK_KB=3145728

fail() {
    echo "suricata flow: $1" >&2
    exit 1
}

# reopen: Suricata opens its files again at its next line. When it does not run there is nobody to ask.
reopen() {
    if "$SYSTEMCTL_PROGRAM" is-active --quiet suricata.service; then "$SYSTEMCTL_PROGRAM" kill --signal=HUP suricata.service || fail "Suricata cannot be asked to open $FLOW again"; fi
}

{ [ -d "$LOG_DIR" ] && [ ! -L "$LOG_DIR" ] && [ "$(stat -c %u "$LOG_DIR")" -eq 0 ] && [ $((8#$(stat -c %a "$LOG_DIR") & 8#022)) -eq 0 ]; } || fail "$LOG_DIR is not a root directory closed to group and other writes"
if [ -L "$FLOW" ]; then fail "$FLOW is a symbolic link"; fi
free="$("$DF_PROGRAM" -k --output=avail -- "$LOG_DIR" | tail -n 1 | tr -d ' ')"
[[ "$free" =~ ^[0-9]+$ ]] || fail "the free space of $LOG_DIR cannot be read"

if [ -c "$FLOW" ]; then
    if [ "$free" -ge "$BACK_KB" ]; then
        rm -f -- "$FLOW"
        reopen
        echo "suricata flow: $((free / 1024)) MB free: eve-flow.json is written again"
    fi
elif [ "$free" -lt "$STOP_KB" ]; then
    rm -f -- "$STOPPER"
    mknod -m 0640 "$STOPPER" c 1 3
    mv -fT -- "$STOPPER" "$FLOW"
    reopen
    rm -f -- "$FLOW.1"
    fail "only $((free / 1024)) MB free in $LOG_DIR: eve-flow.json is switched off, the addresses this machine talks to are not seen until $((BACK_KB / 1024)) MB are free"
elif { [ -f "$FLOW" ] || [ ! -e "$FLOW" ]; } && "$SYSTEMCTL_PROGRAM" is-active --quiet suricata.service; then
    # The file is gone, or the renamed one was written after the new one was made: Suricata missed the signal, and would fill a file that nothing bounds and the agent does not read.
    if [ ! -e "$FLOW" ] || [ "$FLOW.1" -nt "$FLOW" ]; then reopen; fi
    "$LOGROTATE_PROGRAM" -s "$STATUS" "$RULE" || fail "logrotate failed"
fi
JOB
}

flow_service_text() {
    cat <<'UNIT'
# Written by suricata.sh: a rerun replaces this file.
[Unit]
Description=Ostyr: bound the flow file of Suricata
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ostyr-suricata-flow
TimeoutStartSec=50
StateDirectory=ostyr-suricata-flow
StateDirectoryMode=0755
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ReadWritePaths=-/var/log/suricata
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_MKNOD
UNIT
}

# A minute after the end of the last run, never sooner: the agent misses a file that is made and gone within 10 seconds, without a word.
flow_timer_text() {
    cat <<'UNIT'
# Written by suricata.sh: a rerun replaces this file.
[Unit]
Description=Ostyr: bound the flow file of Suricata every minute

[Timer]
OnActiveSec=60
OnUnitInactiveSec=60
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT
}

# place_flow_guard: before Suricata writes the first line of the flow file.
place_flow_guard() {
    local before="$job_changed" changed
    job_changed=false
    check_root_dir "$UNIT_DIR"
    check_root_dir "$JOB_DIR"
    if is_present "$FLOW_STATE_DIR"; then check_root_dir "$FLOW_STATE_DIR"; fi
    place_job_file "$FLOW_RULE" 0644 < <(flow_rule_text)
    place_job_file "$FLOW_JOB" 0755 < <(flow_job_text)
    place_job_file "$UNIT_DIR/$FLOW_SERVICE" 0644 < <(flow_service_text)
    place_job_file "$UNIT_DIR/$FLOW_TIMER" 0644 < <(flow_timer_text)
    changed="$job_changed"
    job_changed="$before"
    if [ "$changed" = true ]; then "$SYSTEMCTL_PROGRAM" daemon-reload || fail "systemctl daemon-reload failed"; fi
    enable_timer "$FLOW_TIMER" "$changed"
}

# enable_timer <timer> <true when its files changed>
enable_timer() {
    "$SYSTEMCTL_PROGRAM" enable "$1" >/dev/null 2>&1 || fail "systemctl enable $1 failed"
    if [ "$2" = true ] || ! "$SYSTEMCTL_PROGRAM" is-active --quiet "$1"; then "$SYSTEMCTL_PROGRAM" restart "$1" || fail "systemctl restart $1 failed"; fi
    { "$SYSTEMCTL_PROGRAM" is-enabled --quiet "$1" && "$SYSTEMCTL_PROGRAM" is-active --quiet "$1"; } || fail "$1 is not enabled and active"
}

# place_job: the program and its units, the timer not enabled yet.
place_job() {
    check_root_dir "$UNIT_DIR"
    check_root_dir "$JOB_DIR"
    if is_present "$STATE_DIR"; then check_root_dir "$STATE_DIR"; fi
    place_job_file "$JOB" 0755 < <(rules_job_text)
    place_job_file "$UNIT_DIR/$JOB_SERVICE" 0644 < <(job_service_text)
    place_job_file "$UNIT_DIR/$FETCH_SERVICE" 0644 < <(fetch_service_text)
    place_job_file "$UNIT_DIR/$JOB_TIMER" 0644 < <(job_timer_text)
    "$SYSTEMCTL_PROGRAM" daemon-reload || fail "systemctl daemon-reload failed"
}

# first_fetch: no ET rule is there. The job downloads, looks, tests and places the set; it takes the lock of this script, which is let go meanwhile.
first_fetch() {
    local started
    [ -x "$SURICATA_UPDATE_PROGRAM" ] || fail "$RULES_FILE holds no ET rule and $SURICATA_UPDATE_PROGRAM is missing, suricata.yaml is unchanged"
    [ -x "$SYSTEMCTL_PROGRAM" ] || fail "$RULES_FILE holds no ET rule and they are fetched by a service only, but $SYSTEMCTL_PROGRAM is missing, suricata.yaml is unchanged"
    place_job
    if is_present "$FIRST_FETCH"; then check_root_file "$FIRST_FETCH"; fi
    if [ ! -d "$STATE_DIR" ]; then mkdir -m 0755 -- "$STATE_DIR"; fi
    temporary_files+=("$FIRST_FETCH")
    rm -f -- "$FIRST_FETCH"
    (umask 077 && : >"$FIRST_FETCH")
    started="$(date +%s)"
    echo "rules: a first download runs now, 15 minutes at most"
    exec 9>&-
    if ! "$SYSTEMCTL_PROGRAM" start "$JOB_SERVICE"; then
        "$JOURNALCTL_PROGRAM" --sync >/dev/null 2>&1 || true
        "$JOURNALCTL_PROGRAM" -q -o cat -n "$TEST_LOG_LINES" --since "@$started" -u "$JOB_SERVICE" -u "$FETCH_SERVICE" -t "${JOB##*/}" >&2 || echo "note: journalctl -u $JOB_SERVICE failed" >&2
        fail "the first download of the ET Open rules failed, suricata.yaml is unchanged: run again (journalctl -u $JOB_SERVICE -u $FETCH_SERVICE)"
    fi
    take_lock -w "$LOCK_SECONDS"
    has_et_rules || fail "the first download left no ET rule in $RULES_FILE, suricata.yaml is unchanged"
}

# render_conf reads the file twice: the first pass notes which eve-log blocks are the flow output, because a block is rewritten line by line before its name is known.
render_conf() {
    awk -v iface="$interface" -v flow_line="$FLOW_LINE" -v flow_block="$FLOW_BLOCK" -v flow_on="$flow_on" '
        function fail_awk(text) { print "agent-linux-suricata: " text > "/dev/stderr"; failed = 1 }
        FNR == 1 { pass++; block = 0; inside = 0 }
        /^  - / || /^[^ #]/ { inside = ($0 ~ /^  - eve-log:/); if (inside) block++ }
        pass == 1 { if (inside && $0 == flow_line) { ours[block] = 1; has_flow = 1 } next }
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
            if (in_eve && (block in ours)) in_eve = 0
            if (in_eve && ++eve_seen == 1 && flow_on == "true" && !has_flow) print flow_block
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
        }' mode="$EVE_MODE" "$CONF" "$CONF"
}

stream_memcap() {
    local i memory
    memory="$(awk '/^MemTotal:/ { print int($2 / 1024) }' "$PROC_DIR/meminfo")"
    for ((i = 0; i < ${#MEMCAPS[@]}; i += 2)); do
        if [ "${memory:-0}" -ge "${MEMCAPS[i]}" ]; then
            echo "${MEMCAPS[i + 1]}"
            return 0
        fi
    done
}

# set_memcap: stream.memcap when it is absent or one of our values (64mb is the package's too). Another one is the owner's.
set_memcap() {
    local value found
    value="$(stream_memcap)"
    found="$(awk '/^[^ #]/ { on = /^stream:/ } on && /^  memcap[ \t]*:/ { sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t]+#.*$/, ""); print }' "$new_conf")"
    if [ -n "$found" ] && [[ ! "$found" =~ ^(64|128|256|512)\ ?(mb|MiB)$ ]]; then
        echo "note: stream.memcap of $CONF is yours and is kept: this script would write $value on this machine"
        return 0
    fi
    make_temporary "$CONF_DIR" suricata.yaml
    awk -v value="$value" '
        /^[^ #]/ { on = /^stream:/ }
        FNR == 1 { pass++ }
        pass == 1 { if (on) { section = 1; if (/^  memcap[ \t]*:/) there = 1 } next }
        on && /^  memcap[ \t]*:/ { sub(/:[ \t]*[0-9]+ ?[A-Za-z]+/, ": " value) }
        { print }
        on && /^stream:/ && !there { print "  memcap: " value }
        END { if (!section) { print "stream:"; print "  memcap: " value } }' "$new_conf" "$new_conf" >"$MADE_TEMPORARY"
    new_conf="$MADE_TEMPORARY"
}

render_new_conf() {
    conf_mode="$(stat -c %a "$CONF")"
    make_temporary "$CONF_DIR" suricata.yaml
    new_conf="$MADE_TEMPORARY"
    render_conf >"$new_conf" || fail "suricata.yaml has a layout this script does not edit, suricata.yaml is unchanged (suricata may already be installed)"
}

has_et_rules() {
    [ -f "$RULES_FILE" ] && grep -q 'msg:"ET ' "$RULES_FILE"
}

# The lock was let go during the download: every file is checked and read again.
render_new_conf
if ! has_et_rules; then
    first_fetch
    check_files
    render_new_conf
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

# pin_block <section> <child> <lines>: in suricata.yaml, the lines are the only allow-* ones of <section>: <child>:. What is missing is added.
pin_block() {
    make_temporary "$CONF_DIR" suricata.yaml
    awk -v section="$1:" -v child="  $2:" -v lines="$3" '
        function starts(text) { return substr($0, 1, length(text)) == text }
        FNR == 1 { pass++ }
        /^[^ #]/ { in_section = starts(section); in_child = 0 }
        in_section && /^  [^ #]/ { in_child = starts(child) }
        pass == 1 { if (in_section) has_section = 1; if (in_child) has_child = 1; next }
        in_child && /^    allow-(absolute-filenames|write|rules)[ \t]*:/ { next }
        { print }
        in_section && starts(section) && !has_child { print child; print lines }
        in_child && starts(child) { print lines }
        END { if (!has_section) { print section; print child; print lines } }' "$new_conf" "$new_conf" >"$MADE_TEMPORARY"
    new_conf="$MADE_TEMPORARY"
}

# pin_rule_rights: root loads rules from the network every day. A rule runs no Lua, names no absolute path and writes no file. Suricata itself says whether it read that.
pin_rule_rights() {
    local dump key
    pin_block datasets rules $'    allow-absolute-filenames: false\n    allow-write: false'
    pin_block security lua '    allow-rules: false'
    dump="$("$SURICATA_PROGRAM" --dump-config -c "$new_conf" 2>/dev/null)" || dump=""
    for key in datasets.rules.allow-absolute-filenames datasets.rules.allow-write security.lua.allow-rules; do
        grep -qxF "$key = false" <<<"$dump" || fail "Suricata does not read $key = false from the new configuration, $CONF is unchanged"
    done
}

name_rules_file
set_memcap
pin_rule_rights
if ! grep -Eq '^[^#]*suricata[.]rules' "$new_conf"; then
    echo "warning: rule-files of $CONF does not name $RULES_NAME: the ET Open rules in $RULES_TEXT may not be loaded" >&2
fi
chmod "$conf_mode" "$new_conf"
make_temporary "$CONF_DIR" suricata-test
test_log="$MADE_TEMPORARY"

# conf_accepted: a rule that this Suricata does not know makes suricata -T end 1, though the service runs with the others and the job has judged the set. That alone is let through:
# the log counts such rules, half of them at most, no file of rules is missing, and the same configuration without any rule is good.
conf_accepted() {
    local line good bad
    if "$SURICATA_PROGRAM" -T -c "$new_conf" -v >"$test_log" 2>&1; then return 0; fi
    if grep -aqE "${TEST_LINE_START}No rule files match" "$test_log"; then return 1; fi
    line="$(grep -aoE "${TEST_LINE_START}[0-9]+ rule files processed[.] [0-9]+ rules successfully loaded, [0-9]+ rules failed" "$test_log" | tail -n 1)" || return 1
    line="${line#*processed. }"
    good="${line%% *}"
    bad="${line#*loaded, }"
    bad="${bad%% *}"
    { [ "$bad" -gt 0 ] && [ "$good" -ge "$bad" ]; } || return 1
    make_temporary "$CONF_DIR" suricata-test
    "$SURICATA_PROGRAM" -T -c "$new_conf" -S "$MADE_TEMPORARY" >>"$test_log" 2>&1 || return 1
    echo "note: Suricata does not load $bad of $((good + bad)) rules (suricata -T -v names them)"
}

if ! conf_accepted; then
    tail -n "$TEST_LOG_LINES" "$test_log" >&2
    fail "suricata -T refused the new configuration, $CONF is unchanged"
fi

if [ "$flow_on" = true ]; then
    { [ -x "$SYSTEMCTL_PROGRAM" ] && [ -x "$LOGROTATE_PROGRAM" ]; } ||
        fail "$CONF writes $FLOW_NAME, and without $SYSTEMCTL_PROGRAM and $LOGROTATE_PROGRAM nothing bounds it: remove that eve-log block or install them, suricata.yaml is unchanged"
    place_flow_guard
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
    refuse_link "$FLOW_FILE"
    if [ -f "$FLOW_FILE" ]; then
        chown root:root "$FLOW_FILE"
        chmod "0$EVE_MODE" "$FLOW_FILE"
    fi
fi

# add_agent_section <key> <our lines> <path of its file>: only when linux.yaml has no such key.
add_agent_section() {
    if grep -Eq "^[\"']?$1[\"']? *:" "$AGENT_CONF"; then
        echo "agent settings: the existing $1 section of $AGENT_CONF was kept (check its eve_path is $3)"
    else
        make_temporary "$AGENT_CONF_DIR" linux.yaml
        { cat "$AGENT_CONF"; if [ -n "$(tail -c 1 "$AGENT_CONF")" ]; then echo; fi; printf '%s\n' "$2"; } >"$MADE_TEMPORARY"
        place_agent_conf "$MADE_TEMPORARY"
        echo "agent settings: $1 section added to $AGENT_CONF (the agent applies it by live reload)"
    fi
}

add_agent_section suricata "$AGENT_SECTION" "$EVE_PATH_TEXT"
if [ "$flow_on" = true ] && [ "$remote_known" = true ]; then add_agent_section remote_addresses "$REMOTE_SECTION" "$FLOW_PATH_TEXT"; fi

file_newer_than_service() {
    local started started_epoch
    [ -f "$1" ] || return 1
    started="$("$SYSTEMCTL_PROGRAM" show --property=ActiveEnterTimestamp --value "$SERVICE_NAME")"
    started_epoch="$(date -d "$started" +%s)" || return 0
    [ "$(stat -c %Y "$1")" -gt "$started_epoch" ]
}

# The daily job reloads the rules without a restart, and its date file is then the newer one.
rules_not_loaded() {
    file_newer_than_service "$RULES_FILE" && ! [ "$UPDATED_FILE" -nt "$RULES_FILE" ]
}

if [ -x "$SYSTEMCTL_PROGRAM" ]; then
    "$SYSTEMCTL_PROGRAM" enable "$SERVICE_NAME" >/dev/null 2>&1 || fail "systemctl enable $SERVICE_NAME failed"
    if [ "$conf_changed" = true ] || [ "$rules_fetched" = true ] || ! "$SYSTEMCTL_PROGRAM" is-active --quiet "$SERVICE_NAME" || file_newer_than_service "$CONF" || rules_not_loaded; then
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
# ostyr-suricata-flow.timer does this every minute. Named here so that the package's rule leaves it alone; only logrotate -f rotates it by this block.
/var/log/suricata/eve-flow.json {
    ignoreduplicates
    size 1000G
    rotate 1
    nodateext
    missingok
    notifempty
    nocopytruncate
    create
    nocompress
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
    awk '/duplicate log entry for \/var\/log\/suricata\/eve(-flow)?[.]json$/ && !/^suricata:[0-9]+ ignore / { found = 1 } END { exit !found }' <<<"$1"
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
    if [ -d "$LOG_DIR" ] && [ "$flow_on" = true ] && [ ! -e "$FLOW_FILE" ]; then (umask 027 && : >>"$FLOW_FILE"); fi
    place_log_rule
    report="$("$TIMEOUT_PROGRAM" "$LOGROTATE_SECONDS" "$LOGROTATE_PROGRAM" -d "$LOGROTATE_CONF" 2>&1 </dev/null)" || status=$?
    if [ "$status" -eq "$TIMED_OUT_STATUS" ]; then withdraw_rule "logrotate -d gave no answer in $LOGROTATE_SECONDS seconds"; fi
    if named_twice "$report"; then
        keep_operator_rule "logrotate sees two rules for eve.json or eve-flow.json (logrotate -d $LOGROTATE_CONF names the files)"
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

name_other_refreshers() {
    local path
    for path in "$DEST"/etc/crontab "$DEST"/etc/cron.*/* "$DEST"/var/spool/cron/crontabs/* "$UNIT_DIR"/*.service "$DEST"/usr/lib/systemd/system/*.service; do
        if [ -f "$path" ] && [ "$path" != "$UNIT_DIR/$JOB_SERVICE" ] && grep -aqw suricata-update "$path"; then echo "note: $path runs suricata-update too: it is left alone"; fi
    done
}

job_installed=false
if [ -x "$SURICATA_UPDATE_PROGRAM" ] && [ -x "$SYSTEMCTL_PROGRAM" ]; then
    place_job
    enable_timer "$JOB_TIMER" "$job_changed"
    echo "rules: refreshed every day by $JOB_TIMER"
    name_other_refreshers
    job_installed=true
fi

flows=off
if [ "$flow_on" = true ]; then flows="$FLOW_PATH_TEXT"; fi
echo "suricata: interface=$interface alerts=$EVE_PATH_TEXT flows=$flows mode=$EVE_MODE (Suricata keeps running as root, as the agent requires)"
if is_flow_stopper "$FLOW_FILE"; then
    echo "warning: $FLOW_PATH_TEXT is switched off since the disk had less than 2 GB free: the addresses this machine talks to are not seen until 3 GB are free (journalctl -u $FLOW_SERVICE)" >&2
elif [ "$flow_on" = true ] && [[ "$(<"$CONF")"$'\n' != *$'\n'"$FLOW_BLOCK"$'\n'* ]]; then
    echo "note: the eve-log output $FLOW_NAME of $CONF is not as this script writes it: it was kept as it is"
fi

stream_rules_on() {
    [ -f "$RULES_FILE" ] && grep -aqE '^[^#].*msg:"SURICATA STREAM ' "$RULES_FILE"
}

refresh_wanted() {
    [ ! -e "$UPDATED_FILE" ] || { { [ "$list_changed" = true ] || [ "$DISABLE_LIST" -nt "$RULES_FILE" ]; } && stream_rules_on; }
}

# The last act: the job takes the lock of this script, which must be free. Its failure undoes nothing.
if [ "$job_installed" = true ] && refresh_wanted; then
    exec 9>&-
    echo "rules: a first refresh runs now, 15 minutes at most"
    if "$SYSTEMCTL_PROGRAM" start "$JOB_SERVICE"; then
        echo "rules: refreshed and loaded"
    else
        echo "warning: the refresh of the rules failed (journalctl -u $JOB_SERVICE): Suricata keeps the rules it has, and the next daily run tries again" >&2
    fi
fi
if stream_rules_on; then
    echo "note: SURICATA STREAM rules are on: one large upload can delay the alerts that follow it. The next daily run turns them off, unless your enable.conf or update.yaml says otherwise" >&2
fi
