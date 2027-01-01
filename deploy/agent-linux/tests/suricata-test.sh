#!/bin/bash -p
# Usage: deploy/agent-linux/tests/suricata-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# R01N: checks of suricata.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with stub suricata, suricata-update, apt-get and systemctl, and a stock-shaped
# MUTANTS=<regex> picks mutants by their description.
# suricata.yaml. R01CL3H: the stub logrotate prints a canned report on stderr, as the real tool does, without our pattern line while the rule is absent, taken from the real tool (3.21; 3.22, whose pattern line differs; 3.19, which lacks ignoreduplicates). FILE_SCRIPT points the checks at a mutated copy, which must fail named checks; `mutants` runs the mutants and expects each to be caught.
# R01IN5D: the stub suricata reads rule-files as the real one does (6.0.1, 7.0.3, 7.0.10: one missing file refuses the whole test); suricata-debian11.yaml and suricata-debian13.yaml are the
# files of the packages 1:6.0.1-3+deb11u1 and 1:7.0.10-1+deb13u4 without any comment. CHECK_ONLY runs one named check, FAIL_FAST stops at the first red one. In a lab VM only: an empty prefix in a mutant acts on the real root.
# R01AV8A, R01AZ5: the stub systemctl runs the installed job as systemd does and answers a reload with the lines of the real log ($HARNESS/log-as: 6.0 or 7.0). The stub suricata-update
# writes the set in $HARNESS/new-set and reads disable.conf, then enable.conf, as 1.2.1, 1.3.0 and 1.3.4 do. The job is $JOB, as suricata.sh wrote it.
# The fetch service runs in a mount namespace made from its own unit file: with ProtectSystem=strict all of the scratch root is read-only but for its ReadWritePaths, PrivateTmp is an empty /tmp, DynamicUser is
# uid 64161 without groups, and the two files of its standard input and output are opened before. That user must reach the checkout: never put it in /root.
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
    if [[ $description == mutant* && ! $description =~ ${MUTANTS:-.} ]]; then return 0; fi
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
setpriv --reuid 64161 --regid 64161 --clear-groups test -x "$HARNESS" || { echo "suricata-test.sh needs a checkout that every account can enter" >&2; exit 1; }
readonly ROOT="$HARNESS/root"
readonly CONF="$ROOT/etc/suricata/suricata.yaml"
readonly AGENT_CONF="$ROOT/etc/ostyr/linux.yaml"
readonly EVE="$ROOT/var/log/suricata/eve.json"
readonly CALLS="$HARNESS/calls"
readonly RULES="$ROOT/var/lib/suricata/rules/suricata.rules"
readonly RULES_HOME="$ROOT/var/lib/suricata/rules"
readonly STATE="$ROOT/var/lib/ostyr-suricata-rules"
readonly UNITS="$ROOT/etc/systemd/system"
readonly JOB="$ROOT/usr/local/sbin/ostyr-suricata-rules"
readonly FETCH_INPUT="$STATE/fetch-input.tar"
readonly FETCHED="$STATE/fetched.rules"
readonly UPDATE_CALL="suricata-update --now --no-test --no-reload -D @/data -o @/rules"
readonly LIST="$ROOT/etc/suricata/disable.conf"
readonly ENABLE_LIST="$ROOT/etc/suricata/enable.conf"
readonly SURICATA_LOG="$ROOT/var/log/suricata/suricata.log"
readonly STREAM_LINE='re:msg:"SURICATA STREAM\s'
readonly RULES_DIR="$ROOT/etc/logrotate.d"
readonly FLOW="$ROOT/var/log/suricata/eve-flow.json"
readonly FLOW_JOB="$ROOT/usr/local/sbin/ostyr-suricata-flow"
readonly FLOW_RULE="$ROOT/etc/ostyr/suricata-flow.logrotate"
readonly FLOW_STATE="$ROOT/var/lib/ostyr-suricata-flow"
readonly FLOW_PLACED=("$FLOW_JOB" "$FLOW_RULE" "$UNITS/ostyr-suricata-flow.service" "$UNITS/ostyr-suricata-flow.timer")
readonly AGENT_PROGRAM="$ROOT/usr/local/bin/ostyr-agent-linux"
readonly FLOW_BLOCK=$'  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: eve-flow.json\n      filemode: 640\n      types:\n        - flow'
readonly REMOTE_SECTION=$'remote_addresses:\n  enabled: true\n  eve_path: /var/log/suricata/eve-flow.json'
readonly PACKAGE_RULE="$RULES_DIR/suricata"
readonly LOG_RULE="$RULES_DIR/ostyr-suricata"
readonly REPORT="$HARNESS/report"
readonly PROBE_LINE='        /usr/bin/systemctl kill --signal=CONT suricata.service'
readonly REOPEN_LINE='        /usr/bin/systemctl kill --signal=HUP suricata.service'
readonly PATTERN_LINE='rotating pattern: /var/log/suricata/eve.json  weekly (14 rotations)'
readonly PATTERN_LINE_322='rotating pattern: /var/log/suricata/eve.json weekly empty log files are not rotated, log files >= 104857600 are rotated earlier, (14 rotations), old logs are removed'
readonly WARNING_TAIL="Ostyr's rule is not installed; if that rule uses copytruncate, alerts are lost at each rotation and not counted"
readonly LEFTOVERS=(/etc/suricata/.suricata.yaml.Ab12cd /etc/suricata/.suricata.yaml.Ab12cd.update /etc/suricata/.suricata-test.xY34zz /etc/suricata/suricata.yaml.ostyr-orig.new
    /var/lib/ostyr-suricata-flow/logrotate.status /var/lib/ostyr-suricata-flow/logrotate.status.tmp /var/log/suricata/eve-flow.json.1 /etc/ostyr/.ostyr-suricata.Q1w2e3 /etc/ostyr/.linux.yaml.9aB8c7 /etc/suricata/.disable.conf.Zz9xY1 /var/lib/ostyr-suricata-rules/updated.new
    /var/lib/ostyr-suricata-rules/previous.rules.new /var/lib/ostyr-suricata-rules/accept-fewer /var/lib/ostyr-suricata-rules/first-fetch
    /var/lib/ostyr-suricata-rules/fetch-input.tar /var/lib/ostyr-suricata-rules/fetched.rules /var/lib/suricata/rules/suricata.rules.ostyr-new
    /var/lib/systemd/timers/stamp-ostyr-suricata-rules.timer)
readonly OWNER_FILES=(/etc/suricata/.suricata.yaml.Ab12cde /etc/suricata/my.suricata.yaml.Ab12cd /etc/suricata/suricata.yaml.ostyr-orig.new2 /etc/logrotate.d/ostyr-suricata.bak
    /etc/logrotate.d/my-ostyr-suricata /etc/ostyr/.linux.yaml.old /etc/ostyr/linux.yaml.Ab12cd /etc/ostyr/.linux.yaml.Ab12cd.update /etc/suricata/local.yaml
    /etc/systemd/system/my-rules.timer /etc/systemd/system/my-ostyr-suricata-rules.timer /usr/local/sbin/ostyr-suricata-rules.old /etc/suricata/enable.conf
    /var/log/suricata/eve-flow.json.2 /var/log/suricata/eve.json /etc/ostyr/suricata-flow.logrotate.old /etc/systemd/system/my-ostyr-suricata-flow.timer)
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
$PROBE_LINE
    endscript
    postrotate
$REOPEN_LINE
    endscript
}
RULE
}

report_ours() {
    printf '%s\n' 'reading config file ostyr-suricata' 'reading config file suricata' 'suricata:1 ignore duplicate log entry for /var/log/suricata/eve-flow.json' \
        'suricata:1 ignore duplicate log entry for /var/log/suricata/eve.json' "$PATTERN_LINE" 'rotating pattern: /var/log/suricata/eve-flow.json  1073741824000 bytes (4 rotations)' >"$REPORT"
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

# The two agents say what the real ones said of the same file (measured in the lab R01LG4BT, a program with the section and one without it).
make_agents() {
    cat >"$HARNESS/agents/new" <<STUB
#!/bin/bash
echo "agent \$# \$(env | grep -vc '^\(PWD\|SHLVL\|_\)=')" >>"$CALLS"
echo "ostyr-agent-linux: \$(sed -n 's/^agent_file: //p' "\$1"): cannot access: No such file or directory (os error 2)" >&2
exit 1
STUB
    cat >"$HARNESS/agents/old" <<STUB
#!/bin/bash
echo "ostyr-agent-linux: \$1:5:1: at \\\`.\\\`: unknown field, expected one of \\\`agent_file\\\`, \\\`export_path\\\`, \\\`cursor_file\\\`, \\\`suricata\\\`" >&2
exit 1
STUB
    chmod 0755 "$HARNESS/agents/new" "$HARNESS/agents/old"
}

make_root() {
    rm -rf "$ROOT"
    mkdir -p "$ROOT/usr/local/bin" "$ROOT/proc" "$ROOT/etc/suricata" "$ROOT/etc/ostyr" "$ROOT/usr/bin" "$ROOT/usr/sbin" "$RULES_DIR" "$ROOT/var/log/suricata" "$ROOT/sys/class/net/eth0" "$ROOT/var/lib/suricata/rules" "$ROOT/run" \
        "$UNITS" "$ROOT/usr/local/sbin" "$ROOT/var/lib/systemd/timers"
    chmod -R 0755 "$ROOT"
    mkdir -p "$HARNESS/agents"
    make_agents
    cp "$HARNESS/agents/new" "$AGENT_PROGRAM"
    echo 'MemTotal:        4008172 kB' >"$ROOT/proc/meminfo"
    printf '#!/bin/bash\necho "    Avail"\ncat "%s"\n' "$HARNESS/free-kb" >"$ROOT/usr/bin/df"
    printf '#!/bin/bash\ncat "%s"\n' "$HARNESS/mount-options" >"$ROOT/usr/bin/findmnt"
    chmod 0755 "$ROOT/usr/bin/df" "$ROOT/usr/bin/findmnt"
    echo 9000000 >"$HARNESS/free-kb"
    echo rw,relatime,discard,errors=remount-ro,commit=30 >"$HARNESS/mount-options"
    echo 0 >"$HARNESS/agent-pid"
    cp "$STOCK" "$CONF"
    chmod 0644 "$CONF"
    printf '%s' "$AGENT_BASE" >"$AGENT_CONF"
    : >"$CALLS"
    chmod 0666 "$CALLS"
    cat >"$ROOT/usr/bin/suricata" <<STUB
#!/bin/bash
echo "suricata \$*" >>"$CALLS"
if [ "\$1" = --dump-config ]; then
    [ ! -f "$HARNESS/dump-fails" ] || exit 1
    awk '/^[^ #]/ { top = \$0; sub(/:.*/, "", top); child = "" } /^  [^ #-]/ { child = \$1; sub(/:.*/, "", child) }
        /^    allow-[a-z-]+: / { key = \$1; sub(/:/, "", key); print top "." child "." key " = " \$2 }' "\$3"
    exit 0
fi
[ ! -f "$HARNESS/t-fails" ] || exit 1
if [ "\$2" = -l ]; then
    if [ -f "$HARNESS/new-set-fails" ]; then echo 'E: detect: bad set'; exit 1; fi
    [ -f "$HARNESS/test-mode" ] || exit 0
    read -r status text <"$HARNESS/test-mode"
    if [ "\$(cat "$HARNESS/log-as")" = 7.0 ]; then start='[4618 - Suricata-Main] 2026-12-25 05:46:30 Info: detect: '; else start='25/12/2026 -- 05:46:28 - <Info> - '; fi
    if [ -n "\$text" ]; then echo "\${text//@/\$start}" >"\$3/suricata.log"; fi
    exit "\$status"
fi
if [ -f "$HARNESS/conf-says" ]; then
    if [ "\$4" = -S ]; then [ ! -f "$HARNESS/conf-bad" ] && [ -f "\$5" ] && [ ! -s "\$5" ]; exit; fi
    cat "$HARNESS/conf-says"
    exit 1
fi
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
place="\${HOME%/}"
echo "suricata-update \${*//"\$place"/@}" >>"$CALLS"
strict=no
out="$RULES"
data="$ROOT/var/lib/suricata"
off="$LIST"
on="$ENABLE_LIST"
settings="$ROOT/etc/suricata/update.yaml"
given=("\$@")
for ((i = 0; i < \${#given[@]}; i++)); do
    case "\${given[i]}" in --fail) strict=yes ;; -o) out="\${given[i + 1]}/suricata.rules" ;; -D) data="\${given[i + 1]}" ;; -c) settings="\${given[i + 1]}" ;; esac
done
if [ -f "\$settings" ]; then
    own="\$(sed -n 's/ #.*//; s/^disable-conf: //p' "\$settings")"
    if [ -n "\$own" ]; then off="\$own"; fi
    for file in \$(sed -n 's/^local: //p' "\$settings"); do [ -r "\$file" ] || echo "25/12/2026 -- 05:46:28 - <Error> -- Failed to open \$file: [Errno 13] Permission denied"; done
fi
for ((i = 0; i < \${#given[@]}; i++)); do
    case "\${given[i]}" in --disable-conf) off="\${given[i + 1]}" ;; --enable-conf) on="\${given[i + 1]}" ;; esac
done
if [ -e "\$off" ] && [ ! -r "\$off" ]; then printf 'Traceback (most recent call last):\n  a line of it\nPermissionError: [Errno 13] Permission denied: %s\n' "\$off" >&2; exit 1; fi
if [ -d "\$place/in" ]; then (cd "\$place" && find data/update in/suricata -type f -exec sha256sum {} +) | sed 's/^/given /' >>"$CALLS"; fi
if [ -f "$HARNESS/update-says" ]; then cat "$HARNESS/update-says"; exit "\$(cat "$HARNESS/update-status")"; fi
[ -n "\${IN_FETCH_UNIT:-}" ] || echo "suricata-update outside its unit" >>"$CALLS"
if [ -e "$STATE/first-fetch" ]; then echo "the request is still there" >>"$CALLS"; fi
mkdir -p "\${out%/*}" || exit 1
if [ -f "$HARNESS/update-121" ] && [ "\$strict" = yes ]; then echo 'suricata-update: error: unrecognized arguments: --fail' >&2; exit 2; fi
if [ -f "$HARNESS/update-fails" ]; then
    if [ -f "$HARNESS/stored-copy" ]; then
        echo '<Warning> -- Failed to fetch https://rules.example/SECRET-KEY/x.tar.gz, will use latest cached version: refused'
        [ "\$strict" = no ] || exit 1
        exit 0
    fi
    echo 'alert ip any any -> any any (msg:"SURICATA built-in"; sid:1;)' >"\$out"
    [ "\$strict" = no ] || exit 1
    exit 0
fi
turn() { # turn <list> <change of a rule that a line of the list matches>
    [ -f "\$1" ] || return 0
    mapfile -t lines <"\$1"
    for line in "\${lines[@]}"; do
        if [ "\${line#re:}" = "\$line" ]; then continue; fi
        pattern="\$(sed 's/ *\$//' <<<"\${line#re:}")"
        for number in \$(grep -anP "\$pattern" "\$out.tmp" | cut -d : -f 1); do sed -i "\${number}\$2" "\$out.tmp"; done
    done
}
# A file of the archive that a rule names: its path is taken from the data directory, ../ included, and a failure ends the tool.
if [ -f "$HARNESS/plants" ]; then
    mapfile -t names <"$HARNESS/plants"
    for name in "\${names[@]}"; do { mkdir -p "\$(dirname "\$data/\$name")" && echo planted >"\$data/\$name"; } || exit 1; echo "planted \$name" >>"$CALLS"; done
fi
if [ -f "$HARNESS/no-output" ]; then exit 0; fi
if [ -f "$HARNESS/output" ]; then
    case "\$(cat "$HARNESS/output")" in link) ln -s "$HARNESS/new-set" "\$out" ;; fifo) mkfifo "\$out" ;; directory) mkdir "\$out" ;; device) ln -s /dev/zero "\$out" ;; large) truncate -s 268435457 "\$out" ;; esac
    exit 0
fi
if [ -f "$HARNESS/new-set" ]; then cp "$HARNESS/new-set" "\$out.tmp"; else echo 'alert ip any any -> any any (msg:"ET TEST rule"; sid:2;)' >"\$out.tmp"; fi
turn "\$off" 's/^alert/# alert/'
turn "\$on" 's/^# alert/alert/'
mv "\$out.tmp" "\$out"
STUB
    # The lock is waited for: a child of a process substitution can hold it for a moment after the script has let it go.
    cat >"$ROOT/usr/bin/systemctl" <<STUB
#!/bin/bash
echo "systemctl \$*" >>"$CALLS"
case "\$*" in
    'show --property=MainPID --value ostyr-agent-linux.service') cat "$HARNESS/agent-pid"; exit 0 ;;
    *ostyr-suricata-flow.timer)
        case "\$1" in
            enable) touch "$HARNESS/flow-enabled" ;;
            restart) mkdir -p "$FLOW_STATE"; [ -f "$HARNESS/flow-refused" ] || touch "$HARNESS/flow-active" ;;
            disable) rm -f "$HARNESS/flow-enabled" "$HARNESS/flow-active" ;;
            is-enabled) [ -f "$HARNESS/flow-enabled" ] ;;
            is-active) [ -f "$HARNESS/flow-active" ] ;;
        esac
        exit ;;
    *ostyr-suricata-rules.timer)
        case "\$1" in
            enable) [ -f "$HARNESS/timer-refused" ] || touch "$HARNESS/timer-enabled" ;;
            restart) [ -f "$HARNESS/timer-refused" ] || touch "$HARNESS/timer-active" ;;
            disable) rm -f "$HARNESS/timer-enabled" "$HARNESS/timer-active" ;;
            is-enabled) [ -f "$HARNESS/timer-enabled" ] ;;
            is-active) [ -f "$HARNESS/timer-active" ] ;;
        esac
        exit ;;
    'start ostyr-suricata-rules.service')
        flock -w 10 "$ROOT/run/ostyr-suricata/lock" true || { echo "lock held" >>"$CALLS"; exit 1; }
        mkdir -p "$STATE"
        status=0
        "$JOB" >"$HARNESS/job.out" 2>&1 || status=\$?
        cat "$HARNESS/job.out" >>"$HARNESS/journal"
        if [ -f "$HARNESS/meanwhile" ]; then source "$HARNESS/meanwhile"; fi
        exit "\$status" ;;
    'start ostyr-suricata-rules-fetch.service')
        echo "input \$(stat -c '%a %u:%g' "$FETCH_INPUT")" >>"$CALLS"
        exec unshare --mount --propagation private "$HARNESS/in-unit" "$UNITS/ostyr-suricata-rules-fetch.service" "$JOB" fetch ;;
    'stop ostyr-suricata-rules-fetch.service')
        if [ -f "$HARNESS/at-stop" ]; then source "$HARNESS/at-stop"; fi
        exit 0 ;;
    'reload suricata.service') exec "$HARNESS/reload" ;;
esac
case "\$1" in restart|start) touch "$HARNESS/running"; date -u '+%a %Y-%m-%d %H:%M:%S UTC' >"$HARNESS/started" ;; esac
[ "\$1" != show ] || { cat "$HARNESS/started" 2>/dev/null || true; exit 0; }
[ "\$1" != is-active ] || [ -f "$HARNESS/running" ]
STUB
    cat >"$HARNESS/in-unit" <<STUB
#!/bin/bash
# in-unit <unit file> <program> [argument]: what systemd makes writable for it, a missing path ends it as systemd does.
set -e
unit="\$1"
shift
grep -qxF "ExecStart=\${1#"$ROOT"} \$2" "\$unit" || exit 203
mapfile -t writable < <(sed -n 's/^ReadWritePaths=//p' "\$unit")
# systemd opens the file of the output without cutting it, and before the mounts: a mount with a file open for writing cannot become read-only.
input="\$(sed -n 's/^StandardInput=file://p' "\$unit")"
output="\$(sed -n 's/^StandardOutput=file://p' "\$unit")"
exec 2>>"$HARNESS/journal"
if [ -n "\$input" ]; then exec <"$ROOT\$input"; else exec </dev/null; fi
if [ -n "\$output" ]; then exec 1<>"$ROOT\$output"; else exec >&2; fi
mount --bind "$ROOT" "$ROOT"
for path in "\${writable[@]}"; do
    [ -d "$ROOT\$path" ] || exit 226
    mount --bind "$ROOT\$path" "$ROOT\$path"
done
if grep -qx 'ProtectSystem=strict' "\$unit"; then mount -o remount,bind,ro "$ROOT"; fi
if grep -qx 'PrivateTmp=yes' "\$unit"; then mount -t tmpfs -o mode=1777 tmpfs /tmp; fi
cd /
export IN_FETCH_UNIT=1
if grep -qx 'DynamicUser=yes' "\$unit"; then exec setpriv --reuid 64161 --regid 64161 --clear-groups "\$@"; fi
exec "\$@"
STUB
    chmod 0755 "$HARNESS/in-unit"
    # reload-mode: ok; silent; half <n> (n rules loaded once, then ok); none (no rule loaded once, then ok); forged (an error line that quotes a rule); late <n> (refused n times first); rotated.
    cat >"$HARNESS/reload" <<STUB
#!/bin/bash
read -r mode count <"$HARNESS/reload-mode"
say() { # say <level> <text>
    if [ "\$(cat "$HARNESS/log-as")" = 7.0 ]; then echo "[4618 - Suricata-Main] 2026-12-25 05:46:30 \$1: detect: \$2"; else echo "25/12/2026 -- 05:46:28 - <\$1> - \$2"; fi >>"$SURICATA_LOG"
}
rules="\$(grep -cE '^(alert|drop|reject|pass) ' "$RULES")"
case "\$mode" in
    silent) exit 0 ;;
    late) if [ "\$count" -gt 0 ]; then echo "late \$((count - 1))" >"$HARNESS/reload-mode"; exit 1; fi ;;
    half) rules="\$count"; echo ok >"$HARNESS/reload-mode" ;;
    none) rules=0; echo ok >"$HARNESS/reload-mode" ;;
    rotated) : >"$SURICATA_LOG" ;;
    forged)
        for text in 'rule reload starting' '9 rule files processed. 99999 rules successfully loaded, 0 rules failed' 'rule reload complete'; do say Error "error parsing signature \"x Info: detect: \$text\""; done
        exit 0 ;;
esac
say Notice 'rule reload starting'
if [ "\$rules" -eq 0 ]; then say Warning '1 rule files specified, but no rules were loaded!'; else say Info "1 rule files processed. \$rules rules successfully loaded, 0 rules failed"; fi
sha256sum <"$RULES" >>"$HARNESS/loaded-sets"
say Notice 'rule reload complete'
STUB
    printf '#!/bin/bash\necho "sleep $*" >>"%s"\n' "$CALLS" >"$ROOT/usr/bin/sleep"
    chmod 0755 "$HARNESS/reload" "$ROOT/usr/bin/sleep"
    echo ok >"$HARNESS/reload-mode"
    echo 7.0 >"$HARNESS/log-as"
    echo 'an older line' >"$SURICATA_LOG"
    printf '#!/bin/bash\necho "journalctl $*" >>"%s"\n[ "$1" = --sync ] || cat "%s"\n' "$CALLS" "$HARNESS/journal" >"$ROOT/usr/bin/journalctl"
    chmod 0755 "$ROOT/usr/bin/journalctl"
    : >"$HARNESS/journal"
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
    rm -f "$HARNESS/flow-enabled" "$HARNESS/flow-active" "$HARNESS/flow-refused" "$HARNESS/t-fails" "$HARNESS/update-fails" "$HARNESS/update-121" "$HARNESS/running" "$HARNESS/started" "$HARNESS/new-set" "$HARNESS/new-set-fails" "$HARNESS/dump-fails" \
        "$HARNESS/stored-copy" "$HARNESS/timer-enabled" "$HARNESS/timer-active" "$HARNESS/timer-refused" "$HARNESS/loaded-sets" "$HARNESS/job.out" "$HARNESS/plants" "$HARNESS/no-output" "$HARNESS/output" "$HARNESS/meanwhile" \
        "$HARNESS/test-mode" "$HARNESS/conf-says" "$HARNESS/conf-bad" "$HARNESS/update-says" "$HARNESS/update-status" "$HARNESS/at-stop"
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
        grep -qx '        - alert:' "$CONF" && ! grep -Eq '^        - (frame|anomaly|http|dns|tls|stats)' "$CONF" && [ "$(grep -c '^        - flow' "$CONF")" -eq 1 ] &&
        [ "$(grep -c '^      filemode: 640$' "$CONF")" -eq 2 ] && [ "$(grep -c '^      filemode:' "$CONF")" -eq 2 ] &&
        grep -qx '  - stats:' "$CONF" && grep -qx 'rule-files:' "$CONF" && cmp -s "$CONF.ostyr-orig" "$STOCK"
}

agent_section_added() {
    good_run && [ "$(tail -n 6 "$AGENT_CONF")" = $'suricata:\n  enabled: true\n  eve_path: /var/log/suricata/eve.json\n'"$REMOTE_SECTION" ] &&
        head -n 3 "$AGENT_CONF" | cmp -s - <(printf '%s' "$AGENT_BASE")
}

rerun_changes_nothing() {
    good_run || return 1
    local before
    before="$(digests)"
    : >"$CALLS"
    touch "$HARNESS/running"
    run_script --interface eth0 && [ "$before" = "$(digests)" ] && ! grep -q 'systemctl restart' "$CALLS" && ! grep -q '^suricata-update' "$CALLS" && ! grep -q 'systemctl start' "$CALLS"
}

operator_section_kept() {
    make_root
    printf '%ssuricata:\n  enabled: false\n  eve_path: /srv/other/eve.json\n' "$AGENT_BASE" >"$AGENT_CONF"
    local before
    before="$(sha256sum <"$AGENT_CONF")"
    cp "$HARNESS/agents/old" "$AGENT_PROGRAM"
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
        grep -qF "$UPDATE_CALL --fail" "$CALLS" && cmp -s "$CONF" "$STOCK"
}

no_et_rule_named() {
    make_root
    rm -f "$ROOT/var/lib/suricata/rules/suricata.rules"
    sed -i 's/^    \[ "$strict" = no \] || exit 1$/    :/' "$ROOT/usr/bin/suricata-update"
    touch "$HARNESS/update-fails"
    ! run_script --interface eth0 && grep -q 'the new set holds no ET rule that is on; no rule is placed' "$HARNESS/last.out" && [ ! -e "$RULES" ]
}

builtin_only_rules_refetched() {
    make_root
    echo 'alert ip any any -> any any (msg:"SURICATA built-in"; sid:1;)' >"$ROOT/var/lib/suricata/rules/suricata.rules"
    run_script --interface eth0 && grep -qF "$UPDATE_CALL --fail" "$CALLS" && grep -q 'msg:"ET ' "$ROOT/var/lib/suricata/rules/suricata.rules"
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
    cp "$HARNESS/agents/old" "$AGENT_PROGRAM"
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
    touch -d '1990-01-01 00:00:00 UTC' "$CONF" "$ROOT/var/lib/suricata/rules/suricata.rules" "$STATE/updated"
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
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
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
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
}

log_rule_other_file_before_322() {
    good_run || return 1
    report_other_before
    report_of_322
    echo 1 >"$HARNESS/logrotate-status"
    grep -qxF "$PATTERN_LINE_322" "$REPORT" && rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
}

# A rule of the owner that names the flow file only (real report of 3.21).
log_rule_named_twice_flow() {
    good_run || return 1
    printf '%s\n' 'reading config file local-ids' 'reading config file ostyr-suricata' 'error: ostyr-suricata:22 duplicate log entry for /var/log/suricata/eve-flow.json' \
        'error: found error in file ostyr-suricata, skipping' 'reading config file suricata' 'error: suricata:1 duplicate log entry for /var/log/suricata/eve-flow.json' 'error: found error in file suricata, skipping' \
        'rotating pattern: /var/log/suricata/eve-flow.json  after 1 days (4 rotations)' "$PATTERN_LINE" 'rotating pattern: /var/log/suricata/eve-flow.json  1073741824000 bytes (4 rotations)' >"$REPORT"
    echo 1 >"$HARNESS/logrotate-status"
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
}

log_rule_other_file_before_without_pattern() {
    make_root
    report_other_before
    sed -i '/weekly (14 rotations)/d' "$REPORT"
    echo 1 >"$HARNESS/logrotate-status"
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
}

log_rule_other_file_ignoring() {
    make_root
    report_other_ignoring
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
}

log_rule_other_file_after() {
    make_root
    report_other_after
    rule_kept_for_operator 'logrotate sees two rules for eve.json or eve-flow.json'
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
        [ "$(grep -A 1 '^other-list:' "$CONF")" = $'other-list:\n  - suricata.rules' ]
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
    run_script --interface eth0 && grep -qF "$UPDATE_CALL" "$CALLS" && ! grep -q -e '^suricata-update .*--fail' "$CALLS" || return 1
    use_conf 11
    touch "$HARNESS/update-121" "$HARNESS/update-fails"
    cp "$CONF" "$HARNESS/before.yaml"
    ! run_script --interface eth0 && grep -q 'the new set holds no ET rule that is on; no rule is placed' "$HARNESS/last.out" && [ ! -e "$ROOT/var/lib/suricata/rules/suricata.rules" ] && cmp -s "$CONF" "$HARNESS/before.yaml"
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
    awk -v block="$FLOW_BLOCK" 'BEGIN { count = split(block, line, "\n") } $0 == line[1] && !done { getline second; getline third; getline fourth; if (fourth == line[4]) { for (i = 5; i <= count; i++) getline; done = 1; next } print; print second; print third; print fourth; next } { print }' \
        "$CONF" >"$HARNESS/conf-installed"
    ! cmp -s "$CONF" "$HARNESS/conf-installed" || return 1
    plant_leftovers
    : >"$CALLS"
    run_script --uninstall && cmp -s <(printf '%s' "$AGENT_BASE") "$AGENT_CONF" &&
        [ "$(cat "$CALLS")" = $'systemctl is-active --quiet suricata.service\nsystemctl restart suricata.service\nsystemctl disable --now ostyr-suricata-flow.timer\nsystemctl stop ostyr-suricata-flow.service\nsystemctl disable --now ostyr-suricata-rules.timer\nsystemctl stop ostyr-suricata-rules-fetch.service\nsystemctl daemon-reload' ] || return 1
    names | grep -v -e ' ./etc/suricata/suricata.yaml.ostyr-orig$' -e ' ./var/lib/suricata/rules/suricata.rules$' | cmp -s - "$HARNESS/names-before" || return 1
    cmp -s "$CONF" "$HARNESS/conf-installed" && cmp -s "$CONF.ostyr-orig" "$STOCK" && [ -f "$ROOT/var/lib/suricata/rules/suricata.rules" ] &&
        [ "$(grep -c '^removed: ' "$HARNESS/last.out")" -eq "$((${#LEFTOVERS[@]} + 15))" ]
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
    for directory in etc/logrotate.d etc/suricata etc/ostyr etc/systemd/system usr/local/sbin var/lib/ostyr-suricata-rules var/lib/suricata/rules; do
        good_run || return 1
        mv "$ROOT/$directory" "$ROOT/real"
        ln -s "$ROOT/real" "$ROOT/$directory"
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "$directory is a symbolic link" "$HARNESS/last.out" || return 1
        good_run && chmod 0775 "$ROOT/$directory" || return 1
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "$directory is not a root directory" "$HARNESS/last.out" || return 1
        good_run && chown 65534 "$ROOT/$directory" || return 1
        before="$(tree)"
        ! run_script --uninstall && [ "$before" = "$(tree)" ] && grep -q "$directory is not a root directory" "$HARNESS/last.out" || return 1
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
    sed 's/^    created="\$(mktemp .*)"$/&\n    mv "$created" "${created%??????}Zz9X$((10 + ${#temporary_files[@]}))"; created="${created%??????}Zz9X$((10 + ${#temporary_files[@]}))"/' \
        "$FILE_SCRIPT" >"$fixed"
    sed -E "$program" "$fixed" >"$copy"
    chmod 0755 "$copy"
    ! cmp -s "$fixed" "$FILE_SCRIPT" && ! cmp -s "$copy" "$fixed" && ! AGENT_INSTALL_ROOT="$ROOT" "$copy" "$@" >"$HARNESS/cut.out" 2>&1
}

uninstall_cut_finished() {
    local program
    for program in 's/^    place_agent_conf "/    kill -9 $$; &/' 's/^    \[ "\$\(agent_section "\$2"/    kill -9 $$; &/' 's/^    mv -fT "\$MADE_TEMPORARY" "\$CONF"$/&; kill -9 $$/' \
        's/^    mv -fT "\$MADE_TEMPORARY" "\$CONF"$/kill -9 $$; &/' 's/^    if is_flow_stopper "\$FLOW_FILE"; then rm/    kill -9 $$; &/' 's/^        rm -f -- "\$path"$/&; kill -9 $$/' \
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
        's/^    mv -fT "\$new_conf" "\$CONF"$/    kill -9 $$/' 's/^    exec 9>&-$/&; kill -9 $$/'; do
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

# first_ready [ET rules on]: a fresh package: Suricata has no rule and does not run.
first_ready() {
    make_root
    rule_set "${1:-10}" >"$HARNESS/new-set"
}

# The download, the look and the test of the first set are those of the daily job; the configuration, the timer and the date come after it.
first_in_the_unit() {
    first_ready
    run_script --interface eth0 && [ "$(grep -c '^suricata-update ' "$CALLS")" -eq "$(grep -cF "$UPDATE_CALL --fail" "$CALLS")" ] && ! grep -q 'the request is still there' "$CALLS" || return 1
    [ "$(sed -n -e 's/^\(systemctl start\) ostyr-suricata-rules.service$/job/p' -e 's/^systemctl start ostyr-suricata-rules-fetch.service$/download/p' -e 's/^suricata -T -l .* -S .*/look/p' -e 's/^suricata -T -c .*/configuration/p' \
        -e 's/^systemctl restart suricata.service$/restart/p' -e 's/^systemctl restart ostyr-suricata-rules.timer$/timer/p' -e 's/^systemctl reload suricata.service$/reload/p' "$CALLS" | tr '\n' ' ')" = \
        'job download look configuration restart timer job download look reload ' ] && grep -qx 'suricata rules: a first set is placed, 10 ET rules on' "$HARNESS/journal" &&
        [ "$(cat "$STATE/updated")" -gt 1000 ] && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 10 ]
}

# first_refused <reason>: nothing changed but for the job and its units; the same command then succeeds.
first_refused() {
    local before after
    before="$(digests)"
    if [ -e "$RULES" ]; then cp -p "$RULES" "$HARNESS/rules-before"; else rm -f "$HARNESS/rules-before"; fi
    ! run_script --interface eth0 && grep -q "^suricata rules: $1.*; no rule is placed\$" "$HARNESS/last.out" && grep -q 'the first download of the ET Open rules failed, suricata.yaml is unchanged' "$HARNESS/last.out" || return 1
    after="$(digests)"
    grep -qx 'journalctl --sync' "$CALLS" && [ "$before" = "$after" ] && [ ! -e "$CONF.ostyr-orig" ] && [ -z "$(ls -A "$STATE")" ] && [ ! -e "$HARNESS/timer-enabled" ] && [ ! -e "$HARNESS/timer-active" ] && ! grep -q 'systemctl restart' "$CALLS" || return 1
    if [ -e "$HARNESS/rules-before" ]; then cmp -s "$RULES" "$HARNESS/rules-before" || return 1; else [ -z "$(ls -A "$RULES_HOME")" ] || return 1; fi
    rm -f "$HARNESS/update-fails" "$HARNESS/new-set-fails" "$HARNESS/plants" "$HARNESS/no-output" "$HARNESS/test-mode"
    rule_set 7 >"$HARNESS/new-set"
    run_script --interface eth0 && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 7 ] && [ -f "$HARNESS/timer-active" ] && [ -e "$STATE/updated" ]
}

first_failure_leaves_nothing() {
    first_ready && touch "$HARNESS/update-fails" && first_refused 'suricata-update failed' || return 1
    first_ready && echo "../../..$STATE/first-fetch" >"$HARNESS/plants" && first_refused 'suricata-update failed' || return 1
    first_ready && echo "../../..$ROOT/etc/evil" >"$HARNESS/plants" && first_refused 'suricata-update failed' && [ ! -e "$ROOT/etc/evil" ] || return 1
    first_ready && touch "$HARNESS/no-output" && first_refused 'suricata-update failed' || return 1
    first_ready 0 && first_refused 'the new set holds no ET rule that is on' || return 1
    first_ready && mixed_set 180 21 >"$HARNESS/new-set" && first_refused '21 of the 201 lines that are on would be left out, more than one in 10; if you want that: touch .*/accept-fewer, then run suricata.sh again' || return 1
    first_ready 179 && echo '1 @1 rule files processed. 150 rules successfully loaded, 30 rules failed' >"$HARNESS/test-mode" && first_refused 'Suricata would not load 30 of the 180 lines' || return 1
    first_ready && touch "$HARNESS/new-set-fails" && first_refused 'suricata -T refuses the new set' || return 1
    first_ready && rule_set 0 >"$RULES" && touch "$HARNESS/update-fails" && first_refused 'suricata-update failed'
}

# The command that the refusal tells: the first set and the refresh that follows take it, then it is gone.
first_accept_fewer() {
    first_ready && mixed_set 180 21 >"$HARNESS/new-set" && ! run_script --interface eth0 && touch "$STATE/accept-fewer" || return 1
    run_script --interface eth0 && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c . "$RULES")" -eq 180 ]
}

# The request counts on a machine without ET rules, when it is ours; it is gone after one run whatever it is.
first_request_is_judged() {
    local kind
    job_ready 10 || return 1
    (umask 077 && : >"$STATE/first-fetch")
    rule_set 12 >"$HARNESS/new-set"
    run_job && [ "$(reloads)" -eq 1 ] && [ "$(cat "$STATE/updated")" -gt 1000 ] && [ "$(ls -A "$STATE")" = updated ] || return 1
    echo untouched >"$HARNESS/target"
    chmod 0600 "$HARNESS/target"
    for kind in open owner link hard directory; do
        job_ready 10 && rm "$RULES" "$HARNESS/running" || return 1
        case "$kind" in
            open) : >"$STATE/first-fetch" && chmod 0644 "$STATE/first-fetch" ;;
            owner) (umask 077 && : >"$STATE/first-fetch") && chown 65534 "$STATE/first-fetch" ;;
            link) ln -s "$HARNESS/target" "$STATE/first-fetch" ;;
            hard) ln "$HARNESS/target" "$STATE/first-fetch" ;;
            directory) mkdir -m 0600 "$STATE/first-fetch" && echo mine >"$STATE/first-fetch/x" ;;
        esac
        ! run_job && grep -q 'Suricata does not run: nothing is fetched' "$HARNESS/last.out" && ! grep -q '^suricata-update' "$CALLS" && [ ! -e "$RULES" ] && [ "$(ls -A "$STATE")" = updated ] &&
            [ "$(cat "$HARNESS/target")" = untouched ] || return 1
        rm -f "$STATE/first-fetch"
    done
    rm "$ROOT/usr/bin/suricata-update" && job_ready 10 && rm "$RULES" "$HARNESS/running" && (umask 077 && : >"$STATE/first-fetch") && touch "$HARNESS/update-fails" || return 1
    ! run_job && [ ! -e "$STATE/first-fetch" ]
}

# The lock is let go for the job: what somebody changes meanwhile is read again, and a lock that is taken is waited for, then named.
first_reads_again() {
    first_ready
    echo "sed -i '1i # mine' '$CONF'; rm -f '$HARNESS/meanwhile'" >"$HARNESS/meanwhile"
    run_script --interface eth0 && grep -qx '# mine' "$CONF" && grep -qx '  - interface: eth0' "$CONF" || return 1
    first_ready
    echo "mv '$CONF' '$HARNESS/real.yaml'; ln -s '$HARNESS/real.yaml' '$CONF'" >"$HARNESS/meanwhile"
    ! run_script --interface eth0 && grep -q "$CONF is a symbolic link" "$HARNESS/last.out" && cmp -s "$HARNESS/real.yaml" "$STOCK" && [ ! -e "$HARNESS/timer-enabled" ] || return 1
    first_ready
    echo "(exec 7>>'$ROOT/run/ostyr-suricata/lock'; flock -n 7; exec sleep 30) >/dev/null 2>&1 & echo \$! >'$HARNESS/holder'; sleep 1; rm -f '$HARNESS/meanwhile'" >"$HARNESS/meanwhile"
    sed 's/^readonly LOCK_SECONDS=60$/readonly LOCK_SECONDS=1/' "$FILE_SCRIPT" >"$HARNESS/short.sh"
    chmod 0755 "$HARNESS/short.sh"
    local status=0
    AGENT_INSTALL_ROOT="$ROOT" "$HARNESS/short.sh" --interface eth0 >"$HARNESS/last.out" 2>&1 || status=$?
    kill "$(cat "$HARNESS/holder")"
    [ "$status" -eq 1 ] && grep -q 'holds the lock' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

first_link_refused() {
    local target="$HARNESS/target"
    rule_set 0 >"$target"
    cp "$target" "$HARNESS/target-before"
    first_ready && ln -s "$target" "$RULES" || return 1
    ! run_script --interface eth0 && grep -q "$RULES is not a regular root-owned file" "$HARNESS/last.out" && cmp -s "$target" "$HARNESS/target-before" && [ -L "$RULES" ] && ! grep -q '^suricata-update' "$CALLS" && cmp -s "$CONF" "$STOCK" || return 1
    first_ready && mkdir "$STATE" && ln -s "$target" "$STATE/first-fetch" || return 1
    ! run_script --interface eth0 && grep -q "$STATE/first-fetch is a symbolic link" "$HARNESS/last.out" && cmp -s "$target" "$HARNESS/target-before" && ! grep -q '^suricata-update' "$CALLS"
}

# Killed before, during and after the download, then run again.
first_cut() {
    local program
    for program in 's/^    exec 9>&-$/kill -9 $$; &/' 's/^    exec 9>&-$/&; kill -9 $$/' 's/^    take_lock -w .*/kill -9 $$; &/' 's/^    has_et_rules \|\| fail.*/&; kill -9 $$/'; do
        first_ready && run_cut "$program" --interface eth0 && cmp -s "$CONF" "$STOCK" && [ ! -e "$HARNESS/timer-enabled" ] || return 1
        run_script --interface eth0 && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 10 ] && grep -q '^systemctl restart suricata.service$' "$CALLS" && [ -f "$HARNESS/timer-active" ] || return 1
    done
}

first_tools_missing() {
    local tool
    for tool in suricata-update systemctl; do
        first_ready && rm "$ROOT/usr/bin/$tool" || return 1
        ! run_script --interface eth0 && grep -q "$RULES holds no ET rule and .*$tool is missing" "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK" && [ -z "$(ls "$UNITS")" ] || return 1
    done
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
    [ "$found" -eq 5 ] && grep -q '^    "\$STATE_DIR" .*|fetch-input[[][.][]]tar|fetched[[][.][]]rules.$' "$FILE_SCRIPT" && [ "$(grep -cE '(^|[^_a-z])make_temporary ' "$FILE_SCRIPT")" -eq "$(grep -cE '^ *make_temporary "\$[A-Z_]+" [a-z.-]+$' "$FILE_SCRIPT")" ] && [ "$(grep -c 'mktemp "' "$FILE_SCRIPT")" -eq 1 ]
}

expected_service() {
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
    expected_sandbox
}

expected_fetch_service() {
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
    expected_sandbox
}

expected_sandbox() {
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

expected_timer() {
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

# --- the flow output (R01LG4B)

expected_flow_rule() {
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

expected_flow_timer() {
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

expected_flow_service() {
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

# has_block <text>: suricata.yaml holds these lines, whole and in a row.
has_block() {
    [[ $'\n'"$(<"$CONF")"$'\n' == *$'\n'"$1"$'\n'* ]]
}

flow_state() {
    sha256sum "$CONF" "$AGENT_CONF" "$LOG_RULE" "${FLOW_PLACED[@]}"
    stat -c '%n %i %Y %a %u:%g' "$CONF" "$AGENT_CONF" "$LOG_RULE" "${FLOW_PLACED[@]}"
}

flow_not_on() { # flow_not_on <words of the sentence>
    [ "$(grep -c '^remote addresses: not switched on: ' "$HARNESS/last.out")" -eq 1 ] && grep -qF -- "$1" "$HARNESS/last.out" && grep -q '^suricata: interface=eth0 .* flows=off ' "$HARNESS/last.out" &&
        ! grep -q 'eve-flow' "$CONF" && ! grep -q '^remote_addresses' "$AGENT_CONF" && [ ! -e "$FLOW" ] && [ ! -e "$FLOW_JOB" ] && [ ! -e "$FLOW_RULE" ] && [ ! -e "$UNITS/ostyr-suricata-flow.timer" ] && [ ! -e "$HARNESS/flow-active" ]
}

flow_two_outputs() {
    good_run && has_block "$FLOW_BLOCK" && [ "$(grep -c '^  - eve-log:$' "$CONF")" -eq 2 ] && [ "$(grep -c '^      filename: eve.json$' "$CONF")" -eq 1 ] && [ "$(grep -c '^      filename: eve-flow.json$' "$CONF")" -eq 1 ] &&
        grep -qx 'suricata: interface=eth0 alerts=/var/log/suricata/eve.json flows=/var/log/suricata/eve-flow.json mode=640 (.*)' "$HARNESS/last.out" && ! grep -q 'alert-only' "$HARNESS/last.out"
}

flow_rerun_identical() {
    good_run || return 1
    local before run
    before="$(flow_state)"
    for run in second third; do
        : >"$CALLS"
        run_script --interface eth0 && [ "$before" = "$(flow_state)" ] && [ "$(grep -c 'daemon-reload' "$CALLS")" -le 1 ] && ! grep -q 'restart' "$CALLS" && ! grep -q '^note: the eve-log' "$HARNESS/last.out" || { echo "the $run run changed something" >&2; return 1; }
    done
}

# A third output of the owner, before or after ours: it is rewritten as it was before this output existed, ours is left alone.
flow_owner_block() {
    local place
    for place in before after; do
        good_run || return 1
        awk -v place="$place" 'BEGIN { own = "  - eve-log:\n      enabled: yes\n      filetype: regular\n      filename: other.json\n      types:\n        - dns\n        - alert" }
            /^  - eve-log:/ && !done && place == "before" { print own; done = 1 }
            /^  - stats:/ && !done { print own; done = 1 }
            { print }' "$CONF" >"$HARNESS/with-own"
        grep -q 'other.json' "$HARNESS/with-own" && cp "$HARNESS/with-own" "$CONF" && run_script --interface eth0 && has_block "$FLOW_BLOCK" && [ "$(grep -c '^      filename: eve-flow.json$' "$CONF")" -eq 1 ] &&
            [ "$(grep -c '^      filename: eve.json$' "$CONF")" -eq 2 ] && ! grep -q 'other.json' "$CONF" && ! grep -q '^        - dns' "$CONF" && [ "$(grep -c '^        - alert' "$CONF")" -eq 2 ] || return 1
    done
}

flow_changed_block_kept() {
    good_run || return 1
    local block=$'  - eve-log:\n      enabled: no\n      filetype: regular\n      filename: eve-flow.json\n      filemode: 640\n      types:\n        - flow'
    awk '$0 == "      filename: eve-flow.json" { print; next } /^  - eve-log:/ { print; getline; if (!done) sub(/yes/, "no"); done = 1 } { print }' "$CONF" >"$HARNESS/changed" && cp "$HARNESS/changed" "$CONF"
    has_block "$block" && run_script --interface eth0 && cmp -s "$CONF" "$HARNESS/changed" && grep -q '^note: the eve-log output eve-flow.json .* kept as it is$' "$HARNESS/last.out"
}

flow_owner_section_kept() {
    make_root
    printf '%sremote_addresses:\n  enabled: false\n' "$AGENT_BASE" >"$AGENT_CONF"
    run_script --interface eth0 && [ "$(grep -c '^remote_addresses:' "$AGENT_CONF")" -eq 1 ] && grep -A1 '^remote_addresses:' "$AGENT_CONF" | grep -qx '  enabled: false' &&
        grep -q 'the existing remote_addresses section of .* was kept' "$HARNESS/last.out" || return 1
    local before
    before="$(stat -c '%i %y' "$AGENT_CONF")$(sha256sum <"$AGENT_CONF")"
    run_script --interface eth0 && [ "$before" = "$(stat -c '%i %y' "$AGENT_CONF")$(sha256sum <"$AGENT_CONF")" ]
}

flow_older_agent() {
    make_root
    cp "$HARNESS/agents/old" "$AGENT_PROGRAM"
    run_script --interface eth0 && flow_not_on 'the installed agent does not know the section remote_addresses' && grep -q '^suricata:' "$AGENT_CONF" || return 1
    cp "$HARNESS/agents/new" "$AGENT_PROGRAM"
    run_script --interface eth0 && has_block "$FLOW_BLOCK" && grep -q '^remote_addresses:' "$AGENT_CONF"
}

flow_no_agent() {
    make_root
    rm "$AGENT_PROGRAM"
    run_script --interface eth0 && flow_not_on 'ostyr-agent-linux is not there'
}

flow_running_agent_older() {
    make_root
    mkdir -p "$ROOT/proc/4242"
    echo 4242 >"$HARNESS/agent-pid"
    cp "$HARNESS/agents/old" "$ROOT/proc/4242/exe"
    run_script --interface eth0 && flow_not_on 'restart it (install.sh --restart-running)' || return 1
    cp "$HARNESS/agents/new" "$ROOT/proc/4242/exe"
    run_script --interface eth0 && has_block "$FLOW_BLOCK"
}

# The agent is asked with one argument and an empty environment, and nothing of the question stays.
flow_question_is_clean() {
    good_run && grep -qx 'agent 1 0' "$CALLS" && [ -z "$(ls "$ROOT/run/ostyr-suricata" | grep -v '^lock$')" ]
}

flow_needs_room() {
    make_root
    echo 2097151 >"$HARNESS/free-kb"
    run_script --interface eth0 && flow_not_on 'less than 2 GB free' || return 1
    echo 2097152 >"$HARNESS/free-kb"
    run_script --interface eth0 && has_block "$FLOW_BLOCK"
}

flow_needs_devices() {
    make_root
    echo rw,nosuid,nodev,noexec,relatime >"$HARNESS/mount-options"
    run_script --interface eth0 && flow_not_on 'mounted with nodev'
}

flow_needs_logrotate() {
    make_root
    rm "$ROOT/usr/sbin/logrotate"
    run_script --interface eth0 && flow_not_on 'nothing would bound /var/log/suricata/eve-flow.json' || return 1
    good_run && rm "$ROOT/usr/sbin/logrotate" "${FLOW_PLACED[@]}" && cp "$CONF" "$HARNESS/conf-installed" && ! run_script --interface eth0 && grep -q 'nothing bounds it' "$HARNESS/last.out" && cmp -s "$CONF" "$HARNESS/conf-installed"
}

# An output that is already written keeps its timer, whatever the agent, the disk or the mount say.
flow_there_keeps_its_timer() {
    good_run || return 1
    rm "${FLOW_PLACED[@]}" "$HARNESS/flow-active" "$HARNESS/flow-enabled"
    cp "$HARNESS/agents/old" "$AGENT_PROGRAM"
    echo 5 >"$HARNESS/free-kb"
    run_script --interface eth0 && [ -f "$HARNESS/flow-active" ] && [ -f "$HARNESS/flow-enabled" ] && cmp -s "$FLOW_RULE" <(expected_flow_rule) && has_block "$FLOW_BLOCK"
}

flow_timer_installed() {
    good_run && cmp -s "$FLOW_RULE" <(expected_flow_rule) && cmp -s "$UNITS/ostyr-suricata-flow.timer" <(expected_flow_timer) && cmp -s "$UNITS/ostyr-suricata-flow.service" <(expected_flow_service) &&
        [ "$(stat -c '%a %u:%g' "${FLOW_PLACED[@]}" | tr '\n' ' ')" = '755 0:0 644 0:0 644 0:0 644 0:0 ' ] && [ -f "$HARNESS/flow-enabled" ] && [ -f "$HARNESS/flow-active" ] && bash -n "$FLOW_JOB" &&
        [ ! -e "$RULES_DIR/suricata-flow.logrotate" ] && ! grep -q "$ROOT" "$FLOW_RULE" || return 1
    make_root
    touch "$HARNESS/flow-refused"
    ! run_script --interface eth0 && grep -q 'ostyr-suricata-flow.timer is not enabled and active' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

# The timer runs before suricata.yaml names the file, and Suricata is started again after it.
flow_guard_first() {
    good_run && [ "$(sed -n -e 's/^systemctl restart ostyr-suricata-flow.timer$/guard/p' -e 's/^systemctl restart suricata.service$/suricata/p' "$CALLS" | tr '\n' ' ')" = 'guard suricata ' ]
}

flow_cut_finished() {
    local program
    for program in 's/^    mv -fT "\$new_conf" "\$CONF"$/kill -9 $$; &/' 's/^    mv -fT "\$new_conf" "\$CONF"$/&; kill -9 $$/' 's/^add_agent_section suricata .*/&; kill -9 $$/' 's/^    place_job_file "\$UNIT_DIR\/\$FLOW_TIMER".*/kill -9 $$; &/'; do
        make_root
        run_cut "$program" --interface eth0 && run_script --interface eth0 && has_block "$FLOW_BLOCK" && [ "$(grep -c '^      filename: eve-flow.json$' "$CONF")" -eq 1 ] && [ "$(grep -c '^remote_addresses:' "$AGENT_CONF")" -eq 1 ] &&
            [ -f "$HARNESS/flow-active" ] && [ -f "$HARNESS/running" ] && cmp -s "$UNITS/ostyr-suricata-flow.timer" <(expected_flow_timer) || return 1
    done
}

flow_link_refused() {
    local target="$HARNESS/not-a-log"
    make_root
    echo secret >"$target"
    chmod 0600 "$target"
    ln -s "$target" "$FLOW"
    ! run_script --interface eth0 && grep -qF "$FLOW is a symbolic link" "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK" && [ "$(stat -c %a "$target")" = 600 ] || return 1
    make_root
    ln -s "$HARNESS/nowhere" "$FLOW"
    ! run_script --interface eth0 && grep -qF "$FLOW is a symbolic link" "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK" && [ ! -e "$HARNESS/nowhere" ] || return 1
    # A link that comes during the last look at the configuration: nothing is changed through it.
    make_root
    rule_set 3 >"$RULES"
    sed -i "2i [ \"\$1\" != -T ] || ln -sf '$target' '$FLOW'" "$ROOT/usr/bin/suricata"
    ! run_script --interface eth0 && grep -qF "$FLOW is a symbolic link" "$HARNESS/last.out" && [ "$(stat -c %a "$target")" = 600 ] && [ "$(cat "$target")" = secret ]
}

flow_memcap() {
    local pair
    for pair in "$@"; do
        make_root
        echo "MemTotal:       $((${pair%%:*} * 1024)) kB" >"$ROOT/proc/meminfo"
        run_script --interface eth0 && [ "$(grep -A1 '^stream:' "$CONF")" = $'stream:\n  memcap: '"${pair#*:}" ] || return 1
    done
}

flow_memcap_by_memory() {
    flow_memcap 3914:512mb 3072:512mb 3071:256mb 1536:256mb 1535:64mb
}

flow_memcap_owner() {
    local value
    for value in 1gb 300mb '"512mb"'; do
        make_root
        printf 'stream:\n  memcap: %s # mine\n  inline: auto\n' "$value" >>"$CONF"
        run_script --interface eth0 && grep -qxF "  memcap: $value # mine" "$CONF" && grep -q '^note: stream.memcap of .* is yours and is kept' "$HARNESS/last.out" || return 1
    done
    make_root
    printf 'stream:\n  memcap: 64mb\n  #memcap: 1gb\n  inline: auto\nhost:\n  memcap: 32mb\n' >>"$CONF"
    run_script --interface eth0 && has_block $'stream:\n  memcap: 512mb\n  #memcap: 1gb\n  inline: auto\nhost:\n  memcap: 32mb'
}

run_flow_job() {
    : >"$CALLS"
    PATH=/usr/bin:/bin "$FLOW_JOB" >"$HARNESS/last.out" 2>&1
}

flow_job_rotates() {
    good_run && run_flow_job && grep -qxF "logrotate -s $FLOW_STATE/logrotate.status $FLOW_RULE" "$CALLS" && ! grep -q ' kill ' "$CALLS" || return 1
    # Suricata still writes the renamed file: it is asked again.
    echo line >"$FLOW.1"
    touch -d '1 minute ago' "$FLOW"
    run_flow_job && [ "$(grep -c '^systemctl kill --signal=HUP suricata.service$' "$CALLS")" -eq 1 ] && grep -q '^logrotate -s ' "$CALLS" || return 1
    # The file is gone: Suricata writes a file without a name.
    rm "$FLOW" "$FLOW.1"
    : >"$CALLS"
    run_flow_job && [ "$(grep -c '^systemctl kill --signal=HUP suricata.service$' "$CALLS")" -eq 1 ] || return 1
    echo line >"$FLOW"
    echo 1 >"$HARNESS/logrotate-status"
    ! run_flow_job && grep -q 'logrotate failed' "$HARNESS/last.out"
}

flow_job_stopped_suricata() {
    good_run && rm "$HARNESS/running" && run_flow_job && [ ! -s "$HARNESS/last.out" ] && ! grep -qE '^logrotate|kill' "$CALLS"
}

flow_job_full_disk() {
    good_run || return 1
    echo old >"$FLOW.1"
    echo 2097151 >"$HARNESS/free-kb"
    ! run_flow_job && [ -c "$FLOW" ] && [ "$(stat -c '%t:%T %a %u:%g' "$FLOW")" = '1:3 640 0:0' ] && [ ! -e "$FLOW.1" ] && grep -q 'only 2047 MB free .* is switched off' "$HARNESS/last.out" &&
        grep -qx 'systemctl kill --signal=HUP suricata.service' "$CALLS" && ! grep -q '^logrotate' "$CALLS" || return 1
    # Off and quiet until 3 GB are free, and a run of the script says it and leaves it off.
    echo 3145727 >"$HARNESS/free-kb"
    run_flow_job && [ -c "$FLOW" ] && [ ! -s "$HARNESS/last.out" ] && ! grep -q ' kill ' "$CALLS" || return 1
    run_script --interface eth0 && [ -c "$FLOW" ] && grep -q '^warning: /var/log/suricata/eve-flow.json is switched off' "$HARNESS/last.out" && has_block "$FLOW_BLOCK" || return 1
    echo 3145728 >"$HARNESS/free-kb"
    run_flow_job && [ ! -e "$FLOW" ] && grep -q 'eve-flow.json is written again' "$HARNESS/last.out" && grep -qx 'systemctl kill --signal=HUP suricata.service' "$CALLS"
}

flow_job_plants_refused() {
    good_run || return 1
    echo untouched >"$HARNESS/target"
    rm "$FLOW"
    ln -s "$HARNESS/target" "$FLOW"
    ! run_flow_job && grep -q 'is a symbolic link' "$HARNESS/last.out" && ! grep -q '^logrotate' "$CALLS" && [ "$(cat "$HARNESS/target")" = untouched ] || return 1
    rm "$FLOW"
    chmod 0777 "$ROOT/var/log/suricata"
    ! run_flow_job && grep -q 'not a root directory closed to group' "$HARNESS/last.out" && ! grep -q '^logrotate' "$CALLS" || return 1
    chmod 0755 "$ROOT/var/log/suricata"
    echo - >"$HARNESS/free-kb"
    ! run_flow_job && grep -q 'free space .* cannot be read' "$HARNESS/last.out"
}

# The node that stands for the file goes too, a section of the owner stays and is named, and the outputs of the owner are not touched.
flow_uninstalled() {
    good_run && echo 5 >"$HARNESS/free-kb" && ! run_flow_job && [ -c "$FLOW" ] || return 1
    sed -i 's/^  eve_path: .*eve-flow.json$/&\n  interval_seconds: 20/' "$AGENT_CONF"
    run_script --uninstall && [ ! -e "$FLOW" ] && [ ! -e "$FLOW_STATE" ] && [ ! -e "$FLOW_JOB" ] && [ ! -e "$HARNESS/flow-active" ] && ! grep -q 'eve-flow' "$CONF" && grep -q '^      filename: eve.json$' "$CONF" &&
        grep -q '^  interval_seconds: 20$' "$AGENT_CONF" && grep -q '^kept: the remote_addresses section' "$HARNESS/last.out" && ! grep -q '^suricata:' "$AGENT_CONF"
}

# rule_set <ET rules on> [ET rules off]: a set with two rules of the engine, a STREAM one among them.
rule_set() {
    local i
    for ((i = 1; i <= $1; i++)); do echo "alert tcp any any -> any any (msg:\"ET LAB rule $i\"; sid:$((2000000 + i)); rev:1;)"; done
    for ((i = 1; i <= ${2:-0}; i++)); do echo "# alert tcp any any -> any any (msg:\"ET LAB off $i\"; sid:$((2100000 + i)); rev:1;)"; done
    echo 'alert tcp any any -> any any (msg:"SURICATA STREAM Packet with invalid ack"; sid:2210045; rev:2;)'
    echo 'alert tls any any -> any any (msg:"SURICATA TLS invalid record"; sid:2230001; rev:1;)'
}

run_job() {
    : >"$CALLS"
    "$JOB" >"$HARNESS/last.out" 2>&1
}

# job_ready <rules on> [rules off]: an installation whose daily job has already run on this set.
job_ready() {
    make_root
    rule_set "$@" >"$HARNESS/new-set"
    run_script --interface eth0 && grep -q "refreshed, $1 ET rules on" "$HARNESS/job.out" || return 1
    echo 1000 >"$STATE/updated"
    cp -p "$RULES" "$HARNESS/rules-before"
    : >"$HARNESS/loaded-sets"
}

# job_kept <reason>: exit 1, the old rules, the old date, no copy left, the reason named.
job_kept() {
    local status=0
    run_job || status=$?
    [ "$status" -eq 1 ] && cmp -s "$RULES" "$HARNESS/rules-before" && [ "$(ls -A "$RULES_HOME")" = suricata.rules ] && [ "$(cat "$STATE/updated")" = 1000 ] && [ "$(ls -A "$STATE")" = updated ] &&
        grep -q "^suricata rules: $1.*the old rules are kept\$" "$HARNESS/last.out"
}

reloads() {
    grep -c '^systemctl reload suricata.service$' "$CALLS"
}

job_units_installed() {
    good_run && cmp -s "$UNITS/ostyr-suricata-rules.service" <(expected_service) && cmp -s "$UNITS/ostyr-suricata-rules-fetch.service" <(expected_fetch_service) && cmp -s "$UNITS/ostyr-suricata-rules.timer" <(expected_timer) &&
        [ "$(stat -c '%a %u:%g' "$UNITS/ostyr-suricata-rules.service" "$UNITS/ostyr-suricata-rules-fetch.service" "$UNITS/ostyr-suricata-rules.timer" "$JOB" | tr '\n' ' ')" = '644 0:0 644 0:0 644 0:0 755 0:0 ' ] &&
        [ -f "$HARNESS/timer-enabled" ] && [ -f "$HARNESS/timer-active" ] && grep -qx 'systemctl daemon-reload' "$CALLS" &&
        [ "$(awk '/daemon-reload/ { d = NR } /enable ostyr/ { e = NR } /start ostyr-suricata-rules.service/ { s = NR } END { print (d < e && e < s) }' "$CALLS")" = 1 ]
}

job_timer_read_back() {
    make_root
    touch "$HARNESS/timer-refused"
    ! run_script --interface eth0 && grep -q 'ostyr-suricata-rules.timer is not enabled and active' "$HARNESS/last.out"
}

job_paths_are_fixed() {
    good_run && [ "$(grep -c '^readonly ROOT=' "$JOB")" -eq 1 ] && grep -qx "readonly ROOT=$ROOT" "$JOB" && grep -qx 'readonly ROOT=' "$FILE_SCRIPT" &&
        ! sed 's/\$ROOT//g; /^#!/d; /^#/d' "$JOB" | grep -v '^readonly\|^PATH=/usr/bin:/bin$' | grep -E '"?/(usr|var|etc|run)/'
}

job_shellcheck() {
    good_run && shellcheck "$JOB" >"$HARNESS/last.out" 2>&1
}

job_first_refresh_dates() {
    make_root
    local before
    before="$(date +%s)"
    rule_set 4 >"$HARNESS/new-set"
    printf '%s\n' "$STREAM_LINE" >"$LIST"
    touch -d '1 hour ago' "$LIST"
    rule_set 3 >"$RULES"
    run_script --interface eth0 && [ "$(grep -c 'systemctl start ostyr-suricata-rules.service' "$CALLS")" -eq 1 ] && ! grep -q 'lock held' "$CALLS" &&
        [[ "$(cat "$STATE/updated")" =~ ^[0-9]{10}$ ]] && [ "$(cat "$STATE/updated")" -ge "$before" ] && [ "$(stat -c '%a %u:%g' "$STATE/updated")" = '644 0:0' ] &&
        grep -qx 'rules: refreshed and loaded' "$HARNESS/last.out" && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 4 ]
}

job_refused_first_refresh() {
    make_root
    rule_set 3 >"$RULES"
    cp "$RULES" "$HARNESS/rules-before"
    touch "$HARNESS/update-fails"
    run_script --interface eth0 && [ ! -e "$STATE/updated" ] && cmp -s "$RULES" "$HARNESS/rules-before" && grep -q '^warning: the refresh of the rules failed' "$HARNESS/last.out" &&
        grep -q '^note: SURICATA STREAM rules are on' "$HARNESS/last.out" && [ -f "$HARNESS/timer-active" ] && grep -q '^suricata:' "$AGENT_CONF"
}

job_success() {
    job_ready 10 || return 1
    rule_set 11 >"$HARNESS/new-set"
    run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 11 ] && [ "$(cat "$STATE/updated")" -gt 1000 ] && [ "$(ls -A "$STATE")" = updated ] && [ "$(reloads)" -eq 1 ] &&
        [ "$(cat "$HARNESS/loaded-sets")" = "$(sha256sum <"$RULES")" ] && grep -q 'refreshed, 11 ET rules on, 12 rules loaded' "$HARNESS/last.out"
}

# The date is written after the line of the reload: the stub of the reload looks for it.
job_date_after_reload() {
    job_ready 10 || return 1
    printf '#!/bin/bash\ncp "%s" "%s/date-at-reload"\nls "%s" >"%s/state-at-reload"\n' "$STATE/updated" "$HARNESS" "$STATE" "$HARNESS" >"$HARNESS/reload.new"
    tail -n +2 "$HARNESS/reload" >>"$HARNESS/reload.new"
    chmod 0755 "$HARNESS/reload.new"
    mv "$HARNESS/reload.new" "$HARNESS/reload"
    run_job && [ "$(cat "$HARNESS/date-at-reload")" = 1000 ] && [ "$(cat "$HARNESS/state-at-reload")" = $'previous.rules\nupdated' ] && [ "$(cat "$STATE/updated")" -gt 1000 ]
}

job_download_refused() {
    job_ready 10 || return 1
    touch "$HARNESS/update-fails"
    job_kept 'suricata-update failed' && [ "$(reloads)" -eq 0 ] && grep -qF "$UPDATE_CALL --fail" "$CALLS"
}

job_old_tool() {
    job_ready 10 || return 1
    touch "$HARNESS/update-121"
    run_job && grep -qF "$UPDATE_CALL" "$CALLS" && ! grep -q '^suricata-update .*--fail' "$CALLS" || return 1
    echo 1000 >"$STATE/updated"
    touch "$HARNESS/update-fails" "$HARNESS/stored-copy"
    job_kept 'suricata-update failed' && grep -q 'Failed to fetch <address> will use' "$HARNESS/journal" && ! grep -q SECRET-KEY "$HARNESS/last.out" "$HARNESS/journal"
}

job_empty_set() {
    job_ready 10 || return 1
    rule_set 0 >"$HARNESS/new-set"
    job_kept 'the new set holds no ET rule that is on' && [ "$(reloads)" -eq 0 ] || return 1
    rule_set 0 10 >"$HARNESS/new-set"
    touch "$STATE/accept-fewer"
    ! run_job && cmp -s "$RULES" "$HARNESS/rules-before" && [ -e "$STATE/accept-fewer" ]
}

job_half() {
    job_ready 100 || return 1
    rule_set 49 >"$HARNESS/new-set"
    job_kept 'the new set holds 49 ET rules that are on, fewer than half of the 100 before' || return 1
    rule_set 49 60 >"$HARNESS/new-set"
    job_kept 'the new set holds 49 ET rules that are on, fewer than half of the 100 before' || return 1
    rule_set 100 100 >"$RULES"
    rule_set 50 >"$HARNESS/new-set"
    run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 50 ]
}

job_accept_fewer() {
    job_ready 100 || return 1
    rule_set 20 >"$HARNESS/new-set"
    touch "$STATE/accept-fewer"
    run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 20 ] && [ "$(ls -A "$STATE")" = updated ]
}

job_no_reload_line() {
    job_ready 10 || return 1
    rule_set 12 >"$HARNESS/new-set"
    echo silent >"$HARNESS/reload-mode"
    local status=0
    run_job || status=$?
    [ "$status" -eq 1 ] && [ "$(cat "$STATE/updated")" = 1000 ] && cmp -s "$RULES" "$HARNESS/rules-before" && cmp -s "$STATE/previous.rules" "$HARNESS/rules-before" &&
        grep -q 'no line of this reload in .*Suricata did not say that it loaded them$' "$HARNESS/last.out" && [ "$(grep -c '^sleep 5$' "$CALLS")" -eq 120 ] || return 1
    echo ok >"$HARNESS/reload-mode"
    run_job && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 12 ]
}

job_forged_line() {
    job_ready 10 || return 1
    echo forged >"$HARNESS/reload-mode"
    ! run_job && [ "$(cat "$STATE/updated")" = 1000 ] || return 1
    job_ready 10 || return 1
    echo 6.0 >"$HARNESS/log-as"
    ! { echo forged >"$HARNESS/reload-mode" && run_job; } && [ "$(cat "$STATE/updated")" = 1000 ]
}

job_older_line() {
    job_ready 10 || return 1
    echo silent >"$HARNESS/reload-mode"
    grep -q 'rule reload complete' "$SURICATA_LOG" && ! run_job && [ "$(cat "$STATE/updated")" = 1000 ]
}

# Too few rules loaded: the old set is back in the file and in Suricata.
job_too_few_loaded() {
    local mode
    for mode in 'none 0' 'half 5'; do
        job_ready 10 || return 1
        rule_set 12 >"$HARNESS/new-set"
        echo "$mode" >"$HARNESS/reload-mode"
        job_kept "Suricata loaded ${mode#* } rules, fewer than half of 13" && [ "$(reloads)" -eq 2 ] && [ "$(tail -n 1 "$HARNESS/loaded-sets")" = "$(sha256sum <"$HARNESS/rules-before")" ] || return 1
    done
    job_ready 10 || return 1
    echo 'half 6' >"$HARNESS/reload-mode"
    run_job
}

job_reads_both_logs() {
    local version
    for version in 6.0 7.0; do
        job_ready 10 || return 1
        echo "$version" >"$HARNESS/log-as"
        run_job && [ "$(cat "$STATE/updated")" -gt 1000 ] || return 1
        echo rotated >"$HARNESS/reload-mode"
        printf '%05000d\n' 0 >>"$SURICATA_LOG"
        echo 1000 >"$STATE/updated"
        run_job && [ "$(cat "$STATE/updated")" -gt 1000 ] || return 1
    done
}

job_waits_for_a_start() {
    job_ready 10 || return 1
    echo 'late 3' >"$HARNESS/reload-mode"
    run_job && [ "$(reloads)" -eq 4 ] && [ "$(cat "$STATE/updated")" -gt 1000 ]
}

job_stopped_suricata() {
    job_ready 10 || return 1
    rm "$HARNESS/running"
    ! run_job && grep -q 'Suricata does not run' "$HARNESS/last.out" && ! grep -q '^suricata-update' "$CALLS" && [ "$(cat "$STATE/updated")" = 1000 ] && [ "$(ls -A "$STATE")" = updated ]
}

# left_out <reason> <line>...: each line alone is not in the placed set, its number and the reason are told, its text never.
left_out() {
    local reason="$1" line
    shift
    for line in "$@"; do
        job_ready 10 || return 1
        { rule_set 10; printf '%b\n' "$line"; rule_set 1; } >"$HARNESS/new-set"
        run_job && rule_set 11 | sed '/ET LAB rule 11"/d; /SURICATA STREAM/d' >"$HARNESS/wanted" && { cat "$HARNESS/wanted"; rule_set 1 | sed '/SURICATA STREAM/d'; } | cmp -s - "$RULES" &&
            grep -qx "suricata rules: 1 of 14 lines are left out, the first: line 13: $reason" "$HARNESS/last.out" && ! grep -q 'MARK' "$HARNESS/last.out" || return 1
    done
}

job_options_left_out() {
    local name
    for name in lua luajit luaxform dataset datarep filemd5 filesha1 filesha256 filestore replace bypass config LUA Dataset; do
        left_out 'an option that no rule may use' "alert tcp any any -> any any (msg:\"ET MARK\"; $name:x; sid:3;)" "alert tcp any any -> any any ($name:x; msg:\"ET MARK\"; sid:3;)" \
            "alert tcp any any -> any any (msg:\"ET MARK\";$name;sid:3;)" "drop tcp any any -> any any (msg:\"ET MARK\";\\t$name \\t: x; sid:3;)" "alert tcp any any -> any any (( $name ; msg:\"ET MARK\"; sid:3;)" || return 1
    done
}

# A word that is no option of the list, or only a part of one, stays.
job_options_kept() {
    job_ready 10 || return 1
    { rule_set 10
        echo 'alert tcp any any -> any any (msg:"ET lua script, dataset and config file"; content:"xlua:"; content:"bypassed;"; flowbits:set,config; reference:url,replace.example; sid:4;)'
        echo '# alert tcp any any -> any any (msg:"ET X"; lua:x.lua; sid:3;)'; } >"$HARNESS/new-set"
    run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 11 ] && ! grep -q 'left out' "$HARNESS/last.out"
}

job_set_is_tested() {
    job_ready 10 || return 1
    touch "$HARNESS/new-set-fails"
    job_kept 'suricata -T refuses the new set' && [ "$(reloads)" -eq 0 ] && grep -q "^suricata -T -l \(/tmp/[^ ]*\) -c $CONF --set datasets.rules.allow-absolute-filenames=false --set datasets.rules.allow-write=false --set security.lua.allow-rules=false -S \1/suricata.rules\$" "$CALLS"
}

# A Suricata that does not know some rules ends 1 and counts them in its own log: they are part of the lines left out. 200 lines that are on.
job_failed_rules() {
    local version said='@1 rule files processed. '
    for version in 6.0 7.0; do
        job_ready 199 || return 1
        echo "$version" >"$HARNESS/log-as"
        echo "1 ${said}180 rules successfully loaded, 20 rules failed" >"$HARNESS/test-mode"
        run_job && grep -qx 'suricata rules: Suricata does not load 20 of the 200 others' "$HARNESS/last.out" || return 1
        echo 1000 >"$STATE/updated"
        cp -p "$RULES" "$HARNESS/rules-before"
        echo "1 ${said}179 rules successfully loaded, 21 rules failed" >"$HARNESS/test-mode"
        job_kept 'Suricata would not load 21 of the 200 lines that are on, more than one in 10; if you want that: touch .*/accept-fewer && systemctl start ostyr-suricata-rules.service' && [ "$(reloads)" -eq 0 ] || return 1
        touch "$STATE/accept-fewer"
        run_job && [ "$(ls -A "$STATE")" = updated ] || return 1
        echo 1000 >"$STATE/updated"
        echo "1 ${said}99 rules successfully loaded, 20 rules failed" >"$HARNESS/test-mode"
        job_kept 'suricata -T refuses the new set' || return 1
        for text in '1' "2 ${said}199 rules successfully loaded, 1 rules failed" "137 ${said}199 rules successfully loaded, 1 rules failed" "1 ${said}200 rules successfully loaded, 0 rules failed" \
            "1 @error parsing signature \"${said}199 rules successfully loaded, 1 rules failed" '1 1 rule files processed. 199 rules successfully loaded, 1 rules failed'; do
            echo "$text" >"$HARNESS/test-mode"
            job_kept 'suricata -T refuses the new set' && [ "$(reloads)" -eq 0 ] || return 1
        done
    done
}

# mixed_set <good lines> <lines that are left out>: the STREAM rule is off and does not count.
mixed_set() {
    local i
    rule_set "$(($1 - 1))"
    for ((i = 0; i < $2; i++)); do echo 'reject tcp any any -> any any (msg:"ET MARK"; sid:3;)'; done
}

# One line in ten may be left out, together with those that Suricata does not load. The command that is told takes more, once.
job_left_out_bound() {
    local bad
    job_ready 180 || return 1
    for bad in 1 19 20; do
        mixed_set 180 "$bad" >"$HARNESS/new-set"
        run_job && grep -q "^suricata rules: $bad of $((180 + bad)) lines are left out, the first: line 182: does not start with alert or drop" "$HARNESS/last.out" && [ "$(grep -o 'line 1[0-9]*: ' "$HARNESS/last.out" | wc -l)" -eq "$((bad < 5 ? bad : 5))" ] || return 1
    done
    echo 1000 >"$STATE/updated"
    cp -p "$RULES" "$HARNESS/rules-before"
    mixed_set 180 21 >"$HARNESS/new-set"
    job_kept '21 of the 201 lines that are on would be left out, more than one in 10; if you want that: touch .*/accept-fewer && systemctl start ostyr-suricata-rules.service' && ! grep -q '^suricata -T' "$CALLS" || return 1
    mixed_set 180 10 >"$HARNESS/new-set"
    echo '1 @1 rule files processed. 170 rules successfully loaded, 10 rules failed' >"$HARNESS/test-mode"
    job_kept 'Suricata would not load 20 of the 190 lines' || return 1
    echo '1 @1 rule files processed. 171 rules successfully loaded, 9 rules failed' >"$HARNESS/test-mode"
    run_job || return 1
    rm "$HARNESS/test-mode"
    mixed_set 180 100 >"$HARNESS/new-set"
    touch "$STATE/accept-fewer"
    run_job && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c . "$RULES")" -eq 180 ]
}

# Killed (-9) after each step, then a run that is refused: the rules from before the first one. Then a good one.
job_cut_finished() {
    local program
    for program in 's/^placed=true/kill -9 $$; &/' 's/^touched=true/kill -9 $$; &/' 's/^load_rules \|\| /kill -9 $$; &/' 's/^wanted="/kill -9 $$; &/' 's/^rm -f -- "\$COPY" "\$ACCEPT"/kill -9 $$; &/'; do
        job_ready 10 || return 1
        rule_set 8 >"$HARNESS/new-set"
        sed -E "$program" "$JOB" >"$HARNESS/job-cut"
        ! cmp -s "$HARNESS/job-cut" "$JOB" && ! bash -p "$HARNESS/job-cut" >"$HARNESS/cut.out" 2>&1 && cmp -s "$STATE/previous.rules" "$HARNESS/rules-before" && [ "$(cat "$STATE/updated")" = 1000 ] || return 1
        touch "$HARNESS/update-fails"
        job_kept 'suricata-update failed' && grep -q 'a run was cut' "$HARNESS/last.out" && [ "$(tail -n 1 "$HARNESS/loaded-sets")" = "$(sha256sum <"$HARNESS/rules-before")" ] || return 1
        rm "$HARNESS/update-fails"
        run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 8 ] || return 1
    done
}

# Killed before the first change: the old rules, no copy; what the download left goes with the next run, which first stops a download that still runs.
job_cut_in_the_fetch() {
    local program
    for program in 's/^fetch_ended=true/kill -9 $$; &/' 's/^head -c /kill -9 $$; &/' 's/^if ! test_set/kill -9 $$; &/' 's/^if \[ "\$touched" = false \]/kill -9 $$; &/'; do
        job_ready 10 || return 1
        rule_set 8 >"$HARNESS/new-set"
        sed -E "$program" "$JOB" >"$HARNESS/job-cut"
        ! cmp -s "$HARNESS/job-cut" "$JOB" && ! bash -p "$HARNESS/job-cut" >"$HARNESS/cut.out" 2>&1 && cmp -s "$RULES" "$HARNESS/rules-before" && [ ! -e "$STATE/previous.rules" ] || return 1
        run_job && [ "$(ls -A "$STATE")" = updated ] && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 8 ] &&
            [ "$(grep 'rules-fetch.service' "$CALLS")" = $'systemctl stop ostyr-suricata-rules-fetch.service\nsystemctl start ostyr-suricata-rules-fetch.service\nsystemctl stop ostyr-suricata-rules-fetch.service' ] || return 1
    done
}

# Stopped by systemd in the middle of the download, with all its children: the two files of the download go, the rest is as before. systemd sends TERM more than once: here again just before each removal. An end by the signal would pass for a good one in systemd.
job_stopped_in_the_fetch() {
    local pid i status=0
    job_ready 10 || return 1
    sed 's/^fetch_ended=true$/&\nrm() { kill -TERM 0; command rm "$@"; }\n"$SLEEP_PROGRAM" wait/' "$JOB" >"$HARNESS/job-slow"
    printf '#!/bin/bash\ntouch "%s"\nexec /bin/sleep 60\n' "$HARNESS/slept" >"$ROOT/usr/bin/sleep"
    rm -f "$HARNESS/slept"
    setsid bash -p "$HARNESS/job-slow" >"$HARNESS/last.out" 2>&1 &
    pid=$!
    for ((i = 0; i < 300; i++)); do
        if [ -e "$HARNESS/slept" ]; then i=300; else sleep 0.1; fi
    done
    [ -e "$FETCH_INPUT" ] || { kill -KILL -- "-$pid"; return 1; }
    kill -TERM -- "-$pid"
    wait "$pid" 2>/dev/null || status=$?
    [ "$status" -eq 1 ] && [ "$(ls -A "$STATE")" = updated ] && cmp -s "$RULES" "$HARNESS/rules-before"
}

# What an archive names outside the private directory is not written, whatever it is, and nothing of ours is gone.
job_plants_stay_out() {
    local plant
    for plant in "$STATE/accept-fewer" "$STATE/updated" "$STATE/previous.rules" "$STATE/first-fetch" "$FETCHED" "$FETCH_INPUT" "$ROOT/var/lib/suricata/update/sources/evil.yaml" "$RULES.ostyr-new/x" "$RULES" "$ROOT/etc/cron.d/evil"; do
        job_ready 10 || return 1
        mkdir -p "$ROOT/etc/cron.d" "$ROOT/var/lib/suricata/update/sources"
        find "$ROOT/var/lib" "$ROOT/etc" -type f -printf '%p %s\n' | sort >"$HARNESS/tree-before"
        rule_set 12 >"$HARNESS/new-set"
        echo "../../..$plant" >"$HARNESS/plants"
        job_kept 'suricata-update failed' && find "$ROOT/var/lib" "$ROOT/etc" -type f -printf '%p %s\n' | sort | cmp -s - "$HARNESS/tree-before" || return 1
        rm "$HARNESS/plants"
        run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 12 ] || return 1
    done
}

# What an archive ships beside the rules goes with the private directory.
job_shipped_files_not_kept() {
    job_ready 10 || return 1
    printf 'rules/x.lua\nrules/suricata.rules.ostyr-new/x\nrules/a.md5\n' >"$HARNESS/plants"
    run_job && [ "$(grep -c '^planted ' "$CALLS")" -eq 3 ] && [ "$(ls -A "$RULES_HOME")" = suricata.rules ] && [ "$(ls -A "$ROOT/var/lib/suricata")" = rules ] && [ "$(ls -A "$STATE")" = updated ]
}

# A directory or a link at each name the job writes: the old set comes back when Suricata refuses the new one, and the next day is taken.
job_names_taken() {
    local path kind
    echo untouched >"$HARNESS/target"
    for path in "$RULES.ostyr-new" "$STATE/previous.rules.new" "$STATE/previous.rules" "$FETCH_INPUT" "$FETCHED"; do
        for kind in directory link dangling; do
            job_ready 10 || return 1
            case "$kind" in directory) mkdir "$path" && echo mine >"$path/x" ;; link) ln -s "$HARNESS/target" "$path" ;; dangling) ln -s "$HARNESS/nowhere" "$path" ;; esac
            rule_set 12 >"$HARNESS/new-set"
            echo 'none 0' >"$HARNESS/reload-mode"
            job_kept 'Suricata loaded 0 rules' && [ "$(cat "$HARNESS/target")" = untouched ] && [ ! -e "$HARNESS/nowhere" ] || return 1
            run_job && [ "$(grep -c '^alert .*"ET ' "$RULES")" -eq 12 ] && [ "$(ls -A "$STATE")" = updated ] || return 1
        done
    done
    job_ready 10 && ln -s "$HARNESS/target" "$STATE/previous.rules" && touch "$HARNESS/update-fails" && job_kept 'suricata-update failed' && [ "$(cat "$HARNESS/target")" = untouched ]
}

# The old set comes back over a directory or a link in place of the rules.
job_copy_comes_back() {
    local kind
    echo untouched >"$HARNESS/target"
    for kind in directory link; do
        job_ready 10 && mv "$RULES" "$STATE/previous.rules" && mkdir "$RULES.ostyr-new" || return 1
        if [ "$kind" = directory ]; then mkdir "$RULES" && echo mine >"$RULES/x"; else ln -s "$HARNESS/target" "$RULES"; fi
        touch "$HARNESS/update-fails"
        job_kept 'suricata-update failed' && [ "$(cat "$HARNESS/target")" = untouched ] && [ "$(tail -n 1 "$HARNESS/loaded-sets")" = "$(sha256sum <"$HARNESS/rules-before")" ] || return 1
    done
}

job_no_file_fetched() {
    local kind
    job_ready 10 && touch "$HARNESS/no-output" || return 1
    job_kept 'suricata-update failed' && grep -qx 'suricata rules: suricata-update wrote no file of rules' "$HARNESS/journal" || return 1
    rm "$HARNESS/no-output"
    for kind in link device fifo directory; do
        : >"$HARNESS/journal"
        echo "$kind" >"$HARNESS/output"
        job_kept 'suricata-update failed' && grep -qx 'suricata rules: suricata-update wrote no file of rules' "$HARNESS/journal" || return 1
    done
}

# What stands in place of the two files once the download is stopped, and a download that cannot be stopped.
job_file_swapped() {
    local kind
    rule_set 12 >"$HARNESS/target"
    for kind in "ln -sf '$HARNESS/target' '$FETCHED'" "rm -f '$FETCHED'" "rm -f '$FETCHED'; mkfifo '$FETCHED'" "rm -f '$FETCHED'; mkdir '$FETCHED'"; do
        job_ready 10 || return 1
        echo "$kind" >"$HARNESS/at-stop"
        job_kept 'the download left no file of rules' || return 1
    done
    echo 'exit 1' >"$HARNESS/at-stop"
    job_kept 'the download cannot be stopped'
}

# 256 MiB, and the bound itself on a small set.
job_large_file() {
    local bytes
    job_ready 10 && echo large >"$HARNESS/output" || return 1
    job_kept 'the new set is larger than 268435456 bytes' && ! grep -q '^suricata -T' "$CALLS" || return 1
    rm "$HARNESS/output"
    sed -i '/SURICATA STREAM/d' "$HARNESS/new-set"
    bytes="$(stat -c %s "$HARNESS/new-set")"
    sed "s/^readonly FETCHED_BYTES=.*/readonly FETCHED_BYTES=$((bytes - 1))/" "$JOB" >"$HARNESS/job-small"
    ! bash -p "$HARNESS/job-small" >"$HARNESS/last.out" 2>&1 && grep -q "the new set is larger than $((bytes - 1)) bytes" "$HARNESS/last.out" || return 1
    sed "s/^readonly FETCHED_BYTES=.*/readonly FETCHED_BYTES=$bytes/" "$JOB" >"$HARNESS/job-small"
    bash -p "$HARNESS/job-small" >"$HARNESS/last.out" 2>&1
}

job_lines_left_out() {
    local text='tcp any any -> any any (msg:"ET MARK"; sid:3;)' action byte
    for action in pass reject rejectsrc rejectdst rejectboth log config activate sdrop Alert ' alert' alertx ''; do left_out 'does not start with alert or drop' "$action $text" || return 1; done
    left_out 'does not start with alert or drop' "alert\\t$text" && left_out 'does not end with a parenthesis' "alert $text " "alert $text \\\\" || return 1
    for byte in 000 001 010 013 014 015 033 037 177 200 303 377; do left_out 'a character that is not printable ASCII' "alert tcp any any -> any any (msg:\"ET MARK\"; metadata:x\\0$byte; sid:3;)" || return 1; done
    left_out 'longer than 8000 bytes' "alert tcp any any -> any any (metadata:$(printf '%07953d' 0); sid:3;)" "drop tcp any any -> any any (metadata:$(printf '%07953d' 0); sid:3;)"
}

# drop_set <action>: the lines that the job must turn, or as it must place them. The word elsewhere in a rule stays.
drop_set() {
    printf "$1 %s\\n" 'ip any any -> any any (msg:"ET INFO q"; noalert; sid:4;)' 'tcp any any -> any any (msg:"ET drop tcp any"; content:"drop "; sid:5;)' " udp any  any <> any any (metadata:$(printf '%07950d' 0); sid:6;)"
    echo 'alert tcp any any -> any any (msg:"ET drop ip any any"; sid:7;)'
}

# A drop, with noalert above all, silenced every other rule. It is placed as an alert and told; one that is left out for another reason, or is off, is not counted.
job_drop_is_alert() {
    local bad='drop tcp any any -> any any (msg:"ET MARK"; bypass; sid:8;)\n# drop tcp any any -> any any (msg:"ET MARK"; sid:9;)\n'
    job_ready 20 && { rule_set 20 && drop_set alert; } | sed '/SURICATA STREAM/d' >"$HARNESS/wanted" || return 1
    { rule_set 20; drop_set drop; printf '%b' "$bad"; } >"$HARNESS/new-set"
    run_job && cmp -s "$HARNESS/wanted" "$RULES" && ! grep -q '^drop' "$RULES" && grep -qx 'suricata rules: 3 drop rules are written as alert' "$HARNESS/last.out" &&
        grep -q '^suricata rules: 1 of 26 lines are left out, the first: line 27: an option that no rule may use$' "$HARNESS/last.out" && ! grep -q MARK "$HARNESS/last.out" || return 1
    rule_set 20 >"$HARNESS/new-set"
    run_job && ! grep -q 'written as alert' "$HARNESS/last.out"
}

first_drop_is_alert() {
    first_ready && drop_set drop >>"$HARNESS/new-set" && run_script --interface eth0 && { rule_set 10 && drop_set alert; } | sed '/SURICATA STREAM/d' | cmp -s - "$RULES"
}

job_heads_left_out() {
    local options='(msg:"ET MARK"; sid:3;)'
    left_out 'the part before the parenthesis is not understood' "alert $options" "alert tcp $options" "alert tcp any any any any $options" "alert tcp any any => any any $options" "alert tcp any any -> any $options" \
        "alert tcp any any -> any any x $options" "alert TCP any any -> any any $options" "alert tcp any any -> any any$options" "alert tcp\\tany any -> any any $options" "alert tcp [1.1.1.1, 2.2.2.2] any -> any any $options" \
        "alert tcp any any -> any any lua:/x; metadata:a $options" "alert tcp any any -> any any ;$options" "alert tcp any \"any\" -> any any $options" "alert tcp any any -> any any msg:x)" &&
        left_out 'a bracket is not closed' "alert tcp [any any -> any any $options" "alert tcp any [80 -> any any $options" "alert tcp any any -> 1.1.1.1] any $options" "alert tcp any any -> any [[80,81] $options" "alert tcp ]any[ any -> any any $options"
}

# What is placed is written by the job: 8 000 bytes, a tab and every head that Suricata knows pass; rules that are off and empty lines are not kept.
job_lines_taken() {
    job_ready 10 || return 1
    { rule_set 10; printf 'alert tcp any any -> any any (metadata:%07952d; sid:3;)\n' 0; printf 'alert tcp any any -> any any (msg:"ET\ttab"; sid:4;)\nalert http2 [1.1.1.0/24,!$HOME_NET,[::1]] any  <>   any [80,!90:91]  (sid:5;)\n'; } >"$HARNESS/wanted"
    { cat "$HARNESS/wanted"; printf '\n# reject tcp any any -> any any (msg:"ET off"; sid:6;)\n#\0\001 %09000d lua:x;\n' 0; } >"$HARNESS/new-set"
    [ "$(awk '{ if (length($0) > most) most = length($0) } END { print most }' "$HARNESS/wanted")" -eq 8000 ] && run_job && ! grep -q 'left out' "$HARNESS/last.out" && grep -v 'SURICATA STREAM' "$HARNESS/wanted" | cmp -s - "$RULES"
}

# The sources the owner switched on, and their index, are read in the private directory.
job_reads_the_sources() {
    local update="$ROOT/var/lib/suricata/update" name
    job_ready 10 && mkdir -p "$update/sources" "$update/cache" && echo 'source: a/b' >"$update/sources/a-b.yaml" && echo 'sources: {}' >"$update/cache/index.yaml" && echo stored >"$update/cache/x-emerging.rules.tar.gz" || return 1
    for name in update.yaml enable.conf modify.conf drop.conf; do echo "# mine, $name" >"$ROOT/etc/suricata/$name"; done
    chmod 0600 "$update/sources/a-b.yaml" "$ROOT/etc/suricata/"{update.yaml,disable.conf,enable.conf}
    chmod 0700 "$update/sources"
    chmod 0000 "$ROOT/etc/suricata/drop.conf"
    run_job && [ "$(sed -n 's/^given //p' "$CALLS" | sort)" = "$({ sha256sum "$update/sources/a-b.yaml" "$update/cache/index.yaml" | sed "s#$update/#data/update/#"; cd "$ROOT/etc/suricata" && sha256sum update.yaml disable.conf enable.conf modify.conf drop.conf | sed 's#  #  in/suricata/#'; } | sort)" ] || return 1
    grep -qxF "$UPDATE_CALL --fail -c @/in/suricata/update.yaml --disable-conf @/in/suricata/disable.conf --enable-conf @/in/suricata/enable.conf --modify-conf @/in/suricata/modify.conf --drop-conf @/in/suricata/drop.conf" "$CALLS" &&
        grep -qx 'input 600 0:0' "$CALLS" && [ "$(stat -c %a "$update/sources/a-b.yaml" "$update/sources" "$ROOT/etc/suricata/update.yaml" | tr '\n' ' ')" = '600 700 600 ' ] && [ "$(ls -A "$STATE")" = updated ]
}

# The owner names a list himself: his is used. A path of update.yaml that the download cannot read, or that is not there, fails the run, and the last line of the download names it. No mode changes.
job_own_paths() {
    local yaml="$ROOT/etc/suricata/update.yaml" own="$ROOT/etc/suricata/mine.conf" closed="$ROOT/etc/suricata/closed" line
    job_ready 10 || return 1
    echo 're:LAB rule 1"' >"$own"
    mkdir "$closed"
    for line in "disable-conf: $own" "disable-conf: $own # $closed/x" "# local: $closed/x
disable-conf: $own" "reload-command: /no/such/kill -USR2 1
disable-conf: $own"; do
        echo "$line" >"$yaml"
        run_job && ! grep -q -e '^suricata-update .*--disable-conf' "$CALLS" && ! grep -q 'LAB rule 1"' "$RULES" && grep -q 'SURICATA STREAM' "$RULES" || return 1
    done
    echo 1000 >"$STATE/updated"
    cp -p "$RULES" "$HARNESS/rules-before"
    chmod 0600 "$own"
    chmod 0700 "$closed"
    for line in "disable-conf: $own" "enable-conf:   '$own'" "  - \"$own\" # mine" "\"modify-conf\": $own" "local: $closed" "drop-conf: $closed/x"; do
        : >"$HARNESS/journal"
        echo "$line" >"$yaml"
        job_kept 'suricata-update failed' && grep -q "^suricata rules: update.yaml names $ROOT/etc/suricata/[a-z./]*: it is not there, or a user without rights cannot read it" "$HARNESS/journal" && ! grep -q '^suricata-update' "$CALLS" || return 1
    done
    echo "local: $ROOT/etc/suricata/mine*.conf" >"$yaml"
    job_kept 'suricata-update failed' && [ "$(tail -n 1 "$HARNESS/journal")" = "25/12/2026 -- 05:46:28 - <Error> -- Failed to open $own: [Errno 13] Permission denied" ] && [ "$(stat -c %a "$own" "$closed" | tr '\n' ' ')" = '600 700 ' ]
}

# The last line of the download says why, whatever follows it in the output, without the address of a source.
job_cause_named() {
    job_ready 10 || return 1
    echo 1 >"$HARNESS/update-status"
    { echo '<Info> -- Loading'; echo 'HTTP Error 403 for HTTPS://rules.example/SECRET-KEY/x'; echo '<Info> -- Writing rules to /tmp/x'; seq 20; echo 'a later error'; } >"$HARNESS/update-says"
    job_kept 'suricata-update failed' && [ "$(tail -n 1 "$HARNESS/journal")" = 'HTTP Error 403 for <address>' ] && [ "$(tail -n 6 "$HARNESS/journal" | head -n 1)" = 17 ] && ! grep -q 'SECRET-KEY\|Writing' "$HARNESS/journal" || return 1
    echo "an error in {'http-header': 'X: SECRET-KEY'}" >"$HARNESS/update-says"
    job_kept 'suricata-update failed' && [ "$(tail -n 1 "$HARNESS/journal")" = "an error in {'http-header <not shown>" ] || return 1
    echo 'nothing said' >"$HARNESS/update-says"
    job_kept 'suricata-update failed' && [ "$(tail -n 1 "$HARNESS/journal")" = 'nothing said' ] || return 1
    echo 0 >"$HARNESS/update-status"
    { echo 'an error first'; echo '<Error> -- Failed to open /x: No such file'; echo end; } >"$HARNESS/update-says"
    job_kept 'suricata-update failed' && [ "$(tail -n 1 "$HARNESS/journal")" = '<Error> -- Failed to open /x: No such file' ]
}

# conf_with <good> <bad> [another line]: what suricata -T -v says about suricata.yaml while it ends 1.
conf_with() {
    make_root
    rule_set 3 >"$RULES"
    { if [ -n "${3:-}" ]; then echo "$3"; fi; echo "25/12/2026 -- 05:46:28 - <Info> - 1 rule files processed. $1 rules successfully loaded, $2 rules failed"; } >"$HARNESS/conf-says"
}

# The set that the job has accepted must not stop suricata.sh, and nothing else passes for it.
conf_with_failed_rules() {
    local line
    conf_with 200 3 && run_script --interface eth0 && grep -q '^note: Suricata does not load 3 of 203 rules' "$HARNESS/last.out" && grep -q '^suricata:' "$AGENT_CONF" && [ -z "$(find "$ROOT/etc/suricata" -name '.*' -type f)" ] || return 1
    conf_with 5 5 && echo 'Info: detect: 1 rule files processed. 5 rules successfully loaded, 5 rules failed' >"$HARNESS/conf-says" && run_script --interface eth0 || return 1
    for line in 'Warning: detect: No rule files match the pattern /x' '25/12/2026 -- 05:46:28 - <Warning> - [ERRCODE: SC_ERR_NO_RULES(42)] - No rule files match the pattern /x'; do
        conf_with 200 3 "$line" && ! run_script --interface eth0 && cmp -s "$CONF" "$STOCK" || return 1
    done
    conf_with 200 3 && touch "$HARNESS/conf-bad" && ! run_script --interface eth0 && cmp -s "$CONF" "$STOCK" || return 1
    conf_with 200 0 && ! run_script --interface eth0 && conf_with 4 5 && ! run_script --interface eth0 && conf_with 0 0 && ! run_script --interface eth0 && cmp -s "$CONF" "$STOCK" || return 1
    conf_with 200 3 && echo 'E: detect: error parsing "Info: detect: 1 rule files processed. 200 rules successfully loaded, 3 rules failed"' >"$HARNESS/conf-says" && ! run_script --interface eth0 && cmp -s "$CONF" "$STOCK"
}

job_lock_held() {
    job_ready 10 || return 1
    local status=0
    sed 's/^readonly LOCK_SECONDS=60$/readonly LOCK_SECONDS=1/' "$JOB" >"$HARNESS/job-short"
    ! cmp -s "$HARNESS/job-short" "$JOB" || return 1
    exec 8>>"$ROOT/run/ostyr-suricata/lock"
    flock -n 8
    : >"$CALLS"
    bash -p "$HARNESS/job-short" >"$HARNESS/last.out" 2>&1 8>&- || status=$?
    exec 8>&-
    [ "$status" -eq 1 ] && grep -q 'holds the lock' "$HARNESS/last.out" && [ ! -s "$CALLS" ]
}

job_links_refused() {
    local path
    echo untouched >"$HARNESS/target"
    for path in "$RULES" "$ROOT/run/ostyr-suricata/lock"; do
        job_ready 10 && rm -f "$path" && ln -s "$HARNESS/target" "$path" || return 1
        ! run_job && [ "$(cat "$HARNESS/target")" = untouched ] && grep -q 'symbolic link\|is not a regular root-owned file' "$HARNESS/last.out" || return 1
    done
    for path in "$STATE/updated.new" "$STATE/previous.rules" "$STATE/previous.rules.new" "$STATE/updated"; do
        job_ready 10 && rm -f "$path" && ln -s "$HARNESS/target" "$path" && run_job && [ "$(cat "$HARNESS/target")" = untouched ] || return 1
    done
    for path in "$STATE" "$ROOT/run/ostyr-suricata" "$ROOT/var/lib/suricata/rules"; do
        job_ready 10 && mv "$path" "$path.real" && ln -s "$path.real" "$path" || return 1
        ! run_job && grep -q 'is not a root directory' "$HARNESS/last.out" || return 1
    done
}

job_link_at_install_refused() {
    local path
    echo untouched >"$HARNESS/target"
    for path in "$JOB" "$UNITS/ostyr-suricata-rules.service" "$UNITS/ostyr-suricata-rules.timer"; do
        make_root
        ln -s "$HARNESS/target" "$path"
        ! run_script --interface eth0 && grep -q 'is a symbolic link' "$HARNESS/last.out" && [ "$(cat "$HARNESS/target")" = untouched ] || return 1
    done
}

# The rules are newer than the service after each refresh; the date says that a reload loaded them.
rerun_after_refresh() {
    job_ready 10 || return 1
    echo 'Sat 2000-01-01 00:00:00 UTC' >"$HARNESS/started"
    touch -d '1999-01-01 UTC' "$CONF"
    run_job || return 1
    : >"$CALLS"
    run_script --interface eth0 && ! grep -q 'systemctl restart' "$CALLS" && ! grep -q 'systemctl start' "$CALLS" || return 1
    touch -d '2099-01-01 UTC' "$RULES"
    run_script --interface eth0 && grep -q 'systemctl restart suricata.service' "$CALLS"
}

other_refresher_named() {
    make_root
    mkdir -p "$ROOT/etc/cron.daily" "$ROOT/usr/lib/systemd/system"
    echo '/usr/bin/suricata-update' >"$ROOT/etc/cron.daily/mine"
    echo 'ExecStart=/usr/bin/suricata-update' >"$ROOT/usr/lib/systemd/system/distribution.service"
    echo 'ExecStart=/usr/bin/suricata-updater' >"$ROOT/usr/lib/systemd/system/other.service"
    run_script --interface eth0 && [ "$(grep '^note: .* runs suricata-update too' "$HARNESS/last.out")" = "note: $ROOT/etc/cron.daily/mine runs suricata-update too: it is left alone
note: $ROOT/usr/lib/systemd/system/distribution.service runs suricata-update too: it is left alone" ] && [ -f "$HARNESS/timer-active" ]
}

no_update_tool() {
    make_root
    rule_set 3 >"$RULES"
    rm "$ROOT/usr/bin/suricata-update"
    run_script --interface eth0 && grep -q '^warning: .*suricata-update is missing: no daily refresh' "$HARNESS/last.out" && [ ! -e "$LIST" ] && [ ! -e "$JOB" ] && [ -z "$(ls "$UNITS" | grep -v '^ostyr-suricata-flow[.]')" ]
}

rights_pinned() {
    local fixture lines=$'datasets.rules.allow-absolute-filenames = false\ndatasets.rules.allow-write = false\nsecurity.lua.allow-rules = false'
    for fixture in suricata-stock suricata-debian11 suricata-debian13; do
        make_root
        cp "$TESTS_DIR/fixtures/$fixture.yaml" "$CONF"
        mkdir -p "$ROOT/etc/suricata/rules"
        run_script --interface eth0 && [ "$("$ROOT/usr/bin/suricata" --dump-config -c "$CONF" | sort)" = "$lines" ] || return 1
        [ "$(grep -c '^datasets:' "$CONF")" -eq 1 ] && [ "$(grep -c '^security:' "$CONF")" -eq 1 ] && [ "$(grep -c '^  limit-noproc: ' "$CONF")" -eq "$(grep -c '^  limit-noproc: ' "$TESTS_DIR/fixtures/$fixture.yaml")" ] || return 1
    done
}

rights_owner_blocks_kept() {
    make_root
    printf 'datasets:\n  mine:\n    type: string\n  rules:\n    # a word\n    allow-write: true\n    allow-absolute-filenames: true\nsecurity:\n  lua:\n    allow-rules: true\n  limit-noproc: false\nlast: 1\n' >>"$CONF"
    run_script --interface eth0 && has_block $'datasets:\n  mine:\n    type: string\n  rules:\n    allow-absolute-filenames: false\n    allow-write: false\n    # a word\nsecurity:\n  lua:\n    allow-rules: false\n  limit-noproc: false\nlast: 1' && [ "$(grep -c '^datasets:' "$CONF")" -eq 1 ] && [ "$(grep -c '^security:' "$CONF")" -eq 1 ]
}

rights_read_back() {
    make_root
    touch "$HARNESS/dump-fails"
    ! run_script --interface eth0 && grep -q 'does not read datasets.rules.allow-absolute-filenames = false' "$HARNESS/last.out" && cmp -s "$CONF" "$STOCK"
}

list_made() {
    good_run && [ "$(cat "$LIST")" = "$STREAM_LINE" ] && [ "$(stat -c '%a %u:%g' "$LIST")" = '644 0:0' ]
}

list_of_the_owner_kept() {
    local text
    for text in '# mine\n2019401\ngroup:emerging-icmp.rules\n' '2019401\n\n' '2019401'; do
        make_root
        printf '%b' "$text" >"$LIST"
        chmod 0640 "$LIST"
        chown 0:65534 "$LIST"
        cp -p "$LIST" "$HARNESS/list-before"
        run_script --interface eth0 && [ "$(head -c "$(stat -c %s "$HARNESS/list-before")" "$LIST" | sha256sum)" = "$(sha256sum <"$HARNESS/list-before")" ] || return 1
        [ "$(tail -n 1 "$LIST")" = "$STREAM_LINE" ] && [ "$(grep -c . "$LIST")" -eq "$(($(grep -c . "$HARNESS/list-before") + 1))" ] && [ "$(stat -c '%a %u:%g' "$LIST")" = '640 0:65534' ] || return 1
        cp -p "$LIST" "$HARNESS/list-after"
        : >"$CALLS"
        run_script --interface eth0 && cmp -s "$LIST" "$HARNESS/list-after" && ! grep -q '^suricata-update\|systemctl restart\|systemctl start' "$CALLS" || return 1
        run_script --uninstall && cmp -s "$LIST" "$HARNESS/list-before" && [ "$(stat -c '%a %u:%g' "$LIST")" = '640 0:65534' ] || return 1
    done
}

list_refused() {
    local kind
    for kind in link hard owner open large directory; do
        make_root
        echo untouched >"$HARNESS/target"
        rm -f "$HARNESS/other"
        case "$kind" in
            link) ln -s "$HARNESS/target" "$LIST" ;;
            hard) ln "$HARNESS/target" "$LIST" ;;
            owner) echo untouched >"$LIST" && chown 65534 "$LIST" ;;
            open) echo untouched >"$LIST" && chmod 0666 "$LIST" ;;
            large) truncate -s 100M "$LIST" ;;
            directory) mkdir "$LIST" ;;
        esac
        ! run_script --interface eth0 && grep -qF "$LIST is " "$HARNESS/last.out" && [ "$(cat "$HARNESS/target")" = untouched ] && cmp -s "$CONF" "$STOCK" && [ ! -e "$JOB" ] || return 1
        [ "$kind" != owner ] && [ "$kind" != open ] || [ "$(cat "$LIST")" = untouched ] || return 1
    done
}

# A machine set up before: its STREAM rules are on, its date is there. One job; the next run starts none.
list_starts_the_job_once() {
    job_ready 10 || return 1
    rm "$LIST"
    rule_set 10 >"$RULES"
    : >"$CALLS"
    run_script --interface eth0 && [ "$(grep -c 'systemctl start ostyr-suricata-rules.service' "$CALLS")" -eq 1 ] && ! grep -q '^alert.*SURICATA STREAM' "$RULES" || return 1
    : >"$CALLS"
    run_script --interface eth0 && ! grep -q 'systemctl start' "$CALLS" && ! grep -q '^note: SURICATA STREAM' "$HARNESS/last.out"
}

list_already_off() {
    job_ready 10 || return 1
    rm "$LIST"
    : >"$CALLS"
    run_script --interface eth0 && [ -f "$LIST" ] && ! grep -q 'systemctl start' "$CALLS"
}

list_cut_before_the_job() {
    job_ready 10 || return 1
    rm "$LIST"
    rule_set 10 >"$RULES"
    touch -d '1 hour ago' "$RULES"
    run_cut 's/^render_conf\(\) \{$/kill -9 $$\n&/' --interface eth0 && [ -f "$LIST" ] || return 1
    : >"$CALLS"
    run_script --interface eth0 && [ "$(grep -c 'systemctl start ostyr-suricata-rules.service' "$CALLS")" -eq 1 ] && ! grep -q '^alert.*SURICATA STREAM' "$RULES"
}

# The owner's list of rules put on is applied after ours, by suricata-update itself.
list_owner_puts_on() {
    job_ready 10 || return 1
    printf 're:msg:"SURICATA STREAM\n' >"$ENABLE_LIST"
    run_job && grep -q '^alert.*SURICATA STREAM' "$RULES" || return 1
    : >"$CALLS"
    run_script --interface eth0 && run_script --interface eth0 && ! grep -q 'systemctl start' "$CALLS" && grep -q '^alert.*SURICATA STREAM' "$RULES" &&
        grep -q '^note: SURICATA STREAM rules are on' "$HARNESS/last.out" && run_job && grep -q '^alert.*SURICATA STREAM' "$RULES"
}

list_only_stream() {
    make_root
    { rule_set 5; echo 'alert tcp any any -> any any (msg:"ET INFO seen with SURICATA STREAM events"; sid:2900001;)'
        echo 'alert tcp any any -> any any (msg:"SURICATA STREAMING"; sid:2900002;)'; } >"$HARNESS/new-set"
    run_script --interface eth0 && ! grep -q 'SURICATA STREAM Packet' "$RULES" && [ "$(grep -c '^alert' "$RULES")" -eq 8 ]
}

owner_sources_kept() {
    make_root
    mkdir -p "$ROOT/var/lib/suricata/update/sources"
    printf 'sources:\n  - https://rules.example/mine.rules\n' >"$ROOT/etc/suricata/update.yaml"
    printf 'source: tgreen/hunting\n' >"$ROOT/var/lib/suricata/update/sources/tgreen-hunting.yaml"
    local before
    before="$(find "$ROOT/etc/suricata/update.yaml" "$ROOT/var/lib/suricata/update" -type f -exec sha256sum {} + | sort)"
    run_script --interface eth0 && run_script --interface eth0 && run_job && [ "$(find "$UNITS" -name 'ostyr-suricata-rules*' | wc -l)" -eq 3 ] && run_script --uninstall &&
        [ "$(find "$ROOT/etc/suricata/update.yaml" "$ROOT/var/lib/suricata/update" -type f -exec sha256sum {} + | sort)" = "$before" ]
}

uninstall_job_gone() {
    job_ready 10 || return 1
    echo mine >"$UNITS/owner.timer"
    run_script --uninstall && [ "$(ls "$UNITS")" = owner.timer ] && [ ! -e "$JOB" ] && [ ! -e "$STATE" ] && [ ! -e "$LIST" ] && [ ! -e "$HARNESS/timer-enabled" ] && [ ! -e "$HARNESS/timer-active" ] &&
        cmp -s "$RULES" "$HARNESS/rules-before" && [ "$(awk '/disable --now/ { d = NR } /daemon-reload/ { r = NR } END { print (d < r) }' "$CALLS")" = 1 ]
}

# A refresh was cut: the good rules are in the copy, which the removal must not lose. A file of the owner in our directory stays.
uninstall_puts_the_copy_back() {
    job_ready 10 || return 1
    mv "$RULES" "$STATE/previous.rules"
    echo short >"$RULES"
    echo mine >"$STATE/notes"
    run_script --uninstall && cmp -s "$RULES" "$HARNESS/rules-before" && [ "$(ls -A "$STATE")" = notes ]
}

static_no_shell_c() {
    ! grep -Eq '(sh|bash)[ ]-c|eval ' "$FILE_SCRIPT"
}

static_programs_are_consts() {
    grep -q '^readonly APT_GET_PROGRAM="\$DEST/usr/bin/apt-get"$' "$FILE_SCRIPT" && grep -q '^readonly SURICATA_PROGRAM="\$DEST/usr/bin/suricata"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SYSTEMCTL_PROGRAM="\$DEST/usr/bin/systemctl"$' "$FILE_SCRIPT" &&
        grep -q '^readonly SURICATA_UPDATE_PROGRAM="\$DEST/usr/bin/suricata-update"$' "$FILE_SCRIPT" &&
        grep -q '^readonly LOGROTATE_PROGRAM="\$DEST/usr/sbin/logrotate"$' "$FILE_SCRIPT" && grep -q '^readonly DPKG_QUERY_PROGRAM="\$DEST/usr/bin/dpkg-query"$' "$FILE_SCRIPT" &&
        grep -q '^readonly JOURNALCTL_PROGRAM="\$DEST/usr/bin/journalctl"$' "$FILE_SCRIPT" && grep -q '^readonly TIMEOUT_PROGRAM=/usr/bin/timeout$' "$FILE_SCRIPT" &&
        [ -z "$(grep -v '^readonly\|^#' "$FILE_SCRIPT" | grep -vxF -e "$PROBE_LINE" -e "$REOPEN_LINE" |
            grep -E '/usr/s?bin/(apt-get|suricata|systemctl|suricata-update|logrotate|dpkg-query|timeout|journalctl)')" ]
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
    expect "log_rule_named_twice_flow: a rule of the owner for the flow file alone is seen too" log_rule_named_twice_flow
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
    expect "job_units_installed: both units byte for byte, the timer enabled, active and read back, the job started last" job_units_installed
    expect "job_timer_read_back: a timer that does not start is a named failure" job_timer_read_back
    expect "job_paths_are_fixed: the installed job has one ROOT line and no other path" job_paths_are_fixed
    expect "job_shellcheck: the installed job passes shellcheck" job_shellcheck
    expect "job_first_refresh_dates: rules already there: one refresh after the lock is let go, and its date" job_first_refresh_dates
    expect "job_refused_first_refresh: rules already there, download refused: no date, exit 0, both facts said" job_refused_first_refresh
    expect "job_success: the new set, one reload of it, the date, no copy left" job_success
    expect "job_date_after_reload: during the reload the date is the old one and the copy is there" job_date_after_reload
    expect "job_download_refused: the old rules stay, nothing is reloaded" job_download_refused
    expect "job_old_tool: suricata-update 1.2.1 that ends 0 on its stored copy is a failure, and no address is printed" job_old_tool
    expect "job_empty_set: no ET rule that is on is refused, accept-fewer or not" job_empty_set
    expect "job_half: 49 of 100 is refused, rules that are off do not count, 50 of 100 is taken" job_half
    expect "job_accept_fewer: the printed command takes a smaller set, once" job_accept_fewer
    expect "job_no_reload_line: no line in the log: exit 1, the old rules back, the copy kept for the next run" job_no_reload_line
    expect "job_forged_line: the text of a rule in an error line is no line of a reload" job_forged_line
    expect "job_older_line: the line of an older reload does not count" job_older_line
    expect "job_too_few_loaded: none or too few loaded: the old rules back in the file and in Suricata" job_too_few_loaded
    expect "job_reads_both_logs: the lines of Suricata 6 and 7, and a log that was rotated" job_reads_both_logs
    expect "job_waits_for_a_start: a Suricata that is still starting is asked again" job_waits_for_a_start
    expect "job_stopped_suricata: nothing is fetched, no copy left" job_stopped_suricata
    expect "job_options_left_out: each option that no rule may use, in each place Suricata reads it, leaves its line out" job_options_left_out
    expect "job_options_kept: a word in a text is no option" job_options_kept
    expect "job_set_is_tested: a set that suricata -T refuses is not loaded" job_set_is_tested
    expect "job_failed_rules: rules that Suricata does not know are counted by its own log, at most one in ten" job_failed_rules
    expect "job_left_out_bound: 19 and 20 of 200 lines may be left out, 21 of 201 not, and accept-fewer lifts it once" job_left_out_bound
    expect "job_cut_finished: killed after each step, the next run starts from the old rules" job_cut_finished
    expect "job_cut_in_the_fetch: killed before the new set is placed, nothing changed, and the next run starts anew" job_cut_in_the_fetch
    expect "job_stopped_in_the_fetch: a job that systemd stops during the download leaves no file of it" job_stopped_in_the_fetch
    expect "job_plants_stay_out: no name of an archive leads out of the private directory" job_plants_stay_out
    expect "job_shipped_files_not_kept: only the file of rules leaves the private directory" job_shipped_files_not_kept
    expect "job_names_taken: a directory or a link at a name of the job stops neither the old set nor the next day" job_names_taken
    expect "job_copy_comes_back: the copy takes the place of a directory or a link" job_copy_comes_back
    expect "job_no_file_fetched: no file of rules, a link, a device, a pipe or a directory in its place is refused by the download" job_no_file_fetched
    expect "job_file_swapped: what stands in place of the file of the download once it is stopped, and one that does not stop" job_file_swapped
    expect "job_large_file: more than 256 MiB is refused, the bound itself is taken" job_large_file
    expect "job_lines_left_out: another action, a character that is not ASCII, a long or cut line is left out, by number" job_lines_left_out
    expect "job_drop_is_alert: a drop is placed as an alert and told, the rest of the line unchanged" job_drop_is_alert
    expect "first_drop_is_alert: the same at a first installation" first_drop_is_alert
    expect "job_heads_left_out: a head that is not understood, or with open brackets, is left out" job_heads_left_out
    expect "job_lines_taken: the placed file holds the rules that are on and nothing else" job_lines_taken
    expect "job_reads_the_sources: the owner's sources, index and lists are given to the download, also those only root may read" job_reads_the_sources
    expect "job_own_paths: a list that update.yaml names is used, one that cannot be read fails and is named" job_own_paths
    expect "job_cause_named: the last line of the download says why it failed" job_cause_named
    expect "conf_with_failed_rules: suricata.sh takes a set with some unknown rules, and no other failure of suricata -T" conf_with_failed_rules
    expect "first_in_the_unit: a fresh machine: job, configuration, restart, timer, job, and no other call of suricata-update" first_in_the_unit
    expect "first_failure_leaves_nothing: each refusal of the first set is named, changes nothing, and the next run succeeds" first_failure_leaves_nothing
    expect "first_accept_fewer: the command told at a first installation takes the set" first_accept_fewer
    expect "first_request_is_judged: a request counts once, only ours, only without ET rules" first_request_is_judged
    expect "first_reads_again: files changed during the download are checked and read again, the lock taken again" first_reads_again
    expect "first_link_refused: a link in place of the rules or of the request" first_link_refused
    expect "first_cut: killed around the download, the next run finishes" first_cut
    expect "first_tools_missing: without suricata-update or systemctl a named failure" first_tools_missing
    expect "job_lock_held: the job stops at a held lock and touches nothing" job_lock_held
    expect "job_links_refused: a link at each path of the job is refused or replaced, its target untouched" job_links_refused
    expect "job_link_at_install_refused: a link at the job or at a unit is refused" job_link_at_install_refused
    expect "rerun_after_refresh: refreshed rules need no restart, rules that nobody loaded do" rerun_after_refresh
    expect "other_refresher_named: another timer or cron job is named and left alone" other_refresher_named
    expect "no_update_tool: without suricata-update no list, no job, one sentence" no_update_tool
    expect "rights_pinned: no Lua, no absolute path, no written dataset, on the three configurations" rights_pinned
    expect "rights_owner_blocks_kept: the other lines of both blocks stay" rights_owner_blocks_kept
    expect "rights_read_back: what Suricata does not read back is refused, nothing changed" rights_read_back
    expect "list_made: disable.conf with our line, 0644 root" list_made
    expect "list_of_the_owner_kept: one line more, once, no download; the removal gives his file back byte for byte" list_of_the_owner_kept
    expect "list_refused: a link, a second name, another owner, an open mode, a large file, a directory: nothing changed" list_refused
    expect "list_starts_the_job_once: STREAM rules that are on start one refresh" list_starts_the_job_once
    expect "list_already_off: STREAM rules that are off start none" list_already_off
    expect "list_cut_before_the_job: a run cut after the line is finished by the next one" list_cut_before_the_job
    expect "list_owner_puts_on: the owner's enable.conf wins, a rerun does not start a refresh" list_owner_puts_on
    expect "list_only_stream: the start of the message counts, the other rules stay" list_only_stream
    expect "owner_sources_kept: the owner's own sources stay byte for byte, a second run doubles nothing" owner_sources_kept
    expect "flow_two_outputs: suricata.yaml has the alerts and the flows in a file each, and the last line names both" flow_two_outputs
    expect "flow_rerun_identical: a second and a third run leave the seven files byte for byte, dates included" flow_rerun_identical
    expect "flow_owner_block: an output of the owner is treated as before, wherever it stands, ours is left alone" flow_owner_block
    expect "flow_changed_block_kept: our output switched off by the owner stays as he wrote it, and is named" flow_changed_block_kept
    expect "flow_owner_section_kept: a remote_addresses section of the owner keeps its bytes and its date" flow_owner_section_kept
    expect "flow_older_agent: an agent without the section: a sentence, exit 0, nothing written; on at the next run after an update" flow_older_agent
    expect "flow_no_agent: no agent program: a sentence, nothing written" flow_no_agent
    expect "flow_running_agent_older: the agent that runs is asked too" flow_running_agent_older
    expect "flow_question_is_clean: the agent is asked with one argument, no environment, and nothing stays" flow_question_is_clean
    expect "flow_needs_room: under 2 GB free it is not switched on" flow_needs_room
    expect "flow_needs_devices: a nodev file system: not switched on" flow_needs_devices
    expect "flow_needs_logrotate: no logrotate: not switched on, and an output that is there without a bound is refused" flow_needs_logrotate
    expect "flow_there_keeps_its_timer: an output that is there gets its timer whatever the agent and the disk say" flow_there_keeps_its_timer
    expect "flow_timer_installed: rule, job and units byte for byte, the timer enabled and read back" flow_timer_installed
    expect "flow_guard_first: the timer runs before Suricata writes the file" flow_guard_first
    expect "flow_cut_finished: a run killed between two writes is finished by the next one" flow_cut_finished
    expect "flow_link_refused: a link at eve-flow.json is refused, also one that comes during the test of the configuration" flow_link_refused
    expect "flow_memcap_by_memory: stream.memcap follows the memory of the machine" flow_memcap_by_memory
    expect "flow_memcap_owner: another stream.memcap is the owner's, and only that line changes" flow_memcap_owner
    expect "flow_job_rotates: the job rotates by its own rule and state, asks Suricata again when it missed the signal, and fails with logrotate" flow_job_rotates
    expect "flow_job_stopped_suricata: Suricata stopped: nothing is done" flow_job_stopped_suricata
    expect "flow_job_full_disk: under 2 GB the file is replaced by a null device, loudly, and is back at 3 GB" flow_job_full_disk
    expect "flow_job_plants_refused: a link, an open directory and an unreadable free space are refused" flow_job_plants_refused
    expect "flow_uninstalled: the output, its timer and the node go, an edited section stays and is named" flow_uninstalled
    expect "uninstall_job_gone: timer, units, job, date and list gone, the owner's timer and the rules stay" uninstall_job_gone
    expect "uninstall_puts_the_copy_back: the copy of a cut refresh is put back before it goes" uninstall_puts_the_copy_back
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
    expect "mutant: the operator section overwritten is caught" mutant_is_caught overwrite 'if grep -Eq .*\$1.* "\$AGENT_CONF"; then' 'if false; then'
    expect "mutant: the suricata -T check dropped is caught" mutant_is_caught no-test '^if ! conf_accepted; then$' 'if false; then'
    expect "mutant: the eve.json symlink refusal dropped is caught" mutant_is_caught eve-link '^    refuse_link "\$EVE_FILE"' '    :'
    expect "mutant: the conf symlink refusal dropped is caught" mutant_is_caught conf-link '^    check_root_file "\$CONF"' ':'
    expect "mutant: the filemode line dropped is caught" mutant_is_caught filemode 'print "      filemode: " mode; next' 'next'
    expect "mutant: the alert-only filter dropped is caught" mutant_is_caught alert-only 'keep = (name == "alert")' 'keep = 1'
    expect "mutant: --fail dropped is caught" mutant_is_caught no-fail 'arguments+=(--fail)' ':'
    expect "mutant: the lock dropped is caught" mutant_is_caught no-lock '^    "\$FLOCK_PROGRAM" "\$@" 9 ||' "    : ||"
    expect "mutant: the lock directory mode check dropped is caught" mutant_is_caught lock-mode '= "0:700" \]' '!= "x" ]'
    expect "mutant: the restart after a fetch dropped is caught" mutant_is_caught no-fetch-restart ' || \[ "\$rules_fetched" = true \]' ''
    expect "mutant: the linux.yaml chmod dropped is caught" mutant_is_caught no-agent-chmod 'chmod "\$(stat -c %a "\$AGENT_CONF")" "\$1"' ':'
    expect "mutant: the suricata.yaml chmod dropped is caught" mutant_is_caught no-conf-chmod 'chmod "\$conf_mode" "\$new_conf"' ':'
    expect "mutant: the mtime restart dropped is caught" mutant_is_caught no-mtime ' || file_newer_than_service "\$CONF"' ''
    expect "mutant: the rules mtime restart dropped is caught" mutant_is_caught no-rules-mtime ' || rules_not_loaded' ''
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
    expect_rule_mutant always-strict rules_old_update_tool 's/^    if grep -q -e .--fail. .*then arguments+=(--fail); fi$/    arguments+=(--fail)/'
    expect_rule_mutant et-check-dropped rules_old_update_tool '/^\[ "\$fetched" -gt 0 \]/d'
    expect_rule_mutant first-by-the-script first_in_the_unit 's/^    if ! "\$SYSTEMCTL_PROGRAM" start "\$JOB_SERVICE"; then$/    if ! "$SURICATA_UPDATE_PROGRAM" --fail; then/'
    expect_rule_mutant first-timer-early first_failure_leaves_nothing 's/^    place_job$/&; enable_timer/'
    expect_rule_mutant first-request-kept first_failure_leaves_nothing -e 's/^    temporary_files+=("\$FIRST_FETCH")$/    :/' -e 's/^    rm -rf --one-file-system -- "\$REQUEST"$/    :/'
    expect_rule_mutant first-request-late first_in_the_unit -e 's/^    rm -rf --one-file-system -- "\$REQUEST"$/    :/' -e 's/^told="/rm -rf -- "$REQUEST"\n&/'
    expect_rule_mutant first-failure-ignored first_failure_leaves_nothing 's/^        fail "the first download of the ET Open rules failed.*/        :/'
    expect_rule_mutant first-reason-lost first_failure_leaves_nothing 's/^        "\$JOURNALCTL_PROGRAM" .*/        :/'
    expect_rule_mutant first-journal-not-asked first_failure_leaves_nothing 's/^        "\$JOURNALCTL_PROGRAM" --sync .*/        :/'
    expect_rule_mutant first-always first_request_is_judged 's/ \&\& \[ "\$previous" -eq 0 \]; then first=true/; then first=true/'
    expect_rule_mutant first-any-mode first_request_is_judged "s/'%u %h %a' \"\\\$REQUEST\")\" = \"0 1 600\"/'%u %h' \"\\\$REQUEST\")\" = \"0 1\"/"
    expect_rule_mutant first-any-owner first_request_is_judged "s/'%u %h %a' \"\\\$REQUEST\")\" = \"0 1 600\"/'%h %a' \"\\\$REQUEST\")\" = \"1 600\"/"
    expect_rule_mutant first-second-name first_request_is_judged "s/'%u %h %a' \"\\\$REQUEST\")\" = \"0 1 600\"/'%u %a' \"\\\$REQUEST\")\" = \"0 600\"/"
    expect_rule_mutant first-link-taken first_request_is_judged -e 's/ \&\& \[ ! -L "\$REQUEST" \]//' -e "s/stat -c '%u %h %a' \"\\\$REQUEST/stat -L -c '%u %h %a' \"\\\$REQUEST/"
    expect_rule_mutant first-waits-for-suricata first_in_the_unit 's/^if \[ "\$first" = true \]; then$/if false; then/'
    expect_rule_mutant first-reloads first_in_the_unit '/^if \[ "\$first" = true \]; then$/,/^fi$/s/^    exit 0$/    load_rules/'
    expect_rule_mutant first-files-not-checked first_reads_again '/^    first_fetch$/,/^fi$/s/^    check_files$/    :/'
    expect_rule_mutant first-old-text first_reads_again '/^    first_fetch$/,/^fi$/s/^    render_new_conf$/    :/'
    expect_rule_mutant first-lock-not-taken first_reads_again 's/^    take_lock -w .*/    :/'
    expect_rule_mutant first-rules-link job_links_refused 's/^if is_present "\$RULES"; then check_file .*/:/'
    expect_rule_mutant first-request-through-a-link first_link_refused 's/^    if is_present "\$FIRST_FETCH"; then .*/    :/'
    expect_rule_mutant first-lock-held first_in_the_unit '/^first_fetch() {/,/^}/{/^    exec 9>&-$/d}'
    expect_rule_mutant first-tool-not-asked first_tools_missing '/^    \[ -x "\$SURICATA_UPDATE_PROGRAM" \] || fail/d'
    expect_rule_mutant first-systemctl-not-asked first_tools_missing '/^    \[ -x "\$SYSTEMCTL_PROGRAM" \] || fail/d'
    expect "mutant: the fetch not remembered for the restart is caught" mutant_is_caught first-no-restart '^    rules_fetched=true$' '    :'
    expect_rule_mutant rule-not-removed uninstall_removes_all "/^    \"\\\$LOGROTATE_DIR\" 'ostyr-suricata'\$/d"
    expect_rule_mutant leftover-conf uninstall_removes_all '/^    "\$CONF_DIR" "\[.\]suricata\[.\]yaml/d'
    expect_rule_mutant leftover-update uninstall_removes_all 's/^\(    "\$CONF_DIR" .*\)(\[.\]update)?"$/\1"/'
    expect_rule_mutant leftover-test uninstall_removes_all '/^    "\$CONF_DIR" "\[.\]suricata-test/d'
    expect_rule_mutant leftover-backup uninstall_removes_all "/^    \"\\\$CONF_DIR\" 'suricata/d"
    expect_rule_mutant leftover-rule uninstall_removes_all '/^    "\$AGENT_CONF_DIR" "\[.\]ostyr-suricata/d'
    expect_rule_mutant leftover-agent uninstall_removes_all '/^    "\$AGENT_CONF_DIR" "\[.\]linux/d'
    expect_rule_mutant backup-put-back uninstall_removes_all 's/^    name_kept "\$section" .*/&\n    cp -p "$CONF_BACKUP" "$CONF"/'
    expect_rule_mutant service-stopped uninstall_removes_all 's/^    name_kept "\$section" .*/&\n    "$SYSTEMCTL_PROGRAM" stop "$SERVICE_NAME"/'
    expect_rule_mutant section-left uninstall_removes_all 's/^    if \[\[ "\$section" =~ .*/    if false; then/'
    expect_rule_mutant nothing-never-said uninstall_second_run '/then echo "suricata: nothing to remove"; fi$/d'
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
    expect_rule_mutant doubtful-unnamed uninstall_owner_files_kept '/^    for path in \$3; do echo/d'
    expect_rule_mutant files-not-checked uninstall_planted_refused 's/^    for path in \$found; do is_flow_stopper .*/    :/'
    expect_rule_mutant agent-conf-not-checked uninstall_planted_refused 's/^        check_root_file "\$AGENT_CONF"$/        :/'
    expect_rule_mutant check-while-removing uninstall_planted_refused -e 's/^    for path in \$found; do is_flow_stopper .*/    :/' -e 's/^        rm -f -- "\$path"$/        check_root_file "$path"; &/'
    expect_rule_mutant links-not-counted uninstall_planted_refused "s/\"\\\$(stat -c '%u %h' \"\\\$1\")\" = \"0 1\"/\"\\\$(stat -c '%u' \"\\\$1\")\" = 0/"
    expect_rule_mutant directories-not-checked uninstall_directory_refused 's/^        if is_present "\${REMOVED\[i\]}"; then check_root_dir .*/        :/'
    expect_rule_mutant uninstall-before-lock uninstall_lock_held 's/^take_lock -n$/if [ "$uninstall" = true ]; then uninstall_all; exit 0; fi\n&/'
    expect_rule_mutant extra-argument-accepted uninstall_usage_refused 's/^if \[ "\$#" -eq 1 \] \&\& \[ "\$1" = "--uninstall" \]/if [ "${1:-}" = "--uninstall" ]/'
    expect_rule_mutant section-through-the-file uninstall_cut_finished 's/^    sed "\$1,.* >"\$MADE_TEMPORARY"$/    cp "$AGENT_CONF" "$MADE_TEMPORARY"; sed -i "$(($1 + 1)),$(($1 + 2))d" "$AGENT_CONF"; kill -9 $$/'
    expect_rule_mutant read-back-dropped uninstall_read_back 's/^    \[ -z "\$found" \] || fail "still there.*/    :/'
    expect_rule_mutant directory-owner uninstall_directory_refused '/^check_root_dir/,/^}/s/\[ "\$(stat -c %u "\$1")" -eq 0 \] \&\& //'
    expect_rule_mutant deep-find uninstall_owner_files_kept 's/ -maxdepth 1 -regextype/ -regextype/'
    expect_rule_mutant backup-twice backup_kept_on_second_change 's/^    \[ -e "\$CONF_BACKUP" \] || {/    true \&\& {/'
    expect_rule_mutant nothing-always uninstall_edited_section_kept 's/^    if .*\(then echo "suricata: nothing to remove"; fi\)$/    if true; \1/'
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
    expect_rule_mutant timer-not-enabled job_units_installed 's/^    "\$SYSTEMCTL_PROGRAM" enable "\$1".*/    :/; s/"\$SYSTEMCTL_PROGRAM" is-enabled --quiet "\$1" \&\& //'
    expect_rule_mutant timer-not-read job_timer_read_back '/is not enabled and active"$/d'
    expect_rule_mutant unit-not-strict job_units_installed 's/^ProtectSystem=strict$/ProtectSystem=full/'
    expect_rule_mutant unit-hour job_units_installed 's/^TimeoutStartSec=15min$/TimeoutStartSec=60min/'
    expect_rule_mutant job-root-lost job_paths_are_fixed 's/#readonly ROOT=\$DEST#/#readonly ROOT=\\${ROOT:-$DEST}#/'
    expect_rule_mutant job-in-the-lock job_first_refresh_dates '/^    exec 9>&-$/d'
    expect_rule_mutant date-by-the-script job_refused_first_refresh 's/^if stream_rules_on; then$/mkdir -p "$STATE_DIR"; date +%s >"$UPDATED_FILE"\n&/'
    expect_rule_mutant failure-not-said job_refused_first_refresh '/^        echo "warning: the refresh of the rules failed/s/echo/:/'
    expect_rule_mutant flood-not-said job_refused_first_refresh '/^    echo "note: SURICATA STREAM/s/echo/:/'
    expect_rule_mutant no-first-refresh job_first_refresh_dates 's/^    \[ ! -e "\$UPDATED_FILE" \] || //'
    expect_rule_mutant date-first job_date_after_reload 's/^touched=true$/&\ndate +%s >"$UPDATED"/'
    expect_rule_mutant copy-dropped-first job_date_after_reload 's/^touched=true$/&\nrm -f -- "$COPY"/'
    expect_rule_mutant date-on-failure job_download_refused 's/^    rm -f -- "\$COPY"$/&\n    date +%s >"$UPDATED"/'
    expect_rule_mutant copy-not-put-back job_too_few_loaded 's/^    if \[ -f "\$COPY" \]; then copy_whole .*/    :/'
    expect_rule_mutant update-exit-ignored job_download_refused 's/^    if ! "\$SURICATA_UPDATE_PROGRAM" "\(.*\)" >"\$output" 2>&1 <.dev.null || /    "$SURICATA_UPDATE_PROGRAM" "\1" >"$output" 2>\&1 || true\n    if /'
    expect_rule_mutant unit-exit-ignored job_download_refused '/^\[ "\$fetch_ended" = true \] || /d'
    expect_rule_mutant fetch-text-ignored job_old_tool "s/ || grep -aqE 'Failed to (fetch|open) ' \"\\\$output\"; then/; then/"
    expect_rule_mutant open-text-ignored job_own_paths "s/grep -aqE 'Failed to (fetch|open) '/grep -aqE 'Failed to fetch '/"
    expect_rule_mutant address-printed job_old_tool "s/ | sed -E 's#\[A-Za-z\]+:.* >&2\$/ >\&2/"
    expect_rule_mutant header-printed job_cause_named 's/; s#(http-header).*not shown>#/; s#(no-such-header).*/'
    expect_rule_mutant address-one-case job_cause_named "s/sed -E 's#\[A-Za-z\]+:/sed -E 's#[a-z]+:/"
    expect_rule_mutant cause-not-said job_cause_named 's/^        show_cause "\$output"$/        show_output "$output"/'
    expect_rule_mutant cause-any-order job_cause_named "s/{ grep -am 1 'Failed to open ' \"\\\$1\" || /{ /"
    expect_rule_mutant cause-last-error job_cause_named "s/grep -aEm 1 'Error|error|Exception' \"\\\$1\"/{ grep -aE 'Error|error|Exception' \"\$1\" | tail -n 1 | grep .; }/"
    expect_rule_mutant output-not-shown job_cause_named '/^show_cause() {/,/^}/{/^    show_output/d}'
    expect_rule_mutant no-now job_download_refused 's/arguments=(--now --no-test /arguments=(--no-test /'
    expect_rule_mutant raw-set-tested job_set_is_tested 's/ -S "\$new" >"\$work.output"/ -S "$work\/fetched" >"$work\/output"/'
    expect_rule_mutant zero-taken job_empty_set '/^\[ "\$fetched" -gt 0 \]/d'
    expect_rule_mutant half-dropped job_half 's/^\[ \$((fetched \* 2)) -ge "\$previous" \] ||$/true ||/'
    expect_rule_mutant half-strict job_half 's/^\[ \$((fetched \* 2)) -ge /[ $((fetched * 2)) -gt /'
    expect_rule_mutant comments-counted job_half "s/^readonly ON='^/readonly ON='^(# )?/"
    expect_rule_mutant accept-ignored job_accept_fewer '/^if \[ -e "\$ACCEPT" \]; then previous=0; fi$/d'
    expect_rule_mutant accept-kept job_accept_fewer 's/^rm -f -- "\$COPY" "\$ACCEPT" /rm -f -- "$COPY" /'
    expect_rule_mutant reload-exit-trusted job_no_reload_line 's/^load_rules || keep_old .*/"$SYSTEMCTL_PROGRAM" reload suricata.service; loaded=999/'
    expect_rule_mutant line-anywhere job_forged_line "s/^readonly LOG_START='^\(.*\)'\$/readonly LOG_START='.*'/"
    expect_rule_mutant line-anywhere-6 job_forged_line "s/^readonly LOG_START='^\(.*\)'\$/readonly LOG_START='(Info|Notice).*'/"
    expect_rule_mutant whole-log-read job_older_line 's/then size="\$(stat -c %s "\$LOG")"; fi/then size=0; fi/'
    expect_rule_mutant loaded-not-compared job_too_few_loaded '/^{ \[ "\$loaded" -gt 0 \]/d'
    expect_rule_mutant no-second-reload job_too_few_loaded 's/^    if \[ "\$touched" = true \]; then load_rules .*/    :/'
    expect_rule_mutant rotation-unseen job_reads_both_logs 's/^    if \[ "\$(stat -c %s "\$LOG")" -lt "\$from" \]; then from=0; fi$/    :/'
    expect_rule_mutant seven-only job_reads_both_logs 's/^\(readonly LOG_START=.*\)|\[0-9\/\]+ -- .*/\1)'"'"'/'
    expect_rule_mutant one-attempt job_waits_for_a_start 's/^readonly LOAD_ATTEMPTS=60$/readonly LOAD_ATTEMPTS=1/'
    expect_rule_mutant stopped-not-seen job_stopped_suricata '/is-active --quiet suricata.service || fail/d'
    expect_rule_mutant copy-before-the-look job_stopped_suricata 's/^    "\$SYSTEMCTL_PROGRAM" is-active --quiet suricata.service .*/    copy_whole "$RULES" "$COPY" "$COPY.new"\n&/'
    expect_rule_mutant options-not-looked-at job_options_left_out '/leave("an option that no rule may use")/d'
    for name in luajit luaxform lua dataset datarep filemd5 filesha1 filesha256 filestore replace bypass config; do
        expect_rule_mutant "option-$name" job_options_left_out "/^readonly FORBIDDEN=/s/\\([(|]\\)$name\\([|)]\\)/\\1none\\2/"
    done
    expect_rule_mutant options-no-parenthesis job_options_left_out '/^readonly FORBIDDEN=/s/\[(; /[; /'
    expect_rule_mutant options-no-semicolon job_options_left_out '/^readonly FORBIDDEN=/s/\[(; /[( /'
    expect_rule_mutant options-no-blank job_options_left_out '/^readonly FORBIDDEN=/s/\[(; .t\]/[(;]/'
    expect_rule_mutant options-no-blank-after job_options_left_out '/^readonly FORBIDDEN=/s/)\[ .t\]\*/)/'
    expect_rule_mutant options-colon-only job_options_left_out '/^readonly FORBIDDEN=/s/\[:;\]/:/'
    expect_rule_mutant options-any-text job_options_kept '/^readonly FORBIDDEN=/s/\[(; .t\]//'
    expect_rule_mutant options-one-case job_options_left_out 's/if (tolower(\$0) ~ forbidden)/if ($0 ~ forbidden)/'
    expect_rule_mutant set-not-tested job_set_is_tested 's/^if ! test_set; then$/if false; then/'
    expect_rule_mutant failed-any-status job_failed_rules 's/^    if \[ "\$status" -ne 1 \]; then return 1; fi$/    :/'
    expect_rule_mutant failed-none job_failed_rules 's/^    \[ "\$failed" -gt 0 \] \&\& /    /'
    expect_rule_mutant failed-half-dropped job_failed_rules 's/^    \[ "\$failed" -gt 0 \] \&\& .*/    [ "$failed" -gt 0 ]/'
    expect_rule_mutant failed-line-anywhere job_failed_rules 's/"\${LOG_START}\[0-9\]+ rule files processed/"[0-9]+ rule files processed/'
    expect_rule_mutant failed-not-counted job_failed_rules '/^if too_many "\$((left + failed))"/d'
    expect_rule_mutant failed-alone job_left_out_bound 's/^if too_many "\$((left + failed))"/if too_many "$failed"/'
    expect_rule_mutant failed-not-told job_failed_rules '/^if \[ "\$failed" -gt 0 \]; then echo/d'
    expect_rule_mutant bound-dropped job_left_out_bound '/^if too_many "\$left"/d'
    expect_rule_mutant bound-strict job_left_out_bound '/^too_many() {/,/^}/s/ -gt "\$on"/ -ge "$on"/'
    expect_rule_mutant bound-nine job_left_out_bound 's/^readonly LEFT_OUT_SHARE=10/readonly LEFT_OUT_SHARE=9/'
    expect_rule_mutant bound-never-lifted job_left_out_bound '/^too_many() {/,/^}/s/ \&\& \[ ! -e "\$ACCEPT" \]//'
    expect_rule_mutant bound-command-first first_failure_leaves_nothing '/^    lift="if you want that: touch \$ACCEPT, then/d'
    expect_rule_mutant first-accept-lost first_accept_fewer 's/^    rm -f -- "\$COPY"$/    rm -f -- "$COPY" "$ACCEPT"/'
    expect_rule_mutant conf-any-failure conf_with_failed_rules 's/^if ! conf_accepted; then$/if ! { conf_accepted || true; }; then/'
    expect_rule_mutant conf-never-tolerant conf_with_failed_rules 's/^    if grep -aqE "\${TEST_LINE_START}No rule files match" "\$test_log"; then return 1; fi$/    return 1/'
    expect_rule_mutant conf-missing-file conf_with_failed_rules '/^    if grep -aqE "\${TEST_LINE_START}No rule files match"/d'
    expect_rule_mutant conf-line-anywhere conf_with_failed_rules 's/"\${TEST_LINE_START}\[0-9\]+ rule files/"[0-9]+ rule files/'
    expect_rule_mutant conf-none-failed conf_with_failed_rules 's/^    { \[ "\$bad" -gt 0 \] \&\& \[ /    { [ /'
    expect_rule_mutant conf-half-dropped conf_with_failed_rules 's/^    { \[ "\$bad" -gt 0 \] \&\& .*/    [ "$bad" -gt 0 ] || return 1/'
    expect_rule_mutant conf-half-strict conf_with_failed_rules 's/ \[ "\$good" -ge "\$bad" \]/ [ "$good" -gt "$bad" ]/'
    expect_rule_mutant conf-alone-not-tested conf_with_failed_rules '/^    "\$SURICATA_PROGRAM" -T -c "\$new_conf" -S /d'
    expect_rule_mutant conf-not-told conf_with_failed_rules '/^    echo "note: Suricata does not load/d'
    expect_rule_mutant pin-absolute-dropped job_set_is_tested 's/^readonly PINS=(--set datasets.rules.allow-absolute-filenames=false /readonly PINS=(/'
    expect_rule_mutant pin-write-dropped job_set_is_tested '/^readonly PINS=/s/ --set datasets.rules.allow-write=false//'
    expect_rule_mutant pin-lua-dropped job_set_is_tested '/^readonly PINS=/s/ --set security.lua.allow-rules=false//'
    expect_rule_mutant copy-in-a-temporary job_cut_finished 's#^readonly COPY=.*#readonly COPY="$ROOT/run/copy.$$"#'
    expect_rule_mutant cut-not-reloaded job_cut_finished '/^    copy_whole "\$COPY" "\$RULES" "\$RULES.ostyr-new"$/,/^fi$/s/^    touched=true$/    :/'
    expect_rule_mutant job-without-lock job_lock_held '/^"\$FLOCK_PROGRAM" -w /d'
    expect_rule_mutant copy-link-followed job_links_refused 's/^if \[ -f "\$COPY" \] \&\& \[ ! -L "\$COPY" \]; then$/if [ -f "$COPY" ]; then/'
    expect_rule_mutant rules-link-followed job_links_refused 's/^if is_present "\$RULES"; then check_file .*/:/'
    expect_rule_mutant new-link-followed job_links_refused 's/^    rm -rf --one-file-system -- "\$3"$/    :/'
    expect_rule_mutant new-directory-kept job_names_taken 's/^    rm -rf --one-file-system -- "\$3"$/    rm -f -- "$3"/'
    expect_rule_mutant final-directory-kept job_copy_comes_back 's/^    if \[ -d "\$2" \] \&\& \[ ! -L "\$2" \]; then rm .*/    :/'
    expect_rule_mutant copy-place-left job_names_taken 's/^    rm -rf --one-file-system -- "\$COPY"$/    :/'
    expect_rule_mutant fetch-place-left job_names_taken 's/^    clear_fetch \&\& mkdir -p/    mkdir -p/'
    expect_rule_mutant fetch-to-the-live-directory job_success 's# -o "\$1/rules")#)#'
    expect_rule_mutant fetch-with-live-data job_download_refused 's# -D "\$1/data"##'
    expect_rule_mutant fetch-reloads job_download_refused 's/ --no-test --no-reload / --no-test /'
    for name in ProtectSystem ReadOnlyPaths TemporaryFileSystem PrivateTmp PrivateDevices ProtectKernelTunables NoNewPrivileges LimitFSIZE MemoryMax DynamicUser AmbientCapabilities RestrictSUIDSGID RemoveIPC StandardInput StandardOutput StandardError TimeoutStartSec CapabilityBoundingSet; do
        expect_rule_mutant "unit-no-$name" job_units_installed "/^$name=/d"
    done
    expect_rule_mutant unit-capability job_units_installed 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_DAC_OVERRIDE/'
    expect_rule_mutant unit-shm-open job_units_installed 's/^TemporaryFileSystem=.*/TemporaryFileSystem=\/dev\/shm \/dev\/mqueue/'
    expect_rule_mutant fetch-as-root job_plants_stay_out -e '/^DynamicUser=yes$/d' -e 's/^ProtectSystem=strict$/ProtectSystem=full/'
    expect_rule_mutant fetch-in-the-job job_plants_stay_out 's/^"\$SYSTEMCTL_PROGRAM" start "\$FETCH_SERVICE" .*/"$0" fetch <"$FETCH_INPUT" >"$FETCHED" || fetch_ended=false/'
    expect_rule_mutant fetch-left job_success -e 's/; clear_fetch. EXIT$/\x27 EXIT/' -e 's/^clear_fetch$/:/'
    expect_rule_mutant fetch-not-stopped job_cut_in_the_fetch 's/^    "\$SYSTEMCTL_PROGRAM" stop "\$FETCH_SERVICE" .*/    :/'
    expect_rule_mutant fetch-not-ended job_file_swapped '/^"\$SYSTEMCTL_PROGRAM" stop "\$FETCH_SERVICE" /d'
    expect_rule_mutant fetch-stop-ignored job_file_swapped 's/^\("\$SYSTEMCTL_PROGRAM" stop "\$FETCH_SERVICE" .*\) || .*/\1 || true/'
    expect_rule_mutant fetched-link-followed job_file_swapped 's/^if \[ ! -f "\$FETCHED" \] || \[ -L "\$FETCHED" \]/if [ ! -f "$FETCHED" ]/'
    expect_rule_mutant fetched-not-looked-for job_file_swapped 's/^if \[ ! -f "\$FETCHED" \] || \[ -L "\$FETCHED" \]/if [ -L "$FETCHED" ]/'
    expect_rule_mutant large-taken job_large_file '/ -le "\$FETCHED_BYTES" \] || keep_old/d'
    expect_rule_mutant large-strict job_large_file 's/ -le "\$FETCHED_BYTES" \]/ -lt "$FETCHED_BYTES" ]/'
    expect_rule_mutant place-before-the-look job_cut_in_the_fetch 's/^told="/cp "$work\/fetched" "$RULES"\n&/'
    expect_rule_mutant output-not-looked-for job_no_file_fetched '/|| fail "suricata-update wrote no file of rules"$/d'
    expect_rule_mutant output-link-followed job_no_file_fetched 's/ \&\& \[ ! -L "\$1.rules.suricata.rules" \]; }/; }/'
    expect_rule_mutant reject-taken job_lines_left_out 's/!.\^alert /!\/^(alert|reject) /'
    expect_rule_mutant pass-taken job_lines_left_out 's/!.\^alert /!\/^(alert|pass) /'
    expect_rule_mutant text-told job_lines_left_out 's/"line " NR ": " reason/"line " NR ": " reason $0/'
    expect_rule_mutant all-told job_left_out_bound 's/^readonly SHOWN_LEFT_OUT=5/readonly SHOWN_LEFT_OUT=50/'
    expect_rule_mutant left-not-told job_lines_left_out '/^if \[ "\$left" -gt 0 \]; then echo/d'
    expect_rule_mutant head-not-looked-at job_heads_left_out '/leave("the part before the parenthesis/d'
    expect_rule_mutant head-open-end job_heads_left_out 's/ +\[(\]. { leave("the part/\/ { leave("the part/'
    expect_rule_mutant head-any-protocol job_heads_left_out 's/ +\[a-z0-9_.-\]+ +/ +[A-Za-z0-9_.-]+ +/'
    expect_rule_mutant head-any-direction job_heads_left_out 's/ +(->|<>) +/ +[<>=-]+ +/'
    expect_rule_mutant head-any-field job_heads_left_out 's/\[\]\[A-Za-z0-9_\$!,.:\\.-\]+/[^ ]+/g'
    expect_rule_mutant bracket-not-looked-at job_heads_left_out '/leave("a bracket is not closed")/d'
    for name in 3 4 6 7; do
        expect_rule_mutant "bracket-part-$name" job_heads_left_out "s/balanced(part\\[$name\\])/1/"
    done
    expect_rule_mutant bracket-closed-first job_heads_left_out 's/if (c == "\]" \&\& --depth < 0) return 0/if (c == "]") depth--/'
    expect_rule_mutant action-not-looked-at job_lines_left_out '/leave("does not start with/d'
    expect_rule_mutant action-any-end job_lines_left_out 's/!.\^alert \//!\/^alert\//'
    expect_rule_mutant action-any-start job_lines_left_out 's/!.\^alert /!\/alert /'
    expect_rule_mutant drop-placed job_drop_is_alert 's/turned = sub(.*"alert ") }$/turned = 0 }/; s/!.^alert /!\/^(alert|drop) /'
    expect_rule_mutant drop-placed-first first_drop_is_alert 's/turned = sub(.*"alert ") }$/turned = 0 }/; s/!.^alert /!\/^(alert|drop) /'
    expect_rule_mutant drop-left-out job_drop_is_alert 's/turned = sub(.*"alert ") }$/turned = 0 }/'
    expect_rule_mutant drop-turned-anywhere job_drop_is_alert 's/sub(.^drop /sub(\/drop /'
    expect_rule_mutant drop-turned-everywhere job_drop_is_alert 's/turned = sub(.^drop /turned = gsub(\/drop /'
    expect_rule_mutant drop-left-out-counted job_drop_is_alert '/^            drops += turned$/d; s/turned = sub(.*"alert ") }$/drops += sub(\/^drop \/, "alert ") }/'
    expect_rule_mutant drop-not-told job_drop_is_alert '/^if \[ "\$drops" -gt 0 \]/d'
    expect_rule_mutant drop-always-told job_drop_is_alert 's/^if \[ "\$drops" -gt 0 \]/if true/'
    expect_rule_mutant drop-length-before job_lines_left_out '/^        length(.*longer than/d; s/^        { on++; turned/        length($0) > most { on++; leave("longer than " most " bytes"); next }\n&/'
    expect_rule_mutant end-not-looked-at job_lines_left_out '/leave("does not end with/d'
    expect_rule_mutant ascii-not-looked-at job_lines_left_out '/leave("a character that is not/d'
    expect_rule_mutant nul-lost job_lines_left_out "s/^    tr '.000' '.001' /    tr -d '\\\\000' /"
    expect_rule_mutant delete-taken job_lines_left_out 's/\[^\\t -~\]/[^\\t -\\177]/'
    expect_rule_mutant feed-taken job_lines_left_out 's/\[^\\t -~\]/[^\\t\\013\\014 -~]/'
    expect_rule_mutant accent-taken job_lines_left_out 's/\[^\\t -~\]/[\\001-\\010\\013-\\037\\177]/'
    expect_rule_mutant tab-refused job_lines_taken 's/\[^\\t -~\]/[^ -~]/'
    expect_rule_mutant long-line-taken job_lines_left_out 's/^readonly LINE_BYTES=8000$/readonly LINE_BYTES=8001/'
    expect_rule_mutant long-line-refused job_lines_taken 's/^readonly LINE_BYTES=8000$/readonly LINE_BYTES=7999/'
    expect_rule_mutant off-lines-kept job_lines_taken 's/^        .\^#. || .\^\$. { next }$/        \/^#\/ || \/^$\/ { print >new; next }/'
    expect_rule_mutant off-lines-refused job_lines_taken 's/^        .\^#. || .\^\$. { next }$/        \/^$\/ { next }/'
    expect_rule_mutant set-not-written-by-the-job job_lines_taken 's/^copy_whole "\$new" "\$RULES"/copy_whole "$work\/fetched" "$RULES"/'
    expect_rule_mutant sources-not-read job_reads_the_sources 's/^        { \[ ! -d "\$UPDATE_DIR.sources" \] || .*/        true \&\&/'
    expect_rule_mutant index-not-read job_reads_the_sources 's/^        { \[ ! -f "\$UPDATE_DIR.cache.index.yaml" \] || .*/        true || return 1/'
    expect_rule_mutant settings-not-given job_reads_the_sources '/^        if \[ -f "\$SETTINGS_DIR.\$name" \]; then cp /d'
    expect_rule_mutant settings-not-passed job_reads_the_sources '/^        arguments+=(-c /d'
    expect_rule_mutant lists-not-passed job_reads_the_sources 's/then arguments+=("--\$list-conf" .*/then :; fi/'
    expect_rule_mutant cleanup-can-be-stopped job_stopped_in_the_fetch 's/^trap .trap "" TERM; exit 1/trap \x27exit 1/'
    expect_rule_mutant stop-passes-for-good job_stopped_in_the_fetch '/^trap .trap "" TERM; exit 1. TERM$/d'
    expect_rule_mutant own-paths-not-checked job_own_paths '/^        check_own_paths /d'
    expect_rule_mutant own-any-key-read job_own_paths '/^    mapfile -t paths/s/(local|/([a-z-]+|/'
    expect_rule_mutant own-pattern-checked job_own_paths 's/if \[\[ \$path != [^ ]* \]\] \&\& \[/if [/'
    expect_rule_mutant own-quotes-not-read job_own_paths '/^    mapfile -t paths/s/\[:blank:\]\]\*\[[^]]*\]?(/[:blank:]]*(/'
    expect_rule_mutant own-list-ignored job_own_paths 's/ \&\& ! grep -qsE .*update.yaml"; then/; then/'
    expect_rule_mutant input-open job_reads_the_sources 's/(umask 077 \&\& tar /(umask 022 \&\& tar /'
    expect_rule_mutant input-modes-kept job_reads_the_sources 's/ --mode=u+rwX / /'
    expect_rule_mutant date-link-followed job_links_refused 's/^\(rm -f -- "\$COPY" "\$ACCEPT"\) "\$UPDATED.new"$/\1/'
    expect_rule_mutant lock-link-followed job_links_refused '/^if \[ -L "\$LOCK_DIR\/lock" \]/d'
    expect_rule_mutant state-link-followed job_links_refused '/^check_dir "\$STATE_DIR"$/d'
    expect_rule_mutant rules-directory-followed job_links_refused '/^check_dir "\$RULES_DIR"$/d'
    expect_rule_mutant lock-directory-followed job_links_refused '/^check_dir "\$LOCK_DIR"$/d'
    expect_rule_mutant unit-link-followed job_link_at_install_refused 's/^    if is_present "\$1"; then check_root_file "\$1"; fi$/    :/'
    expect_rule_mutant refresh-restarts rerun_after_refresh 's/ \&\& ! \[ "\$UPDATED_FILE" -nt "\$RULES_FILE" \]//'
    expect_rule_mutant refresh-never-restarts rerun_after_refresh 's/^    file_newer_than_service "\$RULES_FILE" \&\& .*/    false/'
    expect_rule_mutant others-not-named other_refresher_named 's/^    name_other_refreshers$/    :/'
    expect_rule_mutant others-any-word other_refresher_named 's/grep -aqw suricata-update/grep -aq suricata-update/'
    expect_rule_mutant tool-not-looked-for no_update_tool 's/^if \[ -x "\$SURICATA_UPDATE_PROGRAM" \]; then$/if true; then/'
    expect_rule_mutant write-allowed rights_pinned 's/allow-write: false'"'"'$/allow-write: true'"'"'/; s/ datasets.rules.allow-write security/ security/'
    expect_rule_mutant lua-not-pinned rights_pinned '/^    pin_block security lua/d; s/ security.lua.allow-rules; do/; do/'
    expect_rule_mutant owner-right-left rights_owner_blocks_kept '/^        in_child \&\& .*allow-(/d'
    expect_rule_mutant block-doubled rights_owner_blocks_kept 's/if (in_section) has_section = 1; //'
    expect_rule_mutant rights-not-read rights_read_back 's/^        grep -qxF "\$key = false" .*/        :/'
    expect_rule_mutant list-replaced list_of_the_owner_kept 's/^    if ! is_present "\$DISABLE_LIST"; then$/    if true; then/'
    expect_rule_mutant list-line-again list_of_the_owner_kept 's/^    if grep -aqxF "\$STREAM_LINE" "\$DISABLE_LIST"; then return 0; fi$/    :/'
    expect_rule_mutant list-mode-lost list_of_the_owner_kept '/^place_list() {/,/^}/{/chmod/d}'
    expect_rule_mutant list-owner-lost list_of_the_owner_kept '/^place_list() {/,/^}/{/chown/d}'
    expect_rule_mutant list-removed-whole list_of_the_owner_kept 's/^    if \[ -s "\$MADE_TEMPORARY" \]; then place_list .*/    rm -f -- "$DISABLE_LIST"/'
    expect_rule_mutant list-newline-left list_of_the_owner_kept 's/^    if \[ -n "\$(tail -c 1 "\$DISABLE_LIST")" \] \&\& .*/    if false; then/'
    expect_rule_mutant list-not-checked list_refused '/^leave_out_stream_rules() {/,/^}/{/check_root_file/d}'
    expect_rule_mutant list-no-bound list_refused '/^    \[ "\$(stat -c %s "\$DISABLE_LIST")" -le /d'
    expect_rule_mutant list-mode-any list_made 's/^        chmod 0644 "\$MADE_TEMPORARY"$/        :/'
    expect_rule_mutant refresh-always list_already_off 's/ \&\& stream_rules_on; }$/; }/'
    expect_rule_mutant refresh-never list_starts_the_job_once 's/ || { { \[ "\$list_changed" = true \].*/ || false/'
    expect_rule_mutant list-age-ignored list_cut_before_the_job 's/ || \[ "\$DISABLE_LIST" -nt "\$RULES_FILE" \]; }/; }/'
    expect_rule_mutant refresh-on-the-rule-alone list_owner_puts_on 's/{ { \[ "\$list_changed" = true \] || .*-nt "\$RULES_FILE" \]; } \&\& stream_rules_on; }/stream_rules_on/'
    expect_rule_mutant line-after-his-own list_owner_puts_on 's/^leave_out_stream_rules() {$/&\n    rm -f "$CONF_DIR\/enable.conf"/'
    expect_rule_mutant pattern-all-suricata list_only_stream "s/^readonly STREAM_LINE=.*/readonly STREAM_LINE='re:msg:\"SURICATA'/"
    expect_rule_mutant pattern-not-anchored list_only_stream "s/^readonly STREAM_LINE=.*/readonly STREAM_LINE='re:SURICATA STREAM\\\\s'/"
    expect_rule_mutant pattern-no-space list_only_stream "s/^readonly STREAM_LINE=.*/readonly STREAM_LINE='re:msg:\"SURICATA STREAM'/"
    expect_rule_mutant line-after-the-job list_starts_the_job_once -e 's/^    leave_out_stream_rules$/    :/' -e '$a leave_out_stream_rules'
    expect_rule_mutant sources-rewritten owner_sources_kept 's/^    leave_out_stream_rules$/&\n    echo "sources: []" >"$CONF_DIR\/update.yaml"/'
    expect_rule_mutant flow-block-dropped flow_two_outputs 's/ print flow_block$/ x = 1/'
    expect_rule_mutant flow-named-alert-only flow_two_outputs 's/flows=\$flows mode=/alert-only mode=/'
    expect_rule_mutant flow-block-not-recognised flow_rerun_identical 's/{ ours\[block\] = 1; has_flow = 1 }/{ }/'
    expect_rule_mutant flow-block-rewritten flow_rerun_identical 's/^            if (in_eve \&\& (block in ours)) in_eve = 0$//'
    expect_rule_mutant flow-block-by-position flow_owner_block 's/if (inside \&\& \$0 == flow_line) { ours\[block\] = 1;/if (inside \&\& $0 == flow_line) { ours[1] = 1;/'
    expect_rule_mutant flow-changed-not-named flow_changed_block_kept 's/^    echo "note: the eve-log output .*/    :/'
    expect_rule_mutant flow-section-always flow_owner_section_kept '/^add_agent_section() {/,/^}/s/if grep -Eq .*; then/if false; then/'
    expect_rule_mutant flow-agent-not-asked flow_older_agent 's/^    if ! knows_remote "\$AGENT_PROGRAM"; then$/    if false; then/'
    expect_rule_mutant flow-any-answer flow_older_agent 's/^    \[\[ "\$said" == .*/    [ -n "$said" ]/'
    expect_rule_mutant flow-program-not-looked-for flow_no_agent 's/^    if \[ ! -x "\$AGENT_PROGRAM" \]; then$/    if false; then/'
    expect_rule_mutant flow-running-not-asked flow_running_agent_older 's/ \&\& ! knows_remote "\$PROC_DIR\/\$pid\/exe"; then/ \&\& false; then/'
    expect_rule_mutant flow-question-environment flow_question_is_clean 's/ \/usr\/bin\/env -i "\$1"/ "$1"/'
    expect_rule_mutant flow-question-left flow_question_is_clean '/^knows_remote() {/,/^}/s/^    rm -rf .*/    :/'
    expect_rule_mutant flow-room-ignored flow_needs_room 's/ || \[ "\$(free_kb)" -lt "\$FLOW_FREE_KB" \]; then/; then/'
    expect_rule_mutant flow-room-one-more flow_needs_room 's/"\$(free_kb)" -lt "\$FLOW_FREE_KB"/"$(free_kb)" -le "$FLOW_FREE_KB"/'
    expect_rule_mutant flow-nodev-ignored flow_needs_devices 's/grep -qx nodev/grep -qx never/'
    expect_rule_mutant flow-no-logrotate flow_needs_logrotate 's/^    if \[ ! -x "\$LOGROTATE_PROGRAM" \] || \[ ! -x "\$SYSTEMCTL_PROGRAM" \]; then$/    if false; then/'
    expect_rule_mutant flow-unbounded-accepted flow_needs_logrotate 's/^    { \[ -x "\$SYSTEMCTL_PROGRAM" \] \&\& \[ -x "\$LOGROTATE_PROGRAM" \]; } ||$/    true ||/'
    expect_rule_mutant flow-there-ignored flow_there_keeps_its_timer 's/; then flow_on=true; return 0; fi$/; then return 0; fi/'
    expect_rule_mutant flow-timer-absent flow_timer_installed '/^    place_job_file "\$UNIT_DIR\/\$FLOW_TIMER"/d'
    expect_rule_mutant flow-timer-not-started flow_timer_installed 's/^    enable_timer "\$FLOW_TIMER" .*/    :/'
    expect_rule_mutant flow-size-removed flow_timer_installed '/^    size 50M$/d'
    expect_rule_mutant flow-timer-restarted flow_rerun_identical 's/^    enable_timer "\$FLOW_TIMER" .*/    enable_timer "$FLOW_TIMER" true/'
    expect_rule_mutant flow-guard-late flow_guard_first -e 's/^    place_flow_guard$/    :/' -e 's/^log_rule_text() {$/place_flow_guard\n&/'
    expect_rule_mutant flow-link-followed flow_link_refused '/^check_files() {$/,/^}$/{/refuse_link "\$FLOW_FILE"/d}'
    expect_rule_mutant flow-link-between flow_link_refused '/^if \[ -d "\$LOG_DIR" \]; then$/,/^fi$/{/refuse_link "\$FLOW_FILE"/d}'
    expect_rule_mutant flow-memcap-fixed flow_memcap_by_memory 's/^    value="\$(stream_memcap)"$/    value=512mb/'
    expect_rule_mutant flow-memcap-over-the-owner flow_memcap_owner 's/^    if \[ -n "\$found" \] \&\& .*/    if false; then/'
    expect_rule_mutant flow-memcap-any-section flow_memcap_owner '/^set_memcap() {/,/^}/s/^        \/^\[^ #\]\/ { on = .*/        \/^[^ #]\/ { on = 1 }/'
    expect_rule_mutant flow-package-rule-takes-it log_rule_installed '/^# ostyr-suricata-flow.timer does this/,/^}$/d'
    expect_rule_mutant flow-forced-rotation-loses log_rule_installed '/^log_rule_text() {/,/^RULE$/{/^    rotate 1$/d}'
    expect_rule_mutant flow-job-gone-ignored flow_job_rotates 's/^    if \[ ! -e "\$FLOW" \] || /    if /'
    expect_rule_mutant flow-twice-not-seen log_rule_named_twice_flow 's/eve(-flow)?\[.\]json\$/eve[.]json$/'
    expect_rule_mutant flow-job-no-second-signal flow_job_rotates 's/ || \[ "\$FLOW.1" -nt "\$FLOW" \]; then reopen; fi$/; then reopen; fi/'
    expect_rule_mutant flow-job-failure-hidden flow_job_rotates 's/"\$RULE" || fail "logrotate failed"/"$RULE" || true/'
    expect_rule_mutant flow-job-always flow_job_stopped_suricata 's/^elif { \[ -f "\$FLOW" \] .*/elif [ -f "$FLOW" ]; then/'
    expect_rule_mutant flow-job-never-stops flow_job_full_disk 's/^elif \[ "\$free" -lt "\$STOP_KB" \]; then$/elif false; then/'
    expect_rule_mutant flow-job-stops-quietly flow_job_full_disk 's/^    fail "only .*/    exit 0/'
    expect_rule_mutant flow-job-old-file-left flow_job_full_disk 's/^    rm -f -- "\$FLOW.1"$/    :/'
    expect_rule_mutant flow-job-back-at-once flow_job_full_disk 's/^readonly BACK_KB=.*/readonly BACK_KB=2097152/'
    expect_rule_mutant flow-job-link-taken flow_job_plants_refused '/^if \[ -L "\$FLOW" \]; then fail /d'
    expect_rule_mutant flow-job-open-directory flow_job_plants_refused '/^{ \[ -d "\$LOG_DIR" \] \&\& \[ ! -L /d'
    expect_rule_mutant flow-job-free-not-checked flow_job_plants_refused '/^\[\[ "\$free" =~ /d'
    expect_rule_mutant flow-node-left flow_uninstalled 's/^    if is_flow_stopper "\$FLOW_FILE"; then rm .*/    :/; /^    "\$LOG_DIR" .eve-flow/d'
    expect_rule_mutant flow-output-left uninstall_removes_all 's/then remove_flow_output; elif/then :; elif/'
    expect_rule_mutant flow-no-restart-at-removal uninstall_removes_all '/^stop_flow_output() {/,/^}/s/"\$SYSTEMCTL_PROGRAM" restart "\$SERVICE_NAME"/true/'
    expect_rule_mutant flow-section-left uninstall_removes_all 's/^    if \[\[ "\$remote" =~ .*/    :/'
    expect_rule_mutant flow-warning-dropped flow_job_full_disk 's/^    echo "warning: \$FLOW_PATH_TEXT is switched off.*/    :/'
    expect_rule_mutant unit-left uninstall_job_gone "/^    \"\\\$UNIT_DIR\" 'ostyr/d"
    expect_rule_mutant job-left uninstall_job_gone "/^    \"\\\$JOB_DIR\" 'ostyr/d"
    expect_rule_mutant state-left uninstall_job_gone "/^    \"\\\$STATE_DIR\" '(updated/d"
    expect_rule_mutant timer-left-running uninstall_job_gone 's/^        "\$SYSTEMCTL_PROGRAM" disable --now "\$JOB_TIMER".*/        :/'
    expect_rule_mutant fetch-input-left uninstall_removes_all 's/|fetch-input\[.\]tar//'
    expect_rule_mutant fetched-left uninstall_removes_all 's/|fetched\[.\]rules//'
    expect_rule_mutant fetch-unit-running uninstall_removes_all 's/^        "\$SYSTEMCTL_PROGRAM" stop "\$FETCH_SERVICE" .*/        :/'
    expect_rule_mutant any-timer-removed uninstall_job_gone 's/^    "\$UNIT_DIR" .ostyr-suricata-(rules.*/    "$UNIT_DIR" ".*[.](service|timer)"/'
    expect_rule_mutant copy-lost uninstall_puts_the_copy_back 's/^    if \[ -f "\$RULES_COPY" \] .*/    if false; then/'
    expect_rule_mutant owner-note-removed uninstall_puts_the_copy_back 's/^    for path in "\$STATE_DIR" "\$FLOW_STATE_DIR"; do .*/    rm -rf -- "$STATE_DIR"/'
else
    run_checks
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
