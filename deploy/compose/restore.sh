#!/bin/bash -p
# Usage: ./restore.sh --check <file>      (any user, any Linux machine with age and GNU tar: a copy of this script alone is enough)
#        sudo deploy/compose/restore.sh <file> [--accept-age] [--accept-images] [--orders-margin <0..899>] [--from-source]      (root, in a fresh clone on a server without a platform)
#        sudo deploy/compose/restore.sh --start                       (goes on with a restore whose databases are repaired)
#        sudo deploy/compose/restore.sh --discard-failed-restore      (removes what a restore that never started a platform has made)
# --check proves that the owner's private key, typed or pasted at the terminal, opens a file of backup.sh and that the file is whole. Writes nothing (a here-string would: bash can put it in a file), asks nothing of Docker or of the network.
# It does not prove who made the file: compare the SHA-256 it prints with the one backup.sh printed, and read the date and the host.
# The programs are the published images when this clone fits them and the backup holds no change of the clone (take-images.sh); else, or with --from-source, build.sh makes them.
# A restore puts back the files, the volumes and both databases, raises the order numbers and kills the open links (config/restore-repair.sql), asks, then starts. The marker says how far it came.
set -euo pipefail
readonly CLEAN_PATH=/usr/local/bin:/usr/bin:/bin
PATH="$CLEAN_PATH"
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
if [ "${OSTYR_RESTORE_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH="$CLEAN_PATH" LC_ALL=C OSTYR_RESTORE_CLEAN=1 /bin/bash -p "$source_path" "$@"
fi
export LC_ALL=C
ulimit -c 0
exec </dev/null

readonly KEY_RE='^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}$'
readonly PASTE_LINES=50
readonly PASTE_LINE_BYTES=4096
readonly PASTE_SILENCE_SECONDS=0.3
readonly MANIFEST_BYTES=65536
# What tar needs in front of the text of the first member, and the end of its last block.
readonly TAR_SPARE_BYTES=4096
readonly LISTED_LINE_BYTES=4096
# tar holds the whole name of a member in memory, and a name can have the size of the file.
readonly TAR_MEMORY_KIB=524288
readonly FIRST_LINE="ostyr-backup 1"
readonly MANIFEST_KEYS=" time host address database clone_head clone_base clone_change image image_differs left_out file member "
readonly TIME_RE='^([0-9]{4})(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3])([0-5][0-9])([0-5][0-9])Z$'
readonly HOST_RE='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
readonly COMMIT_RE='^[0-9a-f]{40,64}$'
readonly MEMBER_RE='^([a-z][a-z0-9.-]{0,99}) (0|[1-9][0-9]{0,17}) ([0-9a-f]{64})$'
readonly MEMBERS_RE='^manifest ostyr\.dump zitadel\.dump( volume-[a-z0-9]+\.tar)+ secrets\.tar config\.tar clone\.patch$'
# A regular file only: tar skips a link, a directory or a pipe without a word.
readonly LISTED_RE='^-[rwxsStT-]{9} [0-9]+/[0-9]+ +([0-9]+) [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} (.*)$'
# shellcheck disable=SC2016
readonly MEMBER_COMMAND='printf "%s %s " "$TAR_FILENAME" "$TAR_SIZE"; exec sha256sum'

readonly ACCEPT_AGE_FLAG=--accept-age
readonly ACCEPT_IMAGES_FLAG=--accept-images
readonly MARGIN_FLAG=--orders-margin
readonly SOURCE_FLAG=--from-source
readonly START_FLAG=--start
readonly DISCARD_FLAG=--discard-failed-restore
readonly USAGE="usage: restore.sh --check <file>, or as root restore.sh <file> [$ACCEPT_AGE_FLAG] [$ACCEPT_IMAGES_FLAG] [$MARGIN_FLAG <0..899>] [$SOURCE_FLAG], restore.sh $START_FLAG, restore.sh $DISCARD_FLAG"
readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient
readonly RECIPIENT_RE='^age1[02-9ac-hj-np-z]{58}$'
readonly STATE_DIR=/var/lib/ostyr-restore
readonly WORK_DIR="$STATE_DIR/work"
readonly MARKER_FILE="$STATE_DIR/started"
readonly PATCH_FILE="$STATE_DIR/clone.patch"
readonly CAME_BACK_FILE="$STATE_DIR/came-back"
readonly BUILD_LOG="$STATE_DIR/build.log"
readonly ERRORS_FILE="$STATE_DIR/errors"
readonly LAST_ERROR_FILE="$STATE_DIR/last-error"
readonly RUN_DIR=/run/ostyr-backup
readonly UPTIME_FILE=/proc/uptime
readonly CARGO_FILE=/root/.cargo/bin/cargo
readonly NFT_FILE=/usr/sbin/nft
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly NUMBER_RE='^[0-9]{1,18}$'
readonly DIGEST_RE='^[0-9a-f]{64}$'
readonly HOST_LINE_RE='^host: ([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$'
readonly OCTET_RE='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
readonly IPV4_RE="$OCTET_RE(\\.$OCTET_RE){3}"
readonly ADDRESS_LINE_RE="^([A-Za-z0-9._@-]{1,32}) ($IPV4_RE)/[0-9]{1,2}\$"
readonly BRIDGE_RE='^(docker0|br-.*)$'
readonly DATABASE_LINE_RE='^(ostyr|zitadel) ([0-9]{1,18})$'
readonly IMAGE_LINE_RE='^[a-z0-9]{1,63} [A-Za-z0-9./:@_-]{1,300} [A-Za-z0-9./:@_-]{1,300}$'
readonly MARGIN_RE='^(0|[1-9][0-9]{0,2})$'
readonly LEDGER_LINE_RE='^[0-9a-f]{1,40} [A-Za-z0-9][A-Za-z0-9_-]{0,63} [A-Za-z0-9][A-Za-z0-9_-]{0,63} [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z [0-9a-f]{64}$'
readonly LEDGER_LISTED_RE='^-[rwx-]{9} 0/0 +[0-9]+ '
readonly INNER_FACTS_RE='[0-9]+/[0-9]+ +[0-9,]+ [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} '
readonly MARKER_FIRST_LINE="ostyr-restore 1"
readonly MARKER_ID_RE='^id [0-9a-f]{32}$'
readonly MARKER_BYTES=65536
readonly LEDGER_BYTES=1048576
readonly AGE_SECONDS=604800
readonly AHEAD_SECONDS=300
readonly BUILD_BYTES=16106127360
readonly IMAGES_BYTES=5368709120
readonly DEFAULT_MARGIN=500
readonly MOST_MARGIN=899
readonly PROBE_SECONDS=5
readonly PROBES=8
readonly SHOWN_LINES=20
readonly KILL_AFTER_SECONDS=10
readonly PREPARE_SECONDS=600
readonly OPEN_SECONDS=7200
readonly FILES_SECONDS=600
readonly INIT_SECONDS=300
readonly BUILD_SECONDS=10800
readonly IMAGES_SECONDS=21600
readonly CREATE_SECONDS=3600
readonly VOLUMES_SECONDS=3600
readonly POSTGRES_SECONDS=600
readonly DATABASES_SECONDS=14400
readonly REPAIR_SECONDS=600
readonly UP_SECONDS=3600
readonly AFTER_SECONDS=900
readonly STOP_SECONDS=300
readonly STOP_GRACE_SECONDS=60
readonly RAISE_STATEMENT="INSERT INTO agent_command_sequences VALUES ('<tenant>', '<agent>', '<class>', 500, 500) ON CONFLICT (tenant, agent_id, class) DO UPDATE SET last = (agent_command_sequences.last / 500 + 1) * 500, confirmed = (agent_command_sequences.last / 500 + 1) * 500"
readonly COMPOSE_CALL_SECONDS=60
readonly DISCARD_SECONDS=600
readonly POSTGRES_ROUNDS=300
readonly COMPOSE=(docker compose --profile passkey)
readonly PROJECT_LABEL=com.docker.compose.project=ostyr
readonly OPTIONAL_FILES=(.env compose.override.yaml compose.override.yml docker-compose.override.yaml docker-compose.override.yml)
readonly SAVED_VOLUMES=(
    alertsstate
    attackpathsstate
    certsstate
    crowdsecownkey
    crowdsecstate
    detectionstate
    gatewaystate
    grcstate
    huntstate
    intelstate
    metricsstate
    oncallstate
    passkeystate
    playbooksstate
    relaystate
    siemstate
    slastate
    state
    statusstate
    syntheticstate
    vulnstate
    wafadmin
    wafstate
    webstate
)
readonly LEFT_OUT_VOLUMES=(
    "chdata event history is not saved"
    "natsdata events not yet consumed, and the stream dead"
    "pgdata the two dumps replace it"
    "relayspool in memory"
    "waflog in memory"
    "wafownlog in memory"
)
# As install.sh has them: what must run, and be done, before the platform is ready.
readonly CURL=curl
readonly API_PORT=8443
readonly PASSKEY_PORT=9445
readonly READY_ATTEMPTS=450
readonly READY_PAUSE_SECONDS=2
readonly STABLE_PAUSE_SECONDS=5
readonly COMPLETED_SERVICES=(natsinit chschema crowdsecinit)
readonly RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec playbooks nats gateway relay clickhouse siem metrics metricalerts detection certs grc attackpaths hunt oncall synthetic statuspage sla)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel)
readonly extra_services=(passkeyenrol)

mode=check
entered=0
stage=
step=start
step_seconds=0
step_end=0
left=0
terminal=""
terminal_state=""
key=""
read_status=0
child=""

say() {
    printf 'restore: %s\n' "$1" >&2 || true
}

fail() {
    say "error: $1"
    exit 1
}

restore_terminal() {
    [ -z "$terminal_state" ] || stty "$terminal_state" <&"$terminal" 2>/dev/null || true
    terminal_state=""
}

clean_up() {
    local status=$?
    trap - EXIT
    trap '' HUP INT QUIT TERM
    restore_terminal
    [ -z "$child" ] || kill -TERM -- "-$child" 2>/dev/null || true
    [ -z "$child" ] || wait "$child" 2>/dev/null || true
    child=""
    [ "$entered" -eq 0 ] || leave || status=1
    exit "$status"
}

# read_key [<seconds>]: fills key from the terminal; read_status is 1 at the end of the input and above 128 when the time is over. The rest of a paste is read and thrown away before the terminal shows anything again, or the next program, a shell, would get it and keep it in its history.
# Byte by byte, with the line mode of the terminal off: with it on, a last line without its end is not seen here and waits for the next reader.
read_key() {
    local thrown="" ends=0 count silent=0
    read_status=0
    terminal_state="$(stty -g <&"$terminal")" && stty -echo <&"$terminal" || fail "the terminal cannot be told to hide the key"
    printf 'Private key of the backup (one line, AGE-SECRET-KEY-1...; it is not shown): ' >&"$terminal"
    IFS= read -r ${1:+-t "$1"} key <&"$terminal" || read_status=$?
    stty -icanon min 1 time 0 <&"$terminal" || true
    for ((count = 0; count < PASTE_LINES * PASTE_LINE_BYTES && ends < PASTE_LINES; count++)); do
        IFS= read -r -t "$PASTE_SILENCE_SECONDS" -n 1 thrown <&"$terminal" || { silent=1; break; }
        [ -n "$thrown" ] || ends=$((ends + 1))
    done
    restore_terminal
    printf '\n' >&"$terminal"
    [ "$silent" -eq 1 ] || say "more than $PASTE_LINES lines were pasted: the end of the paste goes to your shell"
}

ask_key() {
    { exec {terminal}<>/dev/tty; } 2>/dev/null || fail "there is no terminal to type the key at"
    trap '' TSTP
    read_key ""
    trap - TSTP
    exec {terminal}>&-
    [ "$read_status" -eq 0 ] || say "the terminal ended the line before its end"
    [[ $key =~ $KEY_RE ]] || fail "this is not a private key of age: one line, AGE-SECRET-KEY-1 and 58 capital letters and digits"
}

refuse_manifest() {
    fail "the manifest of this file $1: nothing is proved"
}

# read_manifest: the first member of the archive, from the first bytes only. age then ends on a closed pipe, so its exit code says nothing here: the text alone counts, and the second pass reads it again.
read_manifest() {
    manifest="$({ printf '%s\n' "$key" | age -d -i - "/dev/fd/$backup" | head -c $((MANIFEST_BYTES + TAR_SPARE_BYTES)) \
        | tar -x -O --occurrence=1 -f - manifest | head -c $((MANIFEST_BYTES + 1)) | tr '\0' '\1'; } 2>/dev/null 8>&-)" || true
    [ -n "$manifest" ] || fail "this key does not open this file, or the file is damaged at its start or is no backup of Ostyr"
    (( ${#manifest} + 1 <= MANIFEST_BYTES )) || refuse_manifest "is larger than $MANIFEST_BYTES bytes"
}

# add_member <name> <size> <digest>: no archive of backup.sh holds more than the encrypted file does, so what a sparse member unfolds to is bounded.
add_member() {
    names+=("$1")
    sizes+=("$2")
    digests+=("$3")
    total=$((total + $2))
    (( total <= file_bytes )) || refuse_manifest "names more bytes than the file holds (is it cut?)"
}

parse_manifest() {
    local line name digest
    local -a lines
    mapfile -t lines < <(printf '%s\n' "$manifest")
    [ "${lines[0]}" = "$FIRST_LINE" ] || refuse_manifest "does not start with '$FIRST_LINE' (another version of backup.sh, or no backup)"
    digest="$(printf '%s\n' "$manifest" | sha256sum)"
    add_member manifest $((${#manifest} + 1)) "${digest%% *}"
    for line in "${lines[@]:1}"; do
        name="${line%% *}"
        [[ $name =~ ^[a-z_]{1,32}$ ]] || refuse_manifest "holds a line without a key"
        [[ $MANIFEST_KEYS == *" $name "* ]] || refuse_manifest "holds the unknown key $name"
        case "$name" in
        time | host | clone_head)
            [ -z "${facts[$name]+given}" ] || refuse_manifest "holds $name twice"
            facts[$name]="${line#* }"
            ;;
        member)
            [[ ${line#* } =~ $MEMBER_RE ]] || refuse_manifest "holds a member line that cannot be read"
            add_member "${BASH_REMATCH[@]:1}"
            ;;
        esac
    done
    [[ ${facts[time]-} =~ $TIME_RE ]] || refuse_manifest "names no time"
    made_at="${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]} ${BASH_REMATCH[4]}:${BASH_REMATCH[5]}:${BASH_REMATCH[6]} UTC"
    [[ ${facts[host]-} =~ $HOST_RE ]] || refuse_manifest "names no host"
    [[ ${facts[clone_head]-} =~ $COMMIT_RE ]] || refuse_manifest "names no commit"
    [[ "${names[*]}" =~ $MEMBERS_RE ]] || refuse_manifest "does not name the members of a backup, in their order"
    [ -z "$(printf '%s\n' "${names[@]}" | sort | uniq -d)" ] || refuse_manifest "names a member twice"
}

# read_archive: takes the key on its input. For each member the line of tar, then the line of MEMBER_COMMAND; then the exit codes, and last the digest of the file as this pass read it.
read_archive() {
    local answers digest
    set +e
    exec {answers}>&1
    digest="$({ age -d -i - <(tee >(sha256sum >&3) <"/dev/fd/$backup") 2>/dev/null \
        | { ulimit -v "$TAR_MEMORY_KIB"; exec tar -x -vv --numeric-owner --quoting-style=escape --to-command="$MEMBER_COMMAND" -f - 2>/dev/null; }
        printf 'codes %s\n' "${PIPESTATUS[*]}"; } 3>&1 >&"$answers")"
    printf 'file %s\n' "$digest"
}

# next_line: the next line of the pass, cut at a length no line of a good file reaches.
next_line() {
    line=""
    IFS= read -r -n "$LISTED_LINE_BYTES" line <&"$listing"
}

# check_archive: the pass cannot end before it has the key, so PASS is there until then. The line of tar comes before the member is read, so a member that is not the expected one ends the pass at once.
check_archive() {
    local i line from_pass to_pass damaged="the file is cut or damaged, or backup.sh did not make it"
    set -m
    coproc PASS { read_archive 8>&-; }
    child=$PASS_PID
    from_pass="${PASS[0]}"
    to_pass="${PASS[1]}"
    set +m
    exec {listing}<&"$from_pass"
    trap '' PIPE
    printf '%s\n' "$key" >&"$to_pass" || true
    [ "$mode" = restore ] || key=""
    exec {from_pass}<&- {to_pass}>&-
    for i in "${!names[@]}"; do
        next_line && [[ $line =~ $LISTED_RE ]] && [ "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" = "${sizes[i]} ${names[i]}" ] || fail "${names[i]} is not where the manifest says, or not as large: $damaged"
        next_line && [ "$line" = "${names[i]} ${sizes[i]} ${digests[i]}  -" ] || fail "${names[i]} has not the digest of the manifest: $damaged"
    done
    next_line || true
    [ "$line" = "codes 0 0" ] || fail "the file holds more than its manifest names, or it cannot be read to its end: $damaged"
    next_line && [ "$line" = "file $file_digest  -" ] || fail "the file was changed while it was read: nothing is proved"
    child=""
}

check_file() {
    local file="$1"
    command -v age >/dev/null || fail "age is not installed (apt install age)"
    [[ "$(tar --version 2>/dev/null)" == *"GNU tar"* ]] || fail "GNU tar is not installed"
    [ -f "$file" ] || fail "there is no such file"
    { exec {backup}<"$file"; } 2>/dev/null || fail "the file cannot be read"
    file_bytes="$(stat -L -c %s "/dev/fd/$backup")"
    file_digest="$(sha256sum <"/dev/fd/$backup")" || fail "the file cannot be read to its end"
    file_digest="${file_digest%% *}"
    echo "restore: SHA-256 $file_digest"
    say "compare it with the one backup.sh printed: the key proves that nobody changed the file, not who made it"
    ask_key
    read_manifest
    parse_manifest
    say "the key opens the file; it is now read to its end"
    check_archive
    echo "restore: the file is whole: its ${#names[@]} members are what its manifest says"
    echo "restore: made on $made_at by ${facts[host]}, commit ${facts[clone_head]}"
    [ "$mode" = restore ] || echo "restore: the server had read both dumps to their end before it encrypted them; nothing was written here"
}


# From here on: the restore. Everything below runs as root, in the directory of the script, under the lock of backup.sh.

phase() {
    local now
    step="$1"
    step_seconds="$2"
    read -r now _ <"$UPTIME_FILE"
    step_end=$((${now%%.*} + step_seconds))
}

remaining() {
    local now
    read -r now _ <"$UPTIME_FILE"
    left=$((step_end - ${now%%.*}))
    (( left > 0 )) || return 124
}

start_job() {
    set -m
    "$@" <&0 8>&- &
    child=$!
    set +m
}

wait_job() {
    local status=0
    wait "$child" || status=$?
    child=""
    return "$status"
}

bounded() {
    remaining || return 124
    start_job timeout -k "$KILL_AFTER_SECONDS" "$left" "$@" 2>"$ERRORS_FILE"
    wait_job
}

# failed <status> <text>: the named error, and the limit when it was the cause (Docker gives 137 too, for a container that was killed). The words of the command can quote a secret of the archive: they stay in a file of root.
failed() {
    local limit=""
    if [ "$1" -eq 124 ] || { [ "$1" -eq 137 ] && ! remaining; }; then
        limit=" (the step '$step' reached its limit of $step_seconds s)"
    fi
    say "error: $2$limit"
    if [ -s "$ERRORS_FILE" ]; then
        mv -T -- "$ERRORS_FILE" "$LAST_ERROR_FILE" && say "the words of the command are in $LAST_ERROR_FILE, for root only: they can hold a secret"
    fi
    exit 1
}

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "restore: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "restore: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "restore: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "restore: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

require_present() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        say "$1 is missing"
        return 1
    fi
}

check_clone() {
    local path="" part
    local -a parts
    if [[ ! $COMPOSE_DIR =~ $PATH_RE ]]; then
        say "the path of this directory must hold only letters, digits, '.', '_', '-' and '/': anything else changes the meaning of a unit file"
        return 1
    fi
    refuse_unsafe_directory / || return 1
    IFS=/ read -r -a parts <<<"${COMPOSE_DIR#/}/config"
    for part in "${parts[@]}"; do
        path="$path/$part"
        require_present "$path" && refuse_unsafe_directory "$path" || return 1
    done
    require_present "$SETTINGS_FILE" && refuse_unsafe_destination "$SETTINGS_FILE"
}

git_clone() {
    bounded git --no-optional-locks -C "$REPO_DIR" -c core.quotePath=true -c diff.noprefix=false -c diff.mnemonicPrefix=false -c core.fsmonitor=false "$@"
}

check_install() {
    local first
    [ ! -L "$DONE_FILE" ] && [ -f "$DONE_FILE" ] && [ "$(stat -c %u:%a:%h "$DONE_FILE")" = 0:600:1 ] || fail "the installation is not finished ($DONE_FILE is absent or not a private file of root)"
    IFS= read -r first <"$DONE_FILE" || true
    [[ $first =~ $HOST_LINE_RE ]] || fail "the installation is not finished ($DONE_FILE names no host)"
    public_host="${BASH_REMATCH[1]}"
}

service_line() {
    local service="$1" states="$2"
    grep -m 1 "^$service " <<<"$states" || echo "$service missing"
}

all_ready() {
    local states service name state code health
    unready=docker
    states="$(compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}} {{.Health}}')" || return 1
    for service in "${RUNNING_SERVICES[@]}" "${extra_services[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
        [ -z "${health:-}" ] || [ "${health:-}" = healthy ] || return 1
    done
    for service in "${RUNNING_WITHOUT_HEALTH_SERVICES[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
    done
    for service in "${COMPLETED_SERVICES[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = exited ] && [ "$code" = 0 ] || return 1
    done
    unready=waf
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$API_PORT:127.0.0.1" "https://$PUBLIC_HOST:$API_PORT/health" >/dev/null || return 1
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$PASSKEY_PORT:127.0.0.1" "https://$PUBLIC_HOST:$PASSKEY_PORT/enrol" >/dev/null
}

wait_ready() {
    local _attempt stable=0
    for _attempt in $(seq 1 "$READY_ATTEMPTS"); do
        if all_ready; then
            if [ "$stable" -eq 1 ]; then
                return 0
            fi
            stable=1
            sleep "$STABLE_PAUSE_SECONDS"
        else
            stable=0
            sleep "$READY_PAUSE_SECONDS"
        fi
    done
    compose ps -a >&2 || true
    echo "restore: still not ready: $unready" >&2
    return 1
}

compose() {
    timeout --foreground -k "$KILL_AFTER_SECONDS" "$COMPOSE_CALL_SECONDS" "${COMPOSE[@]}" "$@" 8>&-
}

# clean <command>...: the children get a path and a home, nothing else.
clean() {
    /usr/bin/env -i PATH="$CLEAN_PATH" HOME=/root "$@" 8>&-
}

run_script() {
    bounded /usr/bin/env -i PATH="$CLEAN_PATH" HOME=/root /bin/bash -p "$COMPOSE_DIR/$1" "${@:2}"
}

# show: at most SHOWN_LINES lines of its input, printable text only.
show() {
    tr -cd '[:print:]\n' | cut -c 1-300 | awk -v most="$SHOWN_LINES" 'NR <= most {print "restore:   " $0} END {if (NR > most) print "restore:   and " NR - most " more"}' >&2 || true
}

empty_work() {
    if [ -d "$WORK_DIR" ]; then
        find "$WORK_DIR" -mindepth 1 -delete
    fi
}

stop_stack() {
    phase "stop of the stack" "$STOP_SECONDS"
    bounded "${COMPOSE[@]}" stop -t "$STOP_GRACE_SECONDS" >/dev/null || say "error: the stack could not be stopped: docker compose --profile passkey stop"
}

# leave: at every end but SIGKILL. The clear copies go; a stack that is not proved ready is stopped, and the way on is named.
leave() {
    local result=0
    set +e
    empty_work || { say "error: $WORK_DIR could not be emptied: it holds secrets in clear"; result=1; }
    [ -z "$stage" ] || [ "$stage" = kept ] || stop_stack
    case "$stage" in
    files) say "the restore did not finish and the stack is stopped: run restore.sh $DISCARD_FLAG, then the restore again" ;;
    repaired) say "the stack is stopped: restore.sh $START_FLAG goes on from here, restore.sh $DISCARD_FLAG gives it up" ;;
    running) say "the stack is stopped: restore.sh $START_FLAG goes on from here" ;;
    esac
    rm -f -- "$ERRORS_FILE"
    return "$result"
}

# ask_word <word> <question>: 0 when exactly this word is typed. What was typed before the question does not answer it.
ask_word() {
    local answer="" tty count
    { exec {tty}<>/dev/tty; } 2>/dev/null || { say "there is no terminal to ask at"; return 1; }
    for ((count = 0; count < PASTE_LINES; count++)); do
        IFS= read -r -t "$PASTE_SILENCE_SECONDS" answer <&"$tty" || break
    done
    printf '%s' "$2" >&"$tty"
    answer=""
    IFS= read -r answer <&"$tty" || answer=""
    exec {tty}>&-
    [ "$answer" = "$1" ]
}

read_arguments() {
    if [ $# -eq 2 ] && [ "$1" = --check ]; then
        return
    fi
    case "${1:-}" in
    "$START_FLAG" | "$DISCARD_FLAG")
        [ $# -eq 1 ] || fail "$USAGE"
        mode="${1#--}"
        return
        ;;
    "" | -*) fail "$USAGE" ;;
    esac
    mode=restore
    backup_path="$1"
    shift
    while [ $# -gt 0 ]; do
        case "$1" in
        "$ACCEPT_AGE_FLAG") accept_age=1 ;;
        "$ACCEPT_IMAGES_FLAG") accept_images=1 ;;
        "$SOURCE_FLAG") from_source=1 ;;
        "$MARGIN_FLAG")
            [[ ${2:-} =~ $MARGIN_RE ]] && (( $2 <= MOST_MARGIN )) || fail "$MARGIN_FLAG takes a number from 0 to $MOST_MARGIN"
            margin="$2"
            shift
            ;;
        *) fail "$USAGE" ;;
        esac
        shift
    done
}

# refuse_backup_place: a restore empties its work directory and replaces files of the clone, so the only copy must not lie there.
refuse_backup_place() {
    local place real
    [ -n "$backup_path" ] && real="$(realpath -e -- "$backup_path" 2>/dev/null)" || return 0
    for place in "$REPO_DIR" "$(realpath -m -- "$STATE_DIR")"; do
        [[ $real != "$place"/* ]] || fail "the backup lies under $place, where a restore removes files: move it to a directory outside, for example /root, and name it there; nothing was changed"
    done
}

enter() {
    [ "$(id -u)" -eq 0 ] || fail "run as root"
    [ -z "$backup_path" ] || [[ $backup_path == /* ]] || backup_path="$PWD/$backup_path"
    cd -P -- "${source_path%/*}/"
    COMPOSE_DIR="$PWD"
    REPO_DIR="${COMPOSE_DIR%/*/*}"
    SECRETS_DIR="$COMPOSE_DIR/secrets"
    SETTINGS_FILE="$COMPOSE_DIR/config/backup.conf"
    DONE_FILE="$SECRETS_DIR/install-done"
    readonly COMPOSE_DIR REPO_DIR SECRETS_DIR SETTINGS_FILE DONE_FILE
    export HOME=/root
    umask 077
    trap '' PIPE
    refuse_backup_place
    refuse_unsafe_directory "$RUN_DIR" && refuse_unsafe_directory "$STATE_DIR" && refuse_unsafe_directory "$WORK_DIR" || fail "refused: nothing was changed"
    install -d -m 0700 -- "$RUN_DIR"
    exec 8>"$RUN_DIR/lock"
    flock -n 8 || fail "a backup or another restore runs: nothing was changed"
    install -d -m 0700 -- "$STATE_DIR" "$WORK_DIR"
    entered=1
    empty_work || fail "$WORK_DIR cannot be emptied"
    phase preparation "$PREPARE_SECONDS"
}

check_docker() {
    bounded docker compose version >/dev/null || failed $? "Docker or its compose plugin gives no answer"
}

check_tools() {
    local tool
    for tool in age age-keygen git docker ip getent curl; do
        command -v "$tool" >/dev/null || fail "$tool is not installed (see the README, Restore)"
    done
    [ -x "$NFT_FILE" ] || fail "nft is not installed (apt install nftables)"
    check_docker
}

# things <containers|volumes|networks>: those of the project, by label and by name.
things() {
    if [ "$1" = containers ]; then
        bounded docker ps -a -q --filter "label=$PROJECT_LABEL"
    else
        bounded docker "${1%s}" ls -q --filter "label=$PROJECT_LABEL" && bounded docker "${1%s}" ls -q --filter name=^ostyr_
    fi
}

# refuse_existing: this server holds nothing of a platform, or nothing is touched.
refuse_existing() {
    local kind found
    [ ! -e "$MARKER_FILE" ] && [ ! -L "$MARKER_FILE" ] || fail "a restore was begun here: run restore.sh $START_FLAG or restore.sh $DISCARD_FLAG first"
    [ ! -e "$SECRETS_DIR" ] && [ ! -L "$SECRETS_DIR" ] || fail "$SECRETS_DIR exists: a restore needs a clone that was never installed, nothing was changed"
    for kind in containers volumes networks; do
        found="$(things "$kind")" || failed $? "Docker gave no answer"
        [ -z "$found" ] || fail "$kind of a platform are on this server: a restore needs an empty one, nothing was changed"
    done
}

# check_clone_files: the scripts of this clone run as root.
check_clone_files() {
    local odd
    check_clone || fail "refused: nothing was changed"
    odd="$(bounded find "$REPO_DIR" ! -type l \( ! -uid 0 -o -perm /022 \) -print -quit)" || failed $? "the clone cannot be read"
    [ -z "$odd" ] || fail "$(printf '%q' "$odd") can be written by another account than root: clone as root"
    run_script stack-watch.sh --check >/dev/null || failed $? "stack-watch.sh refuses this clone: nothing was changed"
}

# read_facts: the lines of the manifest that only a restore needs.
read_facts() {
    local line value name listed="manifest ostyr.dump zitadel.dump"
    local -A given=()
    while IFS= read -r line; do
        name="${line%% *}"
        value="${line#* }"
        case "$name" in
        clone_base)
            [ -z "$clone_base" ] && [[ $value =~ $COMMIT_RE ]] || refuse_manifest "holds a clone_base that cannot be read"
            clone_base="$value"
            ;;
        database)
            [[ $value =~ $DATABASE_LINE_RE ]] && [ -z "${given[${BASH_REMATCH[1]}]+given}" ] || refuse_manifest "holds a database line that cannot be read"
            given[${BASH_REMATCH[1]}]=1
            database_bytes=$((database_bytes + 10#${BASH_REMATCH[2]}))
            ;;
        address)
            if [[ ! $value =~ $ADDRESS_LINE_RE ]]; then
                odd_addresses=$((odd_addresses + 1))
            elif [[ ! ${BASH_REMATCH[1]} =~ $BRIDGE_RE ]]; then
                addresses+=("${value#* }")
                addresses[-1]="${addresses[-1]%/*}"
            fi
            ;;
        image_differs)
            [[ $value =~ $IMAGE_LINE_RE ]] || refuse_manifest "holds an image_differs line that cannot be read"
            other_images+=("$value")
            ;;
        clone_change) clone_changes+=("$value") ;;
        file) saved_files+=("$value") ;;
        esac
    done < <(printf '%s\n' "$manifest")
    [ -n "$clone_base" ] || refuse_manifest "names no clone_base"
    [ "${#given[@]}" -eq 2 ] || refuse_manifest "does not name both databases"
    for name in "${SAVED_VOLUMES[@]}"; do
        listed+=" volume-$name.tar"
    done
    [ "${names[*]}" = "$listed secrets.tar config.tar clone.patch" ] || refuse_manifest "does not hold exactly the volumes this script knows: use the restore.sh of the commit that made the backup, $clone_base"
    for name in "${OPTIONAL_FILES[@]}"; do
        if printf '%s\n' "${saved_files[@]}" | grep -qE "^[0-9a-f]{64}  ${name//./\\.}\$"; then
            present+=("$name")
        fi
    done
}

check_age() {
    local made now age
    made="$(date -u -d "$made_at" +%s)" && now="$(date -u +%s)" || fail "the time of the backup cannot be read"
    age=$((now - made))
    (( age >= -AHEAD_SECONDS )) || fail "the backup was made $((-age)) s in the future: the clock of this server is wrong ($(date -u '+%F %T') UTC), set it first"
    (( age <= AGE_SECONDS )) || [ "$accept_age" -eq 1 ] \
        || fail "the backup is $((age / 86400)) days old: all that happened since is lost (alerts, accounts, settings, the numbers of the orders); $ACCEPT_AGE_FLAG goes on with it"
}

check_other_images() {
    local line service running wanted
    [ "${#other_images[@]}" -gt 0 ] || return 0
    for line in "${other_images[@]}"; do
        read -r service running wanted < <(printf '%s\n' "$line")
        say "when the backup was made, $service ran $running; its compose.yaml names $wanted, which is what starts here"
    done
    [ "$accept_images" -eq 1 ] || fail "other images than those that ran would start: $ACCEPT_IMAGES_FLAG goes on with them"
}

# check_recipient: the server that is restored makes its backups for the same key.
check_recipient() {
    recipient="$(printf '%s\n' "$key" | age-keygen -y 2>/dev/null)" && [[ $recipient =~ $RECIPIENT_RE ]] || fail "the public part of the key cannot be made"
    refuse_unsafe_directory "${RECIPIENT_FILE%/*}" || fail "refused: nothing was changed"
    if [ ! -e "$RECIPIENT_FILE" ] && [ ! -L "$RECIPIENT_FILE" ]; then
        write_recipient=1
        return
    fi
    refuse_unsafe_destination "$RECIPIENT_FILE" || fail "refused: nothing was changed"
    printf '%s\n' "$recipient" | cmp -s - "$RECIPIENT_FILE" || fail "$RECIPIENT_FILE is for another key than the one you typed: remove that file and run this again (the private key that was shown with it opens nothing)"
}

# clone_difference: as backup.sh makes clone.patch.
clone_difference() {
    local name
    local -a outside=(':(exclude)deploy/compose/config' ':(exclude)deploy/compose/compose.yaml' ':(exclude)deploy/compose/secrets')
    for name in "${OPTIONAL_FILES[@]}"; do
        outside+=(":(exclude)deploy/compose/$name")
    done
    git_clone diff --binary --full-index --no-renames --no-color --no-ext-diff --no-textconv "$clone_base" -- . "${outside[@]}"
}

# extract_patch <digest>: the run stops right after it, so the file is read for it alone.
extract_patch() {
    printf '%s\n' "$key" | age -d -i - "/dev/fd/$backup" 2>/dev/null | tar -x -O --occurrence=1 -f - clone.patch >"$PATCH_FILE" 2>/dev/null || true
    [ "$(sha256sum <"$PATCH_FILE")" = "$1  -" ] || { rm -f -- "$PATCH_FILE"; fail "the changes of the clone cannot be taken out of the file"; }
}

# check_commit: the scripts and the build come from this clone, so it must be the one of the backup, its changes included.
check_commit() {
    local head wanted="${digests[-1]}" found name
    if [ "${#clone_changes[@]}" -gt 0 ]; then
        say "the clone of the backup had these changes (a file with ?? was never in Git and is not in the backup):"
        printf '%s\n' "${clone_changes[@]}" | show
    fi
    head="$(git_clone rev-parse --verify 'HEAD^{commit}')" && [[ $head =~ $COMMIT_RE ]] || failed $? "the commit of $REPO_DIR cannot be read"
    if [ "$head" != "$clone_base" ] && [ "$head" != "${facts[clone_head]}" ]; then
        fail "this clone is not at the commit of the backup: run git -C $REPO_DIR checkout $clone_base"
    fi
    for name in "${OPTIONAL_FILES[@]}"; do
        [[ " ${present[*]} " == *" $name "* ]] || { [ ! -e "$name" ] && [ ! -L "$name" ]; } || fail "$COMPOSE_DIR/$name is not in the backup and would change the stack: remove it"
    done
    found="$(clone_difference | sha256sum)" || failed $? "the changes of $REPO_DIR cannot be read (is $clone_base in this clone?)"
    [ "$found" != "$wanted  -" ] || return 0
    if [ "${sizes[-1]}" -eq 0 ]; then
        fail "this clone has changes that the backup has not: see git -C $REPO_DIR diff $clone_base, and take them back"
    fi
    extract_patch "$wanted"
    fail "this clone has not the changes that the backup has: with a clean clone, run git -C $REPO_DIR apply --index $PATCH_FILE"
}

# choose_way: the patch of the backup is in no image. The refusal of take-images.sh is not shown: it can name another commit, and the right one is that of the backup.
choose_way() {
    if [ "$from_source" -eq 0 ] && [ "${sizes[-1]}" -eq 0 ] && run_script take-images.sh --check >/dev/null; then
        say "the programs come from the published images"
        return
    fi
    from_source=1
    say "the programs are built from the source of this clone, which takes about half an hour: you asked for it, or no published image fits this clone, or the backup holds changes of the clone"
    [ -x "$CARGO_FILE" ] || fail "the Rust toolchain of root is not installed: build.sh needs it"
}

# need <path> <bytes>
need() {
    local device
    device="$(bounded stat -c %d -- "$1")" || failed $? "the disk of $1 cannot be read"
    needed[$device]=$((${needed[$device]:-0} + $2))
    place[$device]="$1"
}

check_space() {
    local root i device free members_bytes=0 volumes_bytes=0
    local -A needed=() place=()
    root="$(bounded docker info --format '{{.DockerRootDir}}')" && [[ $root == /* ]] || failed $? "Docker does not say where it keeps its data"
    for i in "${!names[@]}"; do
        members_bytes=$((members_bytes + sizes[i]))
        [[ ${names[i]} != volume-* ]] || volumes_bytes=$((volumes_bytes + sizes[i]))
    done
    need "$STATE_DIR" "$members_bytes"
    need "$root" $((volumes_bytes + 2 * database_bytes))
    if [ "$from_source" -eq 1 ]; then
        need "$REPO_DIR" "$BUILD_BYTES"
    else
        need "$root" "$IMAGES_BYTES"
    fi
    for device in "${!needed[@]}"; do
        free="$(bounded df --output=avail -B1 -- "${place[$device]}" | tail -n 1 | tr -d ' ')" && [[ $free =~ $NUMBER_RE ]] || failed $? "the free space of ${place[$device]} cannot be read"
        (( free >= needed[$device] )) || fail "too little free space on the disk of ${place[$device]}: $free bytes, ${needed[$device]} are needed; nothing was changed"
    done
}

own_addresses() {
    bounded ip -4 -o addr show | awk '{sub(/\/.*/, "", $4); print $4}'
}

# is_own <address>
is_own() {
    [[ $1 == 127.* ]] || printf '%s\n' "$own" | grep -qxF -- "$1"
}

name_address() {
    { bounded getent ahostsv4 "$public_host" || true; } | awk 'NR == 1 {print $1}'
}

# check_addresses: warnings only: the owner can change the name or the addresses after the restore.
check_addresses() {
    local address leads
    own="$(own_addresses)" || failed $? "the addresses of this server cannot be read"
    [ "$odd_addresses" -eq 0 ] || say "$odd_addresses address lines of the backup cannot be read: skipped"
    leads="$(name_address)"
    if [ -z "$leads" ]; then
        say "WARNING: the name $public_host leads nowhere from here"
    elif ! is_own "$leads"; then
        say "WARNING: the name $public_host leads to $leads, which is not this server"
    fi
    for address in "${addresses[@]}"; do
        if is_own "$address" || [[ " ${old_addresses[*]} " == *" $address "* ]]; then
            continue
        fi
        old_addresses+=("$address")
        (( ${#old_addresses[@]} > SHOWN_LINES )) || say "WARNING: the old server had the address $address and this one has not: the agents that call it do not find this server"
    done
}

# open_stream: the whole file once more, into WORK_DIR/opened. The exit codes, then the digest of the file as this pass read it.
open_stream() {
    local digest
    local -a limit=(timeout --foreground -k "$KILL_AFTER_SECONDS" "$left")
    set +e
    digest="$({ "${limit[@]}" age -d -i - <(tee >(sha256sum >&3) <"/dev/fd/$backup") 2>/dev/null \
        | { ulimit -v "$TAR_MEMORY_KIB"; exec "${limit[@]}" tar -x --no-same-owner --no-same-permissions -C "$WORK_DIR/opened" -f - -- "${names[@]}"; }
        printf '%s\n' "${PIPESTATUS[*]}" >"$WORK_DIR/codes"; } 3>&1)"
    printf '%s\n' "$digest" >"$WORK_DIR/digest"
}

# open_file: nothing of what comes out is used before the exit codes, the digest of the file and those of the members are right.
open_file() {
    local i path
    phase "opening of the file" "$OPEN_SECONDS"
    install -d -m 0700 -- "$WORK_DIR/opened"
    remaining || failed 124 "the file was not opened"
    start_job open_stream < <(printf '%s\n' "$key") 2>"$ERRORS_FILE"
    key=""
    wait_job || failed $? "the file cannot be opened"
    [ "$(cat "$WORK_DIR/codes")" = "0 0" ] || failed 1 "the file cannot be opened to its end: nothing of it was used"
    [ "$(cat "$WORK_DIR/digest")" = "$file_digest  -" ] || fail "the file was changed after its check: nothing of it was used"
    for i in "${!names[@]}"; do
        path="$WORK_DIR/opened/${names[i]}"
        [ ! -L "$path" ] && [ -f "$path" ] && [ "$(stat -c %h:%s "$path")" = "1:${sizes[i]}" ] && [ "$(bounded sha256sum <"$path")" = "${digests[i]}  -" ] || fail "${names[i]} was not written as it was checked: nothing of it was used"
    done
}

# check_inner <member> <kinds> <regular expression>: every entry of an inner archive is of these kinds and has a name of this form that stays in its directory. tar itself refuses the name of a link that leaves it, and makes the links last.
check_inner() {
    bounded tar --list -vv --numeric-owner --quoting-style=escape -f "$WORK_DIR/opened/$1" >"$WORK_DIR/listing" || failed $? "$1 cannot be read"
    [ -s "$WORK_DIR/listing" ] && ! grep -qavE "^[$2][rwxsStT-]{9} $INNER_FACTS_RE($3)\$" "$WORK_DIR/listing" && ! grep -qaE '^[^l].*/\.\.(/|$)' "$WORK_DIR/listing" || fail "$1 holds a link, a device or a name that backup.sh does not write there: nothing of it was used"
}

# read_ledger: the agents that hold a certificate. The names go to the database as data, never as text of a statement.
read_ledger() {
    local listed odd
    : >"$WORK_DIR/ledger"
    listed="$(grep -aE ' secrets/issued-agents$' "$WORK_DIR/listing")" || return 0
    [[ $listed =~ $LEDGER_LISTED_RE && $listed != *$'\n'* ]] || fail "secrets/issued-agents of the backup is not one file of root: nothing was changed"
    bounded tar -x -O -f "$WORK_DIR/opened/secrets.tar" secrets/issued-agents >"$WORK_DIR/issued" || failed $? "the list of the agents cannot be read"
    [ "$(stat -c %s "$WORK_DIR/issued")" -le "$LEDGER_BYTES" ] || fail "secrets/issued-agents of the backup is larger than $LEDGER_BYTES bytes: nothing was changed"
    grep -aE "$LEDGER_LINE_RE" "$WORK_DIR/issued" | cut -d' ' -f2,3 | tr ' ' '\t' | sort -u >"$WORK_DIR/ledger" || true
    odd="$(grep -anvE "$LEDGER_LINE_RE" "$WORK_DIR/issued" | cut -d: -f1)" || true
    [ -z "$odd" ] || say "$(printf '%s\n' "$odd" | wc -l) lines of secrets/issued-agents cannot be read and are skipped, the first ones: $(printf '%s\n' "$odd" | sed -n '1,5p' | tr '\n' ' ')"
}

check_contents() {
    local name
    check_inner config.tar d- 'compose\.yaml|config/([^/].*)?|\.env|(docker-)?compose\.override\.ya?ml'
    for name in "${SAVED_VOLUMES[@]}"; do
        check_inner "volume-$name.tar" dhlps- '\./.*'
    done
    check_inner secrets.tar d- 'secrets/([^/].*)?'
    read_ledger
    install -m 0600 -- "$COMPOSE_DIR/config/restore-repair.sql" "$WORK_DIR/repair.sql" && [ "$(grep -c '^COPY ' "$WORK_DIR/repair.sql")" -eq 1 ] || fail "config/restore-repair.sql of this clone cannot be used"
}

sync_marker() {
    bounded sync -- "$MARKER_FILE" && bounded sync -- "$STATE_DIR" || failed $? "the marker cannot be written to the disk"
}

write_marker() {
    local name i
    restore_id="$(od -An -vtx1 -N16 /dev/urandom | tr -d ' \n')"
    {
        printf '%s\nid %s\nclone %s\n' "$MARKER_FIRST_LINE" "$restore_id" "$COMPOSE_DIR"
        [ "$write_recipient" -eq 0 ] || printf 'recipient %s\n' "$recipient"
        for name in "${SAVED_VOLUMES[@]}" "${LEFT_OUT_VOLUMES[@]%% *}"; do
            printf 'volume %s\n' "$name"
        done
        for ((i = 0; i < ${#old_addresses[@]} && i < PROBES; i++)); do
            printf 'address %s\n' "${old_addresses[i]}"
        done
    } >"$MARKER_FILE.new" || fail "the marker cannot be written"
    bounded sync -- "$MARKER_FILE.new" && mv -T -- "$MARKER_FILE.new" "$MARKER_FILE" || failed $? "the marker cannot be written"
    stage=files
    sync_marker
}

# read_marker: a line this script does not write ends everything: what the marker names is removed as root.
read_marker() {
    local line begun_in
    [ -e "$MARKER_FILE" ] || [ -L "$MARKER_FILE" ] || fail "no restore was begun on this server: nothing was changed"
    [ ! -L "$MARKER_FILE" ] && [ -f "$MARKER_FILE" ] && [ "$(stat -c %u:%a:%h "$MARKER_FILE")" = 0:600:1 ] && [ "$(stat -c %s "$MARKER_FILE")" -le "$MARKER_BYTES" ] \
        || fail "$MARKER_FILE is not the marker of a restore: nothing was changed"
    mapfile -t marker <"$MARKER_FILE"
    [ "${marker[0]:-}" = "$MARKER_FIRST_LINE" ] && [[ ${marker[1]:-} =~ $MARKER_ID_RE ]] || fail "$MARKER_FILE is not the marker of a restore: nothing was changed"
    restore_id="${marker[1]#id }"
    begun_in="${marker[2]:-}"
    [[ $begun_in == "clone "* && ${begun_in#clone } =~ $PATH_RE ]] || fail "$MARKER_FILE does not name the clone that began this restore: use the restore.sh of the commit that began it; nothing was changed"
    begun_in="${begun_in#clone }"
    [ "$begun_in" = "$COMPOSE_DIR" ] || fail "this restore was begun by another clone: run $begun_in/restore.sh --$mode; nothing was changed"
    for line in "${marker[@]:3}"; do
        if [ "$line" = running ]; then
            has_run=1
        elif [[ $line =~ ^volume\ [a-z]+$ && " ${SAVED_VOLUMES[*]} ${LEFT_OUT_VOLUMES[*]%% *} " == *" ${line#volume } "* ]]; then
            volumes+=("${line#volume }")
        elif [[ ${line#recipient } =~ $RECIPIENT_RE && $line == "recipient "* ]]; then
            recipient="${line#recipient }"
        elif [[ $line =~ ^address\ $IPV4_RE$ ]]; then
            old_addresses+=("${line#address }")
        else
            fail "$MARKER_FILE holds a line that this script does not write: nothing was changed"
        fi
    done
}

put_recipient() {
    [ "$write_recipient" -eq 1 ] || return 0
    install -d -m 0700 -- "${RECIPIENT_FILE%/*}"
    rm -f -- "$RECIPIENT_FILE.new"
    printf '%s\n' "$recipient" >"$RECIPIENT_FILE.new" && chmod 0400 -- "$RECIPIENT_FILE.new" && mv -T -- "$RECIPIENT_FILE.new" "$RECIPIENT_FILE" || fail "$RECIPIENT_FILE cannot be written"
}

# lines_of_files <path>...: as the lines "file" of the manifest.
lines_of_files() {
    bounded find "$@" -type f -exec sha256sum -- {} + | sort -k 2
}

# unpack <member> <directory>: with owners, modes and times, then compared with the archive.
unpack() {
    bounded tar -x -p --same-owner --numeric-owner -C "$2" -f "$WORK_DIR/opened/$1" || failed $? "$1 cannot be unpacked"
    bounded tar --compare --numeric-owner -C "$2" -f "$WORK_DIR/opened/$1" >"$WORK_DIR/difference" || failed $? "what was unpacked from $1 is not what it holds"
}

put_files() {
    local before name
    phase "copy of the files" "$FILES_SECONDS"
    put_recipient
    before="$(lines_of_files config compose.yaml)" || failed $? "config/ of the clone cannot be read"
    rm -rf -- "${COMPOSE_DIR:?}/config" "${COMPOSE_DIR:?}/compose.yaml"
    for name in "${OPTIONAL_FILES[@]}"; do
        rm -f -- "${COMPOSE_DIR:?}/${name:?}"
    done
    unpack secrets.tar "$COMPOSE_DIR"
    unpack config.tar "$COMPOSE_DIR"
    [ "$(lines_of_files "${present[@]}")" = "$(printf '%s\n' "${saved_files[@]}")" ] || fail "config/ is not what the manifest says"
    { printf '%s\n' "$before"; printf '%s\n' "${saved_files[@]}"; } | sort | uniq -u | cut -c 67- | sort -u >"$CAME_BACK_FILE"
    check_install
    [ "$public_host" = "${facts[host]}" ] || fail "secrets/ of the backup is of $public_host, its manifest of ${facts[host]}"
    bounded docker compose --profile '*' config -q || failed $? "docker compose refuses the files of the backup"
}

# state_of_files: what init.sh must not change. The times are left out: init.sh works in a directory of its own there.
state_of_files() {
    { bounded find secrets config compose.yaml ! -path secrets/.lock -printf '%p %y %U:%G:%m %l\n' && bounded find secrets config compose.yaml -type f ! -path secrets/.lock -exec sha256sum -- {} +; } | sort | sha256sum
}

run_init() {
    local before after
    phase init.sh "$INIT_SECONDS"
    before="$(state_of_files)" || failed $? "the files cannot be read"
    run_script init.sh "$public_host" >/dev/null || failed $? "init.sh refuses the files of the backup"
    after="$(state_of_files)" || failed $? "the files cannot be read"
    [ "$before" = "$after" ] || fail "init.sh changed secrets/ or config/: they are no longer those of the backup"
}

# pull_images: before the first change, so that a registry that does not answer leaves an empty server.
pull_images() {
    [ "$from_source" -eq 0 ] || return 0
    phase "taking of the images" "$IMAGES_SECONDS"
    run_script take-images.sh --pull >&2 || failed $? "the images cannot be taken, and nothing was changed: run the same command again, or add $SOURCE_FLAG"
}

# make_images: compose.yaml is now that of the backup, so an image can still be missing.
make_images() {
    if [ "$from_source" -eq 1 ]; then
        run_build
        return
    fi
    phase "taking of the images" "$IMAGES_SECONDS"
    run_script take-images.sh >&2 || failed $? "the images cannot be put in place"
}

run_build() {
    phase build.sh "$BUILD_SECONDS"
    say "build.sh runs now, which can take half an hour; its output goes to $BUILD_LOG"
    run_script build.sh >"$BUILD_LOG" || failed $? "build.sh failed"
}

# fill_volumes: Compose makes the volumes and puts the content of the images in them, which then goes.
fill_volumes() {
    local name facts_of path
    phase "creation of the containers" "$CREATE_SECONDS"
    bounded "${COMPOSE[@]}" create >/dev/null || failed $? "the containers cannot be made"
    phase "copy of the volumes" "$VOLUMES_SECONDS"
    for name in "${SAVED_VOLUMES[@]}"; do
        facts_of="$(bounded docker volume inspect --format '{{.Mountpoint}} {{len .Options}} {{index .Labels "com.docker.compose.project"}}' "ostyr_$name")" || failed $? "the volume $name was not made"
        path="${facts_of% * *}"
        [[ $path == /*/* && -d $path && ! -L $path && ${facts_of#"$path "} == "0 ostyr" ]] || fail "the volume $name is not a directory of this project on this host"
        bounded find "${path:?}" -mindepth 1 -delete || failed $? "the volume $name cannot be emptied"
        unpack "volume-$name.tar" "$path"
    done
}

# start_postgres: asked over TCP: the server that makes the roles at the first start answers on its socket only.
start_postgres() {
    local round
    phase "start of PostgreSQL" "$POSTGRES_SECONDS"
    bounded "${COMPOSE[@]}" up -d --no-deps postgres >/dev/null || failed $? "PostgreSQL cannot be started"
    postgres="$(bounded "${COMPOSE[@]}" ps -q --no-trunc postgres)" && [[ $postgres =~ $DIGEST_RE ]] || failed $? "PostgreSQL has no single container"
    for ((round = 0; round < POSTGRES_ROUNDS; round++)); do
        if bounded docker exec -u postgres "$postgres" pg_isready -q -h 127.0.0.1 -U postgres; then
            return 0
        fi
        sleep "$READY_PAUSE_SECONDS"
    done
    failed 124 "PostgreSQL does not answer"
}

# restore_database <name> <owner>: as its owner, who is no superuser: functions, triggers and checks of a dump run with the rights of whoever writes the rows.
restore_database() {
    bounded docker exec -i -u postgres "$postgres" pg_restore -U "$2" -d "$1" --no-owner --exit-on-error <"$WORK_DIR/opened/$1.dump" >/dev/null || failed $? "the database $1 cannot be restored"
}

restore_databases() {
    phase "copy of the databases" "$DATABASES_SECONDS"
    restore_database ostyr ostyr_service
    restore_database zitadel zitadel
}

# service_query <psql argument>...: as ostyr_service, never as postgres, for the same reason.
service_query() {
    bounded docker exec -i -u postgres "$postgres" psql -X -q -At -U ostyr_service -d ostyr -v ON_ERROR_STOP=1 "$@"
}

repair() {
    local counts
    phase "repair of the order numbers and the links" "$REPAIR_SECONDS"
    sed "/^COPY /r $WORK_DIR/ledger" "$WORK_DIR/repair.sql" >"$WORK_DIR/repair" || fail "the repair cannot be written"
    counts="$(service_query -v "id=$restore_id" -v "margin=$margin" -f - <"$WORK_DIR/repair")" || failed $? "the repair failed and nothing of it was kept (a number near the largest one ends it too)"
    printf '%s\n' "$counts" | show
    stage=repaired
}

# say_what_came_back: before each start. The platform itself cannot know any of it.
say_what_came_back() {
    local waiting
    phase "last question" "$REPAIR_SECONDS"
    waiting="$(service_query -c 'SELECT (SELECT count(*) FROM public.alert_outbox), (SELECT count(*) FROM public.playbook_outbox)')" && [[ $waiting =~ ^[0-9]+\|[0-9]+$ ]] || waiting="an unknown number of|an unknown number of"
    say "the platform is as it was when the backup was made:"
    say "- accounts disabled, roles removed and passkeys deleted since are valid again, a stolen passkey too: remove them again after the start"
    say "- config/revoked.yaml is the old one: a certificate revoked since is accepted again"
    say "- ${waiting%|*} waiting alerts and ${waiting#*|} waiting playbook runs go out again"
    say "- all events and all measurements are lost, those before the backup too: no backup holds them"
    say "- alerts and history since the backup are lost; every enrolment link that was open is dead"
    if [ -s "$CAME_BACK_FILE" ] && [ ! -L "$CAME_BACK_FILE" ]; then
        say "- these files are those of the backup, not those of the clone:"
        show <"$CAME_BACK_FILE"
    fi
    say "the old server must be off: two platforms with the same keys give the same order numbers"
}

# refuse_old_platform: an answer proves that the old platform still runs. Silence proves nothing.
refuse_old_platform() {
    local address leads
    local -a asked=()
    own="$(own_addresses)" || failed $? "the addresses of this server cannot be read"
    leads="$(name_address)"
    for address in $leads "${old_addresses[@]}"; do
        if is_own "$address" || [[ " ${asked[*]} " == *" $address "* ]] || (( ${#asked[@]} >= PROBES )); then
            continue
        fi
        asked+=("$address")
        ! bounded "$CURL" -q --noproxy '*' --silent --output /dev/null --max-time "$PROBE_SECONDS" --cacert "$SECRETS_DIR/ca.crt" --resolve "$public_host:$API_PORT:$address" "https://$public_host:$API_PORT/health" \
            || fail "the old platform still answers at $address: switch it off, then restore.sh $START_FLAG"
    done
}

# install_backup: the first backup runs through its unit and takes the lock itself, so this script gives it up first. backup.sh has its own limits, and its own words are shown.
install_backup() {
    say "the first backup of this server is made now, for the key you typed"
    exec 8>&-
    start_job clean /bin/bash -p "$COMPOSE_DIR/backup.sh" --install
    wait_job || fail "the platform runs, but the step backup failed, and no new backup is sure: put right what the lines above name, then run $COMPOSE_DIR/backup.sh --install"
}

# start_platform: the line running is on the disk before the first service starts: from then on the discard refuses.
start_platform() {
    local class
    phase "start of the platform" "$UP_SECONDS"
    refuse_old_platform
    if [ "$has_run" -eq 0 ]; then
        echo running >>"$MARKER_FILE" || fail "the marker cannot be written"
        stage=running
        sync_marker
    fi
    bounded "${COMPOSE[@]}" up -d >/dev/null || failed $? "the platform cannot be started"
    PUBLIC_HOST="$public_host"
    start_job wait_ready
    wait_job || fail "the platform is not ready: see docker compose --profile passkey logs"
    rm -f -- "$MARKER_FILE"
    stage=kept
    bounded sync -- "$STATE_DIR" || say "error: $STATE_DIR cannot be synced to its disk"
    rm -f -- "$CAME_BACK_FILE" "$PATCH_FILE" "$LAST_ERROR_FILE"
    service_query -c 'DROP TABLE IF EXISTS public.ostyr_restore_repair' >/dev/null || say "the table ostyr_restore_repair stays in the database: it does no harm"
    phase "installation of the watch" "$AFTER_SECONDS"
    run_script install.sh "$public_host" || failed $? "the platform runs, but install.sh $public_host failed: run it again"
    run_script stack-watch.sh || failed $? "the platform runs, but stack-watch.sh failed: run it again"
    phase "timer of the feeds" "$AFTER_SECONDS"
    run_script feeds-timer.sh || failed $? "the platform runs, but the step feeds failed: run $COMPOSE_DIR/feeds-timer.sh, then $COMPOSE_DIR/backup.sh --install"
    say "an order to each agent now shows that its numbers fit (README, Restore). For an agent that refuses its orders, once for each class that it refuses, in $COMPOSE_DIR:"
    for class in routine sensitive; do
        say "  docker compose exec -T postgres psql -X -U ostyr_service -d ostyr -c \"${RAISE_STATEMENT/<class>/$class}\""
    done
    install_backup
    echo "restore: running, with a backup each night"
}

ask_and_start() {
    say_what_came_back
    ask_word yes "Start the platform now? Type yes: " || fail "not started"
    start_platform
}

restore_all() {
    refuse_existing
    check_tools
    check_clone_files
    check_file "$backup_path"
    phase preparation "$PREPARE_SECONDS"
    read_facts
    public_host="${facts[host]}"
    check_age
    check_other_images
    check_recipient
    check_commit
    choose_way
    check_space
    check_addresses
    say "this puts the backup of $made_at, of the platform $public_host, on this server, $(uname -n)"
    say "a second question comes before the start, once all is copied; closing the terminal at that question loses nothing"
    ask_word restore "Type restore to go on: " || fail "stopped: nothing was changed"
    pull_images
    open_file
    check_contents
    refuse_existing
    write_marker
    put_files
    run_init
    make_images
    fill_volumes
    start_postgres
    restore_databases
    repair
    empty_work || fail "$WORK_DIR cannot be emptied"
    ask_and_start
}

# others_running: the services of the project that run, PostgreSQL left out.
others_running() {
    bounded docker ps --filter "label=$PROJECT_LABEL" --format '{{.Label "com.docker.compose.service"}}' | awk '$1 != "postgres"'
}

start_again() {
    local found
    read_marker
    check_docker
    check_install
    found="$(others_running)" || failed $? "Docker gave no answer"
    if [ "$has_run" -eq 1 ]; then
        stage=running
        [ -z "$found" ] || stop_stack
    else
        [ -z "$found" ] || fail "services of a platform run, and this restore has not started them: nothing was changed"
        stage=repaired
    fi
    found="$(things containers)" || failed $? "Docker gave no answer"
    [ -z "$found" ] || start_postgres
    [ -n "$found" ] && found="$(service_query -c 'SELECT id FROM public.ostyr_restore_repair')" && [ "$found" = "$restore_id" ] || { [ "$has_run" -eq 1 ] || stage=files; failed 1 "the databases are not repaired by this restore, so they must not start"; }
    ask_and_start
}

discard() {
    local found name
    read_marker
    [ "$has_run" -eq 0 ] || fail "the restored platform has already run: it is never removed here (the README says how to remove a platform)"
    found="$(others_running)" || failed $? "Docker gave no answer"
    [ -z "$found" ] || fail "services of a platform run: nothing was changed"
    [ ! -L "$SECRETS_DIR" ] || fail "$SECRETS_DIR is a link: nothing was changed"
    phase "removal of the failed restore" "$DISCARD_SECONDS"
    found="$(things containers)" || failed $? "Docker gave no answer"
    [ -z "$found" ] || bounded docker rm -f -v $found >/dev/null || failed $? "the containers cannot be removed"
    for name in "${volumes[@]}"; do
        found="$(bounded docker volume ls -q --filter "label=$PROJECT_LABEL" --filter "name=^ostyr_$name\$")" || failed $? "Docker gave no answer"
        [ -z "$found" ] || bounded docker volume rm "ostyr_$name" >/dev/null || failed $? "the volume $name cannot be removed"
    done
    found="$(bounded docker network ls -q --filter "label=$PROJECT_LABEL")" || failed $? "Docker gave no answer"
    [ -z "$found" ] || bounded docker network rm $found >/dev/null || failed $? "the networks cannot be removed"
    rm -rf -- "${SECRETS_DIR:?}"
    if [ -n "$recipient" ] && [ ! -L "$RECIPIENT_FILE" ] && printf '%s\n' "$recipient" | cmp -s - "$RECIPIENT_FILE"; then
        rm -f -- "$RECIPIENT_FILE"
    fi
    rm -f -- "$CAME_BACK_FILE" "$PATCH_FILE" "$BUILD_LOG" "$LAST_ERROR_FILE"
    rm -f -- "$MARKER_FILE"
    bounded sync -- "$STATE_DIR" || failed $? "$STATE_DIR cannot be synced to its disk"
    echo "restore: the failed restore is removed; config/ and compose.yaml stay as the backup had them, and the next restore writes them again"
}

trap clean_up EXIT
trap 'exit 1' HUP INT QUIT TERM
backup_path=""
accept_age=0
accept_images=0
from_source=0
margin=$DEFAULT_MARGIN
read_arguments "$@"
manifest=""
made_at=""
backup=""
file_bytes=0
file_digest=""
total=0
names=()
sizes=()
digests=()
declare -A facts=()
if [ "$mode" = check ]; then
    check_file "$2"
    exit 0
fi
clone_base=""
database_bytes=0
odd_addresses=0
addresses=()
other_images=()
clone_changes=()
saved_files=()
present=(config compose.yaml)
old_addresses=()
own=""
recipient=""
write_recipient=0
public_host=""
postgres=""
restore_id=""
marker=()
volumes=()
has_run=0
enter
case "$mode" in
restore) restore_all ;;
start) start_again ;;
discard-failed-restore) discard ;;
esac
