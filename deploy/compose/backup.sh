#!/bin/bash -p
# Usage: sudo deploy/compose/backup.sh             (root, on the compose host, with the stack up)
#        sudo deploy/compose/backup.sh --key       (makes the key of the backups and gives it to the owner at the terminal, once; exit 3 means that there is no key and nothing else is wrong)
#        sudo deploy/compose/backup.sh --install   (the key if there is none, ostyr-backup.service and ostyr-backup.timer, one backup through the service, then the timer is on)
#        sudo deploy/compose/backup.sh --check     (only what --install refuses: writes nothing)
#        sudo deploy/compose/backup.sh --unpause   (ends the pause a killed run left and empties its work directory; a pause that was cut is watched for 10 s more)
# Writes one file, encrypted for the owner's age key, that holds what the platform cannot make again: both databases, the state volumes, secrets/, config/ and compose.yaml. The settings are config/backup.conf.
# Services that write to a saved volume are paused while the volumes are read. What is left out is named at each run. The clear copies are in WORK_DIR during the run only.
# A run that succeeds then removes the oldest files of this server beyond the setting keep, as REGISTER_FILE names them: no date and no name that is in the directory decides that.
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_BACKUP_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_BACKUP_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 077
ulimit -c 0
exec </dev/null

readonly SETTINGS_FILE="$COMPOSE_DIR/config/backup.conf"
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly DONE_FILE="$SECRETS_DIR/install-done"
readonly COMMAND_KEYS_FILE="$SECRETS_DIR/command-keys.yaml"
readonly COMMAND_SEED_NAMES=(command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed)
readonly COMMAND_KEY_LINES=37
readonly MAX_COMMAND_KEYS_BYTES=2048
readonly REPO_DIR="${COMPOSE_DIR%/*/*}"
readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient
readonly STATE_DIR=/var/lib/ostyr-backup
readonly WORK_DIR="$STATE_DIR/work"
readonly PAUSED_FILE="$STATE_DIR/paused"
readonly STAMP_FILE="$STATE_DIR/last-success"
readonly REGISTER_FILE="$STATE_DIR/written"
readonly ERRORS_FILE="$STATE_DIR/errors"
readonly RUN_DIR=/run/ostyr-backup
readonly UPTIME_FILE=/proc/uptime
readonly PROC_DIR=/proc
readonly CGROUP_DIR=/sys/fs/cgroup
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly SETTING_RE='^(directory|keep|mount_point)=(.*)$'
readonly KEEP_RE='^[1-9][0-9]{0,2}$'
readonly SETTING_PATH_RE='^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$'
readonly KEY_RE='^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}$'
readonly RECIPIENT_RE='^age1[02-9ac-hj-np-z]{58}$'
readonly HOST_LINE_RE='^host: ([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$'
readonly NUMBER_RE='^[0-9]{1,18}$'
readonly DIGEST_RE='^[0-9a-f]{64}$'
readonly TOTALS_SED='s/^Total bytes written: \([0-9]*\) .*/\1/p'
readonly COMMIT_RE='^[0-9a-f]{40,64}$'
readonly BACKUP_NAME_RE='ostyr-[0-9]{8}T[0-9]{6}Z\.tar\.age'
readonly REGISTER_LINE_RE="^($BACKUP_NAME_RE) [1-9][0-9]{0,17} [0-9a-f]{64} [0-9a-f]{64}\$"
readonly PART_NAME_RE='.*/\.ostyr-[A-Za-z0-9]{10}\.part'
readonly SETTINGS_BYTES=4096
readonly KEEP_LEAST=2
readonly KEEP_MOST=60
readonly REMOVED_AT_ONCE=2
readonly REGISTER_LINES=1000
readonly REGISTER_BYTES=200000
readonly MANIFEST_BYTES=65536
readonly PATCH_BYTES=16777216
readonly SPARE_BYTES=5368709120
readonly SECRETS_LOCK_SECONDS=30
readonly UNPAUSE_ROUNDS=60
readonly SETTLED_ANSWERS=11
readonly PAUSE_RETURNED=returned
readonly GONE_RE='^Error( response from daemon)?: No such container: [^ ]+$'
readonly GONE_OR_AWAKE_RE="$GONE_RE|^Error response from daemon: Container [^ ]+ is not paused\$"
readonly KILL_AFTER_SECONDS=10
readonly PREPARE_SECONDS=600
readonly DUMP_SECONDS=3600
readonly PAUSE_SECONDS=300
readonly UNPAUSE_SECONDS=120
readonly COPY_SECONDS=300
readonly CHECK_SECONDS=3600
readonly ENCRYPT_SECONDS=7200
readonly FINISH_SECONDS=600
readonly PRUNE_SECONDS=300
# The longest run: every step at its limit, then the clean-up in its two parts.
readonly RUN_SECONDS=$((PREPARE_SECONDS + DUMP_SECONDS + PAUSE_SECONDS + UNPAUSE_SECONDS + COPY_SECONDS + CHECK_SECONDS + ENCRYPT_SECONDS + FINISH_SECONDS + PRUNE_SECONDS + 2 * UNPAUSE_SECONDS))
readonly UNPAUSE_FLAG=--unpause
readonly KEY_FLAG=--key
readonly INSTALL_FLAG=--install
readonly CHECK_FLAG=--check
readonly NO_KEY_STATUS=3
readonly HANDOVER_SECONDS=900
readonly PASTE_TRIES=3
readonly PASTE_LINES=50
readonly PASTE_LINE_BYTES=4096
readonly PASTE_SILENCE_SECONDS=0.3
# The alternate screen of xterm: what is on it is not in the history of the terminal. Constants, because tput needs TERM, which the installer clears.
readonly SCREEN_ENTER=$'\033[?1049h\033[2J\033[H'
readonly SCREEN_LEAVE=$'\033[2J\033[H\033[?1049l'
readonly UNIT_DIR=/etc/systemd/system
readonly SERVICE=ostyr-backup.service
readonly TIMER=ostyr-backup.timer
readonly SYSTEMCTL=/usr/bin/systemctl
readonly JOURNALCTL=/usr/bin/journalctl
readonly TIMEOUT_BIN=/usr/bin/timeout
readonly SYSTEMD_RUN_DIR=/run/systemd/system
readonly SYSTEMCTL_TIMEOUT_SECONDS=180
readonly SYSTEMCTL_KILL_SECONDS=10
readonly JOURNAL_LINES=5
readonly STAGE_TEMPLATE=.ostyr-stage.XXXXXX
readonly EXEC_COMMAND="$COMPOSE_DIR/backup.sh"
readonly EXEC_TEXT="ExecStart={ path=$EXEC_COMMAND ; argv[]=$EXEC_COMMAND ; ignore_errors=no ; "
# The unit: above RUN_SECONDS, then the stop, which bounds the clean-up of a stopped run (2 x UNPAUSE_SECONDS) and --unpause (PREPARE_SECONDS and the clean-up) each. The start waits for all three.
readonly UNIT_START_SECONDS=17400
readonly UNIT_STOP_SECONDS=900
readonly FIRST_RUN_SECONDS=19800
readonly COMPOSE_REFUSED="docker compose refuses compose.yaml, an override or .env (its own words are not shown, they can hold a secret: run docker compose config in this directory)"
readonly DATABASES=(ostyr zitadel)
readonly EXPECTED_DATABASES=$'ostyr\npostgres\nzitadel'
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
# Where the images of PostgreSQL and ClickHouse declare a volume: a one-shot service that starts from them gets an empty one without a name.
readonly IMAGE_VOLUMES=" /var/lib/postgresql/data /var/lib/clickhouse "
readonly LEFT_OUT_OTHERS="feeds/ and intel-feeds/ (fetched again), packages/ (you build and sign them again), container logs, agent bundles, units and packet filter of the host (the scripts make them again)"

step=start
step_seconds=0
step_end=0
left=0
child=""
part=""
terminal=""
terminal_state=""
screen_state=""
key=""
read_status=0

say() {
    printf 'backup: %s\n' "$1" >&2 || true
}

fail() {
    say "error: $1"
    exit 1
}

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

# start_job <command>...: in a process group of its own and without the lock: a signal to this script ends the command at once, and a killed run does not keep the lock.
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

# failed <status> <text>: the named error, the limit when it was the cause, and the first words of the command.
failed() {
    local limit=""
    if [ "$1" -eq 124 ] || [ "$1" -eq 137 ]; then
        limit=" (the step '$step' reached its limit of $step_seconds s)"
    fi
    say "error: $2$limit"
    [ ! -s "$ERRORS_FILE" ] || head -c 1200 "$ERRORS_FILE" | tr -cd '[:print:]\n' | head -n 5 | sed 's/^/backup:   /' >&2 || true
    exit 1
}

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "backup: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "backup: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "backup: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "backup: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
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

empty_work() {
    if [ -d "$WORK_DIR" ]; then
        find "$WORK_DIR" -mindepth 1 -delete
    fi
}

# only_says <regex>: every line the last command wrote as its error has this form, and there is one.
only_says() {
    [ -s "$ERRORS_FILE" ] && ! grep -qvE "$1" "$ERRORS_FILE"
}

# wake_after_a_cut <id>...: Docker holds a container while it pauses it, so this call waits behind a pause under way and undoes it. A container that is gone or was not paused is no failure.
wake_after_a_cut() {
    local status=0
    bounded docker unpause "$@" >/dev/null || status=$?
    [ "$status" -eq 0 ] || { [ "$status" -eq 1 ] && only_says "$GONE_OR_AWAKE_RE"; }
}

# refuse_frozen <id>...: after a pause that failed because a process waited for a disk, the kernel can keep a container frozen that Docker calls running. Only its restart ends that, and this script restarts nothing.
# A freeze above the group of the container holds it too: each group on its path is read.
refuse_frozen() {
    local facts pid name group frozen status=0 result=0
    facts="$(bounded docker inspect --type container --format '{{.State.Pid}} {{.Name}}' "$@")" || status=$?
    if [ "$status" -ne 0 ] && { [ "$status" -ne 1 ] || ! only_says "$GONE_RE"; }; then
        say "Docker does not tell the processes of the containers of the list: one may still be frozen"
        return 1
    fi
    while read -r pid name; do
        [ "${pid:-0}" != 0 ] || continue
        name="${name#/}"
        group="$(sed -n 's/^0:://p' "$PROC_DIR/$pid/cgroup" 2>/dev/null)" || group=""
        frozen=""
        while [ -n "$group" ] && [ "$frozen" != 1 ]; do
            frozen="$(cat "$CGROUP_DIR$group/cgroup.freeze" 2>/dev/null)" || { frozen=""; break; }
            group="${group%/*}"
        done
        case "$frozen" in
        0) continue ;;
        1) say "the kernel keeps $name frozen, though Docker calls it running: run docker restart $name" ;;
        *) say "the cgroup of $name cannot be read: it may still be frozen" ;;
        esac
        result=1
    done <<<"$facts"
    return "$result"
}

# end_pause: wakes exactly the containers the list names, and removes the list once none of them is paused. One that is gone or already awake is said and skipped.
# Docker still carries out the pauses of a client that was killed. The list ends with PAUSE_RETURNED once the client has come back; without that line every container of the list is woken first, then "not paused" must be the answer SETTLED_ANSWERS times in a row, one second apart: each counts once, however long Docker took over it.
end_pause() {
    local round id state states quiet=0 needed=1
    local -a ids paused still=()
    [ -e "$PAUSED_FILE" ] || return 0
    mapfile -t ids < <(grep -E "$DIGEST_RE" "$PAUSED_FILE")
    if [ "$(tail -n 1 "$PAUSED_FILE")" != "$PAUSE_RETURNED" ]; then
        needed=$SETTLED_ANSWERS
        say "the pause was cut: Docker may still carry it out, so the containers are watched for $((SETTLED_ANSWERS - 1)) s"
        if [ "${#ids[@]}" -gt 0 ] && ! wake_after_a_cut "${ids[@]}"; then
            say "Docker does not end the pause: containers may still be paused, run backup.sh $UNPAUSE_FLAG: ${ids[*]:0:5}"
            return 1
        fi
    fi
    for ((round = 1; round <= UNPAUSE_ROUNDS; round++)); do
        states="$(bounded docker ps -a --no-trunc --format '{{.ID}} {{.State}}')" || { say "Docker gave no answer: containers may still be paused, run backup.sh $UNPAUSE_FLAG: ${ids[*]:0:5}"; return 1; }
        paused=()
        for id in "${ids[@]}"; do
            state="$(awk -v id="$id" '$1 == id {print $2}' <<<"$states")"
            if [ "$state" = paused ]; then
                paused+=("$id")
            elif [ "$round" -eq 1 ]; then
                say "container ${id:0:12} of the list is ${state:-gone}, not paused: skipped"
            fi
        done
        if [ "${#paused[@]}" -gt 0 ]; then
            quiet=0
            still=("${paused[@]}")
            bounded docker unpause "${paused[@]}" >/dev/null || true
            continue
        fi
        quiet=$((quiet + 1))
        if [ "$quiet" -ge "$needed" ]; then
            [ "${#ids[@]}" -eq 0 ] || refuse_frozen "${ids[@]}" || return 1
            rm -f -- "$PAUSED_FILE"
            return
        fi
        sleep 1
    done
    say "container(s) still paused, or paused again, run backup.sh $UNPAUSE_FLAG: ${still[*]:0:5}"
    return 1
}

# users_of_saved_volumes <docker ps argument>...
users_of_saved_volumes() {
    local name
    local -a filters=()
    for name in "${SAVED_VOLUMES[@]}"; do
        filters+=(--filter "volume=ostyr_$name")
    done
    bounded docker ps "$@" "${filters[@]}"
}

# refuse_other_pause: after end_pause, a paused container was paused by someone else. It is named and left as it is.
refuse_other_pause() {
    local names
    names="$(users_of_saved_volumes --format '{{.Names}}' --filter status=paused)" || failed $? "Docker gave no answer"
    [ -z "$names" ] || fail "paused, but not by this script, which does not wake them (docker unpause does): $(tr '\n' ' ' <<<"$names")"
}

# clean_up: at every end of the script but SIGKILL. The clear copies go even when Docker is silent.
clean_up() {
    local status=$?
    trap - EXIT
    trap '' HUP INT TERM
    set +e
    if [ -n "$child" ]; then
        kill -TERM -- "-$child" 2>/dev/null
        wait "$child" 2>/dev/null
        child=""
    fi
    phase clean-up "$UNPAUSE_SECONDS"
    end_pause || status=1
    empty_work || { say "error: $WORK_DIR could not be emptied: it holds secrets in clear"; status=1; }
    if [ -n "$part" ]; then
        phase clean-up "$UNPAUSE_SECONDS"
        bounded rm -f -- "$part" || say "the unfinished file $part could not be removed"
    fi
    rm -f -- "$ERRORS_FILE"
    exit "$status"
}

read_settings() {
    local line name
    local -a lines
    local -A given=()
    [ "$(stat -c %s "$SETTINGS_FILE")" -le "$SETTINGS_BYTES" ] || fail "$SETTINGS_FILE is larger than $SETTINGS_BYTES bytes"
    mapfile -t lines <"$SETTINGS_FILE"
    for line in "${lines[@]}"; do
        [ -n "$line" ] || continue
        [[ $line =~ $SETTING_RE ]] || fail "$SETTINGS_FILE holds a line that is not directory=, keep= or mount_point="
        name="${BASH_REMATCH[1]}"
        [ -z "${given[$name]+given}" ] || fail "$SETTINGS_FILE holds $name twice"
        given[$name]="${BASH_REMATCH[2]}"
    done
    directory="${given[directory]-$directory}"
    keep="${given[keep]-$keep}"
    mount_point="${given[mount_point]-}"
    [[ $directory =~ $SETTING_PATH_RE ]] || fail "directory must be an absolute path of letters, digits, '.', '_' and '-', with no part that starts with a dot"
    [[ "$directory/" != "$WORK_DIR/"* && "$WORK_DIR/" != "$directory/"* ]] || fail "directory and $WORK_DIR must not hold one another"
    [[ "$directory/" != "$COMPOSE_DIR/"* ]] || fail "directory must not be inside $COMPOSE_DIR, which is saved"
    [[ $keep =~ $KEEP_RE ]] && (( keep >= KEEP_LEAST && keep <= KEEP_MOST )) || fail "keep must be a number from $KEEP_LEAST to $KEEP_MOST"
    [ -z "$mount_point" ] || [[ $mount_point =~ $SETTING_PATH_RE && "$directory/" == "$mount_point/"* ]] || fail "mount_point must be empty, directory itself or one of its parents"
}

# check_settings_files: an archive keeps a link, not the file it points to.
check_settings_files() {
    local link
    link="$(find "$COMPOSE_DIR/config" -type l -print -quit)" || fail "$COMPOSE_DIR/config cannot be read"
    [ -z "$link" ] || fail "$(printf '%q' "$link") is a link, and what it points to would not be saved: put the file itself there"
    require_present "$COMPOSE_DIR/compose.yaml" && refuse_unsafe_destination "$COMPOSE_DIR/compose.yaml" || fail "compose.yaml cannot be saved"
}

require_mount() {
    [ -z "$mount_point" ] || bounded mountpoint -q -- "$mount_point" || fail "the disk of $mount_point is not mounted"
}

# find_disk: before anything is made or removed in directory. The question about the kind of the file system makes an automount mount its disk; one that has none answers autofs, or an error.
find_disk() {
    local kind
    [ -n "$mount_point" ] || return 0
    [ "$(bounded realpath -e -- "$mount_point")" = "$mount_point" ] || fail "mount_point must exist and be reached through no link"
    kind="$(bounded stat -f -c %T -- "$mount_point")" || failed $? "the disk of $mount_point is not mounted"
    [ "$kind" != autofs ] || fail "the disk of $mount_point is not mounted"
    require_mount
    disk="$(bounded stat -c %d -- "$mount_point")" || failed $? "the disk of $mount_point cannot be read"
}

# check_disk: from the directory the script stands in, which holds its disk even after it was unmounted: the disk is still mounted, still the one of the start, and directory still leads here.
check_disk() {
    local here there
    here="$(bounded stat -c %d:%i -- .)" || failed $? "$directory cannot be read"
    if [ -n "$mount_point" ]; then
        require_mount
        [ "${here%%:*}" = "$disk" ] || fail "the disk of $mount_point was changed during the run"
    fi
    there="$(bounded stat -c %d:%i -- "$directory")" && [ "$there" = "$here" ] || fail "$directory was changed during the run"
}

check_directory() {
    bounded test -e "$directory" || bounded mkdir -m 0700 -- "$directory" || failed $? "$directory cannot be made (its parent must exist)"
    [ "$(bounded realpath -e -- "$directory")" = "$directory" ] && bounded test -d "$directory" || fail "$directory must be a directory reached through no link"
    [ -z "$mount_point" ] || [ "$(bounded stat -c %d -- "$directory")" = "$disk" ] || fail "$directory is not on the disk of $mount_point: another disk is mounted between them"
    bounded find "$directory" -maxdepth 1 -type f -regextype posix-extended -regex "$PART_NAME_RE" -delete || failed $? "the unfinished files of $directory cannot be removed"
}

check_install() {
    local first
    [ ! -L "$DONE_FILE" ] && [ -f "$DONE_FILE" ] && [ "$(stat -c %u:%a:%h "$DONE_FILE")" = 0:600:1 ] || fail "the installation is not finished ($DONE_FILE is absent or not a private file of root)"
    IFS= read -r first <"$DONE_FILE" || true
    [[ $first =~ $HOST_LINE_RE ]] || fail "the installation is not finished ($DONE_FILE names no host)"
    public_host="${BASH_REMATCH[1]}"
}

# The test of init.sh, which has no key to make once the file holds the six and each seed is there: restore.sh runs init.sh, and a copy made before that could not be restored.
check_command_keys() {
    local name line_count=0
    if [ ! -L "$COMMAND_KEYS_FILE" ] && [ -f "$COMMAND_KEYS_FILE" ] && [ "$(stat -c %s "$COMMAND_KEYS_FILE")" -le "$MAX_COMMAND_KEYS_BYTES" ]; then line_count="$(wc -l <"$COMMAND_KEYS_FILE")"; fi
    [ "$line_count" -eq "$COMMAND_KEY_LINES" ] \
        || fail "no backup is made: secrets/command-keys.yaml does not hold the six command keys, and a backup made now could not be restored. Run the block of \"Upgrade\" in deploy/compose/README.md from ./init.sh $public_host on"
    for name in "${COMMAND_SEED_NAMES[@]}"; do
        [ ! -L "$SECRETS_DIR/$name" ] && [ -f "$SECRETS_DIR/$name" ] \
            || fail "no backup is made: secrets/$name is missing, and a backup made now could not be restored: see \"A lost or damaged command key\" in deploy/compose/README.md"
    done
}

check_recipient() {
    local recipient refused="there is no usable backup key on this server: see the README, Backup"
    command -v age >/dev/null || fail "age is not installed (apt install age)"
    refuse_unsafe_directory "${RECIPIENT_FILE%/*}" || fail "$refused"
    [ ! -L "$RECIPIENT_FILE" ] && [ -f "$RECIPIENT_FILE" ] && [ "$(stat -c %u:%a:%h "$RECIPIENT_FILE")" = 0:400:1 ] || fail "$refused ($RECIPIENT_FILE must be a file of root, mode 400)"
    recipient="$(head -c 100 "$RECIPIENT_FILE" 2>/dev/null)" || true
    [[ $recipient =~ $RECIPIENT_RE ]] && printf '%s\n' "$recipient" | cmp -s - "$RECIPIENT_FILE" || fail "$refused ($RECIPIENT_FILE does not hold exactly one age recipient)"
    bounded age -R "$RECIPIENT_FILE" >/dev/null || fail "$refused (age refuses the recipient)"
    recipient_digest="$(sha256sum <"$RECIPIENT_FILE")" || fail "$refused"
    recipient_digest="${recipient_digest%% *}"
}

postgres_query() {
    bounded docker exec -u postgres "$postgres" psql -XAtq -U postgres -d postgres -c "$1"
}

check_databases() {
    local found name size
    postgres="$(bounded docker ps -q --no-trunc --filter label=com.docker.compose.project=ostyr --filter label=com.docker.compose.oneoff=False --filter label=com.docker.compose.service=postgres)" \
        || failed $? "Docker gave no answer"
    [[ $postgres =~ $DIGEST_RE ]] || fail "postgres has no single running container"
    found="$(postgres_query "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname COLLATE \"C\"")" || failed $? "the list of the databases cannot be read"
    [ "$found" = "$EXPECTED_DATABASES" ] || fail "the databases are not exactly ostyr, postgres and zitadel: another one would not be saved"
    for name in "${DATABASES[@]}"; do
        size="$(postgres_query "SELECT pg_database_size('$name')")" && [[ $size =~ $NUMBER_RE ]] || failed $? "the size of the database $name cannot be read"
        saved_bytes=$((saved_bytes + size))
        printf 'database %s %s\n' "$name" "$size" >>"$WORK_DIR/facts"
    done
}

left_out() {
    say "not saved: $1"
    printf 'left_out %s\n' "$1" >>"$WORK_DIR/facts"
}

# compose_config <argument>...: the error of Compose quotes the line of .env it could not read, and that line may hold a secret: it is never shown.
compose_config() {
    local status=0
    bounded docker compose --profile '*' "$@" || status=$?
    : >"$ERRORS_FILE"
    return "$status"
}

# check_mounts <names of the known volumes>: every place a container of the project writes to is one of them, or in config/ or secrets/, and a container has each saved volume where compose.yaml puts it.
# A volume that an override gave another name, or replaced by a directory of the host, by memory or by a volume that is left out, would be lost without a word.
check_mounts() {
    local ids mounts product service type name writable destination source services=" " found=$'\n'
    ids="$(bounded docker ps -a -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || failed $? "Docker gave no answer"
    mounts="$(bounded docker inspect --type container --format '{{$service := index .Config.Labels "com.docker.compose.service"}}{{printf "%s\tservice\t-\tfalse\t-\t-\n" $service}}{{range .Mounts}}{{printf "%s\t%s\t%s\t%t\t%q\t%q\n" $service .Type (or .Name "-") .RW .Destination .Source}}{{end}}' $ids)" \
        || failed $? "the mounts of the containers cannot be read"
    while IFS=$'\t' read -r service type name writable destination source; do
        destination="${destination//\"/}"
        source="${source//\"/}"
        services+="$service "
        found+="$service $name $destination"$'\n'
        [ "$writable" = true ] || continue
        case "$type" in
        tmpfs) continue ;;
        volume)
            [[ $name != ostyr_* || $1 != *" ${name#ostyr_} "* ]] || continue
            [[ ! $name =~ $DIGEST_RE || $IMAGE_VOLUMES != *" $destination "* ]] || continue
            ;;
        bind)
            source="$(realpath -m -- "$source")"
            [[ $source/ != "$COMPOSE_DIR/config/"* && $source/ != "$COMPOSE_DIR/secrets/"* ]] || continue
            ;;
        esac
        fail "$service writes to $destination in the $type $name ($source), which this script does not save: give it back the volume of compose.yaml"
    done <<<"$mounts"
    product="$(compose_config -f "$COMPOSE_DIR/compose.yaml" config)" || failed $? "$COMPOSE_REFUSED"
    product="$(awk '/^[^ ]/ {inside = ($0 == "services:")} inside && /^  [^ ].*:$/ {service = $1; sub(/:$/, "", service)} inside && /^      - / {type = $2 == "type:" ? $3 : ""} inside && /^        source: / {source = $2}
        inside && /^        target: / && type == "volume" {print service, source, $2}' <<<"$product")"
    while read -r service name destination; do
        [[ " ${SAVED_VOLUMES[*]} " == *" $name "* && $services == *" $service "* ]] || continue
        [[ $found == *$'\n'"$service ostyr_$name $destination"$'\n'* ]] || fail "$service has not the volume $name at $destination, and what it keeps there instead is not saved: give it back the volume of compose.yaml"
    done <<<"$product"
}

# check_volumes: where each saved volume is, and how much it holds. A file that goes away while it is measured is no error: the archives are made later, in the pause.
check_volumes() {
    local name facts path size known listed
    for name in "${SAVED_VOLUMES[@]}"; do
        facts="$(bounded docker volume inspect --format '{{.Mountpoint}} {{len .Options}}' "ostyr_$name")" || failed $? "the volume $name cannot be read (after an upgrade, run docker compose --profile passkey up -d first)"
        path="${facts% *}"
        [[ $path == /* && -d $path && ! -L $path ]] || fail "the volume $name is not a directory of this host"
        [ "${facts##* }" = 0 ] || bounded mountpoint -q -- "$path" || fail "the volume $name is on another disk that is not mounted"
        size="$(bounded du -s -B1 -- "$path")" || true
        size="${size%%[!0-9]*}"
        [[ $size =~ $NUMBER_RE ]] || failed 1 "the volume $name cannot be measured"
        saved_bytes=$((saved_bytes + size))
        volume_paths[$name]="$path"
    done
    known=" ${SAVED_VOLUMES[*]} $(printf '%s\n' "${LEFT_OUT_VOLUMES[@]}" | cut -d' ' -f1 | tr '\n' ' ')"
    listed="$(compose_config config --volumes)" || failed $? "$COMPOSE_REFUSED"
    for name in $listed; do
        [[ $known == *" $name "* ]] || fail "this script does not know the volume $name, so it would not be saved: keep its data in a volume of compose.yaml"
    done
    check_mounts "$known"
}

# read_register: the files this server wrote, oldest first, one line each: name, size, digest of the file, digest of the recipient. register_fault says why it cannot be used; then no file is removed.
read_register() {
    local line
    local -A names=()
    register=()
    register_fault=""
    [ -e "$REGISTER_FILE" ] || [ -L "$REGISTER_FILE" ] || return 0
    register_fault="$REGISTER_FILE is not the register this script writes"
    [ ! -L "$REGISTER_FILE" ] && [ -f "$REGISTER_FILE" ] && [ "$(stat -c %u:%a:%h "$REGISTER_FILE")" = 0:600:1 ] && [ "$(stat -c %s "$REGISTER_FILE")" -le "$REGISTER_BYTES" ] || return 0
    mapfile -t register <"$REGISTER_FILE"
    [ "${#register[@]}" -eq 0 ] || printf '%s\n' "${register[@]}" | cmp -s - "$REGISTER_FILE" || return 0
    [ "${#register[@]}" -le "$REGISTER_LINES" ] || return 0
    for line in "${register[@]}"; do
        [[ $line =~ $REGISTER_LINE_RE ]] && [ -z "${names[${line%% *}]+seen}" ] || return 0
        names[${line%% *}]=1
    done
    register_fault=""
}

write_register() {
    printf '%s\n' "${register[@]}" >"$REGISTER_FILE.new" && bounded sync -- "$REGISTER_FILE.new" && mv -T -- "$REGISTER_FILE.new" "$REGISTER_FILE" && bounded sync -- "$STATE_DIR"
}

# forget <name>: its line leaves the register in memory.
forget() {
    local line
    local -a others=()
    for line in "${register[@]}"; do
        [ "${line%% *}" = "$1" ] || others+=("$line")
    done
    register=("${others[@]}")
}

# look_at_files <directory>: in_directory[<name>] is the kind, the links and the size of each file of the register that is there; strangers counts the other files that have the name of a backup.
look_at_files() {
    local listing name facts
    in_directory=()
    listing="$(bounded find "$1" -maxdepth 1 -regextype posix-extended -regex ".*/$BACKUP_NAME_RE" -printf '%f %y:%n:%s\n' \
        | awk 'FNR == NR {mine[$1]; next} $1 in mine {print; next} {others++} END {print "strangers", others + 0}' <(printf '%s\n' "${register[@]%% *}") -)" || return
    while read -r name facts; do
        if [ "$name" = strangers ]; then strangers="$facts"; else in_directory[$name]="$facts"; fi
    done <<<"$listing"
}

# enter_register <name>: the line of a file is on the disk before the file gets its name, so a file without a line was not written here. A full register gives up the oldest line whose file is gone.
enter_register() {
    local line oldest=""
    read_register
    [ -z "$register_fault" ] || return 0
    forget "$1"
    if [ "${#register[@]}" -ge "$REGISTER_LINES" ]; then
        look_at_files . || failed $? "the files of $directory cannot be listed"
        for line in "${register[@]}"; do
            [ -z "${in_directory[${line%% *}]:-}" ] || continue
            oldest="${line%% *}"
            break
        done
        if [ -z "$oldest" ]; then
            register_fault="$REGISTER_FILE is full: $REGISTER_LINES files of this server are in $directory"
            return 0
        fi
        forget "$oldest"
    fi
    register+=("$1 $written_bytes $stream_digest $recipient_digest")
    write_register || failed $? "$REGISTER_FILE cannot be written"
}

# way_out: nothing is removed before a new backup is good, so a disk full of backups never frees itself.
way_out() {
    local line name size count=0 bytes=0 oldest=""
    read_register
    [ -z "$register_fault" ] && look_at_files "$directory" || return 0
    for line in "${register[@]}"; do
        read -r name size _ <<<"$line"
        [ "${in_directory[$name]:-}" = "f:1:$size" ] || continue
        count=$((count + 1))
        bytes=$((bytes + size))
        oldest="${oldest:-$name}"
    done
    if [ "$count" -eq 1 ]; then
        printf '; the only backup of this server is there: keep it. Remove what Docker left from building (sudo docker image prune -f, then sudo docker builder prune -f), or give the server a larger disk'
    elif [ "$count" -gt 0 ]; then
        printf '; %s backups of this server hold %s bytes there; remove the oldest by hand (%s), then lower keep' "$count" "$bytes" "$oldest"
    fi
}

require_space() {
    local path="$1" needed="$2" free
    free="$(bounded df --output=avail -B1 -- "$path")" && free="$(tail -n 1 <<<"$free" | tr -d ' ')" && [[ $free =~ $NUMBER_RE ]] || failed $? "the free space of $path cannot be read"
    (( free >= needed )) || fail "too little free space on the disk of $path: $free bytes, $needed are needed$([ "$(stat -c %d -- "$path")" != "$(stat -c %d -- "$directory")" ] || way_out)"
}

check_space() {
    require_space "$WORK_DIR" $((3 * saved_bytes + SPARE_BYTES))
    [ "$(bounded stat -c %d -- "$directory")" = "$(stat -c %d -- "$WORK_DIR")" ] || require_space "$directory" $((saved_bytes + saved_bytes / 2))
}

git_clone() {
    bounded git --no-optional-locks -C "$REPO_DIR" -c core.quotePath=true -c diff.noprefix=false -c diff.mnemonicPrefix=false -c core.fsmonitor=false "$@"
}

# check_commit: base is the newest commit of the history of HEAD that a remote branch holds, the only one that can be fetched again once this server is lost.
check_commit() {
    local head walk changes borders
    head="$(git_clone rev-parse --verify 'HEAD^{commit}')" && [[ $head =~ $COMMIT_RE ]] || failed $? "the commit of $REPO_DIR cannot be read (install from a clone)"
    walk="$(git_clone rev-list --boundary HEAD --not --remotes)" || failed $? "the history of $REPO_DIR cannot be read"
    base="$head"
    if [ -n "$walk" ]; then
        borders="$(sed -n 's/^-//p' <<<"$walk")"
        [ -n "$borders" ] || fail "no commit of $REPO_DIR is on a remote branch: nobody could fetch it again after a loss"
        base="$(git_clone rev-list --no-walk=sorted --max-count=1 $borders)" && [[ $base =~ $COMMIT_RE ]] || failed $? "the newest published commit of $REPO_DIR cannot be found"
    fi
    changes="$(git_clone status --porcelain --untracked-files=normal)" || failed $? "the changes of $REPO_DIR cannot be read"
    printf 'clone_head %s\nclone_base %s\n' "$head" "$base" >>"$WORK_DIR/facts"
    [ -z "$changes" ] || sed 's/^/clone_change /' <<<"$changes" >>"$WORK_DIR/facts"
}

# check_images: what runs, and what differs from compose.yaml (a digest edited before `up -d`): said and written down, never a failure.
check_images() {
    local ids config running service image reference wanted
    ids="$(bounded docker ps -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || failed $? "Docker gave no answer"
    running="$(bounded docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.service"}} {{.Image}} {{.Config.Image}}' $ids)" || failed $? "the running containers cannot be read"
    if [ -f "$COMPOSE_DIR/.env" ] && grep -qE '^[[:space:]]*(export[[:space:]]+)?COMPOSE_(FILE|PROJECT_NAME)' "$COMPOSE_DIR/.env"; then
        fail ".env names other compose files or another project: this script does not save them"
    fi
    config="$(compose_config config)" || failed $? "$COMPOSE_REFUSED"
    config="$(awk '/^[^ ]/ {inside = ($0 == "services:")} inside && /^  [^ ].*:$/ {name = $1; sub(/:$/, "", name)} inside && /^    image: / {print name, $2}' <<<"$config")"
    while read -r service image reference; do
        printf 'image %s %s %s\n' "$service" "$image" "$reference" >>"$WORK_DIR/facts"
        wanted="$(awk -v name="$service" '$1 == name {print $2}' <<<"$config")"
        if [ "$wanted" != "$reference" ]; then
            say "$service runs $reference, but compose.yaml names ${wanted:-no such service}: a restore starts what compose.yaml names"
            printf 'image_differs %s %s %s\n' "$service" "$reference" "${wanted:-none}" >>"$WORK_DIR/facts"
        fi
    done <<<"$running"
}

save_databases() {
    local name
    for name in "${DATABASES[@]}"; do
        bounded docker exec -u postgres "$postgres" pg_dump -Fc -U postgres -d "$name" >"$WORK_DIR/$name.dump" || failed $? "the dump of the database $name failed"
        members+=("$name.dump")
    done
}

running_writers() {
    users_of_saved_volumes -q --no-trunc --filter status=running --filter status=restarting
}

# make_archive <member> <tar argument>...: keeps the size tar announced, because tar lists an archive cut between two entries without an error.
make_archive() {
    local name="$1"
    shift
    bounded tar --create --totals --sparse --numeric-owner --format=gnu --warning=no-file-ignored -f "$WORK_DIR/$name" "$@" || return
    announced[$name]="$(sed -n "$TOTALS_SED" "$ERRORS_FILE")"
    members+=("$name")
}

require_quiet() {
    local awake
    awake="$(running_writers)" || failed $? "Docker gave no answer during the pause"
    [ -z "$awake" ] || fail "a container that writes to a saved volume runs during the pause: ${awake:0:12}"
}

save_volumes() {
    local ids name began ended
    ids="$(running_writers)" || failed $? "Docker gave no answer"
    [ -n "$ids" ] || fail "no service of the platform runs"
    printf '%s\n' "$ids" >"$PAUSED_FILE.new"
    mv -T -- "$PAUSED_FILE.new" "$PAUSED_FILE"
    read -r began _ <"$UPTIME_FILE"
    bounded docker pause $ids >/dev/null || failed $? "the services cannot be paused"
    echo "$PAUSE_RETURNED" >>"$PAUSED_FILE"
    require_quiet
    for name in "${SAVED_VOLUMES[@]}"; do
        make_archive "volume-$name.tar" -C "${volume_paths[$name]}" . || failed $? "the archive of the volume $name failed"
    done
    require_quiet
    phase "end of the pause" "$UNPAUSE_SECONDS"
    end_pause || fail "the pause could not be ended"
    read -r ended _ <"$UPTIME_FILE"
    say "$(wc -l <<<"$ids") containers were paused for $((${ended%%.*} - ${began%%.*})) s"
}

save_files() {
    local name status=0
    local -a present=(config compose.yaml) outside=(':(exclude)deploy/compose/config' ':(exclude)deploy/compose/compose.yaml' ':(exclude)deploy/compose/secrets')
    refuse_unsafe_directory "$SECRETS_DIR" && refuse_unsafe_destination "$SECRETS_DIR/.lock" || fail "the secrets cannot be read"
    exec 9>>"$SECRETS_DIR/.lock"
    bounded flock -w "$SECRETS_LOCK_SECONDS" 9 || fail "init.sh holds the lock of $SECRETS_DIR: run the backup again once it has ended"
    make_archive secrets.tar -C "$COMPOSE_DIR" secrets || failed $? "the archive of secrets/ failed"
    exec 9>&-
    for name in "${OPTIONAL_FILES[@]}"; do
        outside+=(":(exclude)deploy/compose/$name")
        if [ -e "$COMPOSE_DIR/$name" ] || [ -L "$COMPOSE_DIR/$name" ]; then
            refuse_unsafe_destination "$COMPOSE_DIR/$name" || fail "$name cannot be saved"
            present+=("$name")
        fi
    done
    make_archive config.tar -C "$COMPOSE_DIR" "${present[@]}" || failed $? "the archive of config/ failed"
    (cd -- "$COMPOSE_DIR" && bounded find "${present[@]}" -type f -exec sha256sum -- {} +) | sort -k 2 | sed 's/^/file /' >>"$WORK_DIR/facts" || fail "the digests of config/ cannot be made"
    git_clone diff --binary --full-index --no-renames --no-color --no-ext-diff --no-textconv "$base" -- . "${outside[@]}" | head -c $((PATCH_BYTES + 1)) >"$WORK_DIR/clone.patch" || status=$?
    [ "$(stat -c %s "$WORK_DIR/clone.patch")" -le "$PATCH_BYTES" ] || fail "the clone differs from its published commit by more than $PATCH_BYTES bytes"
    [ "$status" -eq 0 ] || failed "$status" "the difference of the clone cannot be made"
    members+=(clone.patch)
}

# check_members: the server cannot open what it encrypts, so each member is read to its end while it is clear.
check_members() {
    local name digest size
    for name in "${members[@]}"; do
        case "$name" in
        *.dump) bounded docker exec -i -u postgres "$postgres" pg_restore -f /dev/null <"$WORK_DIR/$name" || failed $? "$name cannot be read to its end" ;;
        *.tar) bounded tar --list -f "$WORK_DIR/$name" >/dev/null && [ "$(stat -c %s "$WORK_DIR/$name")" = "${announced[$name]}" ] || failed $? "$name cannot be read to its end" ;;
        esac
        digest="$(bounded sha256sum <"$WORK_DIR/$name")" && size="$(stat -c %s "$WORK_DIR/$name")" || failed $? "the digest of $name cannot be made"
        printf 'member %s %s %s\n' "$name" "$size" "${digest%% *}" >>"$WORK_DIR/facts"
    done
}

write_manifest() {
    local addresses
    addresses="$(bounded ip -4 -o addr show scope global)" || failed $? "the addresses of the host cannot be read"
    {
        printf 'ostyr-backup 1\ntime %s\nhost %s\n' "$run_time" "$public_host" \
            && awk 'NF {print "address", $2, $4}' <<<"$addresses" \
            && cat "$WORK_DIR/facts"
    } >"$WORK_DIR/manifest" || fail "the manifest cannot be written"
    [ "$(stat -c %s "$WORK_DIR/manifest")" -le "$MANIFEST_BYTES" ] || fail "the manifest is larger than $MANIFEST_BYTES bytes (too many changed or configuration files)"
}

encrypt_stream() {
    local -a codes limit=(timeout --foreground -k "$KILL_AFTER_SECONDS" "$left")
    set +e
    "${limit[@]}" sha256sum "$WORK_DIR/stream" >"$WORK_DIR/digest" &
    "${limit[@]}" tar --create --totals --numeric-owner --format=gnu -C "$WORK_DIR" manifest "${members[@]}" 2>"$WORK_DIR/totals" \
        | "${limit[@]}" age -R "$RECIPIENT_FILE" 2>/dev/null | "${limit[@]}" tee "$WORK_DIR/stream" | "${limit[@]}" dd of="$part" conv=excl,fsync bs=1M iflag=fullblock status=none
    codes=("${PIPESTATUS[@]}")
    wait $! || codes+=($?)
    [ "${codes[*]}" = "0 0 0 0" ] || { echo "tar, age, tee, dd, sha256sum: ${codes[*]}" >&2; return 1; }
}

encrypt() {
    local clear blocks size again
    require_mount
    cd -P -- "$directory" 2>/dev/null || fail "$directory is no longer there"
    [ "$PWD" = "$directory" ] || fail "$directory was moved during the run"
    check_disk
    part="$(mktemp -u ./.ostyr-XXXXXXXXXX.part)"
    mkfifo "$WORK_DIR/stream"
    remaining || failed 124 "nothing was encrypted"
    start_job encrypt_stream 2>"$ERRORS_FILE"
    wait_job || failed $? "the encryption or the writing of the file failed"
    clear="$(sed -n "$TOTALS_SED" "$WORK_DIR/totals")"
    [[ $clear =~ $NUMBER_RE ]] || fail "tar did not say how much it wrote"
    blocks=$(((clear + 65535) / 65536))
    size="$(bounded stat -c %s -- "$part")" || failed $? "the encrypted file cannot be read"
    [ "$size" = $((184 + clear + 16 * (blocks > 0 ? blocks : 1))) ] || fail "the encrypted file has not the size of what was encrypted ($size bytes for $clear)"
    read -r stream_digest _ <"$WORK_DIR/digest" || true
    again="$(bounded sha256sum -- "$part")" || failed $? "the encrypted file cannot be read again"
    [[ $stream_digest =~ $DIGEST_RE && ${again%% *} == "$stream_digest" ]] || fail "the encrypted file, read again, is not what was written"
    written_bytes="$size"
}

publish() {
    local name="ostyr-$run_time.tar.age" written
    ! bounded test -e "./$name" && ! bounded test -L "./$name" || fail "$directory/$name exists already"
    check_disk
    enter_register "$name"
    written="$(bounded stat -c %d:%i -- "$part")" || failed $? "the finished file cannot be read"
    bounded mv -T -- "$part" "./$name" || failed $? "the file cannot be given its name"
    [ "$(bounded stat -c %d:%i -- "./$name")" = "$written" ] || fail "$directory/$name is not the file that was written: someone else writes in this directory"
    part="$(mktemp -u ./.ostyr-XXXXXXXXXX.part)"
    printf '%s  %s\n' "$stream_digest" "$name" | bounded dd of="$part" conv=excl,fsync status=none && bounded mv -T -- "$part" "./$name.sha256" || failed $? "the digest file cannot be written"
    part=""
    bounded sync -- . || failed $? "$directory cannot be synced to its disk"
    backup_file="$name"
}

# remove_old_files: only files of the register that are in the directory as they were written, for the key of today, are counted. Oldest is first in the register: a clock that was wrong changes nothing.
remove_old_files() {
    local line name size key largest=0 largest_name="" absent=0 changed=0 other_key=0 excess tried=0 result=0
    local -a counted=()
    [ -z "$register_fault" ] || fail "$register_fault: the backup $backup_file is good, and no old file is removed"
    check_disk
    look_at_files . || failed $? "the files of $directory cannot be listed: the backup $backup_file is good, and no old file is removed"
    for line in "${register[@]}"; do
        read -r name size _ key <<<"$line"
        if [ -z "${in_directory[$name]:-}" ]; then
            absent=$((absent + 1))
        elif [ "$key" != "$recipient_digest" ]; then
            other_key=$((other_key + 1))
        elif [ "${in_directory[$name]}" != "f:1:$size" ]; then
            changed=$((changed + 1))
        else
            counted+=("$name")
            (( size <= largest )) || { largest="$size"; largest_name="$name"; }
        fi
    done
    [ "$strangers" -eq 0 ] || say "$strangers files of $directory have the name of a backup and are not in the register of this server: they are never removed"
    [ "$absent" -eq 0 ] || say "$absent files of the register are no longer in $directory"
    [ "$changed" -eq 0 ] || say "$changed files of the register are not as they were written: they are not counted and never removed"
    [ "$other_key" -eq 0 ] || say "$other_key backups are for an earlier key: they are not counted and never removed"
    [ "${#counted[@]}" -gt 0 ] && [ "${counted[-1]}" = "$backup_file" ] || fail "$backup_file is no longer as it was written: no old file is removed"
    if (( 2 * written_bytes < largest )); then
        say "the new backup is less than half the size of $largest_name: no old file is removed; if that is right, remove the old ones by hand"
        return 0
    fi
    excess=$((${#counted[@]} - keep))
    for name in "${counted[@]}"; do
        (( excess > 0 && tried < REMOVED_AT_ONCE )) || break
        excess=$((excess - 1))
        tried=$((tried + 1))
        if bounded rm -f -- "./$name.sha256" "./$name" && bounded sync -- .; then
            forget "$name"
            write_register || failed $? "$REGISTER_FILE cannot be written"
            say "removed $name, beyond the $keep that are kept"
        else
            say "error: the backup $backup_file is good; $name could not be removed"
            result=1
        fi
    done
    (( excess <= 0 )) || say "$excess more files are beyond the $keep that are kept: a run removes $REMOVED_AT_ONCE at most"
    [ "$result" -eq 0 ] || exit 1
}

# From here on: the key and the units.

restore_terminal() {
    [ -z "$terminal_state" ] || stty "$terminal_state" <&"$terminal" 2>/dev/null || true
    terminal_state=""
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

# enter_screen: from here until leave_screen the terminal shows nothing that is typed, and Ctrl-Z cannot leave the key on it.
enter_screen() {
    trap '' TSTP
    screen_state="$(stty -g <&"$terminal")" && stty -echo <&"$terminal" || fail "the terminal cannot be told to hide what is typed"
    printf '%s' "$SCREEN_ENTER" >&"$terminal"
}

# leave_screen: the key goes from the terminal before the terminal shows again what is typed.
leave_screen() {
    [ -n "$screen_state" ] || return 0
    { printf '%s' "$SCREEN_LEAVE" >&"$terminal"; } 2>/dev/null || true
    stty "$screen_state" <&"$terminal" 2>/dev/null || true
    screen_state=""
    trap - TSTP
}

leave_key() {
    local status=$?
    trap - EXIT
    trap '' HUP INT QUIT TERM
    set +e
    leave_screen
    if [ -n "$child" ]; then
        kill -TERM -- "-$child" 2>/dev/null
        wait "$child" 2>/dev/null
    fi
    rm -f -- "$ERRORS_FILE"
    exit "$status"
}

# no_key <reason>: the only way to NO_KEY_STATUS, on which install.sh goes on without a backup.
no_key() {
    leave_screen
    say "$1"
    say "no key, so nothing is backed up: run sudo $COMPOSE_DIR/backup.sh $INSTALL_FLAG from a terminal"
    exit "$NO_KEY_STATUS"
}

# public_part <private key>: a here-string could lie in a file, a pipe does not.
public_part() {
    printf '%s\n' "$1" | age-keygen -y 2>/dev/null
}

stage_recipient() {
    install -d -m 0700 -- "${RECIPIENT_FILE%/*}" && printf '%s\n' "$1" >"$RECIPIENT_FILE.new" && chmod 0400 "$RECIPIENT_FILE.new" && bounded sync -- "$RECIPIENT_FILE.new"
}

# record_key <recipient>: called with the signals ignored, under a limit of its own: the time of the owner is over, the disk gets its own.
# From the start of ln the key can be in use, whatever ln answers: only the file read back decides, and no text says that the key is void. ln never replaces a file that came meanwhile.
record_key() {
    phase "recording of the key" "$PREPARE_SECONDS"
    stage_recipient "$1" || failed $? "$RECIPIENT_FILE cannot be written: the key shown before is void, nothing is backed up"
    ln -T -- "$RECIPIENT_FILE.new" "$RECIPIENT_FILE" || true
    printf '%s\n' "$1" | cmp -s - "$RECIPIENT_FILE" \
        || fail "it is not known whether this key is in use: KEEP IT and run the same command again. If that run says 'given earlier', this key is in use; if it shows a new key, forget this one"
    rm -f -- "$RECIPIENT_FILE.new" && bounded sync -- "${RECIPIENT_FILE%/*}" \
        || failed $? "THIS KEY IS IN USE: keep it. Its record may not be safe on the disk yet: run the same command again. Once a backup exists, sudo ./restore.sh --check <file> proves the key"
}

# claim_terminal: "sudo ... | tee" starts this script in the background of its own terminal and hands over nothing that is typed before a program there wants the
# foreground: a read with a time limit only waits, a change of the settings (to what they are) asks for it.
claim_terminal() {
    local state
    state="$(stty -g <&"$terminal")" && stty "$state" <&"$terminal"
}

# give_key: under the lock from the first look at the recipient to the end. The pair is in the memory of this shell only, and the recipient is written once the owner has shown that he holds the key.
give_key() {
    local pair private recipient typed="" tries status=0
    phase "look at the key" "$PREPARE_SECONDS"
    command -v age >/dev/null && command -v age-keygen >/dev/null || fail "age is not installed (apt install age)"
    refuse_unsafe_directory "${RECIPIENT_FILE%/*}" || fail "refused: nothing was changed"
    rm -f -- "$RECIPIENT_FILE.new"
    if [ -e "$RECIPIENT_FILE" ] || [ -L "$RECIPIENT_FILE" ]; then
        check_recipient
        bounded sync -- "$RECIPIENT_FILE" && bounded sync -- "${RECIPIENT_FILE%/*}" || failed $? "the key is in use, keep it, but its record may not be safe on the disk"
        say "the key of the backups was given earlier: it is the last one you pasted here, keep it; no other one is made"
        return 0
    fi
    { exec {terminal}<>/dev/tty; } 2>/dev/null || no_key "there is no terminal to show the key at"
    claim_terminal || fail "the terminal cannot be used: no key was made, nothing is backed up"
    phase "hand-over of the key" "$HANDOVER_SECONDS"
    remaining
    {
        printf '\nTHE KEY OF YOUR BACKUPS\n\n'
        printf 'Every backup of this server is encrypted for one key. The key is made now, shown once,\nand not kept here: without it nobody can open a backup, not even you.\n'
        printf 'If a key was shown here before and no backup was made since, forget it.\nIf this server has made backups, keep their key: only it opens them.\n\n'
        printf 'You need a password manager, or paper. Do not record this session.\nYou have %s minutes.\n\nPress Enter when you are ready: ' "$((HANDOVER_SECONDS / 60))"
    } >&"$terminal"
    IFS= read -r -t "$left" typed <&"$terminal" || status=$?
    [ "$status" -le 128 ] || no_key "the time is over"
    [ "$status" -eq 0 ] || fail "the terminal was closed: no key was made, nothing is backed up"
    pair="$(age-keygen 2>/dev/null)" || fail "age-keygen makes no key"
    private="${pair##*$'\n'}"
    pair=""
    [[ $private =~ $KEY_RE ]] && recipient="$(public_part "$private")" && [[ $recipient =~ $RECIPIENT_RE ]] || fail "age-keygen makes no key of the known form"
    enter_screen
    printf 'This is the private key of your backups. Save it now, the whole line:\n\n%s\n\nThen close the note where you saved it, open it again, copy the key from there and paste it here.\n\n' "$private" >&"$terminal"
    private=""
    for ((tries = PASTE_TRIES - 1; tries >= 0; tries--)); do
        remaining || no_key "the time is over: the key shown before is void"
        read_key "$left"
        [ "$read_status" -le 128 ] || no_key "the time is over: the key shown before is void"
        [ "$read_status" -eq 0 ] || fail "the terminal was closed: the key shown before is void, nothing is backed up"
        typed=""
        [[ ! $key =~ $KEY_RE ]] || typed="$(public_part "$key")" || typed=""
        key=""
        [ "$typed" != "$recipient" ] || break
        printf 'This is not the key above. Tries left: %s\n' "$tries" >&"$terminal"
    done
    [ "$typed" = "$recipient" ] || no_key "what was pasted is not the key: the key shown before is void"
    trap '' HUP INT QUIT TERM
    leave_screen
    record_key "$recipient"
    say "you hold the key; this server keeps only $RECIPIENT_FILE, which encrypts and opens nothing"
}

check_host() {
    if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then
        say "$SYSTEMD_RUN_DIR is not a directory: this host does not run systemd"
        return 1
    fi
    require_present "$UNIT_DIR" && refuse_unsafe_directory "$UNIT_DIR" && refuse_unsafe_destination "$EXEC_COMMAND" && refuse_unsafe_destination "$UNIT_DIR/$SERVICE" && refuse_unsafe_destination "$UNIT_DIR/$TIMER"
}

render_service() {
    cat <<UNIT
[Unit]
Description=Ostyr backup of the platform

[Service]
Type=oneshot
ExecStart=$EXEC_COMMAND
ExecStopPost=$EXEC_COMMAND $UNPAUSE_FLAG
TimeoutStartSec=$UNIT_START_SECONDS
TimeoutStopSec=$UNIT_STOP_SECONDS
UMask=0077
UNIT
}

render_timer() {
    cat <<'UNIT'
[Unit]
Description=Ostyr backup of the platform, every night

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
}

install_file() {
    local destination="$1" mode="$2" staged
    shift 2
    if [ -f "$destination" ] && "$@" 2>/dev/null | cmp -s - "$destination" && [ "$(stat -c %u:%g:%a "$destination")" = "0:0:$mode" ]; then
        return 0
    fi
    staged="$(mktemp "${destination%/*}/$STAGE_TEMPLATE")" || return 1
    "$@" >"$staged" && chown root:root "$staged" && chmod "$mode" "$staged" && mv -T "$staged" "$destination" || {
        rm -f "$staged"
        say "$destination could not be written"
        return 1
    }
}

systemctl_bounded() {
    "$TIMEOUT_BIN" --kill-after="$SYSTEMCTL_KILL_SECONDS" "$SYSTEMCTL_TIMEOUT_SECONDS" "$SYSTEMCTL" "$@"
}

stop_unit() {
    local state
    systemctl_bounded stop "$1" 2>/dev/null || true
    state="$(systemctl_bounded show -p ActiveState --value "$1")" || return 1
    if [ "$state" != inactive ] && [ "$state" != failed ]; then
        say "$1 cannot be stopped (it is $state)"
        return 1
    fi
}

read_back_command() {
    local shown
    shown="$(systemctl_bounded show -p ExecStart "$SERVICE")" || return 1
    if [ "$(wc -l <<<"$shown")" -ne 1 ] || [[ $shown != "$EXEC_TEXT"* ]]; then
        say "$SERVICE does not run exactly the installed command (a drop-in changes ExecStart: systemctl cat $SERVICE)"
        return 1
    fi
}

reload_units() {
    systemctl_bounded daemon-reload || {
        say "systemctl daemon-reload failed: systemd would still run the units of the earlier installation"
        return 1
    }
}

enable_timer() {
    systemctl_bounded reset-failed "$TIMER" 2>/dev/null || true
    systemctl_bounded enable --quiet --now "$TIMER"
}

read_back_timer() {
    local enabled active
    enabled="$(systemctl_bounded is-enabled "$TIMER")" || true
    active="$(systemctl_bounded is-active "$TIMER")" || true
    if [ "$enabled" != enabled ] || [ "$active" != active ]; then
        say "$TIMER reads back $enabled and $active, not enabled and active"
        return 1
    fi
}

# refuse_running: a backup that runs is never stopped.
refuse_running() {
    local state
    state="$(systemctl_bounded show -p ActiveState --value "$SERVICE")" || fail "systemd gives no answer: nothing was changed"
    [ "$state" = inactive ] || [ "$state" = failed ] || fail "a backup runs ($SERVICE is $state): nothing was changed, try again once it has ended"
}

read_stamp() {
    head -c 200 "$STAMP_FILE" 2>/dev/null || true
}

# run_first: systemctl start waits for the end of the backup, hours perhaps, so it is a job: a signal ends this script at once, and the backup goes on.
run_first() {
    local before after status=0
    before="$(read_stamp)"
    systemctl_bounded reset-failed "$SERVICE" 2>/dev/null || true
    say "the first backup runs now, which can take a while: journalctl -fu $SERVICE shows it"
    start_job "$TIMEOUT_BIN" --kill-after="$SYSTEMCTL_KILL_SECONDS" "$FIRST_RUN_SECONDS" "$SYSTEMCTL" start "$SERVICE"
    wait_job || status=$?
    after="$(read_stamp)"
    if [ "$status" -ne 0 ] || [ -z "$after" ] || [ "$after" = "$before" ]; then
        say "the first backup failed (systemctl start: $status). Its last words:"
        "$TIMEOUT_BIN" "$SYSTEMCTL_TIMEOUT_SECONDS" "$JOURNALCTL" -u "$SERVICE" -t backup.sh -n "$JOURNAL_LINES" -o cat --no-pager >&2 || true
        return 1
    fi
    read -r _ backup_file _ <<<"$after"
}

set_up_units() {
    stop_unit "$TIMER" && install_file "$UNIT_DIR/$SERVICE" 644 render_service && install_file "$UNIT_DIR/$TIMER" 644 render_timer && reload_units && read_back_command
}

leave_timer_on() {
    local status=$?
    trap - EXIT
    trap '' HUP INT QUIT TERM
    [ -z "$child" ] || kill -TERM -- "-$child" 2>/dev/null || true
    enable_timer || true
    exit "$status"
}

# install_backup: the key is given by a run of its own, which ends and with it its lock, because the backup of the unit takes the lock itself.
install_backup() {
    local outcome=0 status=0
    /bin/bash -p "$EXEC_COMMAND" "$KEY_FLAG" || status=$?
    [ "$status" -eq 0 ] || exit 1
    trap leave_timer_on EXIT
    set_up_units && run_first || outcome=1
    enable_timer || outcome=1
    trap - EXIT
    read_back_timer || outcome=1
    [ "$outcome" -eq 0 ] || fail "no new backup is sure: put right what the lines above name, then run this again. The timer tries again each night"
    say "a backup is made each night after 3:00, and the first one is there"
    say "copy it to another place than this server, then prove your key on it, which the paste did not:"
    echo "backup: sudo ./restore.sh --check $directory/$backup_file"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
unpause_only=0
task=""
if [ $# -eq 1 ] && [ "$1" = "$UNPAUSE_FLAG" ]; then
    unpause_only=1
elif [ $# -eq 1 ] && [[ $1 == "$KEY_FLAG" || $1 == "$INSTALL_FLAG" || $1 == "$CHECK_FLAG" ]]; then
    task="$1"
elif [ $# -ne 0 ]; then
    fail "usage: backup.sh [$KEY_FLAG | $INSTALL_FLAG | $CHECK_FLAG | $UNPAUSE_FLAG]"
fi
refuse_unsafe_directory "$RUN_DIR" && refuse_unsafe_directory "$STATE_DIR" && refuse_unsafe_directory "$WORK_DIR" || fail "refused: nothing was changed"
directory=/var/backups/ostyr
keep=7
mount_point=""
disk=""
public_host=""
postgres=""
base=""
stream_digest=""
recipient_digest=""
written_bytes=0
backup_file=""
trap '' PIPE
if [ -n "$task" ] && [ "$task" != "$KEY_FLAG" ]; then
    trap 'exit 1' HUP INT QUIT TERM
    command -v age >/dev/null || fail "age is not installed (apt install age)"
    check_install
    check_command_keys
    check_clone && check_host || fail "refused: nothing was changed"
    read_settings
    refuse_running
    if [ "$task" = "$CHECK_FLAG" ]; then
        echo "backup: this server can make a backup each night"
        exit 0
    fi
    install_backup
    exit 0
fi
install -d -m 0700 -- "$RUN_DIR" "$STATE_DIR"
exec 8>"$RUN_DIR/lock"
flock -n 8 || fail "another backup runs: nothing was changed"
if [ "$task" = "$KEY_FLAG" ]; then
    trap 'exit 1' HUP INT QUIT TERM
    trap leave_key EXIT
    give_key
    exit 0
fi
trap 'exit 1' HUP INT TERM
trap clean_up EXIT
phase preparation "$PREPARE_SECONDS"
end_pause || fail "an earlier run left containers paused"
empty_work || fail "$WORK_DIR cannot be emptied"
if [ "$unpause_only" -eq 1 ]; then
    refuse_other_pause
    say "nothing is paused by a backup, and $WORK_DIR is empty"
    exit 0
fi
install -d -m 0700 -- "$WORK_DIR"

register=()
register_fault=""
strangers=0
saved_bytes=0
members=()
declare -A volume_paths=() announced=() in_directory=()
run_time="$(date -u +%Y%m%dT%H%M%SZ)"
readonly run_time
check_install
check_command_keys
check_clone || fail "refused: nothing was changed"
check_settings_files
read_settings
check_recipient
say "this run ends within $RUN_SECONDS s"
find_disk
check_directory
check_commit
refuse_other_pause
check_databases
check_volumes
check_images
check_space
for entry in "${LEFT_OUT_VOLUMES[@]}"; do
    left_out "the volume ${entry%% *}: ${entry#* }"
done
left_out "$LEFT_OUT_OTHERS"

phase "dumps of the databases" "$DUMP_SECONDS"
save_databases
phase pause "$PAUSE_SECONDS"
save_volumes
phase "copy of the files" "$COPY_SECONDS"
save_files
phase "checks of the copies" "$CHECK_SECONDS"
check_members
write_manifest
phase encryption "$ENCRYPT_SECONDS"
encrypt
phase "end of the run" "$FINISH_SECONDS"
publish
printf '%s %s %s\n' "$run_time" "$backup_file" "$stream_digest" >"$STAMP_FILE.new"
bounded sync -- "$STAMP_FILE.new" || failed $? "the stamp cannot be synced to its disk"
mv -T -- "$STAMP_FILE.new" "$STAMP_FILE"
bounded sync -- "$STATE_DIR" || failed $? "the stamp cannot be synced to its disk"
if [ "$(stat -c %d .)" = "$(stat -c %d "$WORK_DIR")" ]; then
    say "on the disk of the server: copy it elsewhere"
fi
echo "backup: wrote $directory/$backup_file"
echo "backup: SHA-256 $stream_digest"
phase "removal of the old backups" "$PRUNE_SECONDS"
remove_old_files
