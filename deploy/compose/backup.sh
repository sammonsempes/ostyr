#!/bin/bash -p
# Usage: sudo deploy/compose/backup.sh             (root, on the compose host, with the stack up)
#        sudo deploy/compose/backup.sh --unpause   (ends the pause a killed run left and empties its work directory; a pause that was cut is watched for 10 s more)
# Writes one file, encrypted for the owner's age key, that holds what the platform cannot make again: both databases, the state volumes, secrets/, config/ and compose.yaml. The settings are config/backup.conf.
# Services that write to a saved volume are paused while the volumes are read. What is left out is named at each run. The clear copies are in WORK_DIR during the run only.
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
readonly REPO_DIR="${COMPOSE_DIR%/*/*}"
readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient
readonly STATE_DIR=/var/lib/ostyr-backup
readonly WORK_DIR="$STATE_DIR/work"
readonly PAUSED_FILE="$STATE_DIR/paused"
readonly STAMP_FILE="$STATE_DIR/last-success"
readonly ERRORS_FILE="$STATE_DIR/errors"
readonly RUN_DIR=/run/ostyr-backup
readonly UPTIME_FILE=/proc/uptime
readonly PROC_DIR=/proc
readonly CGROUP_DIR=/sys/fs/cgroup
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly SETTING_RE='^directory=(.*)$'
readonly SETTING_PATH_RE='^(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$'
readonly RECIPIENT_RE='^age1[02-9ac-hj-np-z]{58}$'
readonly HOST_LINE_RE='^host: ([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$'
readonly NUMBER_RE='^[0-9]{1,18}$'
readonly DIGEST_RE='^[0-9a-f]{64}$'
readonly TOTALS_SED='s/^Total bytes written: \([0-9]*\) .*/\1/p'
readonly COMMIT_RE='^[0-9a-f]{40,64}$'
readonly PART_NAME_RE='.*/\.ostyr-[A-Za-z0-9]{10}\.part'
readonly SETTINGS_BYTES=4096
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
# The longest run: every step at its limit, then the clean-up in its two parts.
readonly RUN_SECONDS=$((PREPARE_SECONDS + DUMP_SECONDS + PAUSE_SECONDS + UNPAUSE_SECONDS + COPY_SECONDS + CHECK_SECONDS + ENCRYPT_SECONDS + FINISH_SECONDS + 2 * UNPAUSE_SECONDS))
readonly UNPAUSE_FLAG=--unpause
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
readonly LEFT_OUT_OTHERS="feeds/ and intel-feeds/ (fetched again), container logs, agent bundles, units and packet filter of the host (the scripts make them again)"

step=start
step_seconds=0
step_end=0
left=0
child=""
part=""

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
    local line seen=0
    local -a lines
    [ "$(stat -c %s "$SETTINGS_FILE")" -le "$SETTINGS_BYTES" ] || fail "$SETTINGS_FILE is larger than $SETTINGS_BYTES bytes"
    mapfile -t lines <"$SETTINGS_FILE"
    for line in "${lines[@]}"; do
        [ -n "$line" ] || continue
        [[ $line =~ $SETTING_RE ]] || fail "$SETTINGS_FILE holds a line that is not directory="
        directory="${BASH_REMATCH[1]}"
        seen=$((seen + 1))
    done
    [ "$seen" -le 1 ] || fail "$SETTINGS_FILE holds directory twice"
    [[ $directory =~ $SETTING_PATH_RE ]] || fail "directory must be an absolute path of letters, digits, '.', '_' and '-', with no part that starts with a dot"
    [[ "$directory/" != "$WORK_DIR/"* && "$WORK_DIR/" != "$directory/"* ]] || fail "directory and $WORK_DIR must not hold one another"
    [[ "$directory/" != "$COMPOSE_DIR/"* ]] || fail "directory must not be inside $COMPOSE_DIR, which is saved"
}

# check_settings_files: an archive keeps a link, not the file it points to.
check_settings_files() {
    local link
    link="$(find "$COMPOSE_DIR/config" -type l -print -quit)" || fail "$COMPOSE_DIR/config cannot be read"
    [ -z "$link" ] || fail "$(printf '%q' "$link") is a link, and what it points to would not be saved: put the file itself there"
    require_present "$COMPOSE_DIR/compose.yaml" && refuse_unsafe_destination "$COMPOSE_DIR/compose.yaml" || fail "compose.yaml cannot be saved"
}

check_directory() {
    bounded test -e "$directory" || bounded mkdir -m 0700 -- "$directory" || failed $? "$directory cannot be made (its parent must exist)"
    [ "$(bounded realpath -e -- "$directory")" = "$directory" ] && bounded test -d "$directory" || fail "$directory must be a directory reached through no link"
    bounded find "$directory" -maxdepth 1 -type f -regextype posix-extended -regex "$PART_NAME_RE" -delete || failed $? "the unfinished files of $directory cannot be removed"
}

check_install() {
    local first
    [ ! -L "$DONE_FILE" ] && [ -f "$DONE_FILE" ] && [ "$(stat -c %u:%a:%h "$DONE_FILE")" = 0:600:1 ] || fail "the installation is not finished ($DONE_FILE is absent or not a private file of root)"
    IFS= read -r first <"$DONE_FILE" || true
    [[ $first =~ $HOST_LINE_RE ]] || fail "the installation is not finished ($DONE_FILE names no host)"
    public_host="${BASH_REMATCH[1]}"
}

check_recipient() {
    local recipient refused="there is no usable backup key on this server: see the README, Backup"
    command -v age >/dev/null || fail "age is not installed (apt install age)"
    refuse_unsafe_directory "${RECIPIENT_FILE%/*}" || fail "$refused"
    [ ! -L "$RECIPIENT_FILE" ] && [ -f "$RECIPIENT_FILE" ] && [ "$(stat -c %u:%a:%h "$RECIPIENT_FILE")" = 0:400:1 ] || fail "$refused ($RECIPIENT_FILE must be a file of root, mode 400)"
    recipient="$(head -c 100 "$RECIPIENT_FILE" 2>/dev/null)" || true
    [[ $recipient =~ $RECIPIENT_RE ]] && printf '%s\n' "$recipient" | cmp -s - "$RECIPIENT_FILE" || fail "$refused ($RECIPIENT_FILE does not hold exactly one age recipient)"
    bounded age -R "$RECIPIENT_FILE" >/dev/null || fail "$refused (age refuses the recipient)"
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

require_space() {
    local path="$1" needed="$2" free
    free="$(bounded df --output=avail -B1 -- "$path")" && free="$(tail -n 1 <<<"$free" | tr -d ' ')" && [[ $free =~ $NUMBER_RE ]] || failed $? "the free space of $path cannot be read"
    (( free >= needed )) || fail "too little free space on the disk of $path: $free bytes, $needed are needed"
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
    cd -P -- "$directory"
    [ "$PWD" = "$directory" ] || fail "$directory was moved during the run"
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
}

publish() {
    local name="ostyr-$run_time.tar.age"
    ! bounded test -e "./$name" && ! bounded test -L "./$name" || fail "$directory/$name exists already"
    bounded mv -T -- "$part" "./$name" || failed $? "the file cannot be given its name"
    part="$(mktemp -u ./.ostyr-XXXXXXXXXX.part)"
    printf '%s  %s\n' "$stream_digest" "$name" | bounded dd of="$part" conv=excl,fsync status=none && bounded mv -T -- "$part" "./$name.sha256" || failed $? "the digest file cannot be written"
    part=""
    bounded sync -- . || failed $? "$directory cannot be synced to its disk"
    backup_file="$name"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
unpause_only=0
if [ $# -eq 1 ] && [ "$1" = "$UNPAUSE_FLAG" ]; then
    unpause_only=1
elif [ $# -ne 0 ]; then
    fail "usage: backup.sh [$UNPAUSE_FLAG]"
fi
refuse_unsafe_directory "$RUN_DIR" && refuse_unsafe_directory "$STATE_DIR" && refuse_unsafe_directory "$WORK_DIR" || fail "refused: nothing was changed"
install -d -m 0700 -- "$RUN_DIR" "$STATE_DIR"
exec 8>"$RUN_DIR/lock"
flock -n 8 || fail "another backup runs: nothing was changed"
trap '' PIPE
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

directory=/var/backups/ostyr
public_host=""
postgres=""
base=""
stream_digest=""
backup_file=""
saved_bytes=0
members=()
declare -A volume_paths=() announced=()
run_time="$(date -u +%Y%m%dT%H%M%SZ)"
readonly run_time
check_install
check_clone || fail "refused: nothing was changed"
check_settings_files
read_settings
check_recipient
say "this run ends within $RUN_SECONDS s"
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
