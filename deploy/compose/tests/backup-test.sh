#!/usr/bin/env bash
# Usage: deploy/compose/tests/backup-test.sh            (as root in a lab VM only: refused elsewhere; needs age and git)
#        deploy/compose/tests/backup-test.sh make <directory>   (one good backup, its key and its clone, for restore-test.sh and restore-run-test.sh)
#        deploy/compose/tests/backup-test.sh mutants    (each mutated copy of backup.sh must fail the check named for it, run alone; BACKUP_TEST_ONLY=<regex on the mutant name> runs some)
# Runs backup.sh from a scratch clone under target/ with a stub Docker that keeps the state of its containers; age, tar, dd, git and the others are the real programs behind a wrapper that writes their arguments and can fail on demand.
# The real Docker and PostgreSQL are in tests/backup-proof.sh.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${BACKUP_TEST_SCRIPT:-$COMPOSE_DIR/backup.sh}"
readonly HANG_GUARD_SECONDS=120
readonly HOLD_SECONDS=30
readonly PG_ID=1111111111111111111111111111111111111111111111111111111111111111
readonly PLATFORM_ID=2222222222222222222222222222222222222222222222222222222222222222
readonly PASSKEY_ID=3333333333333333333333333333333333333333333333333333333333333333
readonly OWNER_PAUSED_ID=4444444444444444444444444444444444444444444444444444444444444444
readonly GONE_ID=5555555555555555555555555555555555555555555555555555555555555555
readonly WAF_ID=6666666666666666666666666666666666666666666666666666666666666666
readonly DATABASE_BYTES=1000000
readonly SPARE_BYTES=5368709120
readonly WRAPPED=(age awk date dd df du find flock git ip mkfifo mountpoint mv realpath rm sha256sum sleep stat sync tar tee test timeout)
readonly AWAKE="postgres=running platform=running passkeyenrol=running other=paused waf=running"
readonly OLD_BACKUP=ostyr-20200101T000000Z.tar.age
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs a script of root that deletes files: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${BACKUP_TEST_CHECK:-}" || "$description" == "$BACKUP_TEST_CHECK" ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

because() {
    printf '     %s\n' "$*" >&2
    return 1
}

# write_stubs: each wrapper writes its arguments, runs the hook of the case when they match, then becomes the real program. script_pid <n>: the n-th process above the one that started the program.
write_stubs() {
    local tool
    mkdir "$work/bin"
    for tool in "${WRAPPED[@]}" docker; do
        cat >"$work/bin/$tool" <<STUB
#!/bin/bash
case_dir=$work/case
real=/usr/bin/$tool
line="$tool \$*"
STUB
        cat >>"$work/bin/$tool" <<'STUB'
printf '%s\n' "$line" >>"$case_dir/log"
script_pid() {
    local pid="$PPID" i
    for ((i = 0; i < $1; i++)); do pid="$(/usr/bin/awk '{print $4}' "/proc/$pid/stat")"; done
    echo "$pid"
}
if [ -e "$case_dir/when" ] && [[ $line =~ $(<"$case_dir/when") ]]; then . "$case_dir/do"; fi
STUB
        [[ "$tool" == docker || "$tool" == sleep ]] || echo 'exec "$real" "$@"' >>"$work/bin/$tool"
    done
    # A wait of the script costs no time: it moves the clock of the case.
    cat >>"$work/bin/sleep" <<'STUB'
read -r now _ <"$case_dir/uptime"
echo "$((${now%%.*} + $1)).50 0.00" >"$case_dir/uptime"
STUB
    cat >>"$work/bin/docker" <<'STUB'
last="${!#}"
env >"$case_dir/docker.env"
# freeze <id> <0 or 1>: what the kernel says of the group of the container.
freeze() {
    echo "$2" >"$case_dir/cgroup/system.slice/docker-$1.scope/cgroup.freeze"
}
set_state() {
    local want="$1" to="$2" id status=0
    shift 2
    for id in "$@"; do
        if ! grep -q "^$id " "$case_dir/containers"; then
            echo "Error response from daemon: No such container: $id" >&2
            status=1
            continue
        fi
        if ! grep -q "^$id [^ ]* $want " "$case_dir/containers"; then
            echo "Error response from daemon: Container $id is not $want" >&2
            status=1
            continue
        fi
        sed -i "s/^\($id [^ ]*\) $want /\1 $to /" "$case_dir/containers"
        if [ "$to" = paused ]; then freeze "$id" 1; else freeze "$id" 0; fi
        echo "$id"
    done
    exit "$status"
}
# land: Docker carries out the pauses whose client has gone, each once the clock of the case has reached its time in the file late.
land() {
    local now at id
    if [ -e "$case_dir/stall" ] && [ "$(grep -c '^docker ps -a --no-trunc' "$case_dir/log")" -eq 2 ]; then
        read -r now _ <"$case_dir/uptime"
        echo "$((${now%%.*} + $(<"$case_dir/stall"))).50 0.00" >"$case_dir/uptime"
        rm "$case_dir/stall"
    fi
    [ -e "$case_dir/late" ] || return 0
    read -r now _ <"$case_dir/uptime"
    for id in $(/usr/bin/awk -v now="${now%%.*}" '$1 <= now {print $2}' "$case_dir/late"); do sed -i "s/^\($id [^ ]*\) running /\1 paused /" "$case_dir/containers"; freeze "$id" 1; done
    /usr/bin/awk -v now="${now%%.*}" '$1 > now' "$case_dir/late" >"$case_dir/later"
    if [ -s "$case_dir/later" ]; then mv "$case_dir/later" "$case_dir/late"; else rm "$case_dir/late" "$case_dir/later"; fi
}
# ids: like Docker, twelve digits unless the whole id is asked for.
ids() {
    if [[ $line == *--no-trunc* ]]; then cat; else sed -E 's/^([0-9a-f]{12})[0-9a-f]*/\1/'; fi
}
[ "$1" != ps ] || land
# While a pause is under way (the file held), Docker answers ps, but docker unpause ends only after the pauses of the containers it names.
if [ "$1" = unpause ] && [ -e "$case_dir/held" ] && [ -e "$case_dir/late" ]; then
    until_at="$(/usr/bin/awk -v ids=" ${*:2} " 'index(ids, " " $2 " ") {last = $1} END {print last}' "$case_dir/late")"
    [ -z "$until_at" ] || echo "$until_at.50 0.00" >"$case_dir/uptime"
    land
fi
case "$1 $2" in
"volume inspect")
    [ -d "$case_dir/volumes/${last#ostyr_}" ] || { echo "Error response from daemon: get $last: no such volume" >&2; exit 1; }
    echo "$case_dir/volumes/${last#ostyr_} $(cat "$case_dir/options" 2>/dev/null || echo 0)" ;;
"ps -a") if [[ $line == *" -q "* ]]; then /usr/bin/awk '{print $1}' "$case_dir/containers"; else /usr/bin/awk '{print $1, $3}' "$case_dir/containers"; fi | ids ;;
"ps -q" | "ps --format")
    case "$line" in
    *service=postgres*)
        /usr/bin/awk '$2 == "postgres" {print $1}' "$case_dir/containers"
        [ ! -e "$case_dir/oneoff" ] || [[ $line == *oneoff=False* ]] || cat "$case_dir/oneoff" ;;
    *project=ostyr*) /usr/bin/awk '$3 != "exited" {print $1}' "$case_dir/containers" ;;
    *) while read -r id service state volumes; do
            [[ $line == *"status=$state "* ]] || continue
            for volume in $volumes; do
                if [[ "$line " == *"volume=ostyr_$volume "* ]]; then if [ "$2" = -q ]; then echo "$id"; else echo "ostyr-$service-1"; fi; break; fi
            done
        done <"$case_dir/containers" ;;
    esac | ids ;;
"pause "*) shift; set_state running paused "$@" ;;
"unpause "*) shift; set_state paused running "$@" ;;
"inspect "*) if [[ $line == *.State.Pid* ]]; then
        status=0
        for id in "${@:6}"; do
            if ! grep -q "^$id " "$case_dir/containers"; then echo "Error response from daemon: No such container: $id" >&2; status=1; continue; fi
            /usr/bin/awk -v id="$id" '$1 == id {print ($3 == "exited" ? 0 : substr(id, 1, 3)), "/ostyr-" $2 "-1"}' "$case_dir/containers"
        done
        exit "$status"
    fi
    if [[ $line == *.Mounts* ]]; then
        while read -r id service state volumes; do
            [[ " $line " == *" $id "* ]] || continue
            printf '%s\tservice\t-\tfalse\t-\t-\n' "$service"
            for volume in $volumes; do printf '%s\tvolume\tostyr_%s\ttrue\t"/var/lib/%s"\t"%s"\n' "$service" "$volume" "$volume" "$case_dir/volumes/$volume"; done
            echo
        done < <(sed -f "$case_dir/other_mounts" "$case_dir/containers")
        # The two paths are quoted only where the format asks for it.
        if [[ $line == *'%q\t%q'* ]]; then cat "$case_dir/mounts"; else printf '%b\n' "$(tr -d '"' <"$case_dir/mounts")"; fi
        exit 0
    fi
    while read -r id service state volumes; do
        [[ " $line " != *" $id "* ]] || echo "$service sha256:$id $(cat "$case_dir/image.$service" 2>/dev/null || echo "ostyr-$service:local")"
    done <"$case_dir/containers" ;;
"compose --profile")
    if [ "$last" = --volumes ]; then ls "$case_dir/volumes"; echo pgdata; elif [[ $line == *" -f "* ]]; then cat "$case_dir/product"; else
        printf 'name: ostyr\nservices:\n'
        for service in $(/usr/bin/awk '{print $2}' "$case_dir/containers"); do printf '  %s:\n    environment:\n      A: b\n    image: ostyr-%s:local\n' "$service" "$service"; done
        printf 'volumes:\n  state:\n    name: ostyr_state\n'
    fi ;;
"exec "*)
    case "$line" in
    *psql*datname*) cat "$case_dir/databases" ;;
    *psql*pg_database_size*) cat "$case_dir/database_bytes" ;;
    *pg_dump*) printf 'PGDMP %s\n' "$last"; head -c 200000 /dev/zero | tr '\0' d; printf '\nEND\n' ;;
    *"pg_restore --list"*) cat >/dev/null ;;
    *pg_restore*) [ "$(tail -n 1)" = END ] || { echo "pg_restore: error: could not read from input file: end of file" >&2; exit 1; } ;;
    esac ;;
*) echo "unknown docker call: $line" >&2; exit 125 ;;
esac
STUB
    chmod 0755 "$work"/bin/*
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/backup-test.XXXXXX")"
    chmod 0755 "$work"
    case_dir="$work/case"
    write_stubs
    age-keygen -o "$work/key" 2>/dev/null
    age-keygen -y "$work/key" >"$work/recipient"
    mapfile -t saved < <(sed -n '/^readonly SAVED_VOLUMES=($/,/^)$/p' "$COMPOSE_DIR/backup.sh" | grep '^ ' | tr -d ' ')
    export GIT_CONFIG_GLOBAL="$work/gitconfig"
    printf '[user]\n\tname = lab\n\temail = lab@example.invalid\n[init]\n\tdefaultBranch = main\n' >"$GIT_CONFIG_GLOBAL"
}

render() {
    sed -e "s|PATH=/usr/bin:/bin|PATH=$work/bin:/usr/bin:/bin|" -e "s|^readonly RECIPIENT_FILE=.*|readonly RECIPIENT_FILE=$case_dir/etc/recipient|" \
        -e "s|^readonly STATE_DIR=.*|readonly STATE_DIR=$case_dir/lib|" -e "s|^readonly RUN_DIR=.*|readonly RUN_DIR=$case_dir/run|" -e "s|^readonly UPTIME_FILE=.*|readonly UPTIME_FILE=$case_dir/uptime|" \
        -e "s|^readonly PROC_DIR=.*|readonly PROC_DIR=$case_dir/proc|" -e "s|^readonly CGROUP_DIR=.*|readonly CGROUP_DIR=$case_dir/cgroup|" \
        "$SCRIPT_UNDER_TEST" >"$compose/backup.sh"
    chmod 0755 "$compose/backup.sh"
    [[ "$(grep -c "$work" "$compose/backup.sh")" -eq 8 ]] || because "the script was not rendered"
}

# fresh: a finished installation in a clone of a published commit, four running services, one container without a saved volume that the owner paused and one old backup.
fresh() {
    local name id service volumes
    rm -rf -- "${work:?}/case"
    mkdir -p "$case_dir/volumes" "$case_dir/origin/deploy/compose/config"
    install -d -m 0700 "$case_dir/etc" "$case_dir/out"
    install -m 0400 "$work/recipient" "$case_dir/etc/recipient"
    echo "1000.50 0.00" >"$case_dir/uptime"
    printf 'ostyr\npostgres\nzitadel\n' >"$case_dir/databases"
    echo "$DATABASE_BYTES" >"$case_dir/database_bytes"
    for name in "${saved[@]}"; do
        mkdir "$case_dir/volumes/$name"
        echo "data of $name" >"$case_dir/volumes/$name/file"
    done
    printf '%s postgres running pgdata\n%s platform running state relayspool\n%s passkeyenrol running passkeystate\n%s other paused chdata\n%s waf running wafadmin wafstate\n' \
        "$PG_ID" "$PLATFORM_ID" "$PASSKEY_ID" "$OWNER_PAUSED_ID" "$WAF_ID" >"$case_dir/containers"
    : >"$case_dir/mounts"
    : >"$case_dir/other_mounts"
    {
        printf 'name: ostyr\nservices:\n'
        while read -r _ service _ volumes; do
            printf '  %s:\n    image: x\n    secrets:\n      - source: pg_ca\n        target: /run/secrets/pg_ca\n    volumes:\n      - type: bind\n        source: /x\n        target: /x\n' "$service"
            for name in $volumes; do printf '      - type: volume\n        source: %s\n        target: /var/lib/%s\n        volume: {}\n' "$name" "$name"; done
        done <"$case_dir/containers"
        printf '  notstarted:\n    volumes:\n      - type: volume\n        source: webstate\n        target: /none\nvolumes:\n  state:\n    name: ostyr_state\n'
    } >"$case_dir/product"
    for id in "$PG_ID" "$PLATFORM_ID" "$PASSKEY_ID" "$OWNER_PAUSED_ID" "$WAF_ID" "$GONE_ID"; do
        mkdir -p "$case_dir/proc/${id:0:3}" "$case_dir/cgroup/system.slice/docker-$id.scope"
        printf '1:name=systemd:/x\n0::/system.slice/docker-%s.scope\n' "$id" >"$case_dir/proc/${id:0:3}/cgroup"
        echo 0 >"$case_dir/cgroup/system.slice/docker-$id.scope/cgroup.freeze"
    done
    echo 0 >"$case_dir/cgroup/system.slice/cgroup.freeze"
    (
        cd "$case_dir/origin"
        printf 'directory=%s/out\n' "$case_dir" >deploy/compose/config/backup.conf
        echo 'a: 1' >deploy/compose/config/pg.yaml
        echo 'name: ostyr' >deploy/compose/compose.yaml
        printf 'secrets/\nbackup.sh\n' >deploy/compose/.gitignore
        printf 'one\ntwo\n' >product.txt
        git init -q . && git add -A && git commit -qm one && cd .. && git clone -q origin clone
    ) || return 1
    compose="$case_dir/clone/deploy/compose"
    install -d -m 0700 "$compose/secrets"
    printf 'host: lab.example\ndate: 2026-12-24T10:00:00Z\n' >"$compose/secrets/install-done"
    printf 'MARKER-SECRET-ONE\n' >"$compose/secrets/pg_password"
    : >"$compose/secrets/.lock"
    write_command_files "$compose/secrets"
    chmod 0600 "$compose"/secrets/* "$compose/secrets/.lock"
    chown 61999:61998 "$compose/secrets/pg_password"
    install -d -m 0700 "$case_dir/lib"
    echo old >"$case_dir/lib/last-success"
    echo old >"$case_dir/out/$OLD_BACKUP"
    touch -d 2020-01-01 "$case_dir/lib/last-success" "$case_dir/out/$OLD_BACKUP"
    : >"$case_dir/log"
    render
}

# write_command_files <directory>: what the check of the command keys looks at, the number of lines and the seven names.
write_command_files() {
    local name
    printf '%37s' '' | tr ' ' '\n' >"$1/command-keys.yaml"
    for name in command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed; do printf '%064d\n' 0 >"$1/$name"; done
}

# hook <regex on "tool arguments"> <bash text>: runs in the wrapper before the real program.
hook() {
    printf '%s' "$1" >"$case_dir/when"
    printf '%s\n' "$2" >"$case_dir/do"
}

unhook() {
    rm -f -- "$case_dir/when" "$case_dir/do"
}

run_backup() {
    status=0
    timeout -k 5 "$HANG_GUARD_SECONDS" env --default-signal=INT,QUIT,HUP "$compose/backup.sh" "$@" >"$case_dir/stdout" 2>"$case_dir/stderr" </dev/null || status=$?
}

said() {
    grep -qhF -- "$1" "$case_dir/stdout" "$case_dir/stderr" || because "not said: $1 (status $status): $(tail -n 3 "$case_dir/stderr" | tr '\n' '|')"
}

states() {
    awk '{print $2 "=" $3}' "$case_dir/containers" | xargs
}

succeeded() {
    [[ "$status" -eq 0 ]] || because "status $status: $(tail -n 3 "$case_dir/stderr" | tr '\n' '|')"
}

# nothing_left: every service awake, the owner's own pause kept, no clear copy, no unfinished file.
nothing_left() {
    [[ "$(states)" == "$AWAKE" ]] || because "states: $(states)" || return 1
    [[ ! -e "$case_dir/lib/paused" ]] || because "the list of paused containers is still there" || return 1
    [[ -z "$(find "$case_dir/lib/work" -mindepth 1 2>/dev/null)" ]] || because "the work directory is not empty" || return 1
    [[ -z "$(find "$case_dir/out" -name '.ostyr-*')" ]] || because "an unfinished file is left"
}

old_kept() {
    [[ "$(cat "$case_dir/lib/last-success")" == old && "$(stat -c %Y "$case_dir/lib/last-success")" == "$(date -d 2020-01-01 +%s)" ]] || because "the stamp was changed" || return 1
    [[ "$(cat "$case_dir/out/$OLD_BACKUP")" == old ]] || because "the old backup was changed"
}

entries() {
    find "$case_dir/out" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | xargs
}

no_new_file() {
    [[ "$(find "$case_dir/out" -mindepth 1 | wc -l)" -eq 1 ]] || because "directory holds $(entries)"
}

failed_cleanly() {
    [[ "$status" -eq 1 ]] || because "status $status: $(tail -n 2 "$case_dir/stderr" | tr '\n' '|')" || return 1
    old_kept && no_new_file && nothing_left
}

new_file() {
    find "$case_dir/out" -name 'ostyr-*.tar.age' ! -name "$OLD_BACKUP" | sort | tail -n 1
}

# open_backup: the members in clear, in case/clear.
open_backup() {
    rm -rf -- "$case_dir/clear"
    mkdir "$case_dir/clear"
    age -d -i "$work/key" "$(new_file)" >"$case_dir/clear.tar" && tar -C "$case_dir/clear" -xf "$case_dir/clear.tar"
}

good() {
    fresh || return 1
    run_backup
    succeeded
}

good_run() {
    local file name size digest
    good && nothing_left || return 1
    file="$(new_file)"
    [[ "$(stat -c '%a %u' "$file")" == "600 0" && "$(cat "$case_dir/out/$OLD_BACKUP")" == old ]] || because "the file or its neighbour is wrong" || return 1
    digest="$(sha256sum <"$file")"
    digest="${digest%% *}"
    grep -qxF "backup: SHA-256 $digest" "$case_dir/stdout" && grep -qxF "backup: wrote $file" "$case_dir/stdout" || because "the digest or the name is not printed" || return 1
    (cd "$case_dir/out" && sha256sum --quiet -c "${file##*/}.sha256") && [[ "$(cat "$case_dir/lib/last-success")" == *" ${file##*/} $digest" ]] || because "the digest file or the stamp is wrong" || return 1
    open_backup || return 1
    [[ "$(tar -tf "$case_dir/clear.tar" | head -n 1)" == manifest ]] || because "the manifest is not first" || return 1
    [[ "$(sed -n 's/^member \([^ ]*\) .*/\1/p' "$case_dir/clear/manifest")" == "$(tar -tf "$case_dir/clear.tar" | tail -n +2)" ]] || because "the manifest does not name the members" || return 1
    [[ "$(grep -c '^member ' "$case_dir/clear/manifest")" -eq $((${#saved[@]} + 5)) ]] || because "a member is missing" || return 1
    while read -r _ name size digest; do
        [[ "$(stat -c %s "$case_dir/clear/$name") $(sha256sum <"$case_dir/clear/$name" | cut -d' ' -f1)" == "$size $digest" ]] || because "$name is not what the manifest says" || return 1
    done < <(grep '^member ' "$case_dir/clear/manifest")
}

manifest_facts() {
    local manifest="$case_dir/clear/manifest" head line
    good && open_backup || return 1
    head="$(git -C "$case_dir/clone" rev-parse HEAD)"
    for line in "ostyr-backup 1" "host lab.example" "clone_head $head" "clone_base $head" "database ostyr $DATABASE_BYTES" "database zitadel $DATABASE_BYTES" "image platform sha256:$PLATFORM_ID ostyr-platform:local" \
        "file $(sha256sum <"$compose/compose.yaml" | cut -d' ' -f1)  compose.yaml" "file $(sha256sum <"$compose/config/pg.yaml" | cut -d' ' -f1)  config/pg.yaml" \
        "left_out the volume chdata: event history is not saved" "left_out the volume natsdata: events not yet consumed, and the stream dead"; do
        grep -qxF -- "$line" "$manifest" || because "the manifest lacks: $line" || return 1
    done
    [[ "time $(basename "$(new_file)" .tar.age | cut -d- -f2)" == "$(sed -n 2p "$manifest")" ]] && grep -qE '^address [^ ]+ [0-9.]+/[0-9]+$' "$manifest" || because "the time or the address is wrong"
}

left_out_is_said() {
    local name
    good || return 1
    for name in chdata natsdata pgdata relayspool waflog wafownlog; do
        said "not saved: the volume $name: " || return 1
    done
    said "not saved: feeds/ and intel-feeds/ (fetched again), packages/ (you build and sign them again)"
}

line_of() {
    grep -nE -m 1 -- "$1" "$case_dir/log" | cut -d: -f1
}

last_line_of() {
    grep -nE -- "$1" "$case_dir/log" | tail -n 1 | cut -d: -f1
}

order_is_kept() {
    local -a lines
    local i
    good || return 1
    lines=("$(line_of '^docker exec .* pg_dump .* ostyr$')" "$(line_of '^docker exec .* pg_dump .* zitadel$')" "$(line_of '^mv -T -- .*/paused.new ')" "$(line_of '^docker pause ')"
        "$(line_of '^tar --create --totals --sparse')" "$(last_line_of '^tar --create --totals --sparse .*/volume-')" "$(line_of '^docker unpause ')" "$(line_of '^flock -w 30 9$')" "$(line_of '^tar .* secrets$')" "$(line_of '^tar .* config compose.yaml$')"
        "$(line_of '^docker exec .*pg_restore -f /dev/null$')" "$(last_line_of '^tar --list')" "$(line_of '^tar --create --totals --numeric')" "$(line_of '^stat -c %s -- ./\.ostyr')" "$(line_of '^sha256sum -- ./\.ostyr')"
        "$(line_of '^sync -- .*/written.new$')" "$(line_of '^mv -T -- .*/written.new .*/written$')" "$(line_of '^mv -T -- ./\.ostyr.*\.tar\.age$')" "$(line_of '^mv -T -- ./\.ostyr.*\.sha256$')" "$(line_of '^sync -- \.$')" "$(line_of '^sync -- .*/last-success.new$')" "$(line_of '^mv -T -- .*/last-success$')" "$(last_line_of '^sync -- .*/lib$')" "$(line_of '^find \. ')")
    for ((i = 0; i < ${#lines[@]}; i++)); do
        [[ -n "${lines[$i]}" ]] || because "step $i did not happen" || return 1
        ((i == 0)) || ((lines[i] > lines[i - 1])) || because "step $i came before step $((i - 1))" || return 1
    done
}

# step_fails <regex> [<text said>]: the program that matches exits 1 at once.
step_fails() {
    fresh || return 1
    hook "$1" 'echo broken >&2; exit 1'
    run_backup
    failed_cleanly && { [[ -z "${2:-}" ]] || said "$2"; }
}

# step_lies <regex>: the program does its work, then exits 1.
step_lies() {
    fresh || return 1
    hook "$1" '"$real" "$@"; exit 1'
    run_backup
    failed_cleanly
}

# digest_lies <member|recipient> <message>: sha256sum does its work, then exits 1, for a file of the work directory or for the recipient only.
digest_lies() {
    fresh || return 1
    hook '^sha256sum $' '"$real" "$@"; [[ "$(/usr/bin/readlink "/proc/$$/fd/0")" == */work/* ]] && from=member || from=recipient; [[ "$from" != '"$1"' ]]; exit'
    run_backup
    failed_cleanly && said "$2"
}

# docker_lies <regex>: the same for the stub Docker.
docker_lies() {
    fresh || return 1
    hook "$1" 'trap "exit 1" EXIT'
    run_backup
    failed_cleanly
}

readonly SECOND_AGE='[[ -e $case_dir/once ]] || { : >"$case_dir/once"; exec "$real" "$@"; };'

# age refuses during the real encryption, not at its first trial.
late_age_is_heard() {
    fresh || return 1
    hook '^age -R' "$SECOND_AGE"' "$real" "$@"; exit 1'
    run_backup
    failed_cleanly && said "tar, age, tee, dd, sha256sum: 0 1 0 0"
}

digest_file_fails() {
    fresh || return 1
    hook '^mv -T -- ./\.ostyr.*\.sha256$' 'exit 1'
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && nothing_left && said "the digest file cannot be written"
}

vanished_file_is_no_error() {
    fresh || return 1
    hook '^du .*state$' '"$real" "$@"; exit 1'
    run_backup
    succeeded
}

short_output_is_refused() {
    fresh || return 1
    hook '^age -R' "$SECOND_AGE"' "$real" "$@" | head -c -1; exit 0'
    run_backup
    failed_cleanly && said "has not the size of what was encrypted"
}

changed_file_is_refused() {
    fresh || return 1
    hook '^stat -c %s -- ./\.ostyr' 'printf X | /usr/bin/dd of="$4" bs=1 seek=300 conv=notrunc status=none'
    run_backup
    failed_cleanly && said "read again, is not what was written"
}

cut_dump_is_refused() {
    fresh || return 1
    hook '^docker exec .*pg_dump .*zitadel$' 'printf "PGDMP zitadel\ncut"; exit 0'
    run_backup
    failed_cleanly && said "zitadel.dump cannot be read to its end"
}

cut_archive_is_refused() {
    fresh || return 1
    hook '^docker unpause' 'truncate -s 700 "$case_dir/lib/work/volume-state.tar"'
    run_backup
    failed_cleanly && said "volume-state.tar cannot be read to its end"
}

# signal_ends_the_pause <signal>: sent to the script alone while an archive is made; the archive program is ended, not waited for.
signal_ends_the_pause() {
    fresh || return 1
    hook '^tar --create --totals --sparse .*volume-state.tar' "[ \"\$(grep -c ' paused ' \"\$case_dir/containers\")\" -ne 4 ] || : >\"\$case_dir/was_paused\"; kill -$1 \"\$(script_pid 1)\"; /usr/bin/sleep $HOLD_SECONDS; : >\"\$case_dir/waited\"; exit 1"
    run_backup
    if [[ -e "$case_dir/was_paused" && ! -e "$case_dir/waited" ]]; then failed_cleanly; else because "the archive was waited for, or nothing was paused"; fi \
        || because "the run ended with status $status: $(tail -n 1 "$case_dir/stderr")"
}

# killed_run <regex> <how far the script is above the program> <seconds the orphan goes on>
killed_run() {
    fresh || return 1
    hook "$1" "kill -KILL \"\$(script_pid $2)\"; /usr/bin/sleep $3; exit 1"
    run_backup
    unhook
    [[ "$status" -eq 137 ]] || because "the run was not killed: $status"
}

next_run_ends_the_pause() {
    killed_run '^tar --create --totals --sparse .*volume-state.tar' 1 5 || return 1
    [[ "$(states)" == "postgres=running platform=paused passkeyenrol=paused other=paused waf=paused" ]] || because "states after the kill: $(states)" || return 1
    [[ -n "$(find "$case_dir/lib/work" -name '*.dump')" ]] || because "the kill left no clear copy to remove" || return 1
    echo left >"$case_dir/lib/work/left"
    run_backup
    succeeded && nothing_left
}

list_is_written_first() {
    killed_run '^docker pause' 1 0 || return 1
    [[ -s "$case_dir/lib/paused" ]] || because "the list was not there before the pause"
}

unpause_ends_the_pause() {
    killed_run '^tar --create --totals --sparse .*volume-state.tar' 1 0 || return 1
    run_backup --unpause
    succeeded && nothing_left && old_kept && no_new_file
}

leftover() {
    fresh || return 1
    sed -i "s/^\($PLATFORM_ID platform\) running/\1 paused/" "$case_dir/containers"
    printf '%s\n' "$@" >"$case_dir/lib/paused"
}

gone_container_is_skipped() {
    leftover "$GONE_ID" "$PLATFORM_ID" "$WAF_ID" || return 1
    run_backup --unpause
    succeeded && nothing_left && said "container ${GONE_ID:0:12} of the list is gone, not paused: skipped" && said "container ${WAF_ID:0:12} of the list is running, not paused: skipped" || return 1
    leftover "$GONE_ID" || return 1
    sed -i "s/^\($PLATFORM_ID platform\) paused/\1 running/" "$case_dir/containers"
    run_backup
    succeeded && nothing_left
}

silent_docker_keeps_the_list() {
    leftover "$PLATFORM_ID" || return 1
    hook '^docker ps -a --no-trunc' 'echo "Cannot connect to the Docker daemon" >&2; exit 1'
    run_backup --unpause
    [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && said "Docker gave no answer: containers may still be paused, run backup.sh --unpause: ${PLATFORM_ID:0:5}"
}

# silent_docker_leaves_no_clear_copy: Docker goes silent in the pause, so the services cannot be woken; the clear copies go all the same.
silent_docker_leaves_no_clear_copy() {
    fresh || return 1
    hook '^docker (ps -a --no-trunc|unpause)' 'exit 1'
    run_backup
    [[ "$status" -eq 1 && -s "$case_dir/lib/paused" && -z "$(find "$case_dir/lib/work" -mindepth 1)" ]] && old_kept && no_new_file && said "the pause could not be ended"
}

stubborn_pause_keeps_the_list() {
    leftover "$PLATFORM_ID" || return 1
    hook '^docker unpause' 'exit 0'
    run_backup --unpause
    [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && ! grep -q 'not by this script' "$case_dir/stderr" && said "container(s) still paused, or paused again, run backup.sh --unpause: ${PLATFORM_ID:0:5}"
}

# cut_pause <seconds> <what happens to the client>: Docker pauses the first container that many seconds after its client has gone, and each other one 3 s after the one before.
cut_pause() {
    fresh || return 1
    hook '^docker pause' "read -r now _ <\"\$case_dir/uptime\"; now=\$((\${now%%.*} + $1)); for id in \"\${@:2}\"; do echo \"\$now \$id\"; now=\$((now + 3)); done >\"\$case_dir/late\"; $2"
    run_backup
    unhook
}

# pause_is_over: Docker has nothing left to carry out, and every container is awake.
pause_is_over() {
    [[ ! -e "$case_dir/late" ]] || because "the script ended before Docker had carried out the pause" || return 1
    nothing_left
}

late_pause_after_a_signal() {
    cut_pause 10 "kill -TERM \"\$(script_pid 1)\"; /usr/bin/sleep $HOLD_SECONDS; exit 1" || return 1
    [[ "$status" -eq 1 ]] && old_kept && no_new_file && pause_is_over && said "the pause was cut: Docker may still carry it out"
}

late_pause_after_a_kill() {
    local arguments
    for arguments in --unpause ""; do
        cut_pause 10 'kill -KILL "$(script_pid 1)"; exit 1' || return 1
        [[ "$status" -eq 137 && -s "$case_dir/lib/paused" && -e "$case_dir/late" ]] || because "the run was not killed in its pause: $status" || return 1
        run_backup ${arguments:+"$arguments"}
        succeeded && pause_is_over || return 1
    done
}

# late_pause_after_a_stall: Docker takes 12 s over its second answer and carries the pause out one second later: the wait was not a look at the containers.
late_pause_after_a_stall() {
    cut_pause 14 "echo 12 >\"\$case_dir/stall\"; kill -TERM \"\$(script_pid 1)\"; /usr/bin/sleep $HOLD_SECONDS; exit 1" || return 1
    [[ "$status" -eq 1 && ! -e "$case_dir/stall" ]] && old_kept && no_new_file && pause_is_over
}

# late_pause_behind_the_looks: Docker answers ps all the time and carries each pause out long after the last look, one after the other; only docker unpause of that container waits for it.
late_pause_behind_the_looks() {
    local arguments
    for arguments in none --unpause ""; do
        fresh || return 1
        : >"$case_dir/held"
        hook '^docker pause' "read -r now _ <\"\$case_dir/uptime\"; at=\$((\${now%%.*} + 20)); for id in \"\${@:2}\"; do at=\$((at + 20)); echo \"\$at \$id\"; done >\"\$case_dir/late\"; kill -$([[ $arguments == none ]] && echo TERM || echo KILL) \"\$(script_pid 1)\"; /usr/bin/sleep $([[ $arguments == none ]] && echo "$HOLD_SECONDS" || echo 0); exit 1"
        run_backup
        unhook
        if [[ "$arguments" == none ]]; then
            [[ "$status" -eq 1 ]] && old_kept && no_new_file && pause_is_over || return 1
            continue
        fi
        [[ "$status" -eq 137 && -s "$case_dir/lib/paused" && -e "$case_dir/late" ]] || because "the run was not killed in its pause: $status" || return 1
        run_backup ${arguments:+"$arguments"}
        succeeded && pause_is_over || return 1
    done
}

# unpause_fails <bash text of docker unpause>: the pause cannot be ended, so the list stays, for a run and for --unpause.
unpause_fails() {
    local arguments
    for arguments in "" --unpause; do
        leftover "$PLATFORM_ID" || return 1
        sed -i "s/^\($PLATFORM_ID platform\) paused/\1 running/" "$case_dir/containers"
        hook '^docker unpause' "$1"
        run_backup ${arguments:+"$arguments"}
        [[ "$status" -eq 1 && "$(head -n 1 "$case_dir/lib/paused")" == "$PLATFORM_ID" ]] || because "status $status, or the list is gone: $1" || return 1
        said "Docker does not end the pause: containers may still be paused, run backup.sh --unpause: $PLATFORM_ID" && old_kept && no_new_file && ! grep -qE '^docker pause|pg_dump' "$case_dir/log" || return 1
    done
}

unpause_that_fails_keeps_the_list() {
    unpause_fails 'exit 124' && unpause_fails 'echo "Error response from daemon: Container x is not paused" >&2; exit 124' && unpause_fails 'echo "Error response from daemon: Container x is not paused" >&2; exit 137' \
        && unpause_fails 'exit 1' && unpause_fails 'echo "Cannot connect to the Docker daemon" >&2; exit 1' \
        && unpause_fails 'printf "Error response from daemon: Container x is not paused\nError response from daemon: Cannot unpause container x: OCI runtime resume failed\n" >&2; exit 1'
}

# frozen_after_a_failed_pause: Docker gives a pause up and calls the container running, but the kernel keeps it frozen.
frozen_container_is_named() {
    local arguments
    fresh || return 1
    hook '^docker pause' 'echo 1 >"$case_dir/cgroup/system.slice/docker-'"$WAF_ID"'.scope/cgroup.freeze"; echo "Error response from daemon: cannot pause container: timeout of 10s reached waiting for the cgroup to freeze" >&2; exit 1'
    run_backup
    unhook
    for arguments in none --unpause ""; do
        [[ "$arguments" == none ]] || run_backup ${arguments:+"$arguments"}
        [[ "$status" -eq 1 && -s "$case_dir/lib/paused" && "$(states)" == "$AWAKE" ]] || because "status $status, states $(states), or the list is gone (${arguments:-run})" || return 1
        old_kept && no_new_file && said "the kernel keeps ostyr-waf-1 frozen, though Docker calls it running: run docker restart ostyr-waf-1" && ! grep -q 'docker restart ostyr-[^w]' "$case_dir/stderr" && ! grep -q '^docker restart' "$case_dir/log" || return 1
    done
    echo 0 >"$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/cgroup.freeze"
    run_backup
    succeeded && nothing_left
}

# frozen_above: the first process of the container is in a group below the one the kernel holds.
frozen_above() {
    leftover "$WAF_ID" returned || return 1
    mkdir "$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/init"
    echo 0 >"$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/init/cgroup.freeze"
    echo 1 >"$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/cgroup.freeze"
    echo "0::/system.slice/docker-$WAF_ID.scope/init" >"$case_dir/proc/${WAF_ID:0:3}/cgroup"
    run_backup --unpause
    [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && said "the kernel keeps ostyr-waf-1 frozen"
}

unread_freeze_is_not_awake() {
    local make
    for make in 'rm "$case_dir/proc/666/cgroup"' 'echo 1:freezer:/docker/x >"$case_dir/proc/666/cgroup"' 'rm "$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/cgroup.freeze"' 'rm "$case_dir/cgroup/system.slice/cgroup.freeze"' ': >"$case_dir/cgroup/system.slice/cgroup.freeze"'; do
        leftover "$WAF_ID" returned || return 1
        eval "$make"
        run_backup --unpause
        [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && said "the cgroup of ostyr-waf-1 cannot be read: it may still be frozen" || because "$make" || return 1
    done
}

# unread_processes: Docker does not tell the processes, so nothing says that the kernel let them go. A container that is gone or stopped has none.
unread_processes_are_not_awake() {
    local text
    for text in 'exit 124' 'exit 1' 'echo "Error response from daemon: No such container: x" >&2; exit 137' 'echo "Cannot connect to the Docker daemon" >&2; exit 1'; do
        leftover "$WAF_ID" returned || return 1
        hook '^docker inspect .*State.Pid' "$text"
        run_backup --unpause
        [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && said "Docker does not tell the processes of the containers of the list" || because "$text" || return 1
    done
    leftover "$WAF_ID" "$GONE_ID" "$PLATFORM_ID" returned || return 1
    sed -i 's/ waf running / waf exited /' "$case_dir/containers"
    echo 1 >"$case_dir/cgroup/system.slice/docker-$WAF_ID.scope/cgroup.freeze"
    rm -r "$case_dir/proc/666"
    run_backup --unpause
    succeeded && [[ ! -e "$case_dir/lib/paused" ]]
}

late_pause_after_a_limit() {
    cut_pause 5 'exit 124' || return 1
    [[ "$status" -eq 1 ]] && old_kept && no_new_file && pause_is_over && said "the services cannot be paused (the step 'pause' reached its limit of 300 s)"
}

returned_pause_is_not_watched() {
    good && ! grep -q '^sleep ' "$case_dir/log" || because "the services stayed paused for a wait"
}

# stale_list: a list of an earlier start of the host, with lines that are no container: nothing of it reaches docker unpause.
stale_list_is_harmless() {
    leftover "$GONE_ID" "--all" "returned" "$OWNER_PAUSED_ID x" || return 1
    sed -i "s/^\($PLATFORM_ID platform\) paused/\1 running/" "$case_dir/containers"
    run_backup --unpause
    succeeded && nothing_left && [[ "$(grep '^docker unpause' "$case_dir/log")" == "docker unpause $GONE_ID" ]] && ! grep -qE 'container (returned|--all)' "$case_dir/stderr" || return 1
    leftover || return 1
    sed -i "s/^\($PLATFORM_ID platform\) paused/\1 running/" "$case_dir/containers"
    : >"$case_dir/lib/paused"
    run_backup
    succeeded && nothing_left || return 1
    leftover returned "$PLATFORM_ID" || return 1
    run_backup --unpause
    succeeded && nothing_left && said "the pause was cut"
}

# recreated_container: a container of the list goes away in the pause and another takes its place.
recreated_container_ends_nothing() {
    fresh || return 1
    hook '^docker unpause' "sed -i 's/^$WAF_ID waf paused/$GONE_ID waf running/' \"\$case_dir/containers\""
    run_backup
    succeeded && nothing_left
}

pause_that_comes_back_keeps_the_list() {
    leftover "$PLATFORM_ID" || return 1
    hook '^docker ps -a --no-trunc' "sed -i 's/ platform running / platform paused /' \"\$case_dir/containers\""
    run_backup --unpause
    [[ "$status" -eq 1 && -s "$case_dir/lib/paused" ]] && said "container(s) still paused, or paused again, run backup.sh --unpause: ${PLATFORM_ID:0:5}"
}

slow_wake_is_waited_for() {
    leftover "$PLATFORM_ID" returned || return 1
    hook '^docker unpause' 'if [ "$(grep -c "^docker unpause" "$case_dir/log")" -lt 40 ]; then exit 1; fi'
    run_backup --unpause
    succeeded && nothing_left
}

unpause_that_complains_is_read_back() {
    fresh || return 1
    hook '^docker unpause' 'trap "exit 1" EXIT'
    run_backup
    succeeded && nothing_left
}

other_pause_is_named() {
    local arguments
    for arguments in "" --unpause; do
        fresh || return 1
        sed -i 's/ waf running / waf paused /' "$case_dir/containers"
        mkdir -m 0700 "$case_dir/lib/work"
        echo clear >"$case_dir/lib/work/ostyr.dump"
        run_backup ${arguments:+"$arguments"}
        [[ "$status" -eq 1 && "$(states)" == "${AWAKE/waf=running/waf=paused}" ]] || because "status $status, states $(states)" || return 1
        old_kept && no_new_file && said "paused, but not by this script, which does not wake them (docker unpause does): ostyr-waf-1" && ! grep -qE '^docker (pause|unpause|exec|volume)' "$case_dir/log" || return 1
        [[ -z "$(find "$case_dir/lib/work" -mindepth 1)" ]] || because "a clear copy is left" || return 1
    done
}

second_signal_is_ignored() {
    fresh || return 1
    hook '^(tar --create --totals --sparse .*volume-state.tar|docker unpause)' "kill -TERM \"\$(script_pid 1)\"; [[ \$line != tar* ]] || { /usr/bin/sleep $HOLD_SECONDS; exit 1; }"
    run_backup
    failed_cleanly
}

closed_output_ends_nothing() {
    fresh || return 1
    status=0
    timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I -c 'import os, subprocess, sys
reader, writer = os.pipe()
os.close(reader)
sys.exit(subprocess.run([sys.argv[1]], stdin=subprocess.DEVNULL, stdout=open(sys.argv[2], "w"), stderr=writer).returncode != 0)' "$compose/backup.sh" "$case_dir/stdout" || status=$?
    [[ "$status" -eq 0 && -n "$(new_file)" ]] && nothing_left || because "a reader that went away ended the run: status $status"
}

no_core_is_written() {
    fresh || return 1
    hook '^tar --create --totals --sparse .*volume-state.tar' 'ulimit -c >"$case_dir/core"'
    (ulimit -c unlimited && run_backup)
    [[ "$(cat "$case_dir/core")" == 0 ]] || because "a core of $(cat "$case_dir/core") blocks could hold a secret"
}

clear_copies_are_private() {
    fresh || return 1
    rm -r -- "${case_dir:?}/lib"
    hook '^tar --list .*volume-state.tar' 'stat -c %a "$case_dir/lib" "$case_dir/lib/work" "$case_dir/run" >"$case_dir/modes"; find "$case_dir/lib/work" -type f -perm /077 >>"$case_dir/modes"'
    run_backup
    succeeded && [[ "$(xargs <"$case_dir/modes")" == "700 700 700" ]] || because "modes: $(xargs <"$case_dir/modes")"
}

files_are_synced() {
    good || return 1
    [[ "$(grep -cE '^dd of=\./\.ostyr-[^ ]*\.part conv=excl,fsync ' "$case_dir/log")" -eq 2 ]] || because "a file is not synced, or can replace another one"
}

# unsynced <regex on sync>: what cannot be brought to the disk is no success.
unsynced() {
    fresh || return 1
    hook "$1" 'echo "Input/output error" >&2; exit 1'
    run_backup
    [[ "$status" -eq 1 ]] && nothing_left && said "cannot be synced to its disk"
}

unsynced_file_is_no_success() {
    unsynced '^sync -- \.$' && old_kept && unsynced '^sync -- .*/last-success.new$' && old_kept || return 1
    fresh || return 1
    hook '^sync -- .*/lib$' 'if grep -q "^mv -T -- .*/last-success.new " "$case_dir/log"; then exit 1; fi'
    run_backup
    [[ "$status" -eq 1 ]] && nothing_left && said "the stamp cannot be synced to its disk"
}

planted_digest_part_is_not_followed() {
    fresh || return 1
    echo victim >"$case_dir/victim"
    hook '^dd of=./\.ostyr[^ ]* conv=[a-z,]* status=none$' 'ln -s "$case_dir/victim" "${1#of=}"'
    run_backup
    [[ "$status" -eq 1 && "$(cat "$case_dir/victim")" == victim ]] && old_kept && said "the digest file cannot be written"
}

unfinished_file_has_its_own_limit() {
    fresh || return 1
    hook '^(dd of=./\.ostyr.*bs=1M|find .*/lib/work -mindepth 1 -delete)' 'if [[ $line == dd* ]]; then "$real" "$@"; exit 1; fi
if compgen -G "$case_dir/out/.ostyr-*" >/dev/null; then echo "1200.50 0.00" >"$case_dir/uptime"; fi'
    run_backup
    failed_cleanly
}

kept_clear_copies_are_said() {
    fresh || return 1
    hook '^find .*/lib/work -mindepth 1 -delete$' 'if [ -e "$case_dir/lib/work/manifest" ]; then exit 1; fi'
    run_backup
    [[ "$status" -eq 1 ]] && said "lib/work could not be emptied: it holds secrets in clear"
}

# wake_comes_first: old clear copies that cannot be removed never keep the platform paused.
wake_comes_first() {
    leftover "$PLATFORM_ID" || return 1
    mkdir -m 0700 "$case_dir/lib/work"
    hook '^find .*/lib/work -mindepth 1 -delete$' 'exit 1'
    run_backup --unpause
    [[ "$status" -eq 1 && "$(states)" == "$AWAKE" && ! -e "$case_dir/lib/paused" ]] || because "status $status, states $(states)" || return 1
    said "lib/work cannot be emptied"
}

error_text_is_cut() {
    fresh || return 1
    hook '^docker pause' "printf 'bad \\033[31m%05000d\\n' 0 >&2; exit 1"
    run_backup
    failed_cleanly && said "backup:   bad [31m000" || return 1
    [[ "$(wc -c <"$case_dir/stderr")" -lt 4000 && -z "$(tr -d '[:print:]\n' <"$case_dir/stderr")" ]] || because "the text of the command is not cut or not cleaned"
}

one_off_postgres_is_not_the_database() {
    fresh || return 1
    echo "$GONE_ID" >"$case_dir/oneoff"
    run_backup
    succeeded
}

# clone_settings: the owner's settings of git change neither the patch nor what runs.
clone_settings_change_nothing() {
    fresh || return 1
    printf '#!/bin/sh\n: >%s/ran\n' "$case_dir" >"$case_dir/evil"
    chmod 0755 "$case_dir/evil"
    printf 'one\nmine\n' >"$case_dir/clone/product.txt"
    commit_in_clone mine
    printf '[core]\n\tfsmonitor = %s/evil\n[diff]\n\tnoprefix = true\n\texternal = %s/evil\n' "$case_dir" "$case_dir" >>"$case_dir/clone/.git/config"
    run_backup
    succeeded && open_backup || return 1
    [[ ! -e "$case_dir/ran" ]] || because "a program named by the settings of the clone ran" || return 1
    git clone -q "$case_dir/origin" "$case_dir/again"
    git -C "$case_dir/again" apply "$case_dir/clear/clone.patch" && cmp "$case_dir/again/product.txt" "$case_dir/clone/product.txt" || because "the patch does not apply"
}

every_owner_file_is_saved_once() {
    local name names=".env compose.override.yaml compose.override.yml docker-compose.override.yaml docker-compose.override.yml"
    fresh || return 1
    for name in $names; do echo "a: 1" >"$compose/$name"; done
    commit_in_clone mine
    run_backup
    succeeded && open_backup || return 1
    [[ "$(tar -tf "$case_dir/clear/config.tar" | grep -v '^config/' | sort | xargs)" == "$(tr ' ' '\n' <<<"$names compose.yaml" | sort | xargs)" ]] || because "a file of the owner is not in config.tar" || return 1
    [[ ! -s "$case_dir/clear/clone.patch" ]] || because "the patch holds what config.tar holds"
}

secrets_lock_is_held_and_released() {
    fresh || return 1
    echo keep >"$compose/secrets/.lock"
    hook '^tar .* (secrets|config compose.yaml)$' 'if /usr/bin/flock -n "$case_dir/clone/deploy/compose/secrets/.lock" /bin/true; then echo free; else echo held; fi >>"$case_dir/locks"'
    run_backup
    succeeded && [[ "$(xargs <"$case_dir/locks")" == "held free" && "$(cat "$compose/secrets/.lock")" == keep ]] || because "the lock was $(xargs <"$case_dir/locks"), its file holds '$(cat "$compose/secrets/.lock")'"
}

compose_error_is_not_shown() {
    local call
    for call in '--volumes' '\* config' 'compose.yaml config'; do
        fresh || return 1
        hook "^docker compose .*$call\$" 'echo "failed to read .env: line 2: unexpected character in \"MARKER-SECRET\"" >&2; exit 1'
        run_backup
        failed_cleanly && said "docker compose refuses compose.yaml, an override or .env" || return 1
        ! grep -rqa MARKER-SECRET "$case_dir/stdout" "$case_dir/stderr" "$case_dir/lib" || because "a line of .env is shown" || return 1
    done
}

# linked_file_is_refused <bash text run in deploy/compose> <text said>
linked_file_is_refused() {
    fresh || return 1
    (cd "$compose" && eval "$1")
    run_backup
    failed_cleanly && said "$2" && ! grep -q '^docker' "$case_dir/log" || because "$1"
}

linked_files_are_refused() {
    step_fails '^find .*/config -type l' "deploy/compose/config cannot be read" || return 1
    linked_file_is_refused 'ln -s /none "config/$(printf "a\nb\033[31m")"' "config/a\nb\E[31m' is a link" && [[ -z "$(tr -d '[:print:]\n' <"$case_dir/stderr")" ]] || because "the name of a link is shown as it is" || return 1
    linked_file_is_refused 'mv config/pg.yaml ..; ln -s ../../pg.yaml config/pg.yaml' "deploy/compose/config/pg.yaml is a link" && linked_file_is_refused 'mkdir config/sub; ln -s /none config/sub/x' "deploy/compose/config/sub/x is a link" \
        && linked_file_is_refused 'mv compose.yaml ..; ln -s ../compose.yaml compose.yaml' "compose.yaml cannot be saved" && linked_file_is_refused 'rm compose.yaml' "compose.yaml cannot be saved"
}

# mount_is <0 accepted, 1 refused> <type> <name> <destination> <source> [<writable>]
mount_is() {
    fresh || return 1
    printf 'platform\t%s\t%s\t%s\t"%s"\t"%s"\n' "$2" "$3" "${6:-true}" "$4" "$5" >"$case_dir/mounts"
    run_backup
    if [[ "$1" -eq 0 ]]; then succeeded; else failed_cleanly && said "platform writes to $4 in the $2 $3" && ! grep -q pg_dump "$case_dir/log"; fi || because "$*"
}

strange_mounts_are_refused() {
    mount_is 1 volume mine_state /var/lib/ostyr /v && mount_is 1 volume ostyr_state2 /var/lib/ostyr /v && mount_is 1 volume "$GONE_ID" /var/lib/ostyr /v && mount_is 1 bind - /var/lib/ostyr /srv/data \
        && mount_is 1 bind - /var/lib/ostyr "$work/case/clone/deploy/compose/state" && mount_is 1 bind - /var/lib/ostyr "$work/case/clone/deploy/compose/config/../state" \
        && mount_is 1 volume ostyr_stat /var/lib/ostyr /v && mount_is 1 bind - /var/lib/ostyr "$work/case/clone/deploy/compose/config2" && mount_is 1 npipe - /var/lib/ostyr /v && mount_is 1 cluster - /var/lib/ostyr /v && mount_is 1 image - /var/lib/ostyr /v \
        && mount_is 1 bind - /var/lib/ostyr '/srv/a\nb' && said '(/srv/a\nb)'
}

known_mounts_are_accepted() {
    mount_is 0 volume ostyr_chdata /x /v && mount_is 0 volume "$GONE_ID" /var/lib/clickhouse /v && mount_is 0 volume "$GONE_ID" /var/lib/postgresql/data /v && mount_is 0 bind - /etc/x /srv/data false && mount_is 0 tmpfs - /tmp "" && mount_is 0 bind - /run/admin-work "$work/case/clone/deploy/compose/secrets/admin-work"
}

# replaced <sed text on the containers> <text said>: a container has something else, or nothing, where compose.yaml puts a saved volume.
replaced() {
    fresh || return 1
    echo "$1" >"$case_dir/other_mounts"
    run_backup
    failed_cleanly && said "$2, and what it keeps there instead is not saved: give it back the volume of compose.yaml" && ! grep -q pg_dump "$case_dir/log" || because "$1"
}

replaced_volumes_are_refused() {
    replaced 's/ state relayspool/ relayspool/' "platform has not the volume state at /var/lib/state" && replaced 's/ wafadmin wafstate/ wafadmin/' "waf has not the volume wafstate at /var/lib/wafstate" \
        && replaced 's/ wafadmin wafstate/ wafstate pgdata/' "waf has not the volume wafadmin at /var/lib/wafadmin" || return 1
    fresh || return 1
    echo 's/ relayspool//' >"$case_dir/other_mounts"
    run_backup
    succeeded || return 1
    fresh || return 1
    sed -i 's|target: /var/lib/state|target: /elsewhere|' "$case_dir/product"
    run_backup
    failed_cleanly && said "platform has not the volume state at /elsewhere"
}

lock_is_respected() {
    local before arguments result=0
    leftover "$PLATFORM_ID" || return 1
    install -d -m 0700 "$case_dir/run" "$case_dir/lib/work"
    echo clear >"$case_dir/lib/work/ostyr.dump"
    before="$(states)"
    exec 7>"$case_dir/run/lock"
    flock 7
    for arguments in "" --unpause; do
        run_backup ${arguments:+"$arguments"} 7>&-
        [[ "$status" -eq 1 && "$(states)" == "$before" && -s "$case_dir/lib/paused" && -s "$case_dir/lib/work/ostyr.dump" ]] && said "another backup runs: nothing was changed" || result=1
    done
    exec 7>&-
    [[ "$result" -eq 0 ]] && ! grep -q '^docker' "$case_dir/log"
}

service_awake() {
    fresh || return 1
    hook "$1" "$2"
    run_backup
    unhook
    [[ "$status" -eq 1 ]] && old_kept && no_new_file && said "a container that writes to a saved volume runs during the pause: ${WAF_ID:0:12}"
}

service_awake_during_the_archives() {
    service_awake '^tar --create --totals --sparse .*volume-webstate' "sed -i 's/ waf paused / waf running /' \"\$case_dir/containers\""
}

service_awake_at_once() {
    service_awake '^docker ps -q --no-trunc --filter status=running' "if grep -q '^docker pause' \"\$case_dir/log\"; then sed -i 's/ waf paused / waf running /' \"\$case_dir/containers\"; fi" && ! grep -q '^tar --create --totals --sparse' "$case_dir/log"
}

restarting_service_is_named() {
    fresh || return 1
    sed -i 's/ waf running / waf restarting /' "$case_dir/containers"
    run_backup
    [[ "$status" -eq 1 && ! -e "$case_dir/lib/paused" ]] && old_kept && no_new_file && said "the services cannot be paused"
}

stopped_platform_is_refused() {
    fresh || return 1
    sed -i '/ postgres /!s/ running / exited /' "$case_dir/containers"
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && no_new_file && said "no service of the platform runs"
}

stopped_postgres_is_refused() {
    fresh || return 1
    sed -i '/ postgres /d' "$case_dir/containers"
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && no_new_file && said "postgres has no single running container"
}

pause_has_a_limit() {
    fresh || return 1
    hook '^tar --create --totals --sparse .*volume-statusstate' 'echo "1301.00 0" >"$case_dir/uptime"'
    run_backup
    failed_cleanly && said "(the step 'pause' reached its limit of 300 s)"
}

# limit_of <seconds> <regex>: every command that matches got this limit from timeout.
limit_of() {
    local found
    found="$(sed -nE "s|^timeout (--foreground )?-k 10 ([0-9]+) ($2).*|\2|p" "$case_dir/log" | sort -u | xargs)"
    [[ "$found" == "$1" ]] || because "the limit of $2 is ${found:-absent}, not $1"
}

production_limits() {
    good || return 1
    limit_of 600 'docker inspect .*Mounts' && limit_of 120 'docker ps -a --no-trunc' && limit_of 120 'docker inspect .*State.Pid' && limit_of 600 'df ' && limit_of 3600 'docker exec .* pg_dump' && limit_of 300 'tar --create --totals --sparse' && limit_of 120 'docker unpause' && limit_of 300 'docker pause' || return 1
    limit_of 300 'find \. .*' || return 1
    limit_of 3600 'docker exec .*pg_restore' && limit_of 7200 'tar --create --totals --numeric' && limit_of 7200 'dd of=.*bs=1M' && limit_of 600 'mv -T -- ./.ostyr' && limit_of 600 'sync ' && grep -qx 'flock -w 30 9' "$case_dir/log" && said "this run ends within 16860 s"
}

# saved_bytes: what the script must count: the allocated size of the volumes and both databases.
saved_bytes() {
    local total=$((2 * DATABASE_BYTES)) name size
    for name in "${saved[@]}"; do
        size="$(du -s -B1 "$case_dir/volumes/$name")"
        total=$((total + ${size%%[!0-9]*}))
    done
    printf '%s' "$total"
}

space_is_checked() {
    local needed
    fresh || return 1
    needed=$((3 * $(saved_bytes) + SPARE_BYTES))
    hook '^df ' "printf 'Avail\n%s\n' $((needed - 1)); exit 0"
    run_backup
    failed_cleanly && said "too little free space on the disk of $case_dir/lib/work" && ! grep -q pg_dump "$case_dir/log" || return 1
    hook '^df ' "printf 'Avail\n%s\n' $needed; exit 0"
    run_backup
    succeeded
}

space_of_the_other_disk_is_checked() {
    local needed result=0
    fresh || return 1
    needed="$(saved_bytes)"
    needed=$((needed + needed / 2))
    mkdir "$case_dir/other"
    mount -t tmpfs -o mode=0700,size=64m none "$case_dir/other"
    printf 'directory=%s/other\n' "$case_dir" >"$compose/config/backup.conf"
    hook '^df .*/other$' "printf 'Avail\n%s\n' $((needed - 1)); exit 0"
    run_backup
    [[ "$status" -eq 1 ]] && said "too little free space on the disk of $case_dir/other" && ! grep -q pg_dump "$case_dir/log" || result=1
    hook '^df .*/other$' "printf 'Avail\n%s\n' $needed; exit 0"
    run_backup
    succeeded && [[ "$(find "$case_dir/other" -name '*.tar.age' | wc -l)" -eq 1 ]] && ! grep -q 'copy it elsewhere' "$case_dir/stderr" || because "the run on another disk is wrong" || result=1
    umount "$case_dir/other"
    return "$result"
}

same_disk_is_said() {
    good && said "on the disk of the server: copy it elsewhere"
}

fourth_database_is_refused() {
    fresh || return 1
    printf 'mine\nostyr\npostgres\nzitadel\n' >"$case_dir/databases"
    run_backup
    failed_cleanly && said "the databases are not exactly" && ! grep -q pg_dump "$case_dir/log"
}

secrets_stay_inside() {
    fresh || return 1
    echo MARKER-SECRET-TWO >"$case_dir/volumes/state/file"
    run_backup
    succeeded && open_backup || return 1
    tar -xOf "$case_dir/clear/secrets.tar" secrets/pg_password | grep -q MARKER-SECRET-ONE && tar -xOf "$case_dir/clear/volume-state.tar" ./file | grep -q MARKER-SECRET-TWO || because "a secret is not saved" || return 1
    ! grep -rqa MARKER-SECRET "$case_dir/stdout" "$case_dir/stderr" "$case_dir/log" "$case_dir/out" "$case_dir/lib" "$case_dir/run" || because "a secret is outside the encrypted file"
}

# list_tree <directory>: each entry below it with its kind, mode, owner and digest.
list_tree() {
    (cd "$1" && find . -mindepth 1 -printf '%P %y %m %U:%G\n' | sort && find . -type f -exec sha256sum -- {} + | sort -k 2)
}

# The folders init.sh and install.sh make in secrets/, and those of config/, each with a file and a folder that holds another file.
nested_files_are_saved() {
    local folder top
    fresh || return 1
    for folder in secrets/{admin-work,passkey-rp,waf,zitadel-out,zitadel-passkey,zitadel-settings} config/{crowdsec,relay}; do
        mkdir -p "$compose/$folder/deeper"
        echo "one of $folder" >"$compose/$folder/one"
        echo "two of $folder" >"$compose/$folder/deeper/two"
        chmod 0600 "$compose/$folder/one"
        chown -R 61999:61998 "$compose/$folder/deeper"
    done
    run_backup
    succeeded && open_backup || return 1
    mkdir "$case_dir/back"
    for top in secrets config; do
        tar -C "$case_dir/back" --same-permissions --numeric-owner -xf "$case_dir/clear/$top.tar"
        list_tree "$compose/$top" >"$case_dir/$top.saved"
        list_tree "$case_dir/back/$top" >"$case_dir/$top.back"
        [[ "$(grep -c '/deeper/two f ' "$case_dir/$top.saved")" -ge 2 ]] || because "$top/ holds no nested file to compare" || return 1
        cmp -s "$case_dir/$top.saved" "$case_dir/$top.back" || because "$top/ comes back otherwise: $(diff "$case_dir/$top.saved" "$case_dir/$top.back" | sed -n 2p)" || return 1
    done
}

recipient_is_never_shown() {
    local recipient last=q
    recipient="$(cat "$work/recipient")"
    good || return 1
    ! grep -rqaF -- "$recipient" "$case_dir/stdout" "$case_dir/stderr" "$case_dir/log" "$case_dir/out" "$case_dir/lib" || because "the recipient is shown" || return 1
    fresh || return 1
    [[ "$recipient" != *q ]] || last=p
    printf '%s\n' "${recipient%?}$last" >"$case_dir/etc/recipient"
    run_backup
    failed_cleanly && said "age refuses the recipient" && ! grep -qF -- "${recipient:0:30}" "$case_dir/stdout" "$case_dir/stderr" "$case_dir/log" || because "a wrong recipient is shown or accepted"
}

recipient_refused() {
    fresh || return 1
    (cd "$case_dir/etc" && eval "$1")
    run_backup
    failed_cleanly && said "there is no usable backup key on this server: see the README, Backup" && ! grep -q '^docker' "$case_dir/log" || because "$1"
}

odd_recipients_are_refused() {
    recipient_refused 'rm recipient' && recipient_refused 'cp recipient x; cat x >>recipient' && recipient_refused 'echo age1yubikey1qwerty >recipient' && recipient_refused 'printf "%s" "$(cat recipient)" >x; cat x >recipient' \
        && recipient_refused 'echo >>recipient' && recipient_refused 'cp recipient x; { echo "# note"; cat x; } >recipient'
}

shared_recipient_is_refused() {
    recipient_refused 'chmod 0444 recipient' && recipient_refused 'mv recipient x; ln -s x recipient' && recipient_refused 'chown 1000 recipient' && recipient_refused 'ln recipient y' && recipient_refused 'chmod 0770 .'
}

owners_and_modes_come_back() {
    local found
    fresh || return 1
    echo x >"$case_dir/volumes/wafstate/file"
    chown 61999:61998 "$case_dir/volumes/wafstate"
    chmod 0700 "$case_dir/volumes/wafstate"
    chown 61997:0 "$case_dir/volumes/wafstate/file"
    chmod 4640 "$case_dir/volumes/wafstate/file"
    run_backup
    succeeded && open_backup || return 1
    mkdir "$case_dir/back" "$case_dir/back2"
    tar -C "$case_dir/back" --same-permissions --numeric-owner -xf "$case_dir/clear/volume-wafstate.tar"
    tar -C "$case_dir/back2" --same-permissions --numeric-owner -xf "$case_dir/clear/secrets.tar"
    found="$(stat -c '%u:%g %a' "$case_dir/back" "$case_dir/back/file" "$case_dir/back2/secrets" "$case_dir/back2/secrets/pg_password" | xargs)"
    [[ "$found" == "61999:61998 700 61997:0 4640 0:0 700 61999:61998 600" ]] || because "an owner or a mode is lost: $found"
}

no_owner_name_is_stored() {
    local file
    good && open_backup || return 1
    for file in "$case_dir/clear.tar" "$case_dir"/clear/*.tar; do
        [[ -z "$(tar -tvf "$file" | grep ' root/')" ]] || because "${file##*/} names its owner" || return 1
    done
}

hostile_volume_is_only_data() {
    local volume="$case_dir/volumes/huntstate"
    fresh || return 1
    ln -s /etc/shadow "$volume/link"
    mkfifo "$volume/fifo"
    truncate -s 1T "$volume/sparse"
    echo x >"$volume/--checkpoint-action=exec=touch owned"
    echo x >"$volume/new"$'\n'"line"
    python3 -I -c 'import os,socket,sys; os.chdir(sys.argv[1]); socket.socket(socket.AF_UNIX).bind("sock")' "$volume"
    run_backup
    succeeded && open_backup || return 1
    [[ "$(stat -c %s "$case_dir/clear/volume-huntstate.tar")" -lt 100000 ]] || because "the holes were written" || return 1
    tar -tvf "$case_dir/clear/volume-huntstate.tar" | grep '^lrwx.* ./link -> /etc/shadow$' >/dev/null && [[ "$(tar -tf "$case_dir/clear/volume-huntstate.tar" | wc -l)" -eq 7 ]] || because "an entry is lost"
}

# settings_refused <format, %s is the case directory> <text said>
settings_refused() {
    fresh || return 1
    # shellcheck disable=SC2059
    printf "$1" "$case_dir" >"$compose/config/backup.conf"
    run_backup
    failed_cleanly && said "$2" && ! grep -q '^docker' "$case_dir/log"
}

odd_settings_are_refused() {
    settings_refused 'directory=%s/out\nkept=7\n' "holds a line that is not directory=" && settings_refused ' directory=%s/out\n' "holds a line that is not directory="
}

odd_paths_are_refused() {
    settings_refused 'directory=%s/$(id)\n' "directory must be an absolute path" && settings_refused 'directory=out%.0s\n' "directory must be an absolute path" \
        && settings_refused 'directory=%s/../case/out\n' "directory must be an absolute path" && settings_refused 'directory=%s/out/\n' "directory must be an absolute path"
}

double_setting_is_refused() {
    settings_refused 'directory=/srv\ndirectory=%s/out\n' "holds directory twice" && settings_refused 'directory=%s/out\nkeep=7\nkeep=7\n' "holds keep twice" && settings_refused 'directory=%s/out\nmount_point=\nmount_point=\n' "holds mount_point twice"
}

odd_keeps_are_refused() {
    local text
    for text in 1 61 07 0 -7 7.0 " 7" "" 100 1000 'a[$(id)]' '$(id)'; do
        settings_refused "directory=%s/out\nkeep=$text\n" "keep must be a number from 2 to 60" || because "keep=$text" || return 1
    done
    for text in 2 60; do
        fresh || return 1
        echo "keep=$text" >>"$compose/config/backup.conf"
        run_backup
        succeeded || return 1
    done
}

overlapping_directory_is_refused() {
    settings_refused 'directory=%s/lib\n' "must not hold one another" && settings_refused 'directory=%s/lib/work/x\n' "must not hold one another"
}

directory_in_the_clone_is_refused() {
    settings_refused 'directory=%s/clone/deploy/compose/config\n' "which is saved"
}

long_settings_are_refused() {
    fresh || return 1
    head -c 4096 /dev/zero | tr '\0' '\n' >>"$compose/config/backup.conf"
    run_backup
    failed_cleanly && said "is larger than 4096 bytes"
}

linked_directory_is_refused() {
    fresh || return 1
    ln -s out "$case_dir/link"
    printf 'directory=%s/link\n' "$case_dir" >"$compose/config/backup.conf"
    run_backup
    failed_cleanly && said "must be a directory reached through no link"
}

directory_is_made() {
    fresh || return 1
    printf 'directory=%s/made\n' "$case_dir" >"$compose/config/backup.conf"
    run_backup
    succeeded && [[ "$(stat -c '%u %a' "$case_dir/made")" == "0 700" ]] || because "the directory was not made" || return 1
    printf 'directory=%s/absent/made\n' "$case_dir" >"$compose/config/backup.conf"
    run_backup
    [[ "$status" -eq 1 && ! -e "$case_dir/absent" ]] && said "its parent must exist"
}

# The state between the git pull of an upgrade and init.sh (19 lines and three seeds, or 7 and one), then a lost file. The last good backup must stay where it is.
missing_command_keys_are_refused() {
    local make
    for make in 'printf "%19s" "" | tr " " "\n" >command-keys.yaml; rm command_av_scan_seed command_deploy_seed command_shell_seed' 'printf "%7s" "" | tr " " "\n" >command-keys.yaml' \
        'rm command-keys.yaml' 'rm command*' 'mv command-keys.yaml x; ln -s x command-keys.yaml' 'printf "%2048s" "" >>command-keys.yaml'; do
        fresh || return 1
        (cd "$compose/secrets" && eval "$make")
        run_backup
        failed_cleanly && said 'no backup is made: secrets/command-keys.yaml does not hold the six command keys' && said 'from ./init.sh lab.example on' && ! grep -qE '^(docker|find .*/out)' "$case_dir/log" \
            && [[ -f "$case_dir/out/$OLD_BACKUP" ]] || because "$make" || return 1
    done
    for make in command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed; do
        fresh || return 1
        rm "$compose/secrets/$make"
        run_backup
        failed_cleanly && said "no backup is made: secrets/$make is missing" && ! grep -qE '^(docker|find .*/out)' "$case_dir/log" || because "$make" || return 1
    done
}

unfinished_installation_is_refused() {
    local make
    for make in 'rm install-done' ': >install-done' 'echo "host: -x" >install-done' 'chmod 0644 install-done' 'mv install-done x; ln -s x install-done' 'chown 1000 install-done'; do
        fresh || return 1
        (cd "$compose/secrets" && eval "$make")
        run_backup
        failed_cleanly && said "the installation is not finished" && ! grep -qE '^(docker|find .*/out)' "$case_dir/log" || because "$make" || return 1
    done
}

commit_in_clone() {
    git -C "$case_dir/clone" add -A && git -C "$case_dir/clone" commit -qm "$1"
}

local_commit_on_the_settings() {
    local published
    fresh || return 1
    published="$(git -C "$case_dir/clone" rev-parse HEAD)"
    echo 'a: 2' >"$compose/config/pg.yaml"
    commit_in_clone mine
    run_backup
    succeeded && open_backup || return 1
    grep -qx "clone_base $published" "$case_dir/clear/manifest" && grep -qx "clone_head $(git -C "$case_dir/clone" rev-parse HEAD)" "$case_dir/clear/manifest" || because "base or head is wrong" || return 1
    [[ ! -s "$case_dir/clear/clone.patch" ]] || because "the patch holds what config.tar holds" || return 1
    [[ "$(tar -xOf "$case_dir/clear/config.tar" config/pg.yaml)" == 'a: 2' ]]
}

local_commit_on_the_product() {
    fresh || return 1
    printf 'one\nmine\n' >"$case_dir/clone/product.txt"
    printf '\0\1\2' >"$case_dir/clone/binary"
    commit_in_clone mine
    echo three >>"$case_dir/clone/product.txt"
    echo x >"$case_dir/clone/stranger"
    run_backup
    succeeded && open_backup || return 1
    git clone -q "$case_dir/origin" "$case_dir/again"
    git -C "$case_dir/again" checkout -q "$(sed -n 's/^clone_base //p' "$case_dir/clear/manifest")" && git -C "$case_dir/again" apply --binary "$case_dir/clear/clone.patch" || because "the patch does not apply on base" || return 1
    cmp "$case_dir/again/product.txt" "$case_dir/clone/product.txt" && cmp "$case_dir/again/binary" "$case_dir/clone/binary" || return 1
    grep -qxF 'clone_change ?? stranger' "$case_dir/clear/manifest" && grep -qxF 'clone_change  M product.txt' "$case_dir/clear/manifest" || because "the changes are not named"
}

base_after_a_merge() {
    local newest
    fresh || return 1
    echo 'a: 2' >"$compose/config/pg.yaml"
    commit_in_clone mine
    sleep 1
    echo four >"$case_dir/origin/new.txt"
    git -C "$case_dir/origin" add -A && git -C "$case_dir/origin" commit -qm two
    newest="$(git -C "$case_dir/origin" rev-parse HEAD)"
    git -C "$case_dir/clone" pull -q --no-rebase --no-edit || return 1
    run_backup
    succeeded && open_backup || return 1
    grep -qx "clone_base $newest" "$case_dir/clear/manifest" || because "the base is not the newest published commit"
}

clone_without_a_remote() {
    fresh || return 1
    git -C "$case_dir/clone" remote remove origin
    run_backup
    failed_cleanly && said "is on a remote branch: nobody could fetch it again" && ! grep -q pg_dump "$case_dir/log" || return 1
    rm -rf "$case_dir/clone/.git" && : >"$case_dir/clone/.git"
    run_backup
    failed_cleanly && said "cannot be read (install from a clone)"
}

large_patch_is_refused() {
    fresh || return 1
    head -c 17000000 /dev/zero | tr '\0' a | fold -w 100 >>"$case_dir/clone/product.txt"
    run_backup
    failed_cleanly && said "by more than 16777216 bytes"
}

large_manifest_is_refused() {
    local i long
    fresh || return 1
    long="$(printf 'untracked%.0s' $(seq 1 10))"
    for i in $(seq 1 700); do : >"$case_dir/clone/$long$i"; done
    run_backup
    failed_cleanly && said "the manifest is larger than 65536 bytes"
}

other_image_is_said() {
    fresh || return 1
    echo "postgres:16@sha256:aa" >"$case_dir/image.postgres"
    run_backup
    succeeded && said "postgres runs postgres:16@sha256:aa, but compose.yaml names ostyr-postgres:local" && open_backup || return 1
    [[ "$(grep '^image_differs' "$case_dir/clear/manifest")" == "image_differs postgres postgres:16@sha256:aa ostyr-postgres:local" ]]
}

unfinished_files_are_removed() {
    local name left=".ostyr-ABCdef012.part .ostyr-ABCdef0123.part.keep .ostyr-ABCdef01234.part .ostyr-ABCdef0124.part .ostyr-ABCdef0125.part x.ostyr-ABCdef0123.part"
    killed_run '^dd of=./\.ostyr.*bs=1M' 2 0 || return 1
    printf half >"$case_dir/out/.ostyr-ABCdef0123.part"
    mkdir "$case_dir/out/.ostyr-ABCdef0124.part"
    ln -s "$OLD_BACKUP" "$case_dir/out/.ostyr-ABCdef0125.part"
    for name in .ostyr-ABCdef01234.part .ostyr-ABCdef012.part .ostyr-ABCdef0123.part.keep x.ostyr-ABCdef0123.part; do : >"$case_dir/out/$name"; done
    run_backup
    succeeded || return 1
    [[ "$(entries | tr ' ' '\n' | grep -v '^ostyr-' | xargs)" == "$left" ]] || because "directory holds $(entries)"
}

planted_name_is_refused() {
    fresh || return 1
    echo victim >"$case_dir/victim"
    ln -s "$case_dir/$1" "$case_dir/out/ostyr-20261224T000000Z.tar.age"
    hook '^date -u' 'echo 20261224T000000Z; exit 0'
    run_backup
    [[ "$status" -eq 1 && "$(cat "$case_dir/victim")" == victim && ! -e "$case_dir/none" && -L "$case_dir/out/ostyr-20261224T000000Z.tar.age" ]] && old_kept && nothing_left && said "exists already"
}

planted_names_are_refused() {
    planted_name_is_refused victim && planted_name_is_refused none
}

planted_part_is_not_followed() {
    fresh || return 1
    echo victim >"$case_dir/victim"
    hook '^dd of=./\.ostyr.*bs=1M' 'ln -s "$case_dir/victim" "${1#of=}"'
    run_backup
    [[ "$status" -eq 1 && "$(cat "$case_dir/victim")" == victim ]] && old_kept && said "File exists"
}

second_run_keeps_the_first() {
    local first digest
    good || return 1
    first="$(new_file)"
    digest="$(sha256sum "$first")"
    touch -d 2021-01-01 "$first"
    sleep 1
    run_backup
    succeeded && [[ "$(find "$case_dir/out" -name '*.tar.age' | wc -l)" -eq 3 ]] && sha256sum --quiet -c <<<"$digest" && [[ "$(stat -c %Y "$first")" == "$(date -d 2021-01-01 +%s)" ]]
}

missing_volume_is_refused() {
    fresh || return 1
    rm -r "$case_dir/volumes/intelstate"
    run_backup
    failed_cleanly && said "the volume intelstate cannot be read"
}

unmounted_volume_is_refused() {
    fresh || return 1
    echo 3 >"$case_dir/options"
    run_backup
    failed_cleanly && said "is on another disk that is not mounted"
}

unknown_volume_is_refused() {
    fresh || return 1
    mkdir "$case_dir/volumes/mine"
    run_backup
    failed_cleanly && said "this script does not know the volume mine, so it would not be saved" && ! grep -q pg_dump "$case_dir/log"
}

owner_files_are_saved() {
    fresh || return 1
    echo A=1 >"$compose/.env"
    echo 'services: {}' >"$compose/compose.override.yaml"
    run_backup
    succeeded && open_backup || return 1
    [[ "$(tar -tf "$case_dir/clear/config.tar" | grep -v '^config/' | sort | xargs)" == ".env compose.override.yaml compose.yaml" ]] || because "config.tar lacks a file of the owner" || return 1
    rm "$compose/.env"
    ln -s /etc/hostname "$compose/.env"
    run_backup
    [[ "$status" -eq 1 ]] && said ".env cannot be saved"
}

other_compose_files_are_refused() {
    local text
    for text in COMPOSE_FILE=compose.yaml:mine.yaml COMPOSE_PROJECT_NAME=mine 'export COMPOSE_FILE=mine.yaml' '  COMPOSE_FILE=mine.yaml'; do
        fresh || return 1
        echo "$text" >"$compose/.env"
        run_backup
        failed_cleanly && said ".env names other compose files" || because "$text" || return 1
    done
}

changed_secrets_wait() {
    fresh || return 1
    hook '^flock -w 30 9$' 'exec "$real" -n 9'
    exec 7>>"$compose/secrets/.lock"
    flock 7
    run_backup 7>&-
    exec 7>&-
    failed_cleanly && said "init.sh holds the lock"
}

# clone_refused <bash text run in deploy/compose> <text said>
clone_refused() {
    fresh || return 1
    (cd "$compose" && eval "$1")
    run_backup
    failed_cleanly && said "$2" && said "refused: nothing was changed" && ! grep -q '^docker' "$case_dir/log" || because "$1"
}

unsafe_clone_is_refused() {
    clone_refused 'chmod g+w config' "$work/case/clone/deploy/compose/config must be owned by root" && clone_refused 'chown 1000 config/backup.conf' "must be a file owned by root with one link" \
        && clone_refused 'ln config/backup.conf other' "must be a file owned by root with one link" && clone_refused 'rm config/backup.conf; mkfifo -m 0600 config/backup.conf' "is not a regular file" && clone_refused 'mv config/backup.conf x; ln -s ../x config/backup.conf' "is not a regular file" \
        && clone_refused 'mv config x; ln -s x config' "is not a real directory" && clone_refused 'rm config/backup.conf' "backup.conf is missing" \
        && clone_refused 'chmod o+w ../..' "must be owned by root" || return 1
    fresh || return 1
    mv "$case_dir/clone" "$case_dir/a clone"
    compose="$case_dir/a clone/deploy/compose"
    run_backup
    failed_cleanly && said "must hold only letters" && ! grep -q '^docker' "$case_dir/log"
}

unsafe_state_is_refused() {
    local make
    for make in 'chmod 0770 lib' 'install -d -o 1000 lib/work' 'install -d -m 0777 run' 'mv lib x; ln -s x lib' 'rm -r lib; : >lib; chmod 0600 lib'; do
        fresh || return 1
        (cd "$case_dir" && eval "$make")
        run_backup
        [[ "$status" -eq 1 ]] && no_new_file && said "refused: nothing was changed" && ! grep -q '^docker' "$case_dir/log" || because "$make" || return 1
    done
    fresh || return 1
    mkdir "$case_dir/elsewhere"
    echo keep >"$case_dir/elsewhere/keep"
    ln -s "$case_dir/elsewhere" "$case_dir/lib/work"
    run_backup
    [[ "$status" -eq 1 && -s "$case_dir/elsewhere/keep" ]] && old_kept && no_new_file && said "work exists and is not a real directory"
}

missing_age_is_named() {
    fresh || return 1
    mkdir "$case_dir/upper" "$case_dir/overlay"
    mv "$work/bin/age" "$work/age-wrapper"
    status=0
    unshare --mount --propagation private /bin/bash -p -c 'mount -t overlay -o "lowerdir=/usr/bin,upperdir=$2/upper,workdir=$2/overlay" none /usr/bin && rm /usr/bin/age && exec "$1"' _ "$compose/backup.sh" "$case_dir" >"$case_dir/stdout" 2>"$case_dir/stderr" </dev/null || status=$?
    mv "$work/age-wrapper" "$work/bin/age"
    failed_cleanly && said "age is not installed (apt install age)"
}

# strange_volume <answer of Docker for the volume state>
strange_volume() {
    fresh || return 1
    ln -s volumes/state "$case_dir/link"
    hook '^docker volume inspect .*ostyr_state$' "echo \"$1 0\"; exit 0"
    run_backup
    failed_cleanly && said "the volume state is not a directory of this host"
}

strange_volumes_are_refused() {
    strange_volume "volumes/state" && strange_volume "$work/case/link" && strange_volume "$work/case/none" && strange_volume "$work/case/uptime"
}

planted_lock_is_refused() {
    local make
    for make in 'mv .lock x; ln -s x .lock' 'chmod g+w .lock' 'chmod g+w .' 'chown 1000 .lock'; do
        fresh || return 1
        (cd "$compose/secrets" && eval "$make")
        run_backup
        failed_cleanly && said "the secrets cannot be read" && ! grep -q '^flock -w' "$case_dir/log" || because "$make" || return 1
    done
}

moved_directory_is_refused() {
    fresh || return 1
    hook '^docker unpause' 'mv "$case_dir/out" "$case_dir/out2"; ln -s out2 "$case_dir/out"'
    run_backup
    [[ "$status" -eq 1 && "$(find "$case_dir/out2" -mindepth 1 | wc -l)" -eq 1 ]] && said "was moved during the run"
}

encryption_has_a_limit() {
    fresh || return 1
    hook '^mkfifo ' 'echo "8200.00 0" >"$case_dir/uptime"'
    run_backup
    failed_cleanly && said "nothing was encrypted (the step 'encryption' reached its limit of 7200 s)"
}

silent_tar_is_refused() {
    fresh || return 1
    hook '^tar --create --totals --numeric' 'exec "$real" "$@" 2>/dev/null'
    run_backup
    failed_cleanly && said "tar did not say how much it wrote"
}

# docker_silent_in_the_pause: the look at the running services fails once they are paused; it must not read as "none runs".
docker_silent_in_the_pause() {
    fresh || return 1
    hook '^docker ps -q --no-trunc --filter status=running' "if grep -q '^docker pause' \"\$case_dir/log\"; then exit 1; fi"
    run_backup
    failed_cleanly && said "Docker gave no answer during the pause"
}

# earlier <number> [<bytes>]: that many files this server wrote before, each with its digest file and its line in the register.
earlier() {
    local i name key
    key="$(sha256sum <"$case_dir/etc/recipient")"
    for ((i = 1; i <= $1; i++)); do
        name="$(printf 'ostyr-2021%04dT000000Z.tar.age' "$i")"
        head -c "${2:-1000}" /dev/zero >"$case_dir/out/$name"
        echo "digest $name" >"$case_dir/out/$name.sha256"
        printf '%s %s %064d %s\n' "$name" "${2:-1000}" "$i" "${key%% *}" >>"$case_dir/lib/written"
    done
    chmod 0600 "$case_dir/lib/written"
}

# kept: the files of this server that are there, by the four digits earlier gives them, and "new" for each other one.
kept() {
    find "$case_dir/out" -maxdepth 1 -name 'ostyr-*.tar.age' ! -name "$OLD_BACKUP" -printf '%f\n' | sed -E 's/^ostyr-2021([0-9]{4})T000000Z.tar.age$/\1/; s/^ostyr-.*/new/' | sort | xargs
}

kept_is() {
    [[ "$(kept)" == "$1" ]] || because "kept: $(kept), not $1 (status $status): $(tail -n 2 "$case_dir/stderr" | tr '\n' '|')"
}

# with_keep <number> <earlier files> [<bytes>]
with_keep() {
    fresh || return 1
    echo "keep=$1" >>"$compose/config/backup.conf"
    [[ "$2" -eq 0 ]] || earlier "${@:2}"
}

# register_is_whole: one line for each file of this server that is there, none lost, and no digest file without its file.
register_is_whole() {
    local file
    for file in "$case_dir"/out/ostyr-*.tar.age; do
        [[ "$file" == */"$OLD_BACKUP" ]] || grep -qxE "${file##*/} $(stat -c %s "$file") [0-9a-f]{64} [0-9a-f]{64}" "$case_dir/lib/written" || because "the register has no line for ${file##*/}" || return 1
    done
    for file in "$case_dir"/out/ostyr-*.sha256; do
        [[ -e "${file%.sha256}" ]] || because "${file##*/} is alone" || return 1
    done
}

# new_stamp: the new backup counts as made, whatever became of the old ones.
new_stamp() {
    grep -q "$(basename "$(new_file)")" "$case_dir/lib/last-success" || because "the stamp is not that of the new file"
}

old_files_go() {
    local file line key
    with_keep 3 3 || return 1
    run_backup
    succeeded && kept_is "0002 0003 new" && register_is_whole && nothing_left && said "removed ostyr-20210001T000000Z.tar.age, beyond the 3 that are kept" && said "1 files of $case_dir/out have the name of a backup and are not in the register of this server" || return 1
    [[ "$(cat "$case_dir/out/$OLD_BACKUP")" == old && "$(wc -l <"$case_dir/lib/written")" -eq 3 && "$(stat -c %u:%a:%h "$case_dir/lib/written")" == 0:600:1 ]] || because "the register or a file of someone else is wrong" || return 1
    file="$(new_file)"
    key="$(sha256sum <"$case_dir/etc/recipient")"
    line="${file##*/} $(stat -c %s "$file") $(sha256sum <"$file" | cut -d' ' -f1) ${key%% *}"
    [[ "$(tail -n 1 "$case_dir/lib/written")" == "$line" ]] || because "the last line of the register is not the new file" || return 1
    ! grep -qF "${key%% *}" "$case_dir/stdout" "$case_dir/stderr" "$case_dir/log" || because "the digest of the recipient is shown"
}

seven_are_kept() {
    fresh && earlier 7 || return 1
    run_backup
    succeeded && kept_is "0002 0003 0004 0005 0006 0007 new"
}

# run_at <time>: a run on a clock that says so.
run_at() {
    hook '^date -u' "echo $1; exit 0"
    run_backup
    unhook
    succeeded
}

two_servers_share_a_directory() {
    local i server
    with_keep 2 0 || return 1
    mv "$case_dir/lib" "$case_dir/lib.1"
    install -d -m 0700 "$case_dir/lib.2"
    printf 'planted' >"$case_dir/out/ostyr-19990101T000000Z.tar.age"
    for i in 1 2 3 4 5; do
        for server in 1 2; do
            mv "$case_dir/lib.$server" "$case_dir/lib"
            run_at "2026120${i}T00000${server}Z" || return 1
            mv "$case_dir/lib" "$case_dir/lib.$server"
        done
    done
    [[ "$(find "$case_dir/out" -name 'ostyr-*.age' -printf '%f\n' | sort | xargs)" == "ostyr-19990101T000000Z.tar.age $OLD_BACKUP ostyr-20261204T000001Z.tar.age ostyr-20261204T000002Z.tar.age ostyr-20261205T000001Z.tar.age ostyr-20261205T000002Z.tar.age" ]] \
        || because "the directory holds $(entries)"
}

clock_decides_nothing() {
    local time
    with_keep 2 0 || return 1
    for time in 20990101T000000Z 20990102T000000Z 20990103T000000Z 20261224T000000Z 20261225T000000Z 20261226T000000Z; do run_at "$time" || return 1; done
    [[ "$(find "$case_dir/out" -name 'ostyr-2[0-9]*.age' ! -name "$OLD_BACKUP" -printf '%f\n' | sort | xargs)" == "ostyr-20261225T000000Z.tar.age ostyr-20261226T000000Z.tar.age" ]] || because "after a clock ahead: $(entries)" || return 1
    with_keep 2 0 || return 1
    for time in 20261224T000000Z 20261225T000000Z 20251226T000000Z 20261227T000000Z; do run_at "$time" || return 1; done
    [[ "$(find "$case_dir/out" -name 'ostyr-2[0-9]*.age' ! -name "$OLD_BACKUP" -printf '%f\n' | sort | xargs)" == "ostyr-20251226T000000Z.tar.age ostyr-20261227T000000Z.tar.age" ]] || because "after a clock set back: $(entries)"
}

# register_refused <bash text run in lib>: nothing is removed and the register stays as it is, but the backup is made.
register_refused() {
    local before
    with_keep 2 4 || return 1
    (cd "$case_dir/lib" && eval "$1")
    before="$(sha256sum <"$case_dir/lib/written")"
    run_backup
    [[ "$status" -eq 1 && "$(sha256sum <"$case_dir/lib/written")" == "$before" ]] && kept_is "0001 0002 0003 0004 new" && new_stamp && nothing_left \
        && said "$case_dir/lib/written is not the register this script writes: the backup $(basename "$(new_file)") is good, and no old file is removed" || because "$1"
}

odd_registers_are_refused() {
    local make
    for make in 'echo x >>written' 'sed -i "2s/ 1000 / 01000 /" written' 'sed -n 1p written >>written' 'sed -i "1s|^|../|" written' 'sed -i "1s|^|./|" written' 'sed -i "1s/^/ /" written' 'sed -i "1s/\$/ x/" written' 'sed -i "1s/ [0-9a-f]*\$//" written' 'sed -i "1s/ostyr-/-rf-/" written' \
        'printf "\n" >>written' 'truncate -s -1 written' 'printf "\0" >>written' 'chmod 0640 written' 'chown 1000 written' 'ln written other' 'mv written x; ln -s x written' 'head -c 200001 /dev/zero >written' \
        'awk '"'"'NR == 1 {for (i = 1; i <= 997; i++) {$1 = sprintf("ostyr-2019%04dT000000Z.tar.age", i); print}} {$1 = $1}'"'"' written >x; cat x >>written'; do
        register_refused "$make" || return 1
    done
}

# lines_without_files <number>: lines whose files are gone, after the first one.
lines_without_files() {
    awk -v count="$1" '{print} NR == 1 {for (i = 1; i <= count; i++) {$1 = sprintf("ostyr-2019%04dT000000Z.tar.age", i); print}}' "$case_dir/lib/written" >"$case_dir/longer"
    cat "$case_dir/longer" >"$case_dir/lib/written"
}

full_register_gives_up_what_is_gone() {
    with_keep 2 2 || return 1
    lines_without_files 998
    run_backup
    succeeded && kept_is "0002 new" && said "997 files of the register are no longer in $case_dir/out" && [[ "$(wc -l <"$case_dir/lib/written")" -eq 999 ]] && ! grep -q '^ostyr-20190001T' "$case_dir/lib/written" && grep -q '^ostyr-20190002T' "$case_dir/lib/written" || because "$(wc -l <"$case_dir/lib/written") lines" || return 1
    with_keep 60 1000 1 || return 1
    run_backup
    [[ "$status" -eq 1 && "$(kept | wc -w)" -eq 1001 && "$(wc -l <"$case_dir/lib/written")" -eq 1000 ]] && new_stamp && said "written is full: 1000 files of this server are in $case_dir/out: the backup"
}

name_of_a_gone_file_comes_back() {
    with_keep 2 1 || return 1
    rm "$case_dir"/out/ostyr-20210001T*
    run_at 20210001T000000Z && [[ "$(grep -c '^ostyr-20210001T' "$case_dir/lib/written")" -eq 1 ]] && run_at 20261226T000000Z
}

# not_counted <bash text run in out>: of three files one is not as it was written; with keep=3 the new file makes three, so nothing goes.
not_counted() {
    with_keep 3 3 || return 1
    (cd "$case_dir/out" && eval "$1")
    run_backup
    succeeded && register_is_there 4 && [[ -e "$case_dir/out/ostyr-20210001T000000Z.tar.age" && -e "$case_dir/out/ostyr-20210003T000000Z.tar.age" ]] && said "1 files of the register are $2" || because "$1"
}

register_is_there() {
    [[ "$(wc -l <"$case_dir/lib/written")" -eq "$1" ]] || because "the register has $(wc -l <"$case_dir/lib/written") lines, not $1"
}

spoiled_files_are_not_counted() {
    local file=ostyr-20210002T000000Z.tar.age
    not_counted ": >$file" "not as they were written" && not_counted "echo x >>$file" "not as they were written" && not_counted "ln $file other" "not as they were written" && not_counted "rm $file" "no longer in" \
        && not_counted "rm $file; ln -s 0123456789 $file; sed -i '2s/ 1000 / 10 /' ../lib/written" "not as they were written" \
        && not_counted "rm $file; mkfifo $file; sed -i '2s/ 1000 / 1 /; 2s/ 1 / 1 /' ../lib/written" "not as they were written"
}

files_of_another_key_stay() {
    local i
    with_keep 2 3 || return 1
    age-keygen -o "$case_dir/key2" 2>/dev/null
    chmod 0600 "$case_dir/etc/recipient"
    age-keygen -y "$case_dir/key2" >"$case_dir/etc/recipient"
    chmod 0400 "$case_dir/etc/recipient"
    for i in 1 2 3 4; do run_at "2026120${i}T000000Z" && said "3 backups are for an earlier key: they are not counted and never removed" || return 1; done
    kept_is "0001 0002 0003 new new"
}

# small_file_removes_nothing: the largest of the old files is the oldest, then one in the middle.
small_file_removes_nothing() {
    local size name position extra
    with_keep 2 3 || return 1
    run_backup
    succeeded && kept_is "0003 new" || return 1
    size="$(stat -c %s "$(new_file)")"
    for position in 1 2; do
        name="ostyr-2021000${position}T000000Z.tar.age"
        for extra in 1 0; do
            with_keep 2 3 || return 1
            truncate -s $((2 * size + extra)) "$case_dir/out/$name"
            sed -i "${position}s/ 1000 / $((2 * size + extra)) /" "$case_dir/lib/written"
            run_backup
            succeeded || return 1
            [[ "$(stat -c %s "$(new_file)")" -eq "$size" ]] || because "the size of a backup is not steady" || return 1
            if [[ "$extra" -eq 1 ]]; then
                kept_is "0001 0002 0003 new" && said "the new backup is less than half the size of $name: no old file is removed; if that is right, remove the old ones by hand" || return 1
            else
                kept_is "0003 new" || return 1
            fi
        done
    done
}


two_at_most_go_in_a_run() {
    with_keep 2 6 || return 1
    run_at 20261201T000000Z && kept_is "0003 0004 0005 0006 new" && said "3 more files are beyond the 2 that are kept: a run removes 2 at most" || return 1
    run_at 20261202T000000Z && run_at 20261203T000000Z && kept_is "new new new" && run_at 20261204T000000Z && kept_is "new new" && register_is_whole
}

# cut_at <TERM or KILL> <regex> <how far the script is above the program>: a run of three files with keep=2 is cut there; the next one puts everything right.
cut_at() {
    with_keep 2 2 || return 1
    hook "$2" "kill -$1 \"\$(script_pid $3)\"; /usr/bin/sleep $([[ $1 == TERM ]] && echo 3 || echo 0); exit 1"
    run_backup
    unhook
    [[ "$status" -eq $([[ $1 == TERM ]] && echo 1 || echo 137) ]] || because "$1 at $2: status $status" || return 1
    register_is_whole || because "$1 at $2" || return 1
    sleep 1
    run_backup
    succeeded && [[ "$(kept | wc -w)" -eq 2 ]] && register_is_whole && nothing_left || because "after $1 at $2: $(kept)"
}

cut_runs_go_on() {
    local signal
    for signal in KILL TERM; do
        cut_at "$signal" '^sync -- .*/written.new$' 1 && cut_at "$signal" '^mv -T -- .*/written.new ' 0 && cut_at "$signal" '^mv -T -- ./\.ostyr.*\.tar\.age$' 1 && cut_at "$signal" '^mv -T -- ./\.ostyr.*\.sha256$' 1 \
            && cut_at "$signal" '^sync -- \.$' 1 && cut_at "$signal" '^mv -T -- .*/last-success.new ' 0 && cut_at "$signal" '^find \. ' 3 && cut_at "$signal" '^rm -f -- ./ostyr' 1 || return 1
    done
    for signal in '^sync -- \.$' '^mv -T -- .*/written.new '; do
        cut_after_the_removal "$signal" || return 1
    done
}

# cut_after_the_removal <regex>: the old file is gone and its line is still there.
cut_after_the_removal() {
    local above=1
    [[ "$1" == *sync* ]] || above=0
    with_keep 2 2 || return 1
    hook "$1" "if grep -q '^rm -f -- ./ostyr' \"\$case_dir/log\"; then kill -KILL \"\$(script_pid $above)\"; exit 1; fi"
    run_backup
    unhook
    [[ "$status" -eq 137 ]] && kept_is "0002 new" && register_is_there 3 && new_stamp || because "$1" || return 1
    sleep 1
    run_backup
    succeeded && kept_is "new new" && said "1 files of the register are no longer in" && register_is_whole
}

stamp_comes_before_the_removal() {
    local -a lines
    local i
    with_keep 2 2 || return 1
    run_backup
    succeeded || return 1
    lines=("$(line_of '^sync -- .*/last-success.new$')" "$(line_of '^mv -T -- .*/last-success$')" "$(line_of '^find \. ')" "$(line_of '^rm -f -- ./ostyr-20210001T000000Z.tar.age.sha256 ./ostyr-20210001T000000Z.tar.age$')" "$(last_line_of '^sync -- \.$')" "$(last_line_of '^mv -T -- .*/written.new ')")
    for ((i = 0; i < ${#lines[@]}; i++)); do
        [[ -n "${lines[$i]}" ]] && ((i == 0 || lines[i] > lines[i - 1])) || because "step $i of the removal is out of its place: ${lines[*]}" || return 1
    done
    limit_of 300 'rm -f -- ./ostyr'
}

# removal_fails <hook on rm or sync> <bash text>: one of two files cannot be removed; the other goes, the backup stays good.
removal_fails() {
    with_keep 2 3 || return 1
    echo victim >"$case_dir/victim"
    hook "$1" "$2"
    run_backup
    unhook
    [[ "$status" -eq 1 && "$(cat "$case_dir/victim")" == victim ]] && new_stamp && said "error: the backup $(basename "$(new_file)") is good; ostyr-20210001T000000Z.tar.age could not be removed" && grep -q '^ostyr-20210001T' "$case_dir/lib/written" \
        && [[ ! -e "$case_dir/out/ostyr-20210002T000000Z.tar.age" ]] && said "removed ostyr-20210002T000000Z.tar.age" || because "$2: $(kept)"
}

failed_removal_is_named() {
    local at='^rm -f -- ./ostyr-20210001T' file=ostyr-20210001T000000Z.tar.age
    removal_fails "$at" 'exit 1' && removal_fails "$at" 'echo "Read-only file system" >&2; exit 1' && removal_fails "$at" "/usr/bin/rm $file; mkdir $file; echo keep >$file/keep" && [[ -s "$case_dir/out/$file/keep" ]] \
        && removal_fails "$at" "/usr/bin/rm $file.sha256; mkdir $file.sha256; echo keep >$file.sha256/keep" && [[ -s "$case_dir/out/$file.sha256/keep" ]] \
        && removal_fails '^sync -- \.$' "if [ \"\$(grep -c '^rm -f -- ./ostyr' \"\$case_dir/log\")\" -eq 1 ]; then exit 1; fi" || return 1
    with_keep 2 2 || return 1
    hook '^mv -T -- .*/written.new ' "if grep -q '^rm -f -- ./ostyr' \"\$case_dir/log\"; then exit 1; fi"
    run_backup
    [[ "$status" -eq 1 ]] && new_stamp && said "written cannot be written"
}

# swapped_in_the_window <bash text run in out>: the owner of the directory changes a name between the look and the removal.
swapped_in_the_window() {
    with_keep 2 2 || return 1
    echo victim >"$case_dir/victim"
    hook '^rm -f -- ./ostyr' "/usr/bin/rm ostyr-20210001T000000Z.tar.age; $1"
    run_backup
    unhook
    succeeded && [[ "$(cat "$case_dir/victim")" == victim && ! -e "$case_dir/out/ostyr-20210001T000000Z.tar.age" && ! -L "$case_dir/out/ostyr-20210001T000000Z.tar.age" ]] || because "$1"
}

window_harms_nobody_else() {
    swapped_in_the_window 'ln -s ../victim ostyr-20210001T000000Z.tar.age' && swapped_in_the_window 'ln ../victim ostyr-20210001T000000Z.tar.age' || return 1
    with_keep 2 2 || return 1
    hook '^rm -f -- ' 'if [[ $line == *ostyr-2021* ]]; then mv "$case_dir/out" "$case_dir/moved"; mkdir "$case_dir/out"; echo victim >"$case_dir/out/ostyr-20210001T000000Z.tar.age"; fi'
    run_backup
    [[ "$(cat "$case_dir/out/ostyr-20210001T000000Z.tar.age")" == victim && ! -e "$case_dir/moved/ostyr-20210001T000000Z.tar.age" ]] || because "a file of another directory was removed"
}

lost_files_are_no_reason() {
    with_keep 2 3 || return 1
    hook '^mv -T -- .*/last-success.new ' 'echo x >>"$(ls "$case_dir"/out/ostyr-202[2-9]*.age)"'
    run_backup
    [[ "$status" -eq 1 ]] && kept_is "0001 0002 0003 new" && new_stamp && said "is no longer as it was written: no old file is removed" || return 1
    with_keep 2 3 || return 1
    hook '^find \. ' 'exit 1'
    run_backup
    [[ "$status" -eq 1 ]] && kept_is "0001 0002 0003 new" && new_stamp && said "cannot be listed"
}

taken_name_is_seen() {
    fresh || return 1
    hook '^mv -T -- ./\.ostyr.*\.tar\.age$' '"$real" "$@"; echo x >x; /usr/bin/mv x "$4"; exit 0'
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && said "is not the file that was written: someone else writes in this directory"
}

unwritten_register_is_no_success() {
    fresh || return 1
    hook '^sync -- .*/written.new$' 'echo "No space left on device" >&2; exit 1'
    run_backup
    failed_cleanly && said "written cannot be written"
}

only_backup_is_never_named_for_removal() {
    with_keep 2 1 || return 1
    hook '^df ' "printf 'Avail\n1\n'; exit 0"
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && ! grep -qE 'remove the oldest|lower keep|0001T' "$case_dir/stderr" \
        && said "; the only backup of this server is there: keep it. Remove what Docker left from building (sudo docker image prune -f, then sudo docker builder prune -f), or give the server a larger disk"
}

full_directory_says_the_way_out() {
    local result=0
    with_keep 2 4 || return 1
    hook '^df ' "printf 'Avail\n1\n'; exit 0"
    run_backup
    [[ "$status" -eq 1 ]] && old_kept && kept_is "0001 0002 0003 0004" && ! grep -q pg_dump "$case_dir/log" && said "; 4 backups of this server hold 4000 bytes there; remove the oldest by hand (ostyr-20210001T000000Z.tar.age), then lower keep" || return 1
    unhook
    mkdir "$case_dir/other"
    mount -t tmpfs -o mode=0700,size=64m none "$case_dir/other"
    mv "$case_dir"/out/ostyr-2021* "$case_dir/other/"
    printf 'directory=%s/other\nkeep=2\n' "$case_dir" >"$compose/config/backup.conf"
    hook '^df .*/other$' "printf 'Avail\n1\n'; exit 0"
    run_backup
    [[ "$status" -eq 1 && "$(find "$case_dir/other" -name '*.age' | wc -l)" -eq 4 ]] && said "; 4 backups of this server hold 4000 bytes there; remove the oldest by hand (ostyr-20210001T000000Z.tar.age), then lower keep" || result=1
    hook '^df .*/lib/work$' "printf 'Avail\n1\n'; exit 0"
    run_backup
    [[ "$status" -eq 1 ]] && ! grep -q 'backups of this server hold' "$case_dir/stderr" || because "the work directory is on another disk, but the backups are named" || result=1
    umount "$case_dir/other"
    return "$result"
}

# with_disk <keep> <earlier files>: directory is on a disk of its own, seen a second time in mirror.
with_disk() {
    fresh || return 1
    mkdir "$case_dir/nas" "$case_dir/mirror"
    mount -t tmpfs -o mode=0700,size=64m none "$case_dir/nas"
    mount --make-private "$case_dir/nas"
    mount --bind "$case_dir/nas" "$case_dir/mirror"
    mkdir -m 0700 "$case_dir/nas/ostyr"
    [[ "$2" -eq 0 ]] || earlier "$2"
    find "$case_dir/out" -name 'ostyr-2021*' -exec mv -t "$case_dir/nas/ostyr" {} +
    printf 'directory=%s/nas/ostyr\nkeep=%s\nmount_point=%s/nas\n' "$case_dir" "$1" "$case_dir" >"$compose/config/backup.conf"
}

drop_disks() {
    local i
    unhook
    for i in 1 2 3; do umount -l "$case_dir/nas" 2>/dev/null || true; done
    umount -l "$case_dir/mirror" 2>/dev/null || true
    umount -l "$case_dir/nas/ostyr" 2>/dev/null || true
}

# disk_goes <regex> <bash text> <text said>: what happens to the disk before the program that matches; nothing reaches the disk below.
disk_goes() {
    local result=0
    with_disk 2 3 || return 1
    hook "$1" "$2"
    run_backup
    [[ "$status" -eq 1 ]] && said "$3" || result=1
    [[ "$(find "$case_dir/mirror/ostyr" -name 'ostyr-2021*.age' | wc -l)" -eq 3 ]] || because "an old file was removed ($1)" || result=1
    drop_disks
    [[ -z "$(find "$case_dir/nas" -mindepth 1)" ]] || because "something was written on the disk below" || result=1
    return "$result"
}

readonly SECOND_DISK='mount -t tmpfs -o mode=0700,size=64m none "$case_dir/nas"; mkdir -m 0700 "$case_dir/nas/ostyr"'

absent_disk_is_refused() {
    local text
    with_disk 2 0 || return 1
    drop_disks
    run_backup
    failed_cleanly && said "the disk of $case_dir/nas is not mounted" && [[ -z "$(find "$case_dir/nas" -mindepth 1)" ]] || because "the directory was made on the disk below" || return 1
    mkdir "$case_dir/nas/ostyr"
    : >"$case_dir/nas/ostyr/.ostyr-ABCdef0123.part"
    run_backup
    failed_cleanly && said "the disk of $case_dir/nas is not mounted" && [[ -e "$case_dir/nas/ostyr/.ostyr-ABCdef0123.part" ]] || because "a file of the disk below was removed" || return 1
    for text in 'echo autofs; exit 0' 'echo "No such device" >&2; exit 1'; do
        with_disk 2 0 || return 1
        hook '^stat -f ' "$text"
        run_backup
        drop_disks
        failed_cleanly && said "the disk of $case_dir/nas is not mounted" || because "$text" || return 1
    done
}

mounted_disk_is_used() {
    local result=0
    with_disk 2 3 || return 1
    run_backup
    succeeded && nothing_left && [[ "$(find "$case_dir/mirror/ostyr" -name 'ostyr-*.age' | wc -l)" -eq 2 ]] && ! grep -q 'copy it elsewhere' "$case_dir/stderr" || result=1
    drop_disks
    with_disk 2 0 || return 1
    sed -i "s|^mount_point=.*|mount_point=$case_dir/nas/ostyr|" "$compose/config/backup.conf"
    mount -t tmpfs -o mode=0700,size=64m none "$case_dir/nas/ostyr"
    run_backup
    succeeded || result=1
    umount -l "$case_dir/nas/ostyr"
    drop_disks
    return "$result"
}

# disk_leaves_before_the_encryption: only the first of the three looks can see it before a byte is written.
disk_leaves_before_the_encryption() {
    disk_goes '^ip ' 'umount -l "$case_dir/nas"' "the disk of $case_dir/nas is not mounted" && ! grep -q '^dd of=' "$case_dir/log" || return 1
    disk_goes '^ip ' "$SECOND_DISK" "the disk of $case_dir/nas was changed during the run" && ! grep -q '^dd of=' "$case_dir/log"
}

disk_leaves_before_the_name() {
    disk_goes '^sha256sum -- ./\.ostyr' 'umount -l "$case_dir/nas"' "the disk of $case_dir/nas is not mounted" && old_stamp && disk_goes '^sha256sum -- ./\.ostyr' "$SECOND_DISK" "$case_dir/nas/ostyr was changed during the run" && old_stamp
}

disk_leaves_before_the_removal() {
    disk_goes '^mv -T -- .*/last-success.new ' 'umount -l "$case_dir/nas"' "the disk of $case_dir/nas is not mounted" && ! grep -qx old "$case_dir/lib/last-success" && disk_goes '^mv -T -- .*/last-success.new ' "$SECOND_DISK" "$case_dir/nas/ostyr was changed during the run" && ! grep -qx old "$case_dir/lib/last-success"
}

old_stamp() {
    [[ "$(cat "$case_dir/lib/last-success")" == old ]] || because "the stamp was changed"
}

odd_mount_points_are_refused() {
    local result=0
    settings_refused 'directory=%s/out\nmount_point=/etc\n' "mount_point must be empty, directory itself or one of its parents" && settings_refused 'directory=%s/out\nmount_point=/\n' "mount_point must be empty" && settings_refused 'directory=%s/out\nmount_point=$(id)\n' "mount_point must be empty" || return 1
    fresh || return 1
    printf 'directory=%s/out\nmount_point=%s/o\n' "$case_dir" "$case_dir" >"$compose/config/backup.conf"
    run_backup
    failed_cleanly && said "mount_point must be empty" || return 1
    with_disk 2 0 || return 1
    ln -s nas "$case_dir/link"
    printf 'directory=%s/link/ostyr\nmount_point=%s/link\n' "$case_dir" "$case_dir" >"$compose/config/backup.conf"
    run_backup
    failed_cleanly && said "mount_point must exist and be reached through no link" || result=1
    printf 'directory=%s/nas/ostyr\nmount_point=%s/nas\n' "$case_dir" "$case_dir" >"$compose/config/backup.conf"
    mount -t tmpfs -o mode=0700,size=64m none "$case_dir/nas/ostyr"
    run_backup
    failed_cleanly && said "is not on the disk of $case_dir/nas: another disk is mounted between them" || result=1
    umount "$case_dir/nas/ostyr"
    drop_disks
    return "$result"
}

caller_is_checked() {
    fresh || return 1
    run_backup --other
    [[ "$status" -eq 1 ]] && said "usage: backup.sh [--key | --install | --check | --unpause]" || return 1
    status=0
    setpriv --reuid 65534 --regid 65534 --clear-groups "$compose/backup.sh" >"$case_dir/stdout" 2>"$case_dir/stderr" || status=$?
    [[ "$status" -eq 1 ]] && said "run as root" || return 1
    status=0
    env COMPOSE_FILE=evil DOCKER_HOST=evil "$compose/backup.sh" >"$case_dir/stdout" 2>"$case_dir/stderr" || status=$?
    succeeded && ! grep -q evil "$case_dir/docker.env" || because "the environment of the caller reached Docker" || return 1
    status=0
    env OSTYR_BACKUP_CLEAN=1 LC_ALL=en_US.UTF-8 "$compose/backup.sh" --unpause >"$case_dir/stdout" 2>"$case_dir/stderr" || status=$?
    succeeded && grep -qx LC_ALL=C "$case_dir/docker.env" || because "the language of the caller reached the script"
}

run_checks() {
    setup
    expect good_run good_run
    expect manifest manifest_facts
    expect left_out left_out_is_said
    expect order order_is_kept
    expect fail_dump step_fails '^docker exec .*pg_dump .*zitadel$' "the dump of the database zitadel failed"
    expect fail_dump_late docker_lies '^docker exec .*pg_dump .*ostyr$'
    expect fail_pause step_fails '^docker pause' "the services cannot be paused"
    expect fail_volume step_lies '^tar --create --totals --sparse .*volume-state.tar'
    expect fail_secrets step_lies '^tar .* secrets$'
    expect fail_config step_lies '^tar .* config compose.yaml$'
    expect fail_digests step_lies '^find config'
    expect fail_patch step_lies '^git .* diff '
    expect fail_restore_check docker_lies '^docker exec .*pg_restore'
    expect fail_tar_check step_lies '^tar --list .*volume-state.tar'
    expect fail_member_digest digest_lies member "cannot be made"
    expect fail_recipient_digest digest_lies recipient "there is no usable backup key"
    expect fail_outer_tar step_lies '^tar --create --totals --numeric'
    expect fail_age_trial step_fails '^age -R' "age refuses the recipient"
    expect fail_age late_age_is_heard
    expect fail_tee step_lies '^tee '
    expect fail_dd step_lies '^dd of=./.ostyr.*bs=1M'
    expect fail_stream_digest step_lies '^sha256sum .*/stream$'
    expect fail_read_size step_lies '^stat -c %s -- ./.ostyr'
    expect fail_read_again step_lies '^sha256sum -- ./.ostyr'
    expect fail_rename step_fails '^mv -T -- ./.ostyr.*\.tar\.age$' "the file cannot be given its name"
    expect fail_digest_file digest_file_fails
    expect fail_postgres step_fails '^docker ps -q .*service=postgres' "Docker gave no answer"
    expect fail_writers step_fails '^docker ps -q .*status=running' "Docker gave no answer"
    expect fail_databases docker_lies '^docker exec .*datname'
    expect fail_database_size docker_lies '^docker exec .*pg_database_size'
    expect fail_images_list docker_lies '^docker ps -q --no-trunc --filter label=com.docker.compose.project=ostyr$'
    expect fail_inspect docker_lies '^docker inspect .*Config.Image'
    expect fail_mounts_list docker_lies '^docker ps -a -q'
    expect fail_product docker_lies '^docker compose .*compose.yaml config$'
    expect fail_mounts docker_lies '^docker inspect .*Mounts'
    expect fail_other_pause docker_lies '^docker ps --format .*status=paused'
    expect fail_unfinished_files step_lies '^find .*-regex'
    expect fail_compose docker_lies '^docker compose .*[*] config$'
    expect fail_volumes_list docker_lies '^docker compose .*volumes$'
    expect fail_volume_inspect docker_lies '^docker volume inspect .*ostyr_state$'
    expect fail_df step_lies '^df '
    expect fail_du step_fails '^du ' "cannot be measured"
    expect fail_addresses step_lies '^ip '
    expect fail_status step_lies '^git .*status'
    expect fail_head step_lies '^git .*rev-parse'
    expect fail_history step_lies '^git .*rev-list --boundary'
    expect vanished_file vanished_file_is_no_error
    expect short_output short_output_is_refused
    expect changed_file changed_file_is_refused
    expect cut_dump cut_dump_is_refused
    expect cut_archive cut_archive_is_refused
    expect term signal_ends_the_pause TERM
    expect hup signal_ends_the_pause HUP
    expect int signal_ends_the_pause INT
    expect killed next_run_ends_the_pause
    expect list_first list_is_written_first
    expect unpause unpause_ends_the_pause
    expect gone_container gone_container_is_skipped
    expect silent_docker silent_docker_keeps_the_list
    expect silent_docker_clear silent_docker_leaves_no_clear_copy
    expect stubborn_pause stubborn_pause_keeps_the_list
    expect late_pause_term late_pause_after_a_signal
    expect late_pause_kill late_pause_after_a_kill
    expect late_pause_stall late_pause_after_a_stall
    expect late_pause_held late_pause_behind_the_looks
    expect unpause_failure unpause_that_fails_keeps_the_list
    expect frozen frozen_container_is_named
    expect frozen_above frozen_above
    expect unread_freeze unread_freeze_is_not_awake
    expect unread_processes unread_processes_are_not_awake
    expect late_pause_limit late_pause_after_a_limit
    expect returned_pause returned_pause_is_not_watched
    expect stale_list stale_list_is_harmless
    expect recreated recreated_container_ends_nothing
    expect pause_comes_back pause_that_comes_back_keeps_the_list
    expect slow_wake slow_wake_is_waited_for
    expect unpause_complains unpause_that_complains_is_read_back
    expect other_pause other_pause_is_named
    expect second_signal second_signal_is_ignored
    expect closed_output closed_output_ends_nothing
    expect no_core no_core_is_written
    expect private_copies clear_copies_are_private
    expect synced files_are_synced
    expect unsynced unsynced_file_is_no_success
    expect planted_digest_part planted_digest_part_is_not_followed
    expect part_limit unfinished_file_has_its_own_limit
    expect kept_copies kept_clear_copies_are_said
    expect wake_first wake_comes_first
    expect error_text error_text_is_cut
    expect one_off one_off_postgres_is_not_the_database
    expect clone_settings clone_settings_change_nothing
    expect owner_files_once every_owner_file_is_saved_once
    expect secrets_lock_span secrets_lock_is_held_and_released
    expect compose_error compose_error_is_not_shown
    expect linked_files linked_files_are_refused
    expect strange_mounts strange_mounts_are_refused
    expect replaced_volume replaced_volumes_are_refused
    expect known_mounts known_mounts_are_accepted
    expect lock lock_is_respected
    expect awake_during service_awake_during_the_archives
    expect awake_at_once service_awake_at_once
    expect restarting restarting_service_is_named
    expect stopped_platform stopped_platform_is_refused
    expect stopped_postgres stopped_postgres_is_refused
    expect pause_limit pause_has_a_limit
    expect limits production_limits
    expect space space_is_checked
    expect other_disk space_of_the_other_disk_is_checked
    expect same_disk same_disk_is_said
    expect fourth_database fourth_database_is_refused
    expect secrets secrets_stay_inside
    expect nested_files nested_files_are_saved
    expect recipient_hidden recipient_is_never_shown
    expect odd_recipient odd_recipients_are_refused
    expect shared_recipient shared_recipient_is_refused
    expect owners owners_and_modes_come_back
    expect owner_names no_owner_name_is_stored
    expect hostile_volume hostile_volume_is_only_data
    expect odd_settings odd_settings_are_refused
    expect odd_paths odd_paths_are_refused
    expect double_setting double_setting_is_refused
    expect overlap overlapping_directory_is_refused
    expect in_the_clone directory_in_the_clone_is_refused
    expect long_settings long_settings_are_refused
    expect linked_directory linked_directory_is_refused
    expect made_directory directory_is_made
    expect unfinished_install unfinished_installation_is_refused
    expect missing_command_keys missing_command_keys_are_refused
    expect commit_settings local_commit_on_the_settings
    expect commit_product local_commit_on_the_product
    expect commit_merge base_after_a_merge
    expect no_remote clone_without_a_remote
    expect large_patch large_patch_is_refused
    expect large_manifest large_manifest_is_refused
    expect other_image other_image_is_said
    expect unfinished_files unfinished_files_are_removed
    expect planted_name planted_names_are_refused
    expect planted_part planted_part_is_not_followed
    expect second_run second_run_keeps_the_first
    expect missing_volume missing_volume_is_refused
    expect unmounted_volume unmounted_volume_is_refused
    expect unknown_volume unknown_volume_is_refused
    expect owner_files owner_files_are_saved
    expect other_files other_compose_files_are_refused
    expect secrets_lock changed_secrets_wait
    expect unsafe_clone unsafe_clone_is_refused
    expect unsafe_state unsafe_state_is_refused
    expect missing_age missing_age_is_named
    expect strange_volume strange_volumes_are_refused
    expect planted_lock planted_lock_is_refused
    expect moved_directory moved_directory_is_refused
    expect encryption_limit encryption_has_a_limit
    expect silent_tar silent_tar_is_refused
    expect silent_in_the_pause docker_silent_in_the_pause
    expect fail_manifest step_lies '^awk NF'
    expect caller caller_is_checked
    expect odd_keep odd_keeps_are_refused
    expect old_files old_files_go
    expect default_keep seven_are_kept
    expect two_servers two_servers_share_a_directory
    expect clock clock_decides_nothing
    expect odd_register odd_registers_are_refused
    expect full_register full_register_gives_up_what_is_gone
    expect name_again name_of_a_gone_file_comes_back
    expect not_counted spoiled_files_are_not_counted
    expect other_key files_of_another_key_stay
    expect small_file small_file_removes_nothing
    expect two_at_most two_at_most_go_in_a_run
    expect cut_runs cut_runs_go_on
    expect stamp_first stamp_comes_before_the_removal
    expect failed_removal failed_removal_is_named
    expect window window_harms_nobody_else
    expect lost_file lost_files_are_no_reason
    expect taken_name taken_name_is_seen
    expect register_unwritten unwritten_register_is_no_success
    expect way_out full_directory_says_the_way_out
    expect only_backup only_backup_is_never_named_for_removal
    expect absent_disk absent_disk_is_refused
    expect mounted_disk mounted_disk_is_used
    expect disk_before_encryption disk_leaves_before_the_encryption
    expect disk_before_name disk_leaves_before_the_name
    expect disk_before_removal disk_leaves_before_the_removal
    expect odd_mount_point odd_mount_points_are_refused
    rm -rf -- "${work:?}"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated text
    [[ -z "${BACKUP_TEST_ONLY:-}" || "$name" =~ $BACKUP_TEST_ONLY ]] || return 0
    count=$((count + 1))
    text="$(<"$COMPOSE_DIR/backup.sh")"
    if [[ "${text#*"$old"}" == *"$old"* ]]; then
        printf 'FAIL mutant %s: the text to mutate is in the script more than once\n' "$name"
        failures=$((failures + 1))
        return 0
    fi
    mutated="$(mktemp "$COMPOSE_DIR/../../target/backup-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/backup.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif BACKUP_TEST_CHECK="$check" BACKUP_TEST_SCRIPT="$mutated" "$TESTS_DIR/backup-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep -m 1 '^     ' "$mutated.log" | cut -c 6-150)"
    fi
    rm -f -- "$mutated" "$mutated.log"
}

# swap <mutant> <check> <first line> <second line>: the two neighbouring steps in the other order.
swap() {
    run_mutant "$1" "$2" "$3"$'\n'"$4" "$4"$'\n'"$3"
}

run_mutants() {
    local count=0
    run_mutant dump_status_ignored fail_dump_late '|| failed $? "the dump of the database $name failed"' '|| true'
    run_mutant pause_status_ignored fail_pause '|| failed $? "the services cannot be paused"' '|| true'
    run_mutant archive_status_ignored fail_volume '|| failed $? "the archive of the volume $name failed"' '|| true'
    run_mutant archive_return_dropped fail_volume '-f "$WORK_DIR/$name" "$@" || return' '-f "$WORK_DIR/$name" "$@" || true'
    run_mutant secrets_status_ignored fail_secrets 'secrets || failed $?' 'secrets || true $?'
    run_mutant nested_secrets_left_out nested_files 'make_archive secrets.tar -C "$COMPOSE_DIR" secrets' 'make_archive secrets.tar -C "$COMPOSE_DIR" --exclude="secrets/*/*" secrets'
    run_mutant secrets_not_recursive nested_files 'make_archive secrets.tar -C "$COMPOSE_DIR" secrets' 'make_archive secrets.tar -C "$COMPOSE_DIR" --no-recursion secrets'
    run_mutant one_secrets_folder_left_out nested_files 'make_archive secrets.tar -C "$COMPOSE_DIR" secrets' 'make_archive secrets.tar -C "$COMPOSE_DIR" --exclude="secrets/waf" secrets'
    run_mutant nested_settings_left_out nested_files 'config.tar -C "$COMPOSE_DIR" "${present[@]}"' 'config.tar -C "$COMPOSE_DIR" --exclude="config/*/*" "${present[@]}"'
    run_mutant config_status_ignored fail_config '"${present[@]}" || failed $?' '"${present[@]}" || true $?'
    run_mutant digests_status_ignored fail_digests '|| fail "the digests of config/ cannot be made"' '|| true'
    run_mutant pipefail_dropped fail_digests 'set -euo pipefail' 'set -eu'
    run_mutant patch_status_ignored fail_patch '[ "$status" -eq 0 ] || failed' 'true || failed'
    run_mutant restore_check_ignored fail_restore_check 'pg_restore -f /dev/null <"$WORK_DIR/$name" ||' 'pg_restore -f /dev/null <"$WORK_DIR/$name" || true ||'
    run_mutant restore_check_dropped cut_dump 'pg_restore -f /dev/null <"$WORK_DIR/$name" ||' 'true <"$WORK_DIR/$name" ||'
    run_mutant restore_lists_only cut_dump 'pg_restore -f /dev/null' 'pg_restore --list'
    run_mutant tar_check_ignored fail_tar_check 'tar --list -f "$WORK_DIR/$name" >/dev/null &&' 'tar --list -f "$WORK_DIR/$name" >/dev/null || true;'
    run_mutant tar_size_unchecked cut_archive '= "${announced[$name]}" ]' '!= "" ]'
    run_mutant member_digest_ignored fail_member_digest 'digest="$(bounded sha256sum <"$WORK_DIR/$name")" &&' 'digest="$(bounded sha256sum <"$WORK_DIR/$name")" || true;'
    run_mutant recipient_digest_ignored fail_recipient_digest 'recipient_digest="$(sha256sum <"$RECIPIENT_FILE")" ||' 'recipient_digest="$(sha256sum <"$RECIPIENT_FILE")" || true ||'
    run_mutant member_digest_of_another good_run 'digest="$(bounded sha256sum <"$WORK_DIR/$name")"' 'digest="$(bounded sha256sum <"$WORK_DIR/ostyr.dump")"'
    run_mutant member_size_zero good_run "printf 'member %s %s %s\\n' \"\$name\" \"\$size\"" "printf 'member %s %s %s\\n' \"\$name\" 0"
    run_mutant outer_tar_ignored fail_outer_tar 'codes=("${PIPESTATUS[@]}")' 'codes=(0 "${PIPESTATUS[@]:1}")'
    run_mutant age_ignored fail_age 'codes=("${PIPESTATUS[@]}")' 'codes=("${PIPESTATUS[@]}"); codes[1]=0'
    run_mutant tee_ignored fail_tee 'codes=("${PIPESTATUS[@]}")' 'codes=("${PIPESTATUS[@]}"); codes[2]=0'
    run_mutant dd_ignored fail_dd 'codes=("${PIPESTATUS[@]}")' 'codes=("${PIPESTATUS[@]}"); codes[3]=0'
    run_mutant stream_digest_ignored fail_stream_digest 'wait $! || codes+=($?)' 'wait $! || true'
    run_mutant encryption_status_ignored fail_age 'wait_job || failed $? "the encryption' 'wait_job || true $? "the encryption'
    run_mutant size_status_ignored fail_read_size '|| failed $? "the encrypted file cannot be read"' '|| true'
    run_mutant size_unchecked short_output '[ "$size" = $((184 +' '[ "$size" != $((1840000000 +'
    run_mutant read_again_ignored fail_read_again '|| failed $? "the encrypted file cannot be read again"' '|| true'
    run_mutant digest_compared_with_itself changed_file '${again%% *} == "$stream_digest"' '${again%% *} == "${again%% *}"'
    run_mutant rename_ignored fail_rename '|| failed $? "the file cannot be given its name"' '|| true'
    run_mutant digest_file_ignored fail_digest_file '|| failed $? "the digest file cannot be written"' '|| true'
    run_mutant postgres_status_ignored fail_postgres $'\\\n        || failed $? "Docker gave no answer"' $'\\\n        || true'
    run_mutant writers_status_ignored fail_writers 'ids="$(running_writers)" || failed' 'ids="$(running_writers)" || true'
    run_mutant databases_status_ignored fail_databases '|| failed $? "the list of the databases cannot be read"' '|| true'
    run_mutant size_query_ignored fail_database_size "size=\"\$(postgres_query \"SELECT pg_database_size('\$name')\")\" &&" "size=\"\$(postgres_query \"SELECT pg_database_size('\$name')\")\" || true;"
    run_mutant images_list_ignored fail_images_list 'docker ps -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || failed' 'docker ps -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || true'
    run_mutant inspect_ignored fail_inspect '|| failed $? "the running containers cannot be read"' '|| true'
    run_mutant compose_ignored fail_compose 'config="$(compose_config config)" || failed' 'config="$(compose_config config)" || true'
    run_mutant volumes_list_ignored fail_volumes_list "config --volumes)\" || failed" "config --volumes)\" || true"
    run_mutant volume_inspect_ignored fail_volume_inspect '"ostyr_$name")" || failed' '"ostyr_$name")" || true'
    run_mutant df_ignored fail_df 'free="$(bounded df --output=avail -B1 -- "$path")" &&' 'free="$(bounded df --output=avail -B1 -- "$path")" || true;'
    run_mutant du_unchecked fail_du '[[ $size =~ $NUMBER_RE ]] || failed 1' 'true || failed 1'
    run_mutant du_status_fatal vanished_file 'size="$(bounded du -s -B1 -- "$path")" || true' 'size="$(bounded du -s -B1 -- "$path")"'
    run_mutant addresses_ignored fail_addresses '|| failed $? "the addresses of the host cannot be read"' '|| true'
    run_mutant status_ignored fail_status '|| failed $? "the changes of $REPO_DIR cannot be read"' '|| true'
    run_mutant head_ignored fail_head "'HEAD^{commit}')\" &&" "'HEAD^{commit}')\" || true;"
    run_mutant history_ignored fail_history '|| failed $? "the history of $REPO_DIR cannot be read"' '|| true'
    run_mutant recipient_trial_dropped fail_age_trial 'bounded age -R "$RECIPIENT_FILE" >/dev/null ||' 'true ||'
    run_mutant recipient_as_argument recipient_hidden '"${limit[@]}" age -R "$RECIPIENT_FILE"' '"${limit[@]}" age -r "$(<"$RECIPIENT_FILE")"'
    run_mutant recipient_error_shown recipient_hidden '|| fail "$refused (age refuses the recipient)"' '|| { cat "$ERRORS_FILE" >&2; cat "$RECIPIENT_FILE" >&2; fail "$refused (age refuses the recipient)"; }'
    run_mutant recipient_grammar_dropped odd_recipient '[[ $recipient =~ $RECIPIENT_RE ]] && printf' 'printf'
    run_mutant recipient_lines_dropped odd_recipient "&& printf '%s\\n' \"\$recipient\" | cmp -s - \"\$RECIPIENT_FILE\" ||" '||'
    run_mutant recipient_owner_unchecked shared_recipient '[ "$(stat -c %u:%a:%h "$RECIPIENT_FILE")" = 0:400:1 ]' 'true'
    run_mutant recipient_link_accepted shared_recipient '[ ! -L "$RECIPIENT_FILE" ] && [ -f "$RECIPIENT_FILE" ] && [ "$(stat -c' '[ -f "$RECIPIENT_FILE" ] && [ "$(stat -L -c'
    run_mutant recipient_directory_unchecked shared_recipient 'refuse_unsafe_directory "${RECIPIENT_FILE%/*}" || fail "$refused"' 'true'
    swap pause_before_the_dumps order $'save_databases\nphase pause "$PAUSE_SECONDS"' save_volumes
    swap files_before_the_volumes order $'phase pause "$PAUSE_SECONDS"\nsave_volumes' $'phase "copy of the files" "$COPY_SECONDS"\nsave_files'
    run_mutant checks_after_the_encryption order $'check_members\nwrite_manifest\nphase encryption "$ENCRYPT_SECONDS"\nencrypt' $'write_manifest\nphase encryption "$ENCRYPT_SECONDS"\nencrypt\ncheck_members'
    run_mutant checks_during_the_pause order $'    require_quiet\n    phase "end of the pause"' $'    require_quiet\n    check_members\n    phase "end of the pause"'
    run_mutant pause_ends_after_the_files order $'    phase "end of the pause" "$UNPAUSE_SECONDS"\n    end_pause ||' $'    phase "copy of the files" "$COPY_SECONDS"\n    save_files\n    end_pause ||'
    run_mutant stamp_before_the_name order $'publish\n' $'printf x >"$STAMP_FILE.new"\nmv -T -- "$STAMP_FILE.new" "$STAMP_FILE"\npublish\n'
    run_mutant name_before_the_checks fail_read_again '    start_job encrypt_stream 2>"$ERRORS_FILE"' $'    : >"./ostyr-$run_time.tar.age"\n    start_job encrypt_stream 2>"$ERRORS_FILE"'
    run_mutant list_after_the_pause list_first $'    mv -T -- "$PAUSED_FILE.new" "$PAUSED_FILE"\n' ''
    run_mutant trap_removed term $'trap clean_up EXIT\n' ''
    run_mutant hup_not_trapped hup "trap 'exit 1' HUP INT TERM" "trap 'exit 1' INT TERM; trap '' HUP"
    run_mutant int_not_trapped int "trap 'exit 1' HUP INT TERM" "trap 'exit 1' HUP TERM; trap '' INT"
    run_mutant term_not_trapped term "trap 'exit 1' HUP INT TERM" "trap 'exit 1' HUP INT; trap '' TERM"
    run_mutant trap_leaves_the_pause term '    end_pause || status=1' '    true'
    run_mutant trap_leaves_the_copies fail_dump '    empty_work || {' '    true || {'
    run_mutant trap_leaves_the_part fail_dd 'bounded rm -f -- "$part" ||' 'true ||'
    run_mutant clean_up_needs_docker silent_docker_clear '    end_pause || status=1' '    end_pause || exit 1'
    run_mutant start_leaves_the_pause killed 'end_pause || fail "an earlier run left containers paused"' 'true'
    run_mutant unpause_does_nothing unpause 'end_pause || fail "an earlier run left containers paused"' '[ "$unpause_only" -eq 0 ] || { trap - EXIT; exit 0; }'
    run_mutant start_leaves_the_copies killed $'empty_work || fail "$WORK_DIR cannot be emptied"\n' $'[ ! -e "$WORK_DIR/left" ] || fail "left"\n'
    run_mutant lock_kept_by_children killed '"$@" <&0 8>&- &' '"$@" <&0 &'
    run_mutant lock_not_taken lock 'flock -n 8 ||' 'true ||'
    run_mutant unpause_without_the_lock lock 'flock -n 8 ||' '[ "$unpause_only" -eq 1 ] || flock -n 8 ||'
    run_mutant gone_container_fails gone_container 'if [ "$state" = paused ]; then' 'if [ "$state" = paused ] || [ -z "$state" ]; then'
    run_mutant silent_docker_forgotten silent_docker '|| { say "Docker gave no answer: containers may still be paused, run backup.sh $UNPAUSE_FLAG: ${ids[*]:0:5}"; return 1; }' '|| true'
    run_mutant list_dropped_too_early stubborn_pause $'        paused=()\n' $'        paused=()\n        rm -f -- "$PAUSED_FILE"\n'
    run_mutant stubborn_pause_forgotten stubborn_pause $'${still[*]:0:5}"\n    return 1' $'${still[*]:0:5}"\n    return 0'
    run_mutant every_paused_container_woken good_run '        for id in "${ids[@]}"; do' $'        mapfile -t ids < <(awk \'$2 == "paused" {print $1}\' <<<"$states")\n        for id in "${ids[@]}"; do'
    run_mutant profile_left_out good_run $'    passkeystate\n' ''
    run_mutant second_look_dropped awake_during $'    done\n    require_quiet\n' $'    done\n'
    run_mutant first_look_dropped awake_at_once $'"$PAUSED_FILE"\n    require_quiet\n' $'"$PAUSED_FILE"\n'
    run_mutant restarting_ignored restarting ' --filter status=restarting' ''
    run_mutant no_writer_accepted stopped_platform '[ -n "$ids" ] || fail "no service of the platform runs"' '[ -n "$ids" ] || return 0'
    run_mutant postgres_unchecked stopped_postgres '[[ $postgres =~ $DIGEST_RE ]] ||' 'true ||'
    run_mutant pause_limit_x1000 pause_limit 'readonly PAUSE_SECONDS=300' 'readonly PAUSE_SECONDS=300000'
    run_mutant pause_without_a_limit pause_limit '(( left > 0 )) || return 124' '(( left > 0 )) || left=60'
    run_mutant prepare_limit_x1000 limits 'readonly PREPARE_SECONDS=600' 'readonly PREPARE_SECONDS=600000'
    run_mutant dump_limit_x1000 limits 'readonly DUMP_SECONDS=3600' 'readonly DUMP_SECONDS=3600000'
    run_mutant unpause_limit_x1000 limits 'readonly UNPAUSE_SECONDS=120' 'readonly UNPAUSE_SECONDS=120000'
    run_mutant copy_limit_x1000 limits 'readonly COPY_SECONDS=300' 'readonly COPY_SECONDS=300000'
    run_mutant check_limit_x1000 limits 'readonly CHECK_SECONDS=3600' 'readonly CHECK_SECONDS=3600000'
    run_mutant encrypt_limit_x1000 limits 'readonly ENCRYPT_SECONDS=7200' 'readonly ENCRYPT_SECONDS=7200000'
    run_mutant finish_limit_x1000 limits 'readonly FINISH_SECONDS=600' 'readonly FINISH_SECONDS=600000'
    run_mutant secrets_wait_x1000 limits 'readonly SECRETS_LOCK_SECONDS=30' 'readonly SECRETS_LOCK_SECONDS=30000'
    run_mutant space_unchecked space '(( free >= needed )) ||' 'true ||'
    run_mutant space_factor_dropped space '$((3 * saved_bytes' '$((0 * saved_bytes'
    run_mutant spare_dropped space 'readonly SPARE_BYTES=5368709120' 'readonly SPARE_BYTES=0'
    run_mutant database_not_counted space 'saved_bytes=$((saved_bytes + size))
        printf' 'printf'
    run_mutant other_disk_unchecked other_disk '|| require_space "$directory"' '|| true "$directory"'
    run_mutant other_disk_half_dropped other_disk '$((saved_bytes + saved_bytes / 2))' '$((saved_bytes))'
    run_mutant same_disk_silent same_disk 'say "on the disk of the server: copy it elsewhere"' 'true'
    run_mutant fourth_database_accepted fourth_database '[ "$found" = "$EXPECTED_DATABASES" ] ||' 'true ||'
    run_mutant clear_copy_kept secrets 'find "$WORK_DIR" -mindepth 1 -delete' 'cp -a "$WORK_DIR" "$STATE_DIR/copy"; find "$WORK_DIR" -mindepth 1 -delete'
    run_mutant clear_copy_published secrets $'    backup_file="$name"\n' $'    backup_file="$name"\n    cp "$WORK_DIR/secrets.tar" .\n'
    run_mutant owner_names_stored owner_names '--sparse --numeric-owner --format=gnu' '--sparse --format=gnu'
    run_mutant outer_owner_names_stored owner_names 'tar --create --totals --numeric-owner --format=gnu' 'tar --create --totals --format=gnu'
    run_mutant root_entry_dropped owners '-C "${volume_paths[$name]}" . ||' '-C "${volume_paths[$name]}" $(ls -A "${volume_paths[$name]}") ||'
    run_mutant holes_written hostile_volume '--totals --sparse' '--totals --exclude=sparse'
    run_mutant links_followed hostile_volume '--totals --sparse' '--totals --dereference --ignore-failed-read --sparse'
    run_mutant settings_sourced odd_settings '    mapfile -t lines <"$SETTINGS_FILE"' $'    . "$SETTINGS_FILE"\n    return 0'
    run_mutant setting_line_unchecked odd_settings '[[ $line =~ $SETTING_RE ]] || fail' '[[ $line =~ $SETTING_RE ]] || continue; true || fail'
    run_mutant setting_path_unchecked odd_paths '[[ $directory =~ $SETTING_PATH_RE ]] ||' 'true ||'
    run_mutant double_setting_accepted double_setting '[ -z "${given[$name]+given}" ] ||' 'true ||'
    run_mutant overlap_accepted overlap '[[ "$directory/" != "$WORK_DIR/"* && "$WORK_DIR/" != "$directory/"* ]] ||' 'true ||'
    run_mutant overlap_one_way overlap ' && "$WORK_DIR/" != "$directory/"* ]] ||' ' ]] ||'
    run_mutant clone_as_directory_accepted in_the_clone '[[ "$directory/" != "$COMPOSE_DIR/"* ]] ||' 'true ||'
    run_mutant settings_size_x1000 long_settings 'readonly SETTINGS_BYTES=4096' 'readonly SETTINGS_BYTES=4096000'
    run_mutant linked_directory_accepted linked_directory '[ "$(bounded realpath -e -- "$directory")" = "$directory" ] &&' ''
    run_mutant parents_made made_directory 'mkdir -m 0700 --' 'mkdir -p -m 0700 --'
    run_mutant made_open made_directory 'bounded mkdir -m 0700 --' 'bounded mkdir -m 0755 --'
    run_mutant done_file_unchecked unfinished_install '[ "$(stat -c %u:%a:%h "$DONE_FILE")" = 0:600:1 ]' 'true'
    run_mutant done_absent_accepted unfinished_install '[ ! -L "$DONE_FILE" ] && [ -f "$DONE_FILE" ] && [ "$(stat -c %u:%a:%h "$DONE_FILE")" = 0:600:1 ] ||' '[ -e "$DONE_FILE" ] || return 0; true ||'
    run_mutant done_host_unchecked unfinished_install '[[ $first =~ $HOST_LINE_RE ]] ||' '[[ $first =~ $HOST_LINE_RE ]] || BASH_REMATCH=(a b) ||'
    run_mutant done_checked_late unfinished_install $'check_install\ncheck_command_keys\ncheck_clone ||' $'check_databases\ncheck_install\ncheck_command_keys\ncheck_clone ||'
    run_mutant command_keys_unchecked missing_command_keys $'check_install\ncheck_command_keys\ncheck_clone ||' $'check_install\ncheck_clone ||'
    run_mutant command_keys_checked_late missing_command_keys $'check_install\ncheck_command_keys\ncheck_clone ||' $'check_install\ncheck_databases\ncheck_command_keys\ncheck_clone ||'
    run_mutant command_keys_three_enough missing_command_keys '[ "$line_count" -eq "$COMMAND_KEY_LINES" ]' '[ "$line_count" -ge 19 ]'
    run_mutant command_seeds_unchecked missing_command_keys '[ ! -L "$SECRETS_DIR/$name" ] && [ -f "$SECRETS_DIR/$name" ]' 'true'
    run_mutant command_keys_size_unread missing_command_keys '[ "$(stat -c %s "$COMMAND_KEYS_FILE")" -le "$MAX_COMMAND_KEYS_BYTES" ]' 'true'
    run_mutant command_keys_link_followed missing_command_keys '[ ! -L "$COMMAND_KEYS_FILE" ] && ' ''
    run_mutant head_as_base commit_settings '    base="$head"
    if' $'    base="$head"; walk=""\n    if'
    run_mutant patch_left_out commit_product 'members+=(clone.patch)' ':'
    run_mutant patch_of_head commit_product '--no-textconv "$base"' '--no-textconv HEAD'
    run_mutant patch_not_binary commit_product 'diff --binary --full-index' 'diff'
    run_mutant patch_holds_the_settings commit_settings "':(exclude)deploy/compose/config' " ''
    run_mutant changes_unnamed commit_product "|| sed 's/^/clone_change /'" "|| true 's/^/clone_change /'"
    run_mutant oldest_base commit_merge '--no-walk=sorted --max-count=1 $borders' '--no-walk=sorted --reverse $borders | head -n 1'
    run_mutant unpublished_accepted no_remote '[ -n "$borders" ] || fail' '[ -n "$borders" ] || return 0; true || fail'
    run_mutant patch_limit_x1000 large_patch 'readonly PATCH_BYTES=16777216' 'readonly PATCH_BYTES=16777216000'
    run_mutant manifest_limit_x1000 large_manifest 'readonly MANIFEST_BYTES=65536' 'readonly MANIFEST_BYTES=65536000'
    run_mutant image_difference_silent other_image 'if [ "$wanted" != "$reference" ]; then' 'if false; then'
    run_mutant image_difference_fatal other_image "        fi
    done <<<\"\$running\"" $'            exit 1\n        fi\n    done <<<"$running"'
    run_mutant manifest_date_of_the_clone manifest "printf 'ostyr-backup 1\\ntime %s\\nhost %s\\n' \"\$run_time\"" "printf 'ostyr-backup 1\\ntime %s\\nhost %s\\n' 0"
    run_mutant manifest_database_zero manifest '"$name" "$size" >>"$WORK_DIR/facts"
    done
}

left_out' '"$name" 0 >>"$WORK_DIR/facts"
    done
}

left_out'
    run_mutant left_out_silent left_out 'say "not saved: $1"' 'true'
    run_mutant left_out_not_written manifest "printf 'left_out %s\\n' \"\$1\" >>\"\$WORK_DIR/facts\"" 'true'
    run_mutant unfinished_files_kept unfinished_files '-regex "$PART_NAME_RE" -delete ||' '-regex "$PART_NAME_RE" ||'
    run_mutant unfinished_pattern_widened unfinished_files "'.*/\\.ostyr-[A-Za-z0-9]{10}\\.part'" "'.*\\.part.*'"
    run_mutant unfinished_links_removed unfinished_files '-maxdepth 1 -type f -regextype' '-maxdepth 1 -regextype'
    run_mutant taken_name_overwritten planted_name '! bounded test -e "./$name" && ! bounded test -L "./$name" ||' 'true ||'
    run_mutant dangling_name_overwritten planted_name ' && ! bounded test -L "./$name" ||' ' ||'
    run_mutant written_through_a_link planted_part 'conv=excl,fsync bs=1M' 'conv=fsync bs=1M'
    run_mutant one_name_for_all second_run 'local name="ostyr-$run_time.tar.age"' 'local name="ostyr-20261224T000000Z.tar.age"'
    run_mutant missing_volume_skipped missing_volume 'facts="$(bounded docker volume inspect' 'bounded docker volume inspect "ostyr_$name" >/dev/null 2>&1 || continue; facts="$(bounded docker volume inspect'
    run_mutant unmounted_volume_accepted unmounted_volume '[ "${facts##* }" = 0 ] ||' 'true ||'
    run_mutant unknown_volume_silent unknown_volume '[[ $known == *" $name "* ]] ||' 'true ||'
    run_mutant unknown_volume_said_only unknown_volume '|| fail "this script does not know the volume $name' '|| say "this script does not know the volume $name'
    run_mutant owner_files_forgotten owner_files '            present+=("$name")' '            true'
    run_mutant linked_owner_file_accepted owner_files 'refuse_unsafe_destination "$COMPOSE_DIR/$name" ||' 'true ||'
    run_mutant other_compose_files_accepted other_files 'if [ -f "$COMPOSE_DIR/.env" ] &&' 'if false &&'
    run_mutant secrets_lock_not_taken secrets_lock 'bounded flock -w "$SECRETS_LOCK_SECONDS" 9 ||' 'true ||'
    run_mutant clone_unchecked unsafe_clone 'check_clone || fail "refused: nothing was changed"' 'true'
    run_mutant settings_file_unchecked unsafe_clone 'require_present "$SETTINGS_FILE" && refuse_unsafe_destination "$SETTINGS_FILE"' 'true'
    run_mutant work_link_followed unsafe_state ' && refuse_unsafe_directory "$WORK_DIR" ||' ' ||'
    run_mutant missing_age_unnamed missing_age $'command -v age >/dev/null || fail "age is not installed (apt install age)"\n    refuse_unsafe' 'refuse_unsafe'
    run_mutant strange_volume_accepted strange_volume '[[ $path == /* && -d $path && ! -L $path ]] ||' 'true ||'
    run_mutant linked_volume_accepted strange_volume ' && ! -L $path ]] ||' ' ]] ||'
    run_mutant planted_lock_accepted planted_lock 'refuse_unsafe_directory "$SECRETS_DIR" && refuse_unsafe_destination "$SECRETS_DIR/.lock" ||' 'true ||'
    run_mutant secrets_directory_unchecked planted_lock 'refuse_unsafe_directory "$SECRETS_DIR" && ' ''
    run_mutant moved_directory_accepted moved_directory '[ "$PWD" = "$directory" ] ||' 'true ||'
    run_mutant encryption_without_a_limit encryption_limit 'remaining || failed 124 "nothing was encrypted"' 'remaining || true'
    run_mutant silent_tar_accepted silent_tar '[[ $clear =~ $NUMBER_RE ]] ||' 'true ||'
    run_mutant silent_docker_is_quiet silent_in_the_pause '|| failed $? "Docker gave no answer during the pause"' '|| true'
    run_mutant manifest_status_ignored fail_manifest '|| fail "the manifest cannot be written"' '|| true'
    run_mutant run_directory_unchecked unsafe_state 'refuse_unsafe_directory "$RUN_DIR" && ' ''
    run_mutant state_directory_unchecked unsafe_state 'refuse_unsafe_directory "$STATE_DIR" && ' ''
    run_mutant missing_path_accepted unsafe_clone $'        say "$1 is missing"\n        return 1' $'        say "$1 is missing"\n        return 0'
    run_mutant file_as_a_directory_accepted unsafe_state $'is not a real directory" >&2\n        return 1' $'is not a real directory" >&2'
    run_mutant fifo_as_a_file_accepted unsafe_clone $'is not a regular file" >&2\n        return 1' $'is not a regular file" >&2'
    run_mutant directory_owner_unchecked unsafe_clone $'write (it is $owner_mode)" >&2\n        return 1\n    fi\n}\n\nrefuse_unsafe_destination' $'write (it is $owner_mode)" >&2\n    fi\n}\n\nrefuse_unsafe_destination'
    run_mutant file_owner_unchecked unsafe_clone $'write (it is $owner_mode)" >&2\n        return 1\n    fi\n}\n\nrequire_present' $'write (it is $owner_mode)" >&2\n    fi\n}\n\nrequire_present'
    run_mutant clone_part_unchecked unsafe_clone 'require_present "$path" && refuse_unsafe_directory "$path" || return 1' 'require_present "$path" && refuse_unsafe_directory "$path" || true'
    run_mutant clone_path_grammar_dropped unsafe_clone '[[ ! $COMPOSE_DIR =~ $PATH_RE ]]' 'false'
    run_mutant any_argument_accepted caller 'elif [ $# -ne 0 ]; then' 'elif false; then'
    run_mutant root_unchecked caller '[ "$(id -u)" -eq 0 ] ||' 'true ||'
    run_mutant environment_kept caller '/usr/bin/env -i ' '/usr/bin/env '
    run_mutant record_ignored returned_pause 'needed=$SETTLED_ANSWERS' 'needed=$SETTLED_ANSWERS
    else
        needed=$SETTLED_ANSWERS'
    run_mutant record_assumed late_pause_term '!= "$PAUSE_RETURNED" ]; then' '= "" ]; then'
    run_mutant record_before_the_pause late_pause_kill $'    bounded docker pause $ids' $'    echo "$PAUSE_RETURNED" >>"$PAUSED_FILE"\n    bounded docker pause $ids'
    run_mutant record_of_a_failed_pause late_pause_limit '|| failed $? "the services cannot be paused"' '|| { echo "$PAUSE_RETURNED" >>"$PAUSED_FILE"; failed 124 "the services cannot be paused"; }'
    run_mutant watch_too_short late_pause_term 'readonly SETTLED_ANSWERS=11' 'readonly SETTLED_ANSWERS=10'
    run_mutant watch_not_restarted late_pause_term $'            quiet=0\n' $'            quiet=$needed\n'
    run_mutant watch_by_the_clock late_pause_stall '        quiet=$((quiet + 1))' $'        read -r now _ <"$UPTIME_FILE"\n        [ "$quiet" -gt 0 ] || first="${now%%.*}"\n        quiet=$((${now%%.*} - first + 1))'
    run_mutant watch_without_a_wait late_pause_kill $'        sleep 1\n' ''
    run_mutant list_lines_unchecked stale_list 'grep -E "$DIGEST_RE" "$PAUSED_FILE"' 'cat "$PAUSED_FILE"'
    run_mutant wake_given_up_early slow_wake 'readonly UNPAUSE_ROUNDS=60' 'readonly UNPAUSE_ROUNDS=2'
    run_mutant unpause_error_fatal unpause_complains 'bounded docker unpause "${paused[@]}" >/dev/null || true' 'bounded docker unpause "${paused[@]}" >/dev/null || return 1'
    run_mutant short_ids_read good_run 'docker ps -a --no-trunc --format' 'docker ps -a --format'
    run_mutant comes_back_unnamed pause_comes_back '            still=("${paused[@]}")
' ''
    run_mutant other_pause_ignored_by_a_run other_pause $'check_commit\nrefuse_other_pause\n' $'check_commit\n'
    run_mutant other_pause_ignored_by_unpause other_pause $'then\n    refuse_other_pause\n' $'then\n'
    run_mutant other_pause_woken other_pause '[ -z "$names" ] || fail' '[ -z "$names" ] || bounded docker unpause $(users_of_saved_volumes -q --no-trunc --filter status=paused) >/dev/null; [ -z "$names" ] || fail'
    run_mutant other_pause_unread fail_other_pause '--filter status=paused)" || failed $? "Docker gave no answer"' '--filter status=paused)" || true'
    run_mutant sigpipe_not_ignored closed_output $'trap \'\' PIPE\n' ''
    run_mutant second_signal_in_cleanup second_signal $'    trap \'\' HUP INT TERM\n    set +e' '    set +e'
    run_mutant core_limit_dropped no_core $'ulimit -c 0\n' ''
    run_mutant umask_022 private_copies $'umask 077\n' $'umask 022\n'
    run_mutant work_dir_mode private_copies 'install -d -m 0700 -- "$WORK_DIR"' 'install -d -m 0755 -- "$WORK_DIR"'
    run_mutant state_dir_mode private_copies 'install -d -m 0700 -- "$RUN_DIR" "$STATE_DIR"' 'install -d -m 0755 -- "$RUN_DIR" "$STATE_DIR"'
    run_mutant fsync_dropped synced 'conv=excl,fsync bs=1M' 'conv=excl bs=1M'
    run_mutant digest_fsync_dropped synced 'conv=excl,fsync status=none &&' 'conv=excl status=none &&'
    run_mutant digest_part_excl_dropped planted_digest_part 'conv=excl,fsync status=none &&' 'conv=fsync status=none &&'
    run_mutant directory_unsynced order $'    bounded sync -- . || failed $? "$directory cannot be synced to its disk"\n' ''
    run_mutant directory_sync_ignored unsynced 'bounded sync -- . || failed' 'bounded sync -- . || true'
    run_mutant stamp_unsynced order $'bounded sync -- "$STAMP_FILE.new" || failed $? "the stamp cannot be synced to its disk"\n' ''
    run_mutant stamp_sync_ignored unsynced 'bounded sync -- "$STAMP_FILE.new" || failed' 'bounded sync -- "$STAMP_FILE.new" || true'
    run_mutant stamp_name_unsynced order $'bounded sync -- "$STATE_DIR" || failed $? "the stamp cannot be synced to its disk"\n' ''
    run_mutant stamp_name_sync_ignored unsynced 'bounded sync -- "$STATE_DIR" || failed' 'bounded sync -- "$STATE_DIR" || true'
    run_mutant part_no_new_limit part_limit $'        phase clean-up "$UNPAUSE_SECONDS"\n        bounded rm' $'        bounded rm'
    run_mutant empty_failure_silent kept_copies 'could not be emptied: it holds secrets in clear"; status=1; }' 'could not be emptied: it holds secrets in clear"; }'
    run_mutant empty_failure_unsaid kept_copies '|| { say "error: $WORK_DIR could not be emptied: it holds secrets in clear"; status=1; }' '|| true'
    run_mutant start_empty_ignored wake_first 'empty_work || fail "$WORK_DIR cannot be emptied"' 'empty_work || true'
    run_mutant emptied_before_the_wake wake_first $'phase preparation "$PREPARE_SECONDS"\nend_pause ||' $'phase preparation "$PREPARE_SECONDS"\ntrap - EXIT\nempty_work\nend_pause ||'
    run_mutant unfinished_files_status fail_unfinished_files '|| failed $? "the unfinished files of $directory cannot be removed"' '|| true'
    run_mutant error_text_raw error_text "| tr -cd '[:print:]\\n' |" '|'
    run_mutant error_text_unbounded error_text 'head -c 1200 "$ERRORS_FILE"' 'cat "$ERRORS_FILE"'
    run_mutant one_off_accepted one_off ' --filter label=com.docker.compose.oneoff=False' ''
    run_mutant env_project_name other_files 'COMPOSE_(FILE|PROJECT_NAME)' 'COMPOSE_(FILE)'
    run_mutant env_export other_files '(export[[:space:]]+)?' ''
    run_mutant env_indented other_files "'^[[:space:]]*(export" "'^(export"
    run_mutant clone_fsmonitor clone_settings ' -c core.fsmonitor=false' ''
    run_mutant clone_noprefix clone_settings ' -c diff.noprefix=false -c diff.mnemonicPrefix=false' ''
    run_mutant clone_external_diff clone_settings ' --no-ext-diff --no-textconv' ''
    run_mutant override_in_the_patch owner_files_once $'        outside+=(":(exclude)deploy/compose/$name")\n' ''
    run_mutant owner_file_names_forgotten owner_files_once 'compose.override.yaml compose.override.yml docker-compose.override.yaml docker-compose.override.yml)' 'compose.override.yaml)'
    run_mutant secrets_lock_emptied secrets_lock_span 'exec 9>>"$SECRETS_DIR/.lock"' 'exec 9>"$SECRETS_DIR/.lock"'
    run_mutant secrets_lock_kept secrets_lock_span $'    exec 9>&-\n' ''
    run_mutant secrets_lock_too_short secrets_lock_span $'    make_archive secrets.tar -C' $'    exec 9>&-; make_archive secrets.tar -C'
    run_mutant caller_language caller $'export LC_ALL=C\numask' 'umask'
    run_mutant compose_error_shown compose_error $'    : >"$ERRORS_FILE"\n    return "$status"' $'    return "$status"'
    run_mutant config_link_accepted linked_files '[ -z "$link" ] || fail' 'true || fail'
    run_mutant config_link_at_the_top_only linked_files '"$COMPOSE_DIR/config" -type l' '"$COMPOSE_DIR/config" -maxdepth 1 -type l'
    run_mutant compose_link_accepted linked_files 'refuse_unsafe_destination "$COMPOSE_DIR/compose.yaml" || fail' 'true || fail'
    run_mutant compose_absent_accepted linked_files 'require_present "$COMPOSE_DIR/compose.yaml" &&' 'true &&'
    run_mutant mounts_unchecked strange_mounts $'    check_mounts "$known"' $'    true "$known"'
    run_mutant mounts_list_ignored fail_mounts_list '-a -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || failed' '-a -q --no-trunc --filter label=com.docker.compose.project=ostyr)" || true'
    run_mutant mounts_status_ignored fail_mounts '|| failed $? "the mounts of the containers cannot be read"' '|| true'
    run_mutant mount_prefix_enough strange_mounts '[[ $name != ostyr_* || $1 != *" ${name#ostyr_} "* ]]' '[[ $name != ostyr_* ]]'
    run_mutant mount_without_a_name_accepted strange_mounts ' || $IMAGE_VOLUMES != *" $destination "* ]]' ' ]]'
    run_mutant mount_of_an_image_refused known_mounts '[[ ! $name =~ $DIGEST_RE || $IMAGE_VOLUMES' '[[ true || $IMAGE_VOLUMES'
    run_mutant bind_accepted strange_mounts 'source="$(realpath -m -- "$source")"' 'continue'
    run_mutant bind_in_the_clone_accepted strange_mounts '"$COMPOSE_DIR/secrets/"*' '"$COMPOSE_DIR/"*'
    run_mutant bind_path_as_written strange_mounts 'source="$(realpath -m -- "$source")"' 'true'
    run_mutant bind_of_the_secrets_refused known_mounts ' && $source/ != "$COMPOSE_DIR/secrets/"* ]]' ' ]]'
    run_mutant memory_mount_refused known_mounts '        tmpfs) continue ;;' '        none) continue ;;'
    run_mutant unknown_type_accepted strange_mounts '        tmpfs) continue ;;' '        tmpfs | npipe | cluster | image) continue ;;'
    run_mutant read_only_mount_refused known_mounts '[ "$writable" = true ] || continue' '[ "$writable" = true ] || [ "$type" = bind ] || continue'
    run_mutant mount_text_unquoted strange_mounts '%q\t%q\n" $service' '%s\t%s\n" $service'
    run_mutant mount_part_of_a_name strange_mounts '*" ${name#ostyr_} "* ]]' '*"${name#ostyr_}"* ]]'
    run_mutant neighbour_of_the_settings_accepted strange_mounts '$source/ != "$COMPOSE_DIR/config/"*' '$source/ != "$COMPOSE_DIR/config"*'
    run_mutant image_of_postgres_refused known_mounts 'IMAGE_VOLUMES=" /var/lib/postgresql/data ' 'IMAGE_VOLUMES=" '
    run_mutant replaced_volume_accepted replaced_volume '[[ $found == *$' 'true || [[ $found == *$'
    run_mutant replaced_volume_anywhere replaced_volume '"$service ostyr_$name $destination"$'"'\n'"'* ]]' '"$service ostyr_$name "* ]]'
    run_mutant secret_read_as_a_volume good_run '{type = $2 == "type:" ? $3 : ""}' '{if ($2 == "type:") type = $3}'
    run_mutant left_out_volume_required replaced_volume '[[ " ${SAVED_VOLUMES[*]} " == *" $name "* && $services' '[[ $services'
    run_mutant stopped_service_required replaced_volume ' && $services == *" $service "* ]]' ' ]]'
    run_mutant product_status_ignored fail_product '-f "$COMPOSE_DIR/compose.yaml" config)" || failed' '-f "$COMPOSE_DIR/compose.yaml" config)" || true'
    run_mutant link_name_raw linked_files '$(printf '"'%q'"' "$link")' '$link'
    run_mutant link_search_ignored linked_files '-type l -print -quit)" || fail "$COMPOSE_DIR/config cannot be read"' '-type l -print -quit)" || true'
    run_mutant other_pause_after_the_checks other_pause $'check_commit\nrefuse_other_pause\ncheck_databases\ncheck_volumes' $'check_commit\ncheck_databases\ncheck_volumes\nrefuse_other_pause'
    run_mutant returned_anywhere stale_list '[ "$(tail -n 1 "$PAUSED_FILE")" != "$PAUSE_RETURNED" ]' '! grep -qx "$PAUSE_RETURNED" "$PAUSED_FILE"'
    run_mutant look_without_a_limit limits 'states="$(bounded docker ps' 'states="$(docker ps'
    run_mutant wake_dropped late_pause_held '&& ! wake_after_a_cut "${ids[@]}"' '&& false'
    run_mutant wake_failure_ignored unpause_failure $'${ids[*]:0:5}"\n            return 1' $'${ids[*]:0:5}"'
    run_mutant wake_limit_accepted unpause_failure '{ [ "$status" -eq 1 ] && only_says "$GONE_OR_AWAKE_RE"; }' 'only_says "$GONE_OR_AWAKE_RE"'
    run_mutant wake_any_error_accepted unpause_failure '[ "$status" -eq 1 ] && only_says "$GONE_OR_AWAKE_RE"' '[ "$status" -eq 1 ]'
    run_mutant wake_silent_error_accepted unpause_failure '[ -s "$ERRORS_FILE" ] && ! grep' '! grep'
    run_mutant wake_one_good_line_enough unpause_failure '! grep -qvE "$1" "$ERRORS_FILE"' 'grep -qE "$1" "$ERRORS_FILE"'
    run_mutant wake_awake_is_an_error late_pause_term 'GONE_OR_AWAKE_RE="$GONE_RE|' 'GONE_OR_AWAKE_RE="$GONE_RE" none="'
    run_mutant wake_gone_is_an_error gone_container 'GONE_OR_AWAKE_RE="$GONE_RE|' 'GONE_OR_AWAKE_RE="'
    run_mutant wake_of_all_the_paused late_pause_held 'wake_after_a_cut "${ids[@]}"' 'wake_after_a_cut $(docker ps -a --no-trunc --format "{{.ID}}")'
    run_mutant frozen_unread frozen '|| refuse_frozen "${ids[@]}" || return 1' '|| true'
    run_mutant frozen_said_only frozen $'        esac\n        result=1\n' $'        esac\n'
    run_mutant frozen_list_dropped frozen $'            [ "${#ids[@]}" -eq 0 ] || refuse_frozen "${ids[@]}" || return 1\n            rm -f -- "$PAUSED_FILE"\n' $'            rm -f -- "$PAUSED_FILE"\n            [ "${#ids[@]}" -eq 0 ] || refuse_frozen "${ids[@]}" || return 1\n'
    run_mutant frozen_restarted frozen $'        esac\n        result=1\n' $'        esac\n        docker restart "$name"\n        result=1\n'
    run_mutant frozen_first_group_only frozen_above '            group="${group%/*}"' '            group=""'
    run_mutant freeze_unread_is_awake unread_freeze '        0) continue ;;' '        0 | "") continue ;;'
    run_mutant freeze_unread_at_once unread_freeze '{ frozen=""; break; }' '{ frozen=0; break; }'
    run_mutant processes_unread_accepted unread_processes $'one may still be frozen"\n        return 1' $'one may still be frozen"'
    run_mutant processes_limit_accepted unread_processes '{ [ "$status" -ne 1 ] || ! only_says "$GONE_RE"; }' '! only_says "$GONE_RE"'
    run_mutant processes_error_accepted unread_processes '{ [ "$status" -ne 1 ] || ! only_says "$GONE_RE"; }' '[ "$status" -ne 1 ]'
    run_mutant stopped_container_refused unread_processes '[ "${pid:-0}" != 0 ] || continue' 'true'
    run_mutant keep_grammar_dropped odd_keep '[[ $keep =~ $KEEP_RE ]] && ((' '(('
    run_mutant keep_least_x1000 odd_keep 'readonly KEEP_LEAST=2' 'readonly KEEP_LEAST=2000'
    run_mutant keep_least_one odd_keep 'readonly KEEP_LEAST=2' 'readonly KEEP_LEAST=1'
    run_mutant keep_most_x1000 odd_keep 'readonly KEEP_MOST=60' 'readonly KEEP_MOST=60000'
    run_mutant keep_default default_keep $'\nkeep=7\n' $'\nkeep=14\n'
    run_mutant register_by_listing two_servers '    read_register
    [ -z "$register_fault" ] || return 0
    forget "$1"' '    mapfile -t register < <(find . -maxdepth 1 -name "ostyr-*.tar.age" -printf "%f %s 0 $recipient_digest\n" | sort)
    forget "$1"'
    run_mutant line_after_the_name cut_runs $'    enter_register "$name"\n    written="$(bounded stat -c %d:%i -- "$part")" || failed $? "the finished file cannot be read"\n    bounded mv -T -- "$part" "./$name" || failed $? "the file cannot be given its name"\n' $'    written="$(bounded stat -c %d:%i -- "$part")" || failed $? "the finished file cannot be read"\n    bounded mv -T -- "$part" "./$name" || failed $? "the file cannot be given its name"\n    enter_register "$name"\n'
    run_mutant register_grammar_dropped odd_register '[[ $line =~ $REGISTER_LINE_RE ]] && [ -z' '[ -z'
    run_mutant register_start_unanchored odd_register 'REGISTER_LINE_RE="^(' 'REGISTER_LINE_RE="('
    run_mutant register_end_unanchored odd_register '[0-9a-f]{64} [0-9a-f]{64}\$"' '[0-9a-f]{64} [0-9a-f]{64}"'
    run_mutant register_name_twice odd_register ' && [ -z "${names[${line%% *}]+seen}" ] || return 0' ' || return 0'
    run_mutant register_text_uncompared odd_register "printf '%s\\n' \"\${register[@]}\" | cmp -s - \"\$REGISTER_FILE\" || return 0" 'true'
    run_mutant register_lines_x1000 odd_register 'readonly REGISTER_LINES=1000' 'readonly REGISTER_LINES=1000000'
    run_mutant register_owner_unchecked odd_register '[ "$(stat -c %u:%a:%h "$REGISTER_FILE")" = 0:600:1 ]' 'true'
    run_mutant register_link_accepted odd_register '[ ! -L "$REGISTER_FILE" ] && [ -f "$REGISTER_FILE" ] && [ "$(stat -c' '[ -f "$REGISTER_FILE" ] && [ "$(stat -L -c'
    run_mutant register_fault_forgotten odd_register '[ -z "$register_fault" ] || fail "$register_fault: the backup' '[ -z "$register_fault" ] || register=(); true || fail "$register_fault: the backup'
    run_mutant register_replaced odd_register $'    read_register\n    [ -z "$register_fault" ] || return 0\n    forget' $'    read_register\n    register_fault=""\n    forget'
    run_mutant register_full_forever full_register '        forget "$oldest"' '        register_fault=full; return 0'
    run_mutant register_drops_the_first full_register '            [ -z "${in_directory[${line%% *}]:-}" ] || continue' '            true'
    run_mutant register_name_kept_twice name_again $'    forget "$1"\n' ''
    run_mutant oldest_by_name clock '    for line in "${register[@]}"; do
        read -r name size _ key' '    mapfile -t register < <(printf "%s\n" "${register[@]}" | sort)
    for line in "${register[@]}"; do
        read -r name size _ key'
    run_mutant new_line_first clock '    register+=("$1 $written_bytes $stream_digest $recipient_digest")' '    register=("$1 $written_bytes $stream_digest $recipient_digest" "${register[@]}")'
    run_mutant count_of_the_absent not_counted $'            absent=$((absent + 1))\n' $'            absent=$((absent + 1)); counted+=("$name")\n'
    run_mutant count_of_any_kind not_counted '!= "f:1:$size" ]; then' '!= "${in_directory[$name]%%:*}:1:$size" ]; then'
    run_mutant count_of_any_links not_counted '!= "f:1:$size" ]; then' '!= "f:$(cut -d: -f2 <<<"${in_directory[$name]}"):$size" ]; then'
    run_mutant count_of_any_size not_counted '!= "f:1:$size" ]; then' '!= "f:1:${in_directory[$name]##*:}" ]; then'
    run_mutant count_of_any_key other_key 'elif [ "$key" != "$recipient_digest" ]; then' 'elif false; then'
    run_mutant count_of_lines not_counted 'excess=$((${#counted[@]} - keep))' 'excess=$((${#register[@]} - keep))'
    run_mutant small_file_unseen small_file 'if (( 2 * written_bytes < largest )); then' 'if (( 0 * written_bytes < 0 )); then'
    run_mutant small_file_turned_round small_file '2 * written_bytes < largest' '2 * written_bytes > largest'
    run_mutant small_file_or_equal small_file '2 * written_bytes < largest' '2 * written_bytes <= largest'
    run_mutant removed_at_once_x1000 two_at_most 'readonly REMOVED_AT_ONCE=2' 'readonly REMOVED_AT_ONCE=2000'
    run_mutant left_over_unsaid two_at_most '(( excess <= 0 )) || say' 'true || say'
    run_mutant removal_before_the_stamp stamp_first $'publish\nprintf' $'publish\nremove_old_files\nprintf'
    run_mutant removal_before_the_run way_out $'check_images\ncheck_space\n' $'check_images\nread_register\ncd -- "$directory"\nlook_at_files .\nrm -f -- "${register[0]%% *}"\ncheck_space\n'
    run_mutant line_leaves_first cut_runs $'        if bounded rm -f' $'        forget "$name"; write_register\n        if bounded rm -f'
    run_mutant file_before_its_digest stamp_first '"./$name.sha256" "./$name" &&' '"./$name" "./$name.sha256" &&'
    run_mutant removal_status_ignored failed_removal '"./$name.sha256" "./$name" && bounded sync -- .; then' '"./$name.sha256" "./$name"; bounded sync -- . || true; true; then'
    run_mutant removal_unsynced failed_removal '"./$name" && bounded sync -- .; then' '"./$name"; then'
    run_mutant removal_failure_fatal failed_removal $'could not be removed"\n            result=1' $'could not be removed"\n            exit 1'
    run_mutant removal_failure_success failed_removal $'could not be removed"\n            result=1' $'could not be removed"'
    run_mutant removal_line_unwritten failed_removal $'            write_register || failed $? "$REGISTER_FILE cannot be written"\n            say' $'            write_register || true\n            say'
    run_mutant removal_recursive failed_removal 'bounded rm -f -- "./$name.sha256"' 'bounded rm -rf -- "./$name.sha256"'
    run_mutant removal_by_path window '"./$name.sha256" "./$name" &&' '"$directory/$name.sha256" "$directory/$name" &&'
    run_mutant prune_limit_x1000 stamp_first 'readonly PRUNE_SECONDS=300' 'readonly PRUNE_SECONDS=300000'
    run_mutant prune_not_in_the_sum limits 'FINISH_SECONDS + PRUNE_SECONDS +' 'FINISH_SECONDS +'
    run_mutant prune_no_phase stamp_first $'phase "removal of the old backups" "$PRUNE_SECONDS"\n' ''
    run_mutant lost_new_file_ignored lost_file '[ "${#counted[@]}" -gt 0 ] && [ "${counted[-1]}" = "$backup_file" ] || fail' 'true || fail'
    run_mutant unread_directory_ignored lost_file '|| failed $? "the files of $directory cannot be listed: the backup' '|| return 0; true "the files of $directory cannot be listed: the backup'
    run_mutant taken_name_unseen taken_name '= "$written" ] || fail' '!= "" ] || fail'
    run_mutant register_failure_ignored register_unwritten $'    write_register || failed $? "$REGISTER_FILE cannot be written"\n}' $'    write_register || true\n}'
    run_mutant only_backup_offered only_backup 'if [ "$count" -eq 1 ]; then' 'if false; then'
    run_mutant only_backup_told_for_all way_out 'if [ "$count" -eq 1 ]; then' 'if [ "$count" -ge 1 ]; then'
    run_mutant way_out_unsaid way_out '|| way_out)"' '|| true)"'
    run_mutant way_out_of_another_disk way_out '$([ "$(stat -c %d -- "$path")" != "$(stat -c %d -- "$directory")" ] || way_out)' '$(way_out)'
    run_mutant recipient_digest_shown old_files 'say "removed $name' 'say "$recipient_digest"; say "removed $name'
    run_mutant disk_unread_at_the_start absent_disk $'find_disk\ncheck_directory\n' $'disk="$(stat -c %d -- "${mount_point:-/}")"\ncheck_directory\n'
    run_mutant disk_read_after_the_directory absent_disk $'find_disk\ncheck_directory\n' $'disk="$(stat -c %d -- "${mount_point:-/}")"\ncheck_directory\nfind_disk\n'
    run_mutant disk_absent_autofs_accepted absent_disk '[ "$kind" != autofs ] ||' 'true ||'
    run_mutant disk_kind_unread_accepted absent_disk 'kind="$(bounded stat -f -c %T -- "$mount_point")" || failed $? "the disk of $mount_point is not mounted"' 'kind="$(bounded stat -f -c %T -- "$mount_point")" || true'
    run_mutant disk_unread_before_the_way_in disk_before_encryption $'    require_mount\n    cd -P' $'    cd -P'
    run_mutant disk_unread_before_encryption disk_before_encryption $'was moved during the run"\n    check_disk\n' $'was moved during the run"\n'
    run_mutant disk_unread_before_the_name disk_before_name $'    check_disk\n    enter_register' $'    enter_register'
    run_mutant disk_unread_before_the_removal disk_before_removal $'    check_disk\n    look_at_files' $'    look_at_files'
    run_mutant disk_compared_with_itself disk_before_encryption '[ "${here%%:*}" = "$disk" ]' '[ "${here%%:*}" = "${here%%:*}" ]'
    run_mutant disk_place_unread disk_before_name '&& [ "$there" = "$here" ] || fail' '|| fail'
    run_mutant disk_mount_unread disk_before_removal $'        require_mount\n        [' $'        ['
    run_mutant mount_point_anywhere odd_mount_point ' && "$directory/" == "$mount_point/"* ]]' ' ]]'
    run_mutant mount_point_by_its_start odd_mount_point '"$directory/" == "$mount_point/"*' '"$directory/" == "$mount_point"*'
    run_mutant mount_point_linked odd_mount_point '[ "$(bounded realpath -e -- "$mount_point")" = "$mount_point" ] ||' 'true ||'
    run_mutant mount_point_with_a_disk_between odd_mount_point '[ -z "$mount_point" ] || [ "$(bounded stat -c %d -- "$directory")" = "$disk" ] ||' 'true ||'
    run_mutant wake_first_id_only late_pause_held 'wake_after_a_cut "${ids[@]}"' 'wake_after_a_cut "${ids[0]}"'
    run_mutant largest_is_the_oldest small_file '(( size <= largest )) ||' '[ -n "$largest_name" ] ||'
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
elif [[ "$MODE" == make ]]; then
    setup
    expect make good
    install -m 0644 "$(new_file)" "$work/key" "$work/recipient" "${2:?directory}"
    git clone -q --bare "$case_dir/clone" "$2/clone.git"
    rm -rf -- "${work:?}"
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
