#!/usr/bin/env bash
# Usage: deploy/compose/tests/restore-run-test.sh            (as root in a lab VM only: refused elsewhere; needs age, git and python3-pexpect)
#        deploy/compose/tests/restore-run-test.sh mutants    (each mutated copy of restore.sh must fail the check named for it, run alone; RESTORE_TEST_ONLY=<regex on the mutant name> runs some)
# Runs restore.sh <file>, --start and --discard-failed-restore at a real terminal in a scratch clone, on a backup that backup.sh made (backup-test.sh make). Docker, curl, getent, ip and the scripts of the clone are stubs; the other programs are real.
# RESTORE_TEST_RIG=<directory> takes the backup of an earlier run. restore.sh --check is in restore-test.sh, the SQL in restore-sql-test.sh.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${RESTORE_TEST_SCRIPT:-$COMPOSE_DIR/restore.sh}"
readonly HANG_GUARD_SECONDS=120
readonly HERE=10.0.0.5
readonly ELSEWHERE=10.9.9.9
readonly KEY_PROMPT="it is not shown"
readonly FIRST_QUESTION="Type restore to go on: "
readonly SECOND_QUESTION="Type yes: "
readonly LAST_LINE="restore: running, with a backup each night"
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs a script of root that deletes files: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${RESTORE_TEST_CHECK:-}" || "$description" == "$RESTORE_TEST_CHECK" ]] || return 0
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

# write_stubs: each stub writes its arguments and runs the hook of the case when they match; a real program behind one is then run.
write_stubs() {
    local tool
    mkdir "$work/bin"
    for tool in docker curl getent ip tar age sync df; do
        cat >"$work/bin/$tool" <<STUB
#!/bin/bash
case_dir=$work/case
real=/usr/bin/$tool
line="$tool \$*"
STUB
        cat >>"$work/bin/$tool" <<'STUB'
printf '%s\n' "$line" >>"$case_dir/log"
if [ -e "$case_dir/when" ] && [[ $line =~ $(<"$case_dir/when") ]]; then . "$case_dir/do"; fi
STUB
    done
    for tool in tar age sync df; do echo 'exec "$real" "$@"' >>"$work/bin/$tool"; done
    echo 'cat "$case_dir/ip"' >>"$work/bin/ip"
    echo 'cat "$case_dir/getent"' >>"$work/bin/getent"
    cat >>"$work/bin/curl" <<'STUB'
while read -r address; do [[ $line != *":$address "* ]] || exit 0; done <"$case_dir/answers"
exit 7
STUB
    cat >>"$work/bin/docker" <<'STUB'
d="$case_dir/docker"
last="${!#}"
running() { sed -i "s/^\($1\) .*/\1 running/" "$d/containers"; }
case "$line" in
"docker compose version") echo "Docker Compose version v2.40.3" ;;
"docker compose --profile * config -q") ;;
"docker compose --profile passkey create")
    for name in $(<"$case_dir/all_volumes"); do mkdir -p "$d/volumes/$name"; echo image >"$d/volumes/$name/from-the-image"; done
    for name in $(<"$case_dir/services"); do echo "$name created"; done >"$d/containers"
    echo ostyr_default >"$d/networks" ;;
"docker compose --profile passkey up -d --no-deps postgres") running postgres ;;
"docker compose --profile passkey up -d") cp "$case_dir/lib/started" "$case_dir/marker_at_up"; running '[a-z]*' ;;
"docker compose --profile passkey stop "*) sed -i 's/ running$/ exited/' "$d/containers" ;;
"docker compose --profile passkey ps -q --no-trunc postgres") echo 1111111111111111111111111111111111111111111111111111111111111111 ;;
"docker compose --profile passkey ps -a --format "*) sed -E 's/^(natsinit|chschema|crowdsecinit) running$/\1 exited/; s/ running$/ running 0 healthy/; s/ exited$/ exited 0 /' "$d/containers" ;;
"docker compose --profile passkey ps -a") cat "$d/containers" ;;
"docker ps -a -q --filter label=com.docker.compose.project=ostyr") sed 's/ .*//' "$d/containers" ;;
"docker ps --filter label=com.docker.compose.project=ostyr --format "*) sed -n 's/ running$//p' "$d/containers" ;;
"docker volume ls -q --filter label=com.docker.compose.project=ostyr") ls "$d/volumes" | sed 's/^/ostyr_/' ;;
"docker volume ls -q --filter label=com.docker.compose.project=ostyr --filter name=^ostyr_"*'$') name="${last#name=^ostyr_}"; ls "$d/volumes" | grep -x "${name%?}" | sed 's/^/ostyr_/' ;;
"docker volume ls -q --filter name=^ostyr_") cat "$d/other_volumes" ;;
"docker network ls -q --filter label=com.docker.compose.project=ostyr") cat "$d/networks" ;;
"docker network ls -q --filter name=^ostyr_") ;;
"docker info --format {{.DockerRootDir}}") echo "$d" ;;
"docker volume inspect "*) echo "$d/volumes/${last#ostyr_} 0 ostyr" ;;
"docker volume rm ostyr_"*) rm -rf -- "${d:?}/volumes/${last#ostyr_}" ;;
"docker network rm "*) : >"$d/networks" ;;
"docker rm -f -v "*) : >"$d/containers" ;;
*" pg_isready "*) grep -qx 'postgres running' "$d/containers" ;;
*" pg_restore "*) name="${line#*-d }"; cat >"$d/${name%% *}.restored" ;;
*" psql "*" -f -") cat >"$d/repair"; name="${line#*id=}"; echo "${name%% *}" >"$d/id"; echo "order numbers raised by 500: 2" ;;
*" psql "*"SELECT id FROM public.ostyr_restore_repair") cat "$d/id" ;;
*" psql "*alert_outbox*) echo '3|1' ;;
*" psql "*"DROP TABLE"*) rm -f "$d/id" ;;
*) echo "unknown docker call: $line" >&2; exit 125 ;;
esac
STUB
    chmod 0755 "$work"/bin/*
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/restore-run-test.XXXXXX")"
    chmod 0755 "$work"
    case_dir="$work/case"
    compose="$case_dir/clone/deploy/compose"
    rig="${RESTORE_TEST_RIG:-$work/rig}"
    [[ -n "${RESTORE_TEST_RIG:-}" ]] || make_rig
    write_stubs
    export GIT_CONFIG_GLOBAL="$work/gitconfig"
    printf '[user]\n\tname = lab\n\temail = lab@example.invalid\n' >"$GIT_CONFIG_GLOBAL"
    all_volumes="$(list_of SAVED_VOLUMES) $(list_of LEFT_OUT_VOLUMES)"
    services="$(sed -n -e 's/^readonly \(COMPLETED\|RUNNING\|RUNNING_WITHOUT_HEALTH\)_SERVICES=(\(.*\))$/\2/p' -e 's/^readonly extra_services=(\(.*\))$/\1/p' "$SCRIPT_UNDER_TEST" | xargs)"
}

# list_of <name>: the first words of the lines of a list of the script.
list_of() {
    sed -n "/^readonly $1=(\$/,/^)\$/p" "$SCRIPT_UNDER_TEST" | grep '^ ' | tr -d '"' | awk '{print $1}' | xargs
}

make_rig() {
    mkdir -p "$rig/clear"
    "$TESTS_DIR/backup-test.sh" make "$rig" >"$rig/log" 2>&1 || { cat "$rig/log" >&2; exit 1; }
    mv "$rig"/ostyr-*.tar.age "$rig/good.age"
    grep '^AGE-SECRET-KEY-' "$rig/key" >"$rig/typed"
    age-keygen -o "$rig/other_key" 2>/dev/null
    echo restore >"$rig/restore"
    echo yes >"$rig/yes"
    echo no >"$rig/no"
    age -d -i "$rig/key" "$rig/good.age" | tar -C "$rig/clear" -xf -
    age -d -i "$rig/key" "$rig/good.age" | tar -tf - >"$rig/order"
}

render() {
    sed -e "s|^readonly CLEAN_PATH=.*|readonly CLEAN_PATH=$work/bin:/usr/bin:/bin|" -e "s|^readonly RECIPIENT_FILE=.*|readonly RECIPIENT_FILE=$case_dir/etc/recipient|" \
        -e "s|^readonly STATE_DIR=.*|readonly STATE_DIR=$case_dir/lib|" -e "s|^readonly RUN_DIR=.*|readonly RUN_DIR=$case_dir/run|" \
        -e "s|^readonly CARGO_FILE=.*|readonly CARGO_FILE=$work/bin/docker|" -e "s|^readonly NFT_FILE=.*|readonly NFT_FILE=$work/bin/docker|" \
        -e "s|^readonly READY_PAUSE_SECONDS=.*|readonly READY_PAUSE_SECONDS=0.01|" -e "s|^readonly STABLE_PAUSE_SECONDS=.*|readonly STABLE_PAUSE_SECONDS=0.01|" -e "s|^readonly POSTGRES_ROUNDS=.*|readonly POSTGRES_ROUNDS=3|" "$SCRIPT_UNDER_TEST" >"$compose/restore.sh"
    chmod 0755 "$compose/restore.sh"
    [[ "$(grep -c "$work" "$compose/restore.sh")" -eq 6 ]] || because "the script was not rendered"
}

# fresh: a server without a platform and a clone of the commit of the backup, whose scripts are stubs.
fresh() {
    local script
    rm -rf -- "${work:?}/case"
    mkdir -p "$case_dir/out" "$case_dir/docker/volumes"
    : >"$case_dir/log"
    : >"$case_dir/docker/containers"
    : >"$case_dir/docker/networks"
    : >"$case_dir/docker/other_volumes"
    echo 127.0.0.1 >"$case_dir/answers"
    echo "$all_volumes" >"$case_dir/all_volumes"
    echo "$services" >"$case_dir/services"
    { sed -n 's/^address \([^ ]*\) \(.*\)/1: \1    inet \2 scope global/p' "$rig/clear/manifest"; echo "2: eth9    inet $HERE/24 scope global"; } >"$case_dir/ip"
    echo "$HERE STREAM lab.example" >"$case_dir/getent"
    git clone -q "$rig/clone.git" "$case_dir/clone" 2>/dev/null
    cp "$COMPOSE_DIR/config/restore-repair.sql" "$compose/config/"
    for script in init.sh take-images.sh build.sh install.sh stack-watch.sh feeds-timer.sh backup.sh; do
        printf '#!/bin/bash\ncase_dir=%s\nline="script %s $*"\necho "$line" >>"$case_dir/log"\nif [ -e "$case_dir/when" ] && [[ $line =~ $(<"$case_dir/when") ]]; then . "$case_dir/do"; fi\n' "$case_dir" "$script" >"$compose/$script"
        chmod 0755 "$compose/$script"
    done
    printf 'flock -n "%s/run/lock" true || { echo "the lock is held" >>"%s/log"; exit 1; }\n' "$case_dir" "$case_dir" >>"$compose/backup.sh"
    render
}

# hook <regex on "program arguments"> <bash text>: runs in the stub before it answers.
hook() {
    printf '%s' "$1" >"$case_dir/when"
    printf '%s\n' "$2" >"$case_dir/do"
}

unhook() {
    rm -f -- "$case_dir/when" "$case_dir/do"
}

# at_terminal <step>... -- <argument of restore.sh>...
at_terminal() {
    local -a steps=()
    while [[ "$1" != -- ]]; do steps+=("$1"); shift; done
    shift
    status=255
    rm -rf -- "${case_dir:?}"/out/*
    (cd "$compose" && timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$case_dir/out" "${steps[@]}" -- ./restore.sh "$@") >"$case_dir/driver" 2>&1 || true
    [[ -s "$case_dir/out/status" ]] || because "the terminal: $(tail -n 1 "$case_dir/driver"): $(tail -n 2 "$case_dir/out/stderr")" || return 1
    status="$(cat "$case_dir/out/status")"
}

# restore <word at the first question> <word at the second> <argument>...
restore() {
    local first="$1" second="$2"
    shift 2
    at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/$first" "wait:$SECOND_QUESTION" "send:$rig/$second" -- "$@"
}

# to_question <argument>...: up to the first question, answered no.
to_question() {
    at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/no" -- "$@"
}

# stopped_early <argument>...: the key is typed, and the run ends before the first question.
stopped_early() {
    at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" -- "$@"
}

said() {
    grep -qhF -- "$1" "$case_dir/out/stdout" "$case_dir/out/stderr" || because "not said: $1 (status $status): $(tail -n 3 "$case_dir/out/stderr" | tr '\n' '|')"
}

unsaid() {
    ! grep -hF -- "$1" "$case_dir/out/stdout" "$case_dir/out/stderr" || because "said: $1"
}

work_is_empty() {
    [[ -z "$(find "$case_dir/lib/work" -mindepth 1 ! -name b.age 2>/dev/null)" ]] || because "clear copies are left: $(ls "$case_dir/lib/work")"
}

# picture: all that a refusal must leave as it was.
picture() {
    (cd "$case_dir" && { find clone docker etc lib/started ! -path '*/.git/*' ! -name '*.restored' -printf '%p %y %m %U %l\n' -type f -exec sha256sum {} + 2>/dev/null || true; } | sort | sha256sum)
}

# refused <text>: named, exit 1, nothing changed, no clear copy, nothing asked of Docker but questions.
refused() {
    [[ "$status" -eq 1 ]] || because "status $status" || return 1
    said "$1" || return 1
    [[ "$(picture)" == "$before" ]] || because "a refusal changed something" || return 1
    ! grep -E '^docker (compose --profile passkey (create|up|stop)|volume rm|rm|network rm|exec)|^script (init|build|install)' "$case_dir/log" || because "a refusal did that" || return 1
    work_is_empty
}

running_now() {
    sed -n 's/ running$//p' "$case_dir/docker/containers" | xargs
}

restored() {
    [[ "$status" -eq 0 ]] || because "status $status: $(tail -n 3 "$case_dir/out/stderr" | tr '\n' '|') $(tail -n 2 "$case_dir/lib/last-error" 2>/dev/null)" || return 1
    [[ "$(tail -n 1 "$case_dir/out/stdout")" == "$LAST_LINE" ]] || because "last line: $(tail -n 1 "$case_dir/out/stdout")" || return 1
    [[ ! -e "$case_dir/lib/started" ]] || because "the marker is left" || return 1
    work_is_empty
}

# contents <tar>: the entries with owner, mode, size and digest.
contents() {
    local place="$case_dir/contents"
    rm -rf -- "$place"
    mkdir "$place"
    tar -x -p --same-owner --numeric-owner -C "$place" -f "$1"
    listing "$place"
}

listing() {
    (cd "$1" && find . -mindepth 1 -printf '%P %y %U:%G:%m %l\n' && find . -type f -printf '%P\0' | xargs -0 -r sha256sum) | sort
}

whole_restore() {
    local name
    fresh && restore restore yes "$rig/good.age" && restored || return 1
    for name in $(list_of SAVED_VOLUMES); do
        cmp -s <(contents "$rig/clear/volume-$name.tar" | grep -v '^ ') <(listing "$case_dir/docker/volumes/$name") || because "the volume $name differs" || return 1
    done
    for name in $(list_of LEFT_OUT_VOLUMES); do
        [[ "$(ls "$case_dir/docker/volumes/$name")" == from-the-image ]] || because "the volume $name was touched" || return 1
    done
    contents "$rig/clear/secrets.tar" >"$case_dir/want"
    (cd "$compose" && find secrets -printf '%p %y %U:%G:%m %l\n' && find secrets -type f -exec sha256sum {} +) | sort | cmp -s "$case_dir/want" - || because "secrets/ differs" || return 1
    contents "$rig/clear/config.tar" >"$case_dir/want"
    (cd "$compose" && find config compose.yaml -printf '%p %y %U:%G:%m %l\n' && find config compose.yaml -type f -exec sha256sum {} +) | sort | cmp -s "$case_dir/want" - || because "config/ differs" || return 1
    cmp -s "$rig/clear/ostyr.dump" "$case_dir/docker/ostyr.restored" && cmp -s "$rig/clear/zitadel.dump" "$case_dir/docker/zitadel.restored" || because "a dump was not given whole" || return 1
    [[ "$(cat "$case_dir/etc/recipient")" == "$(cat "$rig/recipient")" && "$(stat -c %u:%a "$case_dir/etc/recipient")" == 0:400 ]] || because "the recipient" || return 1
    said "accounts disabled, roles removed and passkeys deleted since are valid again" && said "3 waiting alerts and 1 waiting playbook runs" \
        && said "all events and all measurements are lost, those before the backup too" && said "alerts and history since the backup are lost" && said "the old server must be off" || return 1
    ! grep -rqaF -f "$rig/typed" "$case_dir" || because "the key is in a file"
}

# The order of what changes something, on the calls that were really made.
calls_in_order() {
    fresh && restore restore yes "$rig/good.age" && restored || return 1
    grep -E '^script|compose --profile passkey (create|up|stop)|pg_restore|psql|^docker (volume )?rm' "$case_dir/log" | sed -E 's/docker compose --profile passkey/compose/; s/docker exec (-i )?-u postgres 1+/exec/; s/-v id=[0-9a-f]{32}/-v id=X/' >"$case_dir/calls"
    diff - "$case_dir/calls" >&2 <<'CALLS' || because "the calls or their order differ" || return 1
script stack-watch.sh --check
script take-images.sh --check
script take-images.sh --pull
script init.sh lab.example
script take-images.sh 
compose create
compose up -d --no-deps postgres
exec pg_restore -U ostyr_service -d ostyr --no-owner --exit-on-error
exec pg_restore -U zitadel -d zitadel --no-owner --exit-on-error
exec psql -X -q -At -U ostyr_service -d ostyr -v ON_ERROR_STOP=1 -v id=X -v margin=500 -f -
exec psql -X -q -At -U ostyr_service -d ostyr -v ON_ERROR_STOP=1 -c SELECT (SELECT count(*) FROM public.alert_outbox), (SELECT count(*) FROM public.playbook_outbox)
compose up -d
exec psql -X -q -At -U ostyr_service -d ostyr -v ON_ERROR_STOP=1 -c DROP TABLE IF EXISTS public.ostyr_restore_repair
script install.sh lab.example
script stack-watch.sh 
script feeds-timer.sh 
script backup.sh --install
CALLS
    [[ "$(tail -n 1 "$case_dir/marker_at_up")" == running ]] || because "the marker did not say running at the start"
}

# way_of <calls of the two scripts> <text>: up to the end, and the way was said before the first question.
way_of() {
    restored && [[ "$(sed -nE 's/^script (take-images|build)[.]sh ?/\1 /p' "$case_dir/log" | xargs)" == "$1" ]] || because "the calls: $(grep -E 'take-images|build' "$case_dir/log" | xargs)" || return 1
    said "$2" && [[ "$(cat "$case_dir/out/stdout" "$case_dir/out/stderr" | grep -nF -- "$2" | head -n 1 | cut -d: -f1)" -lt "$(cat "$case_dir/out/stdout" "$case_dir/out/stderr" | grep -nF 'this puts the backup of' | cut -d: -f1)" ]] || because "the way was said late"
}

readonly WAY_IMAGES="the programs come from the published images"
readonly WAY_SOURCE="the programs are built from the source of this clone"
readonly NO_RUST="the Rust toolchain of root is not installed: build.sh needs it"
readonly OTHER_COMMIT='[[ $line != *--check* ]] || { echo "sudo git checkout -B main 0123" >&2; exit 1; }'

without_rust() {
    sed -i 's|^readonly CARGO_FILE=.*|readonly CARGO_FILE=/none|' "$compose/restore.sh"
}

# Rust is asked for on the way of the source alone, and the commit that take-images.sh names is never shown: the right one is that of the backup.
way_is_chosen() {
    fresh && without_rust && restore restore yes "$rig/good.age" && way_of "take-images --check take-images --pull take-images" "$WAY_IMAGES" || because "a clone that fits" || return 1
    fresh && hook '^script take-images.sh' "$OTHER_COMMIT" && restore restore yes "$rig/good.age" && way_of "take-images --check build" "$WAY_SOURCE" && unsaid "checkout -B" || because "a clone that does not fit" || return 1
    fresh && restore restore yes "$rig/good.age" --from-source && way_of "build" "$WAY_SOURCE" || because "--from-source" || return 1
    fresh && without_rust && before="$(picture)" && stopped_early "$rig/good.age" --from-source && refused "$NO_RUST" || because "--from-source without Rust" || return 1
    fresh && without_rust && hook '^script take-images.sh' "$OTHER_COMMIT" && before="$(picture)" && stopped_early "$rig/good.age" && refused "$NO_RUST" && unsaid "checkout -B" || because "no fit, without Rust" || return 1
    patched_backup && fresh && git -C "$case_dir/clone" apply --index "$work/patch_of_the_backup" && before="$(picture)" && to_question "$work/patched.age" && refused "stopped: nothing was changed" && said "$WAY_SOURCE" && unsaid "$WAY_IMAGES" || because "a backup with changes of the clone" || return 1
    fresh && at_terminal -- --start --from-source && [[ "$status" -eq 1 ]] && said "usage:" || because "--start --from-source"
}

# The registry does not answer: the server is as empty as before.
failed_pull_changes_nothing() {
    fresh && hook '^script take-images.sh --pull' 'echo PLANTED-SECRET >&2; exit 1' && before="$(picture)" && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" \
        && refused "the images cannot be taken, and nothing was changed: run the same command again, or add --from-source" && unsaid PLANTED-SECRET && [[ ! -e "$case_dir/lib/started" && ! -e "$compose/secrets" ]] || because "a pull that fails" || return 1
    unhook
    restore restore yes "$rig/good.age" && restored || because "the same command again"
}

existing_platform_is_refused() {
    local make text
    while IFS='|' read -r make text; do
        fresh && eval "$make" && before="$(picture)" && at_terminal -- "$rig/good.age" && refused "$text" || because "existing: $make" || return 1
        ! grep -q '^age ' "$case_dir/log" || because "the file was opened" || return 1
    done <<'CASES'
echo "postgres exited" >"$case_dir/docker/containers"|containers of a platform are on this server
mkdir "$case_dir/docker/volumes/state"|volumes of a platform are on this server
echo ostyr_old >"$case_dir/docker/other_volumes"|volumes of a platform are on this server
echo x >"$case_dir/docker/networks"|networks of a platform are on this server
mkdir "$compose/secrets"|exists: a restore needs a clone that was never installed
ln -s /none "$compose/secrets"|exists: a restore needs a clone that was never installed
install -d -m 0700 "$case_dir/lib"; echo x >"$case_dir/lib/started"|a restore was begun here
install -d -m 0700 "$case_dir/lib"; ln -s /none "$case_dir/lib/started"|a restore was begun here
CASES
}

# backup_kept <name> <place it lies under>: refused before the first write, by its real path, and the only copy is still there.
backup_kept() {
    before="$(picture)" && at_terminal -- "$case_dir/$1" && refused "the backup lies under $case_dir/$2, where a restore removes files: move it" && cmp -s "$rig/good.age" "$case_dir/$1" \
        && [[ ! -s "$case_dir/log" && ! -e "$case_dir/run" ]] || because "backup in $1"
}

backup_place_is_checked() {
    local name
    for name in clone/deploy/compose/config/b.age clone/b.age lib/work/b.age lib/b.age; do
        fresh && install -d -m 0700 "$case_dir/lib/work" && cp "$rig/good.age" "$case_dir/$name" && backup_kept "$name" "${name%%/*}" || return 1
        ln -s "$case_dir/$name" "$case_dir/link" && backup_kept link "${name%%/*}" || return 1
    done
    ln -s lib "$case_dir/way" && backup_kept way/b.age lib || return 1
    fresh && mkdir "$case_dir/clone-old" && cp "$rig/good.age" "$case_dir/clone-old/b.age" && to_question "$case_dir/clone-old/b.age" && said "stopped: nothing was changed" || because "a directory beside the clone was refused"
}

another_clone_is_refused() {
    local mode_flag second="$case_dir/second/deploy/compose"
    mkdir -p "${second%/*}" && cp -a "$compose" "$second" && before="$(picture)" || return 1
    : >"$case_dir/log"
    for mode_flag in --discard-failed-restore --start; do
        compose="$second" at_terminal -- "$mode_flag"
        refused "this restore was begun by another clone: run $compose/restore.sh $mode_flag" && [[ -d "$second/secrets" && -d "$compose/secrets" ]] || because "$mode_flag from another clone" || return 1
    done
}

caller_is_checked() {
    local arguments
    for arguments in "" "--force" "$rig/good.age x" "$rig/good.age --orders-margin 900" "$rig/good.age --orders-margin 5x" "$rig/good.age --orders-margin" "$rig/good.age --orders-margin 010" "--start --orders-margin 5" "--start x" "--discard-failed-restore x" "$rig/good.age --start"; do
        # shellcheck disable=SC2086
        fresh && before="$(picture)" && at_terminal -- $arguments && [[ "$status" -eq 1 && "$(picture)" == "$before" && ! -s "$case_dir/log" ]] && grep -qE "usage: restore.sh|--orders-margin takes a number from 0 to 899" "$case_dir/out/stderr" || because "arguments: $arguments (status $status)" || return 1
    done
    for arguments in 0 899; do
        fresh && restore restore no "$rig/good.age" --orders-margin "$arguments" && said "not started" && grep -q -- "-v margin=$arguments " "$case_dir/log" || because "margin $arguments" || return 1
    done
    fresh && before="$(picture)" && install -d -m 0700 "$case_dir/run" || return 1
    flock "$case_dir/run/lock" sleep 20 &
    sleep 0.3
    at_terminal -- "$rig/good.age" && refused "a backup or another restore runs"
}

odd_clone_is_refused() {
    local make
    for make in 'chmod 0777 "$compose/build.sh"' 'chown 65534 "$compose/config"' 'chmod g+w "$case_dir/clone"'; do
        fresh && eval "$make" && before="$(picture)" && at_terminal -- "$rig/good.age" && refused "refused: nothing was changed" 2>/dev/null || said "can be written by another account than root" || because "clone: $make" || return 1
        [[ "$(picture)" == "$before" ]] || because "changed: $make" || return 1
    done
    fresh && hook '^script stack-watch.sh --check' 'exit 1' && before="$(picture)" && at_terminal -- "$rig/good.age" && refused "stack-watch.sh refuses this clone"
}

recipient_is_checked() {
    fresh && install -d -m 0700 "$case_dir/etc" && install -m 0400 "$rig/recipient" "$case_dir/etc/recipient" && restore restore no "$rig/good.age" && said "not started" && ! grep -q '^recipient' "$case_dir/lib/started" || because "the same recipient" || return 1
    fresh && install -d -m 0700 "$case_dir/etc" && age-keygen -y "$rig/other_key" >"$case_dir/etc/recipient" && before="$(picture)" && stopped_early "$rig/good.age" && refused "$case_dir/etc/recipient is for another key than the one you typed: remove that file" \
        && said "opens nothing" || because "another recipient" || return 1
    fresh && restore restore no "$rig/good.age" && grep -qx "recipient $(cat "$rig/recipient")" "$case_dir/lib/started" || because "no recipient"
}

# commit_case <commands in the clone> <text, or nothing when it is accepted>
commit_case() {
    fresh || return 1
    (cd "$case_dir/clone" && eval "$1") >/dev/null 2>&1 || because "the case: $1" || return 1
    before="$(picture)"
    if [[ -n "$2" ]]; then
        stopped_early "${3:-$rig/good.age}" && refused "$2" || because "clone: $1"
    else
        to_question "${3:-$rig/good.age}" && refused "stopped: nothing was changed" || because "clone: $1"
    fi
}

# patched_backup: a backup of a clone with two changes, one of them a new file.
patched_backup() {
    fresh || return 1
    (cd "$case_dir/clone" && echo changed >product.txt && echo new >new.txt && git add new.txt && git diff --binary --full-index --no-renames HEAD -- . >"$work/clone.patch" && git add -A product.txt new.txt && git commit -qm own && git rev-parse HEAD >"$work/own_head")
    cp "$work/clone.patch" "$work/patch_of_the_backup"
    rm -rf -- "${work:?}/own_clone"
    cp -a "$case_dir/clone" "$work/own_clone"
    # shellcheck disable=SC2016
    forge 'cp "$work/patch_of_the_backup" clone.patch; name_again clone.patch; sed -i "s/^clone_head .*/clone_head $(cat "$work/own_head")/" manifest'
    mv "$case_dir/forged.age" "$work/patched.age"
}

commit_is_checked() {
    local command
    commit_case true "" && commit_case 'echo x >>product.txt' "this clone has changes that the backup has not" && commit_case 'echo x >new.txt; git add new.txt' "this clone has changes that the backup has not" \
        && commit_case 'echo x >>deploy/compose/config/pg.yaml' "" && commit_case 'git commit -q --allow-empty -m other' "this clone is not at the commit of the backup: run git -C $case_dir/clone checkout " || return 1
    commit_case 'echo x >deploy/compose/.env' ".env is not in the backup and would change the stack" || return 1
    patched_backup && commit_case true "this clone has not the changes that the backup has" "$work/patched.age" || return 1
    command="$(sed -n 's/.*with a clean clone, run git/git/p' "$case_dir/out/stderr")"
    [[ "$command" == "git -C $case_dir/clone apply --index $case_dir/lib/clone.patch" ]] || because "command: $command" || return 1
    # shellcheck disable=SC2086
    env $command && to_question "$work/patched.age" && said "stopped: nothing was changed" || because "after the printed command" || return 1
    echo more >>"$case_dir/clone/product.txt"
    stopped_early "$work/patched.age" && said "this clone has not the changes that the backup has" || return 1
    # The clone at the owner's own commit: accepted as it is, compared all the same.
    commit_case 'git fetch -q "$work/own_clone" && git checkout -q FETCH_HEAD' "" "$work/patched.age" \
        && commit_case 'git fetch -q "$work/own_clone" && git checkout -q FETCH_HEAD && echo more >>product.txt' "this clone has not the changes that the backup has" "$work/patched.age"
}

# forge <commands>: as in restore-test.sh, an archive of the members of the good backup, changed where they are.
forge() {
    local -a order
    rm -rf -- "${case_dir:?}/clear"
    cp -a "$rig/clear" "$case_dir/clear"
    mapfile -t order <"$rig/order"
    cd "$case_dir/clear"
    eval "$1"
    tar --create --numeric-owner --format=gnu -f "$case_dir/clear.tar" "${order[@]}" 2>/dev/null
    cd "$TESTS_DIR"
    age -R "$rig/recipient" -o "$case_dir/forged.age" "$case_dir/clear.tar"
    rm -rf -- "${case_dir:?}/clear" "$case_dir/clear.tar"
}

name_again() {
    sed -i "s|^member $1 .*|member $1 $(stat -c %s "$1") $(sha256sum <"$1" | cut -d' ' -f1)|" manifest
}

# made <seconds ago>: the manifest says so.
made() {
    sed -i "s/^time .*/time $(date -u -d "@$(($(date +%s) - $1))" +%Y%m%dT%H%M%SZ)/" manifest
}

forged_stops() {
    fresh && forge "$1" && before="$(picture)" && stopped_early "$case_dir/forged.age" "${@:3}" && refused "$2" || because "archive: $1"
}

forged_goes_on() {
    fresh && forge "$1" && before="$(picture)" && to_question "$case_dir/forged.age" "${@:2}" && refused "stopped: nothing was changed" || because "archive: $1"
}

age_is_checked() {
    forged_goes_on 'made 518400' && forged_stops 'made 691200' "the backup is 8 days old" && forged_goes_on 'made 691200' --accept-age && forged_goes_on 'made -200' && forged_stops 'made -400' "the clock of this server is wrong" --accept-age
}

images_are_checked() {
    local line="image_differs nats docker.io/nats@sha256:aa nats:2.15.2"
    forged_stops "sed -i 's|^time .*|&\n$line|' manifest" "$(printf -- '--accept-images goes on with them')" && said "nats ran docker.io/nats@sha256:aa; its compose.yaml names nats:2.15.2" && forged_goes_on "sed -i 's|^time .*|&\n$line|' manifest" --accept-images \
        && forged_stops "sed -i 's|^time .*|&\nimage_differs x|' manifest" "holds an image_differs line that cannot be read"
}

addresses_are_checked() {
    forged_goes_on 'sed -i "s|^time .*|&\naddress br-0123456789ab 172.18.0.1/16\naddress docker0 172.17.0.1/16|" manifest' && unsaid WARNING || return 1
    forged_goes_on "sed -i 's|^time .*|&\naddress eth0 $ELSEWHERE/24|' manifest" && said "WARNING: the old server had the address $ELSEWHERE and this one has not" || return 1
    forged_goes_on 'sed -i "s|^time .*|&\naddress eth0 fe80::1/64|" manifest' && said "1 address lines of the backup cannot be read: skipped" || return 1
    fresh && echo "$ELSEWHERE STREAM lab.example" >"$case_dir/getent" && before="$(picture)" && to_question "$rig/good.age" && said "WARNING: the name lab.example leads to $ELSEWHERE, which is not this server" || return 1
    fresh && : >"$case_dir/getent" && to_question "$rig/good.age" && said "leads nowhere from here"
}

space_is_checked() {
    # shellcheck disable=SC2016
    fresh && hook '^df ' '[[ $line != *clone* ]] || { printf "Avail\n1000\n"; exit 0; }' && before="$(picture)" && stopped_early "$rig/good.age" --from-source && refused "too little free space on the disk of" || return 1
    fresh && hook '^df ' 'printf "Avail\n%s\n" 16106127360; exit 0' && before="$(picture)" && stopped_early "$rig/good.age" --from-source && refused "too little free space on the disk of" || because "the sum of one disk" || return 1
    fresh && hook '^df ' 'printf "Avail\n%s\n" 5368709120; exit 0' && before="$(picture)" && stopped_early "$rig/good.age" && refused "too little free space on the disk of" || because "the room of the images" || return 1
    fresh && hook '^df ' 'printf "Avail\n%s\n" 6442450944; exit 0' && before="$(picture)" && to_question "$rig/good.age" && refused "stopped: nothing was changed" || because "the room of a build asked for images"
}

volumes_are_checked() {
    # shellcheck disable=SC2016
    forged_stops 'mv volume-state.tar volume-other.tar; order=("${order[@]/volume-state.tar/volume-other.tar}"); sed -i s/volume-state.tar/volume-other.tar/ manifest' "does not hold exactly the volumes this script knows"
}

# forged_opened <commands> <text>: the archive passes the first question and is refused once it is open, with nothing changed.
forged_opened() {
    fresh && forge "$1" && before="$(picture)" && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$case_dir/forged.age" && refused "$2" || because "archive: $1"
}

# remake <member> <commands>: the inner archive again after the commands ran in its content.
remake() {
    rm -rf ../inner
    mkdir ../inner
    tar -x -p --numeric-owner -C ../inner -f "$1"
    (cd ../inner && eval "$2")
    if [[ "$1" == volume-* ]]; then
        tar -c --numeric-owner --format=gnu -C ../inner -f "$1" .
    else
        find ../inner -mindepth 1 -maxdepth 1 -printf '%f\0' | tar -c --numeric-owner --format=gnu -C ../inner --null -T - -f "$1"
    fi
    name_again "$1"
}

inner_archives_are_checked() {
    local odd="holds a link, a device or a name that backup.sh does not write there"
    forged_opened 'remake config.tar "ln -s /etc config/link"' "config.tar $odd" && forged_opened 'remake config.tar "ln config/pg.yaml config/hard"' "config.tar $odd" && forged_opened 'remake secrets.tar "ln -s /etc secrets/link"' "secrets.tar $odd" \
        && forged_opened 'remake config.tar "mkfifo config/pipe"' "config.tar $odd" && forged_opened 'remake config.tar "echo x >restore.sh"' "config.tar $odd" && forged_opened 'remake volume-state.tar "mknod device c 1 3"' "volume-state.tar $odd" || return 1
    # shellcheck disable=SC2016
    forged_opened 'mkdir ../up; echo x >../up/x; tar -c -P --format=gnu -C ../up --transform "s|^x|config/../../../x|" -f config.tar x; name_again config.tar' "config.tar" && [[ ! -e "$case_dir/x" && ! -e "$case_dir/clone/x" ]]
}

ledger_is_checked() {
    local serial=1a2b fingerprint
    fingerprint="$(printf 'a%.0s' {1..64})"
    # shellcheck disable=SC2016
    printf '%s\n' "$serial default pc01 2026-12-25T10:00:00Z $fingerprint" "$serial default pc'; DROP TABLE x; -- 2026-12-25T10:00:00Z $fingerprint" "$serial default pc	02 2026-12-25T10:00:00Z $fingerprint" "$serial default $(printf 'b%.0s' {1..65}) 2026-12-25T10:00:00Z $fingerprint" \
        "$serial default pc03 2026-12-25T10:00:00Z $fingerprint six" "$serial other pc01 2026-12-25T10:00:00Z $fingerprint" "$serial default \\." '\.' >"$work/ledger"
    # shellcheck disable=SC2016
    fresh && forge 'remake secrets.tar "install -m 0600 $work/ledger secrets/issued-agents"' && restore restore no "$case_dir/forged.age" && said "6 lines of secrets/issued-agents cannot be read and are skipped, the first ones: 2 3 4 5 7" || return 1
    [[ "$(sed -n '/^COPY /,/^\\\.$/p' "$case_dir/docker/repair" | sed 1d)" == $'default\tpc01\nother\tpc01\n\\.' ]] || because "the ledger of the repair: $(sed -n '/^COPY /,/^\\\.$/p' "$case_dir/docker/repair")" || return 1
    # shellcheck disable=SC2016
    forged_opened 'remake secrets.tar "head -c 1048577 /dev/zero >secrets/issued-agents"' "secrets/issued-agents of the backup is larger than 1048576 bytes" && forged_opened 'remake secrets.tar "mkdir secrets/x; mkfifo secrets/issued-agents"' "secrets.tar holds" \
        && forged_opened 'remake secrets.tar "install -o 1000 -m 0600 $work/ledger secrets/issued-agents"' "is not one file of root"
}

# The bytes come out in clear and then the program says no.
opening_is_checked() {
    # shellcheck disable=SC2016
    fresh && hook '^tar -x --no-same-owner' '"$real" "$@"; exit 1' && before="$(picture)" && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" && refused "the file cannot be opened to its end: nothing of it was used" || return 1
    # shellcheck disable=SC2016
    fresh && hook '^tar -x --no-same-owner' '"$real" "$@"; printf "\\377" | dd of="$case_dir/lib/work/opened/ostyr.dump" conv=notrunc status=none; exit 0' && before="$(picture)" && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" \
        && refused "ostyr.dump was not written as it was checked" || return 1
    fresh && forge true && cp "$rig/good.age" "$case_dir/file.age" && hook '^df ' 'cp "$case_dir/forged.age" "$case_dir/file.age"' && before="$(picture)" || return 1
    at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$case_dir/file.age" && refused "the file was changed after its check"
}

# way_on <text>: exit 1, the stack is down, no clear copy, and the text names the command that comes next.
way_on() {
    [[ "$status" -eq 1 && -z "$(running_now)" ]] || because "status $status, running: $(running_now)" || return 1
    work_is_empty && said "$1"
}

readonly DISCARD_NEXT="run restore.sh --discard-failed-restore, then the restore again"
readonly START_NEXT="restore.sh --start goes on from here, restore.sh --discard-failed-restore gives it up"

failures_name_the_way_on() {
    local when
    local -a way
    for when in '^script init.sh' '^script take-images.sh $' '^script build.sh' 'compose --profile passkey create' 'compose --profile passkey up -d --no-deps' 'pg_isready' 'pg_restore -U ostyr_service' 'pg_restore -U zitadel' 'psql .* -f -$'; do
        # shellcheck disable=SC2016
        fresh && hook "$when" 'echo PLANTED-SECRET >&2; exit 1' || return 1
        way=()
        [[ "$when" != *build* ]] || way=(--from-source)
        at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" "${way[@]}" && way_on "$DISCARD_NEXT" && unsaid PLANTED-SECRET || because "failure of $when" || return 1
        unhook
        at_terminal -- --start && [[ "$status" -eq 1 ]] && ! grep -q 'passkey up -d$' "$case_dir/log" || because "--start after a failure of $when" || return 1
        before="$(picture)"
        at_terminal -- --discard-failed-restore && [[ "$status" -eq 0 ]] && nothing_is_left || because "discard after a failure of $when" || return 1
    done
    fresh && hook 'pg_restore -U zitadel' 'exit 137' && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" && said "the database zitadel cannot be restored" && unsaid "reached its limit" || because "a killed container" || return 1
    unhook
    at_terminal -- --discard-failed-restore || return 1
    # The backup of the test has no repair file in its config; one made at the commit of the clone has it.
    cp "$COMPOSE_DIR/config/restore-repair.sql" "$compose/config/"
    restore restore yes "$rig/good.age" && restored || because "a restore after a discard"
}

nothing_is_left() {
    [[ ! -e "$compose/secrets" && ! -e "$case_dir/lib/started" && ! -e "$case_dir/etc/recipient" && -z "$(ls "$case_dir/docker/volumes")" && ! -s "$case_dir/docker/containers" && ! -s "$case_dir/docker/networks" ]] || because "the discard left something: $(echo "$case_dir"/docker/volumes/*)"
}

init_must_change_nothing() {
    local change
    for change in 'echo x >"$case_dir/clone/deploy/compose/secrets/new"' 'chmod 0644 "$case_dir/clone/deploy/compose/secrets/pg_password"' 'echo x >>"$case_dir/clone/deploy/compose/config/pg.yaml"' 'rm "$case_dir/clone/deploy/compose/secrets/pg_password"'; do
        fresh && hook '^script init.sh' "$change" && at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" -- "$rig/good.age" && said "init.sh changed secrets/ or config/" && way_on "$DISCARD_NEXT" || because "$change" || return 1
    done
    fresh && hook '^script init.sh' 'rm -f "$case_dir/clone/deploy/compose/secrets/.lock"; echo x >"$case_dir/clone/deploy/compose/secrets/.lock"; chmod 0640 "$case_dir/clone/deploy/compose/secrets/.lock"' && restore restore yes "$rig/good.age" && restored || because ".lock"
}

second_question_is_asked() {
    fresh && restore restore no "$rig/good.age" && said "not started" && way_on "$START_NEXT" || return 1
    before="$(cat "$case_dir/docker/id")"
    at_terminal "wait:$SECOND_QUESTION" "send:$rig/yes" -- --start && restored && [[ "$(grep -c 'psql .* -f -$' "$case_dir/log")" -eq 1 ]] || because "--start" || return 1
    at_terminal -- --start && [[ "$status" -eq 1 ]] && said "no restore was begun on this server" && [[ -n "$(running_now)" ]] || because "a second --start" || return 1
    fresh && restore restore no "$rig/good.age" || return 1
    status=0
    (cd "$compose" && timeout "$HANG_GUARD_SECONDS" setsid -w ./restore.sh --start </dev/null) >"$case_dir/out/stdout" 2>"$case_dir/out/stderr" || status=$?
    said "there is no terminal to ask at" && way_on "$START_NEXT" || because "no terminal" || return 1
    printf 'yes\nyes\n' >"$case_dir/early"
    at_terminal "send:$case_dir/early" "wait:$SECOND_QUESTION" "send:$rig/no" -- --start && way_on "$START_NEXT"
}

identifier_is_compared() {
    fresh && restore restore no "$rig/good.age" && echo 0123456789abcdef0123456789abcdef >"$case_dir/docker/id" && at_terminal -- --start && said "the databases are not repaired by this restore" && way_on "$DISCARD_NEXT" && ! grep -q 'passkey up -d$' "$case_dir/log" || return 1
    : >"$case_dir/docker/id"
    at_terminal -- --start && said "the databases are not repaired by this restore" && way_on "$DISCARD_NEXT"
}

old_platform_stops_the_start() {
    # shellcheck disable=SC2016
    fresh && forge "sed -i 's|^time .*|&\naddress eth0 $ELSEWHERE/24|' manifest" && printf '127.0.0.1\n%s\n' "$ELSEWHERE" >"$case_dir/answers" && restore restore yes "$case_dir/forged.age" && said "the old platform still answers at $ELSEWHERE" && way_on "$START_NEXT" || return 1
    ! grep -q '^running$' "$case_dir/lib/started" && ! grep -q 'passkey up -d$' "$case_dir/log" || because "started beside the old one" || return 1
    echo 127.0.0.1 >"$case_dir/answers"
    at_terminal "wait:$SECOND_QUESTION" "send:$rig/yes" -- --start && restored || because "--start once it is off" || return 1
    fresh && printf '127.0.0.1\n%s\n' "$ELSEWHERE" >"$case_dir/answers" && echo "$ELSEWHERE STREAM lab.example" >"$case_dir/getent" && restore restore yes "$rig/good.age" && said "the old platform still answers at $ELSEWHERE" || because "the address of the name" || return 1
    # shellcheck disable=SC2016
    fresh && forge 'for i in $(seq 1 12); do sed -i "s|^time .*|&\naddress eth$i 10.8.8.$i/24|" manifest; done' && restore restore yes "$case_dir/forged.age" && restored && [[ "$(grep -c '^curl .*:10\.8\.8\.' "$case_dir/log")" -eq 8 ]] || because "probes: $(grep -c '^curl .*:10\.8\.8\.' "$case_dir/log")"
}

failed_start_goes_on() {
    fresh && hook 'passkey up -d$' 'exit 1' && restore restore yes "$rig/good.age" && way_on "restore.sh --start goes on from here" && unsaid "gives it up" && grep -qx running "$case_dir/lib/started" || return 1
    unhook
    before="$(picture)"
    cp "$case_dir/log" "$case_dir/log.start"
    : >"$case_dir/log"
    at_terminal -- --discard-failed-restore && refused "the restored platform has already run" || return 1
    at_terminal "wait:$SECOND_QUESTION" "send:$rig/yes" -- --start && restored && ! grep 'psql .* -f -$' "$case_dir/log" \
        && [[ "$(grep '^script \|^the lock' "$case_dir/log" | tail -n 2 | xargs)" == "script feeds-timer.sh script backup.sh --install" ]] || because "--start after a failed start" || return 1
    fresh && sed -i 's/^readonly READY_ATTEMPTS=.*/readonly READY_ATTEMPTS=3/' "$compose/restore.sh" && : >"$case_dir/answers" && restore restore yes "$rig/good.age" && said "the platform is not ready" && way_on "restore.sh --start goes on from here"
}

later_failures_leave_it_running() {
    local script name
    for script in install.sh stack-watch.sh feeds-timer.sh backup.sh; do
        case "$script" in feeds-timer.sh) name="the step feeds" ;; backup.sh) name="the step backup" ;; *) name="$script" ;; esac
        fresh && hook "^script $script (--install|[a-z.]*)\$" 'exit 1' && restore restore yes "$rig/good.age" && [[ "$status" -eq 1 && ! -e "$case_dir/lib/started" && "$(running_now | wc -w)" -gt 20 ]] && said "the platform runs, but $name" || because "$script: status $status, running $(running_now)" || return 1
        unsaid "$LAST_LINE" || return 1
    done
}

discard_is_checked() {
    local make text
    fresh && before="$(picture)" && at_terminal -- --discard-failed-restore && refused "no restore was begun on this server" || return 1
    fresh && restore restore no "$rig/good.age" && cp -a "$case_dir/lib/started" "$work/marker" && another_clone_is_refused || return 1
    while IFS='|' read -r make text; do
        rm -f -- "$case_dir/lib/started"
        cp -a "$work/marker" "$case_dir/lib/started"
        : >"$case_dir/log"
        eval "$make" && before="$(picture)" && at_terminal -- --discard-failed-restore && refused "$text" || because "discard: $make" || return 1
    done <<'CASES'
echo "volume /etc" >>"$case_dir/lib/started"|holds a line that this script does not write
echo "volume other" >>"$case_dir/lib/started"|holds a line that this script does not write
echo "volume state state" >>"$case_dir/lib/started"|holds a line that this script does not write
echo "address 1.2.3.4 x" >>"$case_dir/lib/started"|holds a line that this script does not write
sed -i 3d "$case_dir/lib/started"|does not name the clone that began this restore
sed -i '3s/ .*/ x y/' "$case_dir/lib/started"|does not name the clone that began this restore
sed -i 1s/1/2/ "$case_dir/lib/started"|is not the marker of a restore
chmod 0644 "$case_dir/lib/started"|is not the marker of a restore
chown 1000 "$case_dir/lib/started"|is not the marker of a restore
ln "$case_dir/lib/started" "$case_dir/hard"|is not the marker of a restore
rm "$case_dir/hard"; mv "$case_dir/lib/started" "$case_dir/x"; ln -s "$case_dir/x" "$case_dir/lib/started"|is not the marker of a restore
echo running >>"$case_dir/lib/started"|the restored platform has already run
sed -i "s/^platform .*/platform running/" "$case_dir/docker/containers"|services of a platform run: nothing was changed
CASES
    rm -f -- "$case_dir/lib/started"
    cp -a "$work/marker" "$case_dir/lib/started"
    sed -i "s/^platform .*/platform exited/; s/^postgres .*/postgres running/" "$case_dir/docker/containers"
    echo ostyr_other >"$case_dir/docker/other_volumes"
    mkdir "$case_dir/docker/volumes/notours"
    at_terminal -- --discard-failed-restore && [[ "$status" -eq 0 && "$(ls "$case_dir/docker/volumes")" == notours && ! -e "$compose/secrets" && ! -e "$case_dir/etc/recipient" ]] || because "status $status, volumes: $(echo "$case_dir"/docker/volumes/*)"
}

# A TERM while the step runs: the directory with the clear copies is empty, and the stack is down.
left_run_is_clean() {
    local when
    local -a answer way
    for when in '^tar -x --no-same-owner' '^script take-images.sh --pull' '^script init.sh' '^script take-images.sh $' '^script build.sh' 'passkey create' 'pg_restore -U zitadel' 'psql .* -f -$' 'passkey up -d$'; do
        answer=()
        way=()
        [[ "$when" != *build* ]] || way=(--from-source)
        [[ "$when" != 'passkey up -d$' ]] || answer=("wait:$SECOND_QUESTION" "send:$rig/yes")
        # shellcheck disable=SC2016
        fresh && hook "$when" ': >"$case_dir/out/reached"; exec /usr/bin/sleep 60' || return 1
        at_terminal "wait:$KEY_PROMPT" "send:$rig/typed" "wait:$FIRST_QUESTION" "send:$rig/restore" "${answer[@]}" exists:reached signal:TERM -- "$rig/good.age" "${way[@]}"
        [[ -e "$case_dir/out/reached" ]] || because "the restore never came to $when: $(tail -n 1 "$case_dir/out/stderr")" || return 1
        [[ "$status" -eq 1 && -z "$(running_now)" ]] && work_is_empty || because "TERM at $when: status $status, running $(running_now)" || return 1
    done
}

run_checks() {
    setup
    expect whole_restore whole_restore
    expect order calls_in_order
    expect way way_is_chosen
    expect failed_pull failed_pull_changes_nothing
    expect existing existing_platform_is_refused
    expect place backup_place_is_checked
    expect caller caller_is_checked
    expect odd_clone odd_clone_is_refused
    expect recipient recipient_is_checked
    expect commit commit_is_checked
    expect age age_is_checked
    expect images images_are_checked
    expect addresses addresses_are_checked
    expect space space_is_checked
    expect volumes volumes_are_checked
    expect opening opening_is_checked
    expect inner inner_archives_are_checked
    expect ledger ledger_is_checked
    expect failures failures_name_the_way_on
    expect init init_must_change_nothing
    expect question second_question_is_asked
    expect identifier identifier_is_compared
    expect old_platform old_platform_stops_the_start
    expect failed_start failed_start_goes_on
    expect later_failures later_failures_leave_it_running
    expect discard discard_is_checked
    expect left_run left_run_is_clean
    rm -rf -- "${work:?}"
}

if [[ "$MODE" == mutants ]]; then
    . "$TESTS_DIR/restore-run-mutants.sh"
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
