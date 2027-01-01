#!/usr/bin/env bash
# shellcheck disable=SC2016
# Usage: deploy/compose/tests/upgrade-test.sh            (as root in a lab VM only: refused elsewhere; needs git and python3-pexpect)
#        deploy/compose/tests/upgrade-test.sh mutants    (each mutated copy of upgrade.sh must fail the check named for it, run alone; UPGRADE_TEST_ONLY=<regex on the mutant name> runs some)
# Runs upgrade.sh at a real terminal in scratch clones made by the real git. docker and the scripts beside it are stubs that write each call; sync, mv and perl are the real ones and write their call too.
# A hook kills, fails or changes something before or after the call of a given number or of a given text.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${UPGRADE_TEST_SCRIPT:-$COMPOSE_DIR/upgrade.sh}"
readonly HANG_GUARD_SECONDS=120
readonly ASKED="Type update to go on / Tapez update pour continuer : "
readonly STAYS="The version that was there stays: none of its files was changed."
readonly GOES_ON="Restart nothing by hand."
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${UPGRADE_TEST_CHECK:-}" || "$description" == "$UPGRADE_TEST_CHECK" ]] || return 0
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

hex() {
    printf "$1%.0s" {1..64}
}

# write_stubs: one program for every stub. The state of a case is in files: containers (service version), images (name id), database (the version that migrated it), readings (what --ready answers, one line each).
write_stubs() {
    mkdir "$work/bin"
    printf '#!/bin/bash\nc=%q\n' "$work/case" >"$work/stub"
    cat >>"$work/stub" <<'STUB'
name="$1"
shift
d="$c/docker"
from=""
if [[ $name == *.sh ]]; then
    root="${name%/deploy/compose/*}"
    version="$(sed -n '1s/^version //p' "$root/deploy/compose/images.digests")"
    from="${root##*/} "
    name="${name##*/}"
fi
shown="$from$name $*"
shown="${shown% }"
shown="${shown//$c\//}"
[[ $name != mv || $shown != *"state/state.new state/state" ]] || shown="state $(sed -n 's/^phase //p' "$c/state/state.new") $(grep -c '^former ' "$c/state/state.new")"
printf '%s\n' "$shown" >>"$c/log"
number="$(wc -l <"$c/log")"
for held in 7 8 9; do
    [[ ! -e /proc/self/fd/$held || $name == restore.sh || ! $name =~ ^docker$|[.]sh$ ]] || echo "a lock went to: $shown" >>"$c/broken"
done
act() {
    local moment="$1"
    [ -e "$c/when" ] || return 0
    if [[ $number == "$(<"$c/when")" || $shown =~ ^$(<"$c/when")$ ]]; then . "$c/do"; fi
}
act before
status=0
case "$name $*" in
"docker info --format {{.DockerRootDir}}") echo "$d/root" ;;
"docker image inspect --format {{.Id}} "*) grep -m 1 "^${!#} " "$d/images" | cut -d' ' -f2 | grep . || { echo "Error: No such image" >&2; status=1; } ;;
"docker image rm "*) grep -q "^$3 " "$d/images" && { grep -v "^$3 " "$d/images" >"$d/images.new"; /usr/bin/mv "$d/images.new" "$d/images"; } || { echo "Error: No such image" >&2; status=1; } ;;
"docker ps -q "*service=postgres) grep '^postgres ' "$d/containers" || true ;;
"docker ps -a -q --filter label=com.docker.compose.project=ostyr") cat "$d/containers" ;;
"docker compose --profile * stop intel grc") sed -i '/^intel /d; /^grc /d' "$d/containers" ;;
"docker compose --profile * down") [ -e "$d/stuck" ] || : >"$d/containers" ;;
"docker compose --profile passkey up -d")
    version="$(sed -n 's/^x-version: //p' compose.yaml)"
    grep -qx "ostyr-platform:local sha256:p$version" "$d/images" || echo "up of $version on other images" >>"$c/broken"
    [[ ! "$(cat "$d/database")" > "$version" ]] || echo "up of $version on a newer database" >>"$c/broken"
    echo "$version" >"$d/database"
    for service in postgres platform intel grc; do
        grep -q "^$service " "$d/containers" || echo "$service $version" >>"$d/containers"
    done
    ;;
"docker compose --profile passkey logs --no-log-prefix --tail 200 "*) printf 'the log \033[31mof %s\n' "${!#}" && printf '{"level":"INFO","message":"only a word %s"}\n' {1..9} ;;
"backup.sh ")
    grep -q '^postgres ' "$d/containers" || echo "a backup without postgres" >>"$c/broken"
    mkdir -p "$c/backups"
    file="$c/backups/ostyr-20261230T0000$(printf %02d "$(find "$c/backups" -type f | wc -l)")Z.tar.age"
    echo "of $version" >"$file"
    echo "backup: wrote $file"
    echo "backup: SHA-256 0"
    ;;
"backup.sh --check" | "backup.sh --install") ;;
"restore.sh --check "*) [ -f "$2" ] || status=1 ;;
"init.sh "*)
    for file in nats.conf clickhouse_users; do
        [ -e "$root/deploy/compose/secrets/$file" ] || echo "$version" >"$root/deploy/compose/secrets/$file"
        [ "$(cat "$root/deploy/compose/secrets/$file")" = "$version" ] || { echo "error: $file differs" >&2; status=1; }
    done
    if [ -e "$c/new-keys" ]; then echo "command keys upgraded: run docker compose"; fi
    ;;
"take-images.sh --check") ;;
"take-images.sh "*)
    mkdir -p "$root/target/deploy-compose"
    sed -n "s|^\(ostyr-[a-z-]*\) \(sha256:.*\)|ghcr.io/sammonsempes/\1@\2|p" "$root/deploy/compose/images.digests" >"$root/target/deploy-compose/images-taken"
    for image in platform waf zitadel-init crowdsec; do
        full="$(grep "/ostyr-$image@" "$root/target/deploy-compose/images-taken")"
        grep -q "^$full " "$d/images" || echo "$full sha256:${image:0:1}$version" >>"$d/images"
        [ $# -ne 0 ] || sed -i "s|^ostyr-$image:local .*|ostyr-$image:local $(grep -m 1 "^$full " "$d/images" | cut -d' ' -f2)|" "$d/images"
    done
    ;;
"install.sh "*" --ready")
    answer="$(head -n 1 "$c/readings" 2>/dev/null)"
    [ -z "$answer" ] || sed -i 1d "$c/readings"
    if [ -s "$d/containers" ]; then answer="${answer:-ok}"; else answer=postgres; fi
    [ "$answer" = ok ] || { echo "$answer"; status=1; }
    ;;
"install.sh "* | "stack-watch.sh " | "feeds-timer.sh ") ;;
"uname -m") cat "$c/machine" ;;
"sync "* | "mv "* | "perl "*) "/usr/bin/$name" "$@" || status=$? ;;
*) echo "unknown call: $shown" >>"$c/broken"; status=125 ;;
esac
act after
exit "$status"
STUB
    # Ctrl-C at the terminal reaches every process of the job. Docker takes it even where it is ignored, as this program does.
    cat >"$work/ctrl-c.py" <<'CTRL_C'
import os
import signal
import sys

signal.signal(signal.SIGINT, lambda *_: os._exit(130))
os.killpg(os.getpgid(int(sys.argv[1])), signal.SIGINT)
os.getpid()
CTRL_C
    # A server that takes the request and stays silent until the file end is there, then writes whether the other side still waits.
    cat >"$work/silent.py" <<'SILENT'
import os
import socket
import sys
import time

case = sys.argv[1]
with socket.create_server(("127.0.0.1", 0)) as server:
    with open(case + "/port.new", "w", encoding="ascii") as file:
        file.write(str(server.getsockname()[1]))
    os.rename(case + "/port.new", case + "/port")
    connection, _ = server.accept()
    connection.recv(1)
    with open(case + "/heard", "w", encoding="ascii"):
        pass
    for _ in range(12000):
        if os.path.exists(case + "/end"):
            break
        time.sleep(0.01)
    connection.setblocking(False)
    try:
        while connection.recv(4096):
            pass
    except BlockingIOError:
        with open(case + "/still-waits", "w", encoding="ascii"):
            pass
SILENT
    for name in docker sync mv perl uname; do
        printf '#!/bin/bash\nexec /bin/bash %q %s "$@"\n' "$work/stub" "$name" >"$work/bin/$name"
    done
    chmod 0755 "$work"/bin/*
}

seed() {
    git -C "$work/seed" "$@"
}

commit_all() {
    seed add -A && seed commit -qm "$1" && seed rev-parse HEAD
}

digests() {
    printf 'version %s\ncommit %s\nostyr-platform sha256:%s\nostyr-waf sha256:%s\nostyr-zitadel-init sha256:%s\nostyr-crowdsec sha256:%s\n' "$1" "$2" "$(hex "$3")" "$(hex "$4")" "$(hex "$5")" "$(hex "$6")" >"$work/seed/deploy/compose/images.digests"
}

render() {
    sed -E -e "s|PATH=/usr/bin:/bin|PATH=$work/bin:/usr/bin:/bin|g" -e "s|^(readonly STATE_DIR)=.*|\1=$work/case/state|" -e "s|^(readonly RESTORE_MARKER)=.*|\1=$work/case/restore-started|" -e "s|^(readonly RECIPIENT_FILE)=.*|\1=$work/case/recipient|" \
        -e "s|^(readonly RUN_DIR)=.*|\1=$work/case/run|" -e "s|^(readonly BACKUP_RUN_DIR)=.*|\1=$work/case/run-backup|" -e "s|^(readonly FEEDS_RUN_DIR)=.*|\1=$work/case/run-feeds|" -e 's/^(readonly (READY|UP)_PAUSE_SECONDS)=.*/\1=0/' -e 's|^(readonly PASTE_SILENCE_SECONDS)=.*|\1=0.1|' \
        -e 's|^(readonly READY_ROUNDS)=.*|\1=30|' -e 's|^(readonly LOG_AFTER_SECONDS)=.*|\1=-1|' "$SCRIPT_UNDER_TEST" >"$1"
    chmod 0755 "$1"
    [[ "$(grep -c "$work" "$1")" -ge 9 ]] || { echo "the script was not rendered" >&2; exit 1; }
}

# version_files <version> <four characters>: what a release changes.
version_files() {
    printf 'name: ostyr\nx-version: %s\n' "$1" >"$work/seed/deploy/compose/compose.yaml"
    sed -i "1s/.*/first: $1/" "$work/seed/deploy/compose/config/a.yaml"
    printf 'moved: %s\n' "$1" >"$work/seed/deploy/compose/config/moved.yaml"
    printf '\000%s\n' "$1" >"$work/seed/deploy/compose/config/data.bin"
    digests "$1" "$(hex 0 | cut -c 1-40)" "${@:2}"
}

# setup: oldest (0.1.0 without upgrade.sh, its install.sh does not know --ready), first (0.1.0), second (0.2.0, with a new file), then guides only, third (0.3.0).
setup() {
    local name
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/upgrade-test.XXXXXX")"
    chmod 0755 "$work"
    write_stubs
    export GIT_CONFIG_GLOBAL="$work/gitconfig"
    printf '[user]\n\tname = lab\n\temail = lab@example.invalid\n[init]\n\tdefaultBranch = main\n' >"$GIT_CONFIG_GLOBAL"
    mkdir -p "$work/seed/deploy/compose/config"
    git init -q "$work/seed"
    printf 'target/\n' >"$work/seed/.gitignore"
    printf 'secrets/\nfeeds/\nintel-feeds/\n' >"$work/seed/deploy/compose/.gitignore"
    echo one >"$work/seed/README.md"
    printf 'first: 0\n2\n3\n4\n5\n6\n7\n8\nlast: 0\n' >"$work/seed/deploy/compose/config/a.yaml"
    for name in backup.sh restore.sh init.sh take-images.sh install.sh stack-watch.sh feeds-timer.sh; do
        printf '#!/bin/bash\nexec /bin/bash %q "$0" "$@"\n' "$work/stub" >"$work/seed/deploy/compose/$name"
        chmod 0755 "$work/seed/deploy/compose/$name"
    done
    version_files 0.1.0 1 2 3 4
    oldest="$(commit_all oldest)"
    echo '# it knows --ready' >>"$work/seed/deploy/compose/install.sh"
    render "$work/seed/deploy/compose/upgrade.sh"
    version_files 0.1.0 1 2 3 4
    first="$(commit_all first)"
    version_files 0.2.0 5 6 7 4
    echo new >"$work/seed/deploy/compose/config/new.yaml"
    second="$(commit_all second)"
    echo guides >"$work/seed/README.md"
    guides="$(commit_all guides)"
    version_files 0.3.0 8 9 a 4
    third="$(commit_all third)"
    printf 'update\n' >"$work/update"
    printf 'updates\n' >"$work/other-word"
    printf '\n' >"$work/nothing"
}

# publish <commit>: what origin/main holds from now on.
publish() {
    git -C "$work/case/origin.git" fetch -q "$work/seed" "+$1:refs/heads/main"
}

# fresh [<tip of origin/main>] [<commit of the clone>]: an installation that runs, ready.
fresh() {
    local name version
    rm -rf -- "${work:?}/case"
    mkdir -p "$work/case/docker/root/volumes/ostyr_state/_data" "$work/case/tty"
    git init -q --bare "$work/case/origin.git"
    publish "${1:-$second}"
    clone="$work/case/ostyr"
    copy="$clone.new"
    before="$clone.before"
    compose="$clone/deploy/compose"
    state="$work/case/state/state"
    git clone -q -b main "$work/case/origin.git" "$clone"
    git -C "$clone" checkout -qB main "${2:-$first}"
    version="$(sed -n '1s/^version //p' "$compose/images.digests")"
    mkdir -m 0700 "$compose/secrets"
    mkdir "$compose/feeds" "$compose/intel-feeds"
    printf 'host: ostyr.lab\ndate: x\n' >"$compose/secrets/install-done"
    chmod 0600 "$compose/secrets/install-done"
    echo "$version" | tee "$compose/secrets/nats.conf" "$compose/secrets/clickhouse_users" >"$work/case/docker/database"
    echo key >"$work/case/recipient"
    echo x86_64 >"$work/case/machine"
    mkdir -p "$clone/target/deploy-compose"
    sed -n "s|^\(ostyr-[a-z-]*\) \(sha256:.*\)|ghcr.io/sammonsempes/\1@\2|p" "$compose/images.digests" >"$clone/target/deploy-compose/images-taken"
    while IFS= read -r name; do printf '%s sha256:%s%s\n' "$name" "$(sed 's|.*/ostyr-\(.\).*|\1|' <<<"$name")" "$version"; done <"$clone/target/deploy-compose/images-taken" >"$work/case/docker/images"
    for name in platform waf zitadel-init crowdsec; do echo "ostyr-$name:local sha256:${name:0:1}$version"; done >>"$work/case/docker/images"
    printf "%s $version\n" postgres platform intel grc >"$work/case/docker/containers"
    : >"$work/case/log"
    typed="$work/update"
    steps=()
}

# hook <number or text of the call> <commands>: moment is before or after.
hook() {
    printf '%s' "$1" >"$work/case/when"
    printf '%s\n' "$2" >"$work/case/do"
}

unhook() {
    rm -f -- "$work/case/when" "$work/case/do"
}

signalled_after() {
    hook "$2" "if [ \"\$moment\" = after ]; then kill -$1 \"\$(cat \"\$c/tty/pid\")\"; fi"
}

# fails_after <call>: the call has done its work and still ends with 1.
fails_after() {
    hook "$1" 'if [ "$moment" = after ]; then status=1; fi'
}

fails_at() {
    hook "$1" 'if [ "$moment" = before ]; then echo "the words of the call" >&2; exit 1; fi'
}

# upgrade [<command>...]: at a terminal; the word is typed at each question, or the steps of the case are done.
upgrade() {
    local -a command=("$@") doing=("${steps[@]}")
    [[ $# -gt 0 ]] || command=("$compose/upgrade.sh")
    [[ "${#doing[@]}" -gt 0 ]] || doing=("answer:$ASKED|$typed")
    rm -rf -- "$work/case/tty"
    mkdir "$work/case/tty"
    timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$work/case/tty" "${doing[@]}" -- "${command[@]}" 2>"$work/case/driver" || true
    status="$(cat "$work/case/tty/status" 2>/dev/null || echo none)"
}

said() {
    cat "$work/case/tty/stdout" "$work/case/tty/stderr" "$work/case/tty/screen" >"$work/case/words"
    grep -qF -- "$1" "$work/case/words" || because "not said: $1 (status $status): $(tail -n 5 "$work/case/tty/stderr" | tr '\n' '|')"
}

unsaid() {
    ! said "$1" 2>/dev/null || because "said: $1"
}

calls() {
    grep -cE -- "$1" "$work/case/log" || true
}

exited() {
    [[ "$status" == "$1" ]] || because "status $status, not $1: $(tail -n 5 "$work/case/tty/stderr" | tr '\n' '|')"
}

whole() {
    [[ ! -e "$work/case/broken" ]] || because "$(cat "$work/case/broken")"
}

runs() {
    [[ "$(sort "$work/case/docker/containers" | xargs)" == "grc $1 intel $1 platform $1 postgres $1" ]] || because "running: $(xargs <"$work/case/docker/containers")"
}

# picture <directory>: every name, mode, owner, size, date of change and byte.
picture() {
    find "$1" -printf '%P %y %m %u %s %C@ %i\n' | sort
    find "$1" -type f -print0 | sort -z | xargs -0 sha256sum
}

# untouched: exit 1, the clone is as it was to the byte and the date, the old version runs, nothing is left beside it.
untouched() {
    exited 1 && whole && runs 0.1.0 || return 1
    [[ "$(picture "$clone")" == "$drawn" ]] || because "the clone changed: $(diff <(printf '%s\n' "$drawn") <(picture "$clone") | head -n 3 | tr '\n' '|')" || return 1
    [[ ! -e "$copy" && ! -L "$copy" && ! -e "$before" ]] || because "a directory is left beside the clone"
}

refused() {
    drawn="$(picture "$clone")"
    upgrade "${@:2}"
    untouched && said "$1"
}

# arrived <commit> <version> <former commit>: the end of an update.
arrived() {
    exited 0 && whole && runs "$2" || return 1
    [[ "$(git -C "$clone" rev-parse HEAD)" == "$1" && "$(git -C "$before" rev-parse HEAD)" == "$3" ]] || because "the two directories are not the two versions" || return 1
    [[ ! -e "$copy" && ! -e "$state" && ! -e "$clone/target/ostyr-upgrade-copy" ]] || because "the copy, the state or the sign is left" || return 1
    [[ -f "$before/deploy/compose/compose.yaml.before" && ! -e "$before/deploy/compose/compose.yaml" && -f "$compose/compose.yaml" ]] || because "the old directory can still be started" || return 1
    [[ "$(cat "$compose/secrets/nats.conf" "$compose/secrets/clickhouse_users" | xargs)" == "$2 $2" ]] || because "the version $2 does not run on its own files" || return 1
    [[ "$(find "$work/case/state" -name 'ostyr-*' | wc -l)" -eq 1 ]] || because "$(find "$work/case/state" -name 'ostyr-*' | wc -l) backups are kept"
}

readonly CLEAN_LOG='uname -m
ostyr backup.sh --check
ostyr take-images.sh --check
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-platform@sha256:1
docker image inspect --format {{.Id}} ostyr-platform:local
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-waf@sha256:2
docker image inspect --format {{.Id}} ostyr-waf:local
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-zitadel-init@sha256:3
docker image inspect --format {{.Id}} ostyr-zitadel-init:local
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-crowdsec@sha256:4
docker image inspect --format {{.Id}} ostyr-crowdsec:local
docker ps -q --filter label=com.docker.compose.project=ostyr --filter label=com.docker.compose.service=postgres
docker info --format {{.DockerRootDir}}
mv -T -- state/images-taken.new state/images-taken
ostyr.new init.sh ostyr.lab
ostyr install.sh ostyr.lab --ready
ostyr.new take-images.sh --pull
ostyr backup.sh
sync -- state/ostyr-20261230T000000Z.tar.age state
ostyr restore.sh --check state/ostyr-20261230T000000Z.tar.age
docker compose --profile * stop intel grc
docker compose --profile * down
docker ps -a -q --filter label=com.docker.compose.project=ostyr
mv -T -- state/images-taken.new state/images-taken
sync -f -- ostyr.new
sync -- state/state.new
state swapping 0
sync -- state
perl -e exit !(syscall(316, -100, $ARGV[0], -100, $ARGV[1], 2) == 0) ostyr ostyr.new
sync -f -- ostyr
mv -T -- ostyr.new ostyr.before
mv -T -- ostyr.before/deploy/compose/compose.yaml ostyr.before/deploy/compose/compose.yaml.before
sync -f -- ostyr
ostyr take-images.sh
sync -- state/state.new
state started 0
sync -- state
docker compose --profile passkey up -d
ostyr install.sh ostyr.lab --ready
ostyr install.sh ostyr.lab --ready
ostyr install.sh ostyr.lab
ostyr stack-watch.sh
ostyr feeds-timer.sh
ostyr backup.sh --install
mv -T -- state/images-taken.new state/images-taken
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-platform@sha256:1
docker image rm ghcr.io/sammonsempes/ostyr-platform@sha256:1
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-waf@sha256:2
docker image rm ghcr.io/sammonsempes/ostyr-waf@sha256:2
docker image inspect --format {{.Id}} ghcr.io/sammonsempes/ostyr-zitadel-init@sha256:3
docker image rm ghcr.io/sammonsempes/ostyr-zitadel-init@sha256:3
sync -- state'

clean_run_keeps_the_order() {
    local log
    fresh && upgrade && arrived "$second" 0.2.0 "$first" || return 1
    log="$(sed -E 's/sha256:(.)\1{63}/sha256:\1/' "$work/case/log")"
    [[ "$log" == "$CLEAN_LOG" ]] || because "$(diff <(printf '%s\n' "$CLEAN_LOG") <(printf '%s\n' "$log") | head -n 6 | tr '\n' '|')" || return 1
    said "Ostyr 0.2.0 runs" && said "cd $compose" && said "The agents are updated apart" && said "copy it to another machine" && unsaid "New command keys" || return 1
    [[ "$(grep -c : "$work/case/docker/images")" -eq 8 && "$(stat -c %a "$work/case/state" "$work/case/state/"*.age | xargs)" == "700 600" ]] || because "images or modes: $(stat -c %a "$work/case/state" "$work/case/state/"*.age | xargs)"
}

# Each step that fails before the platform is stopped: its words, and nothing after it but the end of the copy.
failure_before_the_stop_changes_nothing() {
    local call words
    while IFS='|' read -r call words; do
        fresh && echo "last: his" >>"$compose/config/a.yaml" && fails_at "$call" || return 1
        refused "$words" && said "$STAYS" && [[ ! -e "$state" ]] || because "the call: $call" || return 1
        [[ "$(calls ' (stop|down|up) |^perl|^state')" -eq 0 && "$(grep -vE '^(mv|sync) |--ready$' "$work/case/log" | tail -n 1)" =~ ^($call)$ || "$call" == sync* ]] || because "calls after $call: $(tail -n 2 "$work/case/log" | tr '\n' '|')" || return 1
    done <<'CASES'
ostyr backup.sh --check|this server cannot make its backup
ostyr take-images.sh --check|does not stand on a release with images
docker image inspect .*waf:local|ostyr-waf:local is not the image of the release
docker ps -q .*|the service postgres is stopped
docker info .*|Docker does not say where
ostyr.new init.sh .*|init.sh of the new version refuses
ostyr.new take-images.sh --pull|the images of the new version are not there
ostyr backup.sh|the backup failed
sync -- state/ostyr-.*|the backup cannot be copied
ostyr restore.sh --check .*|the backup was not opened
CASES
    fresh && fails_after 'ostyr backup.sh' && refused "the backup failed" && [[ "$(calls 'restore.sh')" -eq 0 ]]
}

failure_of_the_stop_starts_the_old_version() {
    local call words
    while IFS='|' read -r call words; do
        fresh && fails_at "$call" || return 1
        refused "$words" && said "the former version is started again" && said "$STAYS" && [[ ! -e "$state" && "$(calls '^docker compose --profile passkey up -d$')" -eq 1 ]] || because "the call: $call" || return 1
    done <<'CASES'
docker compose --profile \* stop intel grc|Docker did not stop intel and grc
docker compose --profile \* down|Docker did not stop the platform
docker ps -a -q .*|still there after the stop
sync -f -- ostyr.new|cannot be written to its disk
sync -- state/state.new|state cannot be written
CASES
    fresh && fails_at 'perl .*' && refused "cannot be exchanged" && said "the former version is started again" || return 1
    unhook && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(calls ' backup.sh$')" -eq 2 ]] || return 1
    fresh && hook 'docker compose .* down' 'if [ "$moment" = before ]; then touch "$d/stuck"; fi' && refused "containers of the platform are still there" || return 1
    fresh && fails_after 'docker compose .* down' && refused "Docker did not stop the platform"
}

failure_after_the_swap_goes_on() {
    local call words
    while IFS='|' read -r call words; do
        fresh && fails_at "$call" && upgrade && exited 1 && said "$words" && said "To go on, type: cd $compose && sudo ./upgrade.sh" && unsaid "$STAYS" && unsaid "former version is started" || because "the call: $call" || return 1
        unhook && upgrade && arrived "$second" 0.2.0 "$first" || because "the second run after: $call" || return 1
        [[ "$(calls '^perl')" -eq 1 && "$(calls ' backup.sh$')" -eq 1 ]] || return 1
    done <<'CASES'
ostyr take-images.sh|the images of the new version are not in place
docker compose --profile passkey up -d|Docker did not start everything
mv -T -- ostyr.new ostyr.before|cannot be renamed
CASES
    fresh && fails_after 'docker compose --profile passkey up -d' && upgrade && exited 1 && said "Docker did not start everything" && [[ "$(calls ' --ready$')" -eq 2 && "$(calls ' logs ')" -eq 0 ]] || return 1
    fresh && hook 'docker compose --profile passkey up -d' 'if [ "$moment" = before ] && [ ! -e "$c/once" ]; then touch "$c/once"; exit 1; fi' && upgrade && arrived "$second" 0.2.0 "$first" && said "a second try in a minute" && [[ "$(calls ' up -d$')" -eq 2 ]] || return 1
    fresh && fails_at 'docker compose --profile passkey up -d' && upgrade && exited 1 && said "of postgres" && unsaid "only a word" && [[ "$(calls ' logs --no-log-prefix --tail 200 postgres$')" -eq 1 ]]
}

# A kill after each call from the stop on, then what the screen says, and the same command.
kill_anywhere_then_the_same_command() {
    local from total number killed backups
    fresh && upgrade && exited 0 || return 1
    from="$(grep -n 'stop intel grc$' "$work/case/log" | cut -d: -f1)"
    total="$(wc -l <"$work/case/log")"
    [[ "$from" -gt 5 && "$total" -gt $((from + 20)) ]] || because "from $from to $total" || return 1
    for ((number = from; number < total; number++)); do
        fresh && echo "last: his" >>"$compose/config/a.yaml" && signalled_after KILL "$number" && upgrade && exited 137 || return 1
        killed="$(sed -n "${number}p" "$work/case/log")"
        backups=1
        [[ "$(calls '^perl')" -eq 1 ]] || backups=2
        unhook
        upgrade
        if [[ "$status" != 0 ]] && said 'the service postgres is stopped'; then
            [[ ! -e "$state" ]] && (cd "$compose" && "$work/bin/docker" compose --profile passkey up -d) && upgrade || return 1
        fi
        arrived "$second" 0.2.0 "$first" && grep -q 'last: his' "$compose/config/a.yaml" || because "killed after: $killed" || return 1
        [[ "$(calls '^perl')" -eq 1 && "$(calls ' backup.sh$')" -eq "$backups" ]] || because "$(calls '^perl') swaps, $(calls ' backup.sh$') backups, killed after: $killed" || return 1
    done
}

# A power cut in the stop, the old version again, a file of secrets/ changed, weeks later the same command.
forgotten_stop_makes_all_again() {
    fresh && signalled_after KILL 'docker compose .* down' && upgrade && exited 137 && unhook || return 1
    [[ -d "$copy" && ! -e "$state" ]] || because "no copy, or a state" || return 1
    (cd "$compose" && "$work/bin/docker" compose --profile passkey up -d) && echo later >"$compose/secrets/issued-agents" || return 1
    upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(cat "$compose/secrets/issued-agents")" == later && "$(calls ' backup.sh$')" -eq 2 ]]
}

his_changes_are_kept() {
    fresh || return 1
    sed -i 's/^last: 0$/last: his/' "$compose/config/a.yaml"
    echo his >"$compose/config/his.yaml"
    upgrade && arrived "$second" 0.2.0 "$first" && said "config/a.yaml" && said "Your settings are kept" || return 1
    [[ "$(sed -n '1p;$p' "$compose/config/a.yaml" | xargs)" == "first: 0.2.0 last: his" && "$(cat "$compose/config/his.yaml")" == his && "$(git -C "$clone" status --porcelain | xargs)" == "M deploy/compose/config/a.yaml ?? deploy/compose/config/his.yaml" ]] || because "his changes are gone" || return 1
    [[ "$(stat -c %a "$compose/config/a.yaml" "$compose/config/new.yaml" "$compose/secrets" | xargs)" == "644 644 700" ]] || because "modes: $(stat -c %a "$compose/config/a.yaml" "$compose/config/new.yaml" "$compose/secrets" | xargs)"
}

same_place_is_refused() {
    local make lines
    while IFS='|' read -r make lines; do
        fresh && (cd "$compose/config" && eval "$make") || return 1
        refused "the new version" && said "$STAYS" && said "$lines" && [[ "$(calls 'init\.sh|--pull|backup.sh$')" -eq 0 ]] || because "the case: $make" || return 1
    done <<'CASES'
sed -i '1s/.*/first: his/' a.yaml|checkout HEAD -- deploy/compose/config/a.yaml
sed -i '1s/.*/first: his/' a.yaml; git add a.yaml|checkout HEAD -- deploy/compose/config/a.yaml
rm moved.yaml|checkout HEAD -- deploy/compose/config/moved.yaml
printf '\000his\n' >data.bin|checkout HEAD -- deploy/compose/config/data.bin
echo his >new.yaml|a file of the same name as yours
echo his >new.yaml; git add new.yaml|rm -q --cached -- deploy/compose/config/new.yaml
CASES
}

# The printed lines are run as they are, by a shell that is no terminal, then the same command.
printed_lines_cure() {
    local make
    while IFS= read -r make; do
        fresh && (cd "$compose/config" && eval "$make") && upgrade && exited 1 || return 1
        grep '^  sudo ' "$work/case/tty/stderr" | sed -e 's/sudo //g' -e "s|/root/|$work/case/tty/|" >"$work/case/typed"
        [[ -s "$work/case/typed" ]] && bash -e "$work/case/typed" || because "the lines: $(tr '\n' '|' <"$work/case/typed")" || return 1
        upgrade && arrived "$second" 0.2.0 "$first" || because "the case: $make" || return 1
    done <<'CASES'
sed -i '1s/.*/first: his/' a.yaml; git add a.yaml
rm moved.yaml
echo his >new.yaml; git add new.yaml
CASES
}

nothing_new() {
    local tip head
    while read -r tip head; do
        fresh "$tip" "$head" || return 1
        drawn="$(picture "$clone")"
        upgrade && exited 0 && said "There is no new version: 0.2.0 is the last one." && [[ "$(picture "$clone")" == "$drawn" && ! -e "$copy" && "$(calls 'init\.sh|backup.sh$')" -eq 0 ]] || because "tip and head: $tip $head" || return 1
    done <<<"$second $second"$'\n'"$guides $guides"$'\n'"$guides $second"
}

own_commit_is_refused() {
    fresh && echo his >"$clone/README.md" && git -C "$clone" commit -qam his && refused "the clone holds a commit that the new version has not" || return 1
    fresh "$second" "$second" && echo his >"$clone/README.md" && git -C "$clone" commit -qam his && upgrade && exited 1 && said "the clone holds a commit that the new version has not"
}

look_refuses() {
    local make words
    while IFS='|' read -r make words; do
        fresh && (cd "$work/case" && eval "$make") || return 1
        drawn="$(picture "$clone")"
        upgrade && exited 1 && said "$words" && unsaid "cannot be removed" || because "the case: $make" || return 1
        [[ "$(picture "$clone")" == "$drawn" && "$(calls 'init\.sh|--pull|backup.sh$| (stop|down|up) ')" -eq 0 ]] || because "something was done: $make" || return 1
        [[ ! -e "$work/case/kept" || -e "$work/case/kept/his" ]] || because "a file of his is gone: $make" || return 1
    done <<'CASES'
rm recipient|there is no key for the backups
echo aarch64 >machine|x86-64 only
touch restore-started|a restore was begun here
ln -s nowhere restore-started|a restore was begun here
rm ostyr/deploy/compose/secrets/install-done|names no host
echo "host: -x" >ostyr/deploy/compose/secrets/install-done|names no host
sed -i 's/^ostyr-crowdsec:local .*/ostyr-crowdsec:local sha256:built/' docker/images|ostyr-crowdsec:local is not the image of the release
sed -i '/^postgres/d' docker/containers|the service postgres is stopped
mkdir ostyr.new; echo his >ostyr.new/his|ostyr.new was not made by this command
echo his >ostyr.new|ostyr.new was not made by this command
mkdir kept; echo >kept/his; ln -s kept ostyr.new|ostyr.new was not made by this command
mkdir -p kept/target; touch kept/his kept/target/ostyr-upgrade-copy; ln -s kept ostyr.new|ostyr.new was not made by this command
mkdir ostyr.before; echo his >ostyr.before/his|ostyr.before was not made by this command
mkdir -p kept/deploy/compose; touch kept/his kept/deploy/compose/compose.yaml.before; ln -s kept ostyr.before|ostyr.before was not made by this command
mv ostyr/.git git; ln -s ../git ostyr/.git|must be a plain directory
git -C ostyr remote set-url origin /nowhere|the new version cannot be fetched
printf '#!/bin/bash\nprintf "99999999999999\\ttotal\\n"\n' >../bin/du; chmod 755 ../bin/du|too little free space
CASES
    rm -f -- "$work/bin/du"
}

mounted_disk_is_refused() {
    local outcome=0
    fresh && mount -t tmpfs none "$compose/feeds" || return 1
    upgrade && exited 1 && said "no other disk mounted in it" || outcome=1
    umount "$compose/feeds"
    return "$outcome"
}

# What an account without rights can mount elsewhere: a source that names the clone, and a place whose name holds a space and the path of the clone.
foreign_mount_is_ignored() {
    local outcome=0 other="$work/case/other" spaced
    fresh || return 1
    spaced="$work/case/o $clone/x"
    mkdir -p "$other" "$spaced" && mount -t tmpfs "$clone" "$other" && mount -t tmpfs "$clone/x" "$spaced" || return 1
    grep -qF " $clone " /proc/self/mountinfo && grep -qF "o\\040$clone/x " /proc/self/mountinfo || outcome=1
    upgrade && arrived "$second" 0.2.0 "$first" || outcome=1
    umount "$other" "$spaced"
    return "$outcome"
}

not_ready_is_said_in_the_question() {
    fresh && printf 'vuln\n' >"$work/case/readings" && upgrade && arrived "$second" 0.2.0 "$first" && said "Not ready now / Pas prêt en ce moment : vuln"
}

# brought <commit>: a clone of the oldest version with the script that the guide brings from there, unknown to Git, and changed so that it can be told from the one of the release.
brought() {
    fresh "$second" "$oldest" && git -C "$clone" restore --source="$1" deploy/compose/upgrade.sh && echo '# brought by hand' >>"$compose/upgrade.sh"
}

# The clone of the oldest version has no upgrade.sh in Git: the one that runs came before its release.
first_update_takes_the_script_of_the_release() {
    brought "$second" && sed -i 's/^last: 0$/last: his/' "$compose/config/a.yaml" && echo his >"$compose/config/his.yaml" && upgrade && arrived "$second" 0.2.0 "$oldest" || return 1
    git -C "$clone" ls-files --error-unmatch deploy/compose/upgrade.sh >/dev/null && cmp "$compose/upgrade.sh" "$work/seed/deploy/compose/upgrade.sh" && [[ "$(stat -c %a "$compose/upgrade.sh")" == 755 ]] || because "not the script of the release" || return 1
    [[ "$(git -C "$clone" status --porcelain | xargs)" == "M deploy/compose/config/a.yaml ?? deploy/compose/config/his.yaml" ]] || because "status: $(git -C "$clone" status --porcelain | xargs)" || return 1
    grep -q '^# brought by hand$' "$before/deploy/compose/upgrade.sh" || because "the former directory has not the script that he brought" || return 1
    publish "$third" && upgrade && arrived "$third" 0.3.0 "$second"
}

first_update_given_up_changes_nothing() {
    brought "$second" && typed="$work/other-word" && refused "upgrade: error: stopped" && said "$STAYS" && [[ -f "$compose/upgrade.sh" ]] || return 1
    brought "$second" && echo his >"$compose/config/new.yaml" && refused "a file of the same name as yours" && said "deploy/compose/config/new.yaml" && unsaid "  deploy/compose/upgrade.sh" && [[ "$(cat "$compose/config/new.yaml")" == his ]]
}

# In a clone that has the script in Git, a change of his to it is a change like another.
his_change_of_the_script_is_kept() {
    fresh && echo '# his line' >>"$compose/upgrade.sh" && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(tail -n 1 "$compose/upgrade.sh")" == '# his line' ]] && said "  deploy/compose/upgrade.sh"
}

# The oldest install.sh does not know the question, so nothing is said of it; the newer one names the service.
old_installer_is_not_asked() {
    brought "$second" && printf 'vuln\n' >"$work/case/readings" && upgrade && arrived "$second" 0.2.0 "$oldest" && unsaid "Not ready now" && [[ "$(grep -n -m 1 -e --ready "$work/case/log" | cut -d: -f1)" -gt "$(grep -n -m 1 '^perl' "$work/case/log" | cut -d: -f1)" ]]
}

# An account without rights holds a lock on everything that it can open, once the places of our locks are there: the next update goes to its end.
locks_of_others_do_nothing() {
    local holder
    fresh && chmod 0755 "$work/case" && upgrade && arrived "$second" 0.2.0 "$first" && publish "$third" || return 1
    setpriv --reuid 65534 --regid 65534 --clear-groups python3 -I - "$work/case" <"$TESTS_DIR/hold-locks.py" >"$work/case/held" 2>&1 &
    holder=$!
    for _ in $(seq 600); do [[ "$(tail -n 1 "$work/case/held")" != held ]] || break; sleep 0.1; done
    upgrade
    kill "$holder"
    wait "$holder" 2>/dev/null
    grep -qxF "$clone/target/deploy-compose" "$work/case/held" || because "nothing was held: $(tail -n 2 "$work/case/held" | tr '\n' '|')" || return 1
    arrived "$third" 0.3.0 "$second"
}

wrong_word_stops() {
    fresh && typed="$work/other-word" && refused "upgrade: error: stopped" && said "$STAYS" || return 1
    fresh && typed="$work/nothing" && refused "upgrade: error: stopped" || return 1
    fresh && steps=("send:$work/update" "answer:$ASKED|$work/nothing") && refused "upgrade: error: stopped" || because "typed before the question" || return 1
    fresh && drawn="$(picture "$clone")" && status=0 && : >"$work/case/tty/screen" || return 1
    timeout -k 5 "$HANG_GUARD_SECONDS" setsid "$compose/upgrade.sh" >"$work/case/tty/stdout" 2>"$work/case/tty/stderr" </dev/null || status=$?
    untouched && said "there is no terminal to ask at" && [[ "$(calls '--pull|backup.sh$')" -eq 0 ]]
}

changed_after_the_copy_is_refused() {
    local change
    while IFS= read -r change; do
        fresh && hook 'ostyr backup.sh' "if [ \"\$moment\" = after ]; then sleep 0.05; $change; fi" && upgrade && exited 1 && whole && runs 0.1.0 && said "these files changed since the copy was made" && [[ "$(calls ' (stop|down|up) |^state')" -eq 0 && ! -e "$copy" ]] || because "the change: $change" || return 1
        fresh && hook 'docker compose .* down' "if [ \"\$moment\" = after ]; then sleep 0.05; $change; fi" && upgrade && exited 1 && whole && runs 0.1.0 && said "these files changed since the copy was made" && said "the former version is started again" || because "in the stop: $change" || return 1
        [[ "$(calls '^state|^perl')" -eq 0 && ! -e "$copy" ]] || return 1
    done <<'CASES'
echo x >"$c/ostyr/deploy/compose/secrets/issued-agents"
chmod 0600 "$c/ostyr/deploy/compose/config/a.yaml"
echo "# x" >>"$c/ostyr/.git/config"
rm "$c/ostyr/deploy/compose/config/moved.yaml"
CASES
    fresh && hook 'ostyr backup.sh' 'if [ "$moment" = after ]; then sleep 0.05; touch "$c/ostyr/deploy/compose/feeds/x" "$c/ostyr/deploy/compose/intel-feeds/x" "$c/ostyr/target/x"; cp "$c/ostyr/.git/index" "$c/ostyr/.git/index.lock"; /usr/bin/mv "$c/ostyr/.git/index.lock" "$c/ostyr/.git/index"; fi' && upgrade && arrived "$second" 0.2.0 "$first"
}

# stand <phase> <release> [<former>]: an installation of the second version whose update did not end.
stand() {
    fresh "$third" "$second" && install -d -m 0700 "$work/case/state" || return 1
    echo old >"$work/case/state/ostyr-20261101T101500Z.tar.age"
    (umask 077 && printf 'format 1\nrelease %s\n%sphase %s\nbackup %s\n' "$2" "${3:+former $3$'\n'}" "$1" "$work/case/state/ostyr-20261101T101500Z.tar.age" >"$state")
}

nothing_made_again() {
    exited 0 && whole && runs 0.2.0 && [[ "$(calls ' down$|^perl| backup.sh$| stop ')" -eq 0 && ! -e "$state" && ! -e "$copy" && "$(git -C "$clone" rev-parse HEAD)" == "$second" && "$(calls ' up -d$')" -eq "$1" ]] || because "calls: $(grep -E 'down|perl|backup|stop|up -d' "$work/case/log" | tr '\n' '|')"
}

started_and_ready_only_finishes() {
    stand started "$second" && upgrade && nothing_made_again 0 && said "Type the command again to look for a newer version." && unsaid "$ASKED" && [[ "$(calls 'stack-watch.sh|feeds-timer.sh|--install')" -eq 3 ]] || return 1
    upgrade && arrived "$third" 0.3.0 "$second" && [[ "$(calls ' backup.sh$')" -eq 1 && ! -e "$work/case/state/ostyr-20261101T101500Z.tar.age" ]] || return 1
    stand started "$second" && printf 'ok\nplatform\nplatform\nplatform\n' >"$work/case/readings" && typed="$work/nothing" && upgrade && nothing_made_again 1
}

started_and_not_ready_offers_the_newer() {
    stand started "$second" && printf 'platform\nplatform\n' >"$work/case/readings" && upgrade && arrived "$third" 0.3.0 "$second" && said "2026-11-01 10:15 UTC: what came after it is lost" && said "that work starts again" || return 1
    [[ "$(calls ' backup.sh$|restore.sh')" -eq 0 && -e "$work/case/state/ostyr-20261101T101500Z.tar.age" && "$(calls '^state (swapping|started) 1$')" -eq 2 ]] || because "$(calls ' backup.sh$') backups, $(calls '^state .* 1$') states with the former commit"
}

started_goes_on_without_the_newer() {
    stand started "$second" && printf 'platform\nplatform\nplatform\nplatform\n' >"$work/case/readings" && typed="$work/nothing" && upgrade && nothing_made_again 1 && said "waiting for platform" && [[ "$(calls '--pull')" -eq 0 ]] || return 1
    stand started "$second" && printf 'platform\n' >"$work/case/readings" && git -C "$clone" remote set-url origin /nowhere && upgrade && nothing_made_again 1 || return 1
    stand started "$second" && printf 'platform\n' >"$work/case/readings" && publish "$second" && upgrade && nothing_made_again 1 && unsaid "$ASKED" || return 1
    stand swapping "$third" "$second" && : >"$work/case/docker/containers" && typed="$work/nothing" && upgrade && nothing_made_again 1
}

state_of_another_version_is_dropped() {
    stand swapping "$third" && upgrade && arrived "$third" 0.3.0 "$second" && [[ "$(calls ' backup.sh$')" -eq 1 ]] || return 1
    stand started "$first" && upgrade && arrived "$third" 0.3.0 "$second" && [[ "$(calls ' backup.sh$')" -eq 1 ]]
}

bad_state_is_refused() {
    local make
    while IFS= read -r make; do
        stand started "$second" && (cd "$work/case/state" && eval "$make") && drawn="$(picture "$clone")" && upgrade && exited 1 && said "cannot be read, so it is not known" && said "keep it" || because "the case: $make" || return 1
        [[ ! -s "$work/case/log" && "$(picture "$clone")" == "$drawn" && (-e "$state" || -L "$state") ]] || because "something was done: $make" || return 1
    done <<'CASES'
mv state other; ln -s other state
ln state other
head -c 1048576 /dev/zero | tr '\0' x >>state
echo >>state
sed -i '3{p}' state
sed -i 's/started/begun/' state
sed -i 's|^backup .*|backup /etc/ostyr-20261101T101500Z.tar.age|' state
sed -i 's|^backup \(.*\)/|backup \1/../|' state
sed -i 's/^release .*/release x/' state
chmod 0644 state
chown 1 state
rm state; mkfifo -m 600 state
rm state; mkdir -m 600 state
CASES
}

old_directory_is_closed() {
    fresh && upgrade && exited 0 || return 1
    : >"$work/case/log"
    upgrade "$before/deploy/compose/upgrade.sh" && exited 1 && said "this is not the directory of the platform" && said "cd $compose && sudo ./upgrade.sh" && [[ ! -s "$work/case/log" ]] || return 1
    upgrade "$compose/upgrade.sh" --from-copy && exited 1 && said "another update runs" || return 1
    upgrade "$compose/upgrade.sh" --other && exited 1 && said "usage: upgrade.sh"
}

ready_is_two_readings_in_a_row() {
    fresh && printf 'ok\nok\npostgres\nok\nok\n' >"$work/case/readings" && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(calls ' --ready$')" -eq 5 ]] || because "$(calls ' --ready$') readings" || return 1
    fresh && printf 'ok\n' >"$work/case/readings" && printf 'vuln%.0s\n' {1..200} >>"$work/case/readings" && upgrade && exited 1 && said "vuln is still not ready after 45 minutes" && said "$GOES_ON" || return 1
    [[ "$(calls ' --ready$')" -eq 31 && "$(grep -c 'waiting for vuln' "$work/case/tty/stdout")" -eq 1 && "$(calls ' logs ')" -eq 1 ]] || because "$(calls ' --ready$') readings, $(calls ' logs ') logs"
}

locks_are_taken() {
    fresh && mkdir -m 0700 "$work/case/run" && { flock -n 200 && upgrade && exited 1 && said "another update runs"; } 200>"$work/case/run/lock" && [[ ! -s "$work/case/log" ]] || return 1
    fresh && mkdir -m 0700 "$work/case/run-backup" && drawn="$(picture "$clone")" && { flock -n 200 && upgrade && untouched && said "a backup runs"; } 200>"$work/case/run-backup/lock" || return 1
    fresh && mkdir -m 0700 "$work/case/run" "$work/case/run-backup" "$work/case/run-feeds" || return 1
    hook '.*(compose .*|install.sh ostyr.lab|--install|--pull)' 'if [ "$moment" = before ]; then for one in run run-backup run-feeds; do if (exec 200>"$c/$one/lock"; flock -n 200); then answer=free; else answer=held; fi; echo "$answer $one ${shown##* }" >>"$c/locks"; done; fi'
    upgrade && exited 0 || return 1
    [[ "$(grep held "$work/case/locks" | cut -d' ' -f2- | tr '\n' ',')" == "run --pull,run grc,run-backup grc,run-feeds grc,run down,run-backup down,run-feeds down,run -d,run-backup -d,run ostyr.lab,run --install," ]] || because "held: $(grep held "$work/case/locks" | cut -d' ' -f2- | tr '\n' ',')"
}

wrong_key_is_asked_again() {
    fresh && hook 'ostyr restore.sh .*' 'if [ "$moment" = before ] && [ ! -e "$c/once" ]; then touch "$c/once"; exit 1; fi' && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(calls ' backup.sh$')" -eq 1 && "$(calls 'restore.sh')" -eq 2 ]] || return 1
    fresh && install -d -m 0700 "$work/case/state" && echo old >"$work/case/state/ostyr-20250101T000000Z.tar.age" && fails_at 'ostyr restore.sh .*' && refused "the backup was not opened" || return 1
    [[ "$(calls 'restore.sh')" -eq 3 && "$(calls ' backup.sh$')" -eq 1 && "$(find "$work/case/state" -type f -printf '%f\n' | sort | xargs)" == "images-taken ostyr-20250101T000000Z.tar.age" ]] || because "$(calls 'restore.sh') tries, kept: $(find "$work/case/state" -type f -printf '%f ')" || return 1
    unhook && upgrade && arrived "$second" 0.2.0 "$first"
}

names_are_made_printable() {
    local i
    fresh && touch "$compose/config/"$'a\nline\033[31mred' || return 1
    for ((i = 0; i < 30; i++)); do touch "$clone/his$i"; done
    upgrade && arrived "$second" 0.2.0 "$first" && said "... (+21)" && unsaid $'\033[31m' || return 1
    fresh && printf 'ok\nvu\033[31mln\nvu\033[31mln\n' >"$work/case/readings" && upgrade && arrived "$second" 0.2.0 "$first" && said "waiting for vu[31mln" && said "the log [31mof" && unsaid $'\033[31m'
}

environment_is_dropped() {
    fresh && printf ': >%q\n' "$work/case/sourced" >"$work/case/env.sh" || return 1
    upgrade /usr/bin/env GIT_DIR=/nowhere GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/nowhere COMPOSE_FILE=/nowhere DOCKER_HOST=tcp://nowhere BASH_ENV="$work/case/env.sh" ENV="$work/case/env.sh" PATH=/nowhere "$compose/upgrade.sh"
    arrived "$second" 0.2.0 "$first" && [[ ! -e "$work/case/sourced" ]]
}

files_of_git_in_the_clone_do_nothing() {
    local name
    fresh || return 1
    for name in post-merge post-checkout reference-transaction pre-merge-commit post-index-change; do
        printf '#!/bin/bash\ntouch %q\n' "$work/case/hooked" >"$clone/.git/hooks/$name"
        chmod 0755 "$clone/.git/hooks/$name"
    done
    printf '[core]\n\tworktree = %s\n\tfsmonitor = %s\n' "$clone" "$clone/.git/hooks/post-merge" >>"$clone/.git/config"
    typed="$work/nothing"
    refused "upgrade: error: stopped" && [[ ! -e "$work/case/hooked" ]] || because "a hook ran" || return 1
    typed="$work/update"
    upgrade && exited 0 && whole && runs 0.2.0 && [[ ! -e "$work/case/hooked" && "$(sed -n 1p "$compose/config/a.yaml")" == "first: 0.2.0" ]]
}

signals_leave_a_word() {
    local one
    for one in INT TERM HUP; do
        fresh && steps=("wait:$ASKED" "signal:$one") && refused "$STAYS" || because "$one at the question" || return 1
        fresh && signalled_after "$one" 'ostyr.new take-images.sh --pull' && refused "$STAYS" || because "$one in the images" || return 1
        fresh && signalled_after "$one" 'docker compose .* down' && refused "the former version is started again" || because "$one in the stop" || return 1
        [[ "$(grep -E '^docker compose .* (stop intel grc|down|up -d)$' "$work/case/log" | awk '{print $NF}' | xargs)" == "grc down grc down -d" ]] || because "$one: the stop was not ended before the start" || return 1
        fresh && signalled_after "$one" 'state swapping 0' && upgrade && arrived "$second" 0.2.0 "$first" || because "$one between the state and the swap" || return 1
        fresh && printf 'ok\nvuln\n' >"$work/case/readings" && signalled_after "$one" 'docker compose .* up -d' && upgrade && exited 1 && said "$GOES_ON" || because "$one in the start" || return 1
        unhook && : >"$work/case/log" && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(calls ' down$|^perl')" -eq 0 ]] || because "after $one in the start" || return 1
    done
}

pulled_images_are_remembered() {
    fresh && fails_at 'ostyr backup.sh' && refused "the backup failed" && [[ "$(wc -l <"$work/case/state/images-taken")" -eq 7 ]] || return 1
    hook 'ostyr.new take-images.sh --pull' 'if [ "$moment" = before ]; then cp "$root/target/deploy-compose/images-taken" "$c/seen"; fi' && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(wc -l <"$work/case/seen")" -eq 7 && ! -e "$work/case/state/images-taken" ]] || return 1
    publish "$third" && upgrade && arrived "$third" 0.3.0 "$second" && unsaid "the old image" && [[ "$(calls 'image rm')" -eq 6 && "$(grep -c : "$work/case/docker/images")" -eq 8 ]] || because "the second update: $(calls 'image rm') removals" || return 1
    fresh && printf 'his/image@sha256:%s\n-f@sha256:%s\n' "$(hex b)" "$(hex c)" >>"$clone/target/deploy-compose/images-taken" && printf 'his/image@sha256:%s sha256:his\n' "$(hex b)" >>"$work/case/docker/images" && hook 'docker image rm his/image@.*' 'if [ "$moment" = before ]; then exit 1; fi' && upgrade && arrived "$second" 0.2.0 "$first" && [[ "$(calls 'image rm his/image@')" -eq 1 && "$(calls ' -f@')" -eq 0 && "$(calls 'image rm .*sha256:4')" -eq 0 ]] && said "the old image his/image@sha256:$(hex b) stays"
}

removal_keeps_the_sign_for_the_end() {
    local outcome=0
    fresh && mkdir -p "$copy/target" "$copy/a/b" "$copy/z" && touch "$copy/target/ostyr-upgrade-copy" "$copy/a/b/held" "$copy/z/x" && chattr +i "$copy/a/b/held" || return 1
    upgrade && exited 1 && said "cannot be removed" && [[ -e "$copy/target/ostyr-upgrade-copy" && ! -e "$copy/z" ]] || outcome=1
    chattr -i "$copy/a/b/held"
    [[ "$outcome" -eq 0 ]] && upgrade && arrived "$second" 0.2.0 "$first" || return 1
    fresh && mkdir -p "$copy/target/x" "$before/deploy/compose" && upgrade && arrived "$second" 0.2.0 "$first"
}

new_keys_are_said() {
    fresh && touch "$work/case/new-keys" && upgrade && arrived "$second" 0.2.0 "$first" && said "New command keys were made" && unsaid "command keys upgraded"
}

last_steps_are_named() {
    local one
    for one in 'install.sh ostyr.lab' stack-watch.sh feeds-timer.sh 'backup.sh --install'; do
        fresh && fails_at "ostyr $one" && upgrade && exited 1 && said "these steps failed" && said "cd $compose && sudo ./$one" && said "Ostyr 0.2.0 runs" && unsaid "To go on, type" || because "the step: $one" || return 1
        [[ ! -e "$state" && "$(calls 'feeds-timer.sh|--install')" -eq 2 && "$(calls 'image rm')" -eq 3 ]] || return 1
    done
}

every_question_to_git_is_bounded() {
    local outcome=0
    fresh && printf '#!/bin/bash\nprintf "%%s\\n" "$*" >>%q\nexec /usr/bin/timeout "$@"\n' "$work/case/bounds" >"$work/bin/timeout" && chmod 0755 "$work/bin/timeout" || return 1
    upgrade && arrived "$second" 0.2.0 "$first" && grep -qE '^--foreground -k 10 300 git .* fetch ' "$work/case/bounds" || outcome=1
    rm -- "$work/bin/timeout"
    return "$outcome"
}

# The limit of the fetch comes once the server has the request: git ends, and the program that git started for it goes on waiting.
silent_server_lets_go() {
    local outcome=0 server i
    fresh || return 1
    cat >"$work/bin/timeout" <<TIMEOUT
#!/bin/bash
[[ " \$* " == *" git "*" fetch "* ]] || exec /usr/bin/timeout "\$@"
"\${@:5}" &
for ((i = 0; i < 6000; i++)); do
    [ ! -e "$work/case/heard" ] || break
    sleep 0.01
done
kill -TERM \$!
wait \$!
exit 124
TIMEOUT
    chmod 0755 "$work/bin/timeout"
    timeout "$HANG_GUARD_SECONDS" python3 -I "$work/silent.py" "$work/case" &
    server=$!
    for ((i = 0; i < 6000; i++)); do
        [[ ! -e "$work/case/port" ]] || break
        sleep 0.01
    done
    git -C "$clone" remote set-url origin "http://127.0.0.1:$(cat "$work/case/port")/x.git"
    refused "the new version cannot be fetched" || outcome=1
    rm -- "$work/bin/timeout"
    git -C "$clone" remote set-url origin "$work/case/origin.git"
    upgrade && arrived "$second" 0.2.0 "$first" || outcome=1
    touch "$work/case/end"
    wait "$server" || outcome=1
    [[ -e "$work/case/still-waits" ]] || because "nothing outlived the limit" || return 1
    return "$outcome"
}

# The script is killed while a script that it called works: the lock is held until that call has ended.
killed_script_leaves_the_lock_to_its_call() {
    local i
    fresh && hook 'ostyr.new take-images.sh --pull' 'if [ "$moment" = after ]; then pid="$(cat "$c/tty/pid")"; kill -KILL "$pid"; for ((i = 0; i < 3000; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 0.01; done; if (exec 200>"$c/run/lock"; flock -n 200); then echo free >"$c/lock"; else echo held >"$c/lock"; fi; fi' && upgrade && exited 137 || return 1
    for ((i = 0; i < 3000; i++)); do
        [[ ! -s "$work/case/lock" ]] || break
        sleep 0.01
    done
    [[ "$(cat "$work/case/lock")" == held ]] || because "the lock was $(cat "$work/case/lock")"
}

# Three times Ctrl-C: in the stop, in the end of that stop, in the start of the former version.
ctrl_c_again_does_not_cut_the_restart() {
    fresh && hook 'docker compose .* (down|up -d)' "if [ \"\$moment\" = before ]; then echo x >>\"\$c/keys\"; python3 -I $work/ctrl-c.py \"\$(cat \"\$c/tty/pid\")\" || exit 130; fi" && refused "the former version is started again" && said "$STAYS" && unsaid "It did not start" || return 1
    [[ "$(wc -l <"$work/case/keys")" -eq 3 && "$(calls '^docker ps -a -q')" -eq 1 ]] || because "$(wc -l <"$work/case/keys") times Ctrl-C, $(calls '^docker ps -a -q') stops to their end"
}

run_checks() {
    setup
    expect clean clean_run_keeps_the_order
    expect fail_before failure_before_the_stop_changes_nothing
    expect fail_stop failure_of_the_stop_starts_the_old_version
    expect fail_after failure_after_the_swap_goes_on
    expect kill kill_anywhere_then_the_same_command
    expect forgotten forgotten_stop_makes_all_again
    expect his his_changes_are_kept
    expect same_place same_place_is_refused
    expect cure printed_lines_cure
    expect nothing_new nothing_new
    expect own_commit own_commit_is_refused
    expect look look_refuses
    expect mounted mounted_disk_is_refused
    expect mounted_elsewhere foreign_mount_is_ignored
    expect not_ready not_ready_is_said_in_the_question
    expect first_update first_update_takes_the_script_of_the_release
    expect first_stopped first_update_given_up_changes_nothing
    expect his_script his_change_of_the_script_is_kept
    expect old_installer old_installer_is_not_asked
    expect others locks_of_others_do_nothing
    expect word wrong_word_stops
    expect changed changed_after_the_copy_is_refused
    expect started_ready started_and_ready_only_finishes
    expect newer started_and_not_ready_offers_the_newer
    expect no_newer started_goes_on_without_the_newer
    expect other_state state_of_another_version_is_dropped
    expect bad_state bad_state_is_refused
    expect old_directory old_directory_is_closed
    expect ready ready_is_two_readings_in_a_row
    expect locks locks_are_taken
    expect key wrong_key_is_asked_again
    expect names names_are_made_printable
    expect environment environment_is_dropped
    expect git_files files_of_git_in_the_clone_do_nothing
    expect signals signals_leave_a_word
    expect images pulled_images_are_remembered
    expect removal removal_keeps_the_sign_for_the_end
    expect keys new_keys_are_said
    expect last_steps last_steps_are_named
    expect fetch every_question_to_git_is_bounded
    expect silent silent_server_lets_go
    expect killed_lock killed_script_leaves_the_lock_to_its_call
    expect ctrl_c ctrl_c_again_does_not_cut_the_restart
    rm -rf -- "${work:?}"
}

# mutant <name> <check> <old> <new>
mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${UPGRADE_TEST_ONLY:-}" || "$name" =~ $UPGRADE_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$scratch/$name"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/upgrade.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif UPGRADE_TEST_CHECK="$check" UPGRADE_TEST_SCRIPT="$mutated" "$TESTS_DIR/upgrade-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep '^     ' "$mutated.log" | head -n 1 | cut -c 6-150)"
    fi
}

run_mutants() {
    mkdir -p "$COMPOSE_DIR/../../target"
    scratch="$(mktemp -d "$COMPOSE_DIR/../../target/upgrade-mutants.XXXXXX")"
    count=0
    mutant order_look_after_copy fail_before '    look
    stage=copy
    status=0
    (prepare) || status=$?' '    stage=copy
    status=0
    (prepare) || status=$?
    look'
    mutant order_images_before_question word '    ask || status=$?' '    run "$IMAGES_SECONDS" "$copy/deploy/compose/take-images.sh" --pull; ask || status=$?'
    mutant order_backup_before_images clean '    run "$IMAGES_SECONDS" "$copy/deploy/compose/take-images.sh" --pull || fail "the images of the new version are not there"
    if [ -n "$phase" ]; then former="$head"; else save; fi' '    if [ -n "$phase" ]; then former="$head"; else save; fi
    run "$IMAGES_SECONDS" "$copy/deploy/compose/take-images.sh" --pull || fail "the images of the new version are not there"'
    mutant order_down_before_backup clean 'then former="$head"; else save; fi' 'then former="$head"; else take_down; save; fi'
    mutant order_up_before_started signals '    write_state started
    stage=started
    up_and_wait' '    up_and_wait
    write_state started
    stage=started'
    mutant order_state_after_exchange kill '    write_state swapping
    perl' '    perl'
    mutant order_state_before_stop forgotten '    stage=stopping
' '    stage=stopping
    write_state swapping
'
    mutant order_images_after_started fail_after '    run "$IMAGES_SECONDS" "$here/take-images.sh" || fail "the images of the new version are not in place"
    write_state started' '    write_state started
    run "$IMAGES_SECONDS" "$here/take-images.sh" || fail "the images of the new version are not in place"'
    mutant order_sync_after_state clean ' && bounded "$CALL_SECONDS" sync -f -- "$copy" || fail' ' || fail'
    mutant sync_of_the_exchange_dropped clean ' = "$release" ] && bounded "$CALL_SECONDS" sync -f -- "$clone" || fail' ' = "$release" ] || fail'
    mutant state_not_synced clean '&& sync -- "$STATE_FILE.new" ' ''
    mutant state_directory_not_synced clean '"$STATE_FILE" && sync -- "$STATE_DIR" || fail "$STATE_FILE cannot be written"' '"$STATE_FILE" || fail "$STATE_FILE cannot be written"'
    mutant backup_not_synced clean ' && sync -- "$backup" "$STATE_DIR" || fail' ' || fail'
    mutant own_backup_check_dropped fail_before 'run "$CALL_SECONDS" "$here/backup.sh" --check >/dev/null || fail' 'run "$CALL_SECONDS" "$here/backup.sh" --check >/dev/null || say'
    mutant clone_check_dropped fail_before '"$here/take-images.sh" --check >/dev/null || fail' '"$here/take-images.sh" --check >/dev/null || say'
    mutant init_failure_ignored fail_before '        || fail "init.sh of' '        || say "init.sh of'
    mutant pull_failure_ignored fail_before '--pull || fail "the images' '--pull || say "the images'
    mutant backup_failure_ignored fail_before '|| fail "the backup failed"' '|| say "the backup failed"'
    mutant key_failure_ignored fail_before '    fail "the backup was not opened"' '    say "the backup was not opened"'
    mutant stop_failure_ignored fail_stop '|| fail "Docker did not stop intel and grc"' '|| say "Docker did not stop intel and grc"'
    mutant down_failure_ignored fail_stop '|| fail "Docker did not stop the platform"' '|| say "Docker did not stop the platform"'
    mutant left_containers_ignored fail_stop ' && [ -z "$left" ] || fail' ' || fail'
    mutant old_version_not_started fail_stop '    if [ "$stage" = stopping ]; then' '    if false; then'
    mutant exchange_failure_ignored fail_stop '|| fail "$clone and $copy cannot be exchanged"' '|| say "$clone and $copy cannot be exchanged"'
    mutant tag_failure_ignored fail_after '|| fail "the images of the new version are not in place"' '|| say "the images of the new version are not in place"'
    mutant one_try_to_start fail_after ' && sleep "$UP_PAUSE_SECONDS" && compose "$UP_SECONDS" --profile passkey up -d; }' ' && false; }'
    mutant log_of_the_next_start fail_after " | { grep -avE '[^A-Z]INFO[^A-Z]' || true; }" ''
    mutant up_failure_without_a_log fail_after '|| { is_ready || show_log; fail' '|| { is_ready; fail'
    mutant up_failure_ignored fail_after 'show_log; fail "Docker did not start everything' 'show_log; say "Docker did not start everything'
    mutant git_run_in_the_clone fail_before 'git_in "$copy" fetch' 'git_in "$clone" fetch'
    mutant git_directory_from_config git_files ' --git-dir=.git --work-tree=.' ''
    mutant hooks_run git_files ' -c core.hooksPath=/dev/null' ''
    mutant fsmonitor_runs git_files ' -c core.fsmonitor=false' ''
    mutant environment_kept environment 'exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C GIT_TERMINAL_PROMPT=0 OSTYR_UPGRADE_CLEAN=1 /bin/bash -p "$COMPOSE_DIR' 'exec /usr/bin/env OSTYR_UPGRADE_CLEAN=1 /bin/bash -p "$COMPOSE_DIR'
    mutant plain_bash environment '#!/bin/bash -p' '#!/bin/bash'
    mutant no_autostash his ' --autostash "$wanted"' ' "$wanted"'
    mutant closed_umask his 'umask 022' 'umask 077'
    mutant conflict_not_read same_place '    [ "${#in_conflict[@]}" -eq 0 ] || refuse_conflict "${in_conflict[@]}"
' ''
    mutant file_in_the_way_not_named same_place 'if [ -n "$in_the_way" ]; then' 'if false; then'
    mutant index_kept_by_the_cure cure 'checkout HEAD -- $name' 'checkout -- $name'
    mutant cure_of_a_new_file cure 'if git_in "$clone" cat-file -e "HEAD:$name" 2>/dev/null; then' 'if true; then'
    mutant renderings_kept clean '    rm -f -- "$copy/deploy/compose/secrets/nats.conf" "$copy/deploy/compose/secrets/clickhouse_users" || fail "$copy cannot be written"
' ''
    mutant same_version_again nothing_new '"$wanted" "$head"; then return 3; fi' '"$wanted" "$head" && [ "$wanted" = none ]; then return 3; fi'
    mutant equality_only nothing_new 'merge-base --is-ancestor "$wanted" "$head"; then' 'rev-parse -q HEAD >/dev/null && [ "$wanted" = "$head" ]; then'
    mutant own_commit_accepted own_commit '    if [ -z "$mine" ] && git_in' '    if git_in'
    mutant foreign_copy_accepted look '    is_ours "$copy" "$MARK" || fail' '    is_ours "$copy" "$MARK" || say'
    mutant foreign_former_accepted look '    is_ours "$before" "$PUT_ASIDE" || fail' '    is_ours "$before" "$PUT_ASIDE" || say'
    mutant everything_is_ours look '    [ ! -L "$1" ] && { [ ! -e "$1" ]' '    true || { [ ! -e "$1" ]'
    mutant link_is_ours look '    [ ! -L "$1" ] && { [ ! -e "$1" ]' '    { [ ! -e "$1" ]'
    mutant tag_not_compared look ' && [ "$found" = "$wanted" ] \' ' \'
    mutant recipient_not_asked look '    [ -f "$RECIPIENT_FILE" ] || fail' '    [ -f "$RECIPIENT_FILE" ] || say'
    mutant machine_not_asked look '    [ "$(uname -m)" = x86_64 ] || fail' '    [ "$(uname -m)" = x86_64 ] || say'
    mutant restore_not_seen look '[ ! -e "$RESTORE_MARKER" ] && [ ! -L "$RESTORE_MARKER" ] || fail' '[ ! -e "$RESTORE_MARKER" ] || fail'
    mutant git_link_accepted look '[ ! -L "$clone/.git" ] && ' ''
    mutant space_not_compared look '        (( free >= needed[$device] )) || fail' '        (( free >= 0 )) || fail'
    mutant postgres_not_asked fail_before '|| fail "the service postgres is stopped' '|| say "the service postgres is stopped'
    mutant mount_not_seen mounted '{found = 1} END' '{found = 0} END'
    mutant mount_source_counts mounted_elsewhere '{p = $5 "/"}' '{p = $0; sub(/^.* - [^ ]* /, "", p); sub(/ .*/, "/", p)}'
    mutant mount_text_counts mounted_elsewhere 'index(p, ENVIRON["at"]) == 1' 'index($0 "/", ENVIRON["at"]) > 0'
    mutant mount_of_the_clone_alone mounted 'index(p, ENVIRON["at"]) == 1' 'p == ENVIRON["at"]'
    mutant readiness_not_said not_ready ' is_ready || tell "Not ready now' ' is_ready || : "Not ready now'
    mutant installer_always_asked old_installer '    ! grep -q -e --ready -- "$here/install.sh" || is_ready' '    is_ready'
    mutant installer_never_asked not_ready '    ! grep -q -e --ready -- "$here/install.sh" || is_ready' '    true || is_ready'
    mutant brought_script_in_the_way first_update '    git_in "$copy" cat-file -e HEAD:deploy/compose/upgrade.sh 2>/dev/null || rm -f -- "$copy/deploy/compose/upgrade.sh"
' ''
    lines="$(grep -A 1 'cat-file -e HEAD:deploy/compose/upgrade.sh' "$COMPOSE_DIR/upgrade.sh")"
    mutant brought_script_removed_late first_update "$lines" "$(tail -n 1 <<<"$lines")"$'\n'"$(head -n 1 <<<"$lines")"
    mutant brought_script_removed_from_the_clone first_stopped '|| rm -f -- "$copy/deploy/compose/upgrade.sh"' '|| rm -f -- "$copy/deploy/compose/upgrade.sh" "$clone/deploy/compose/upgrade.sh"'
    mutant every_file_in_the_way_removed first_stopped '|| rm -f -- "$copy/deploy/compose/upgrade.sh"' '|| git_in "$copy" clean -fdq'
    mutant script_of_git_removed his_script 'git_in "$copy" cat-file -e HEAD:deploy/compose/upgrade.sh 2>/dev/null ||' 'false ||'
    mutant locks_that_others_open others 'install -d -m 0700 -- "$2"' 'install -d -m 0755 -- "$2"'
    mutant lock_on_the_clone others 'take_lock 7 "$RUN_DIR" 0 "another update runs"' '{ exec 7<"$clone/target/deploy-compose"; }'
    mutant word_not_compared word '    [ "$answer" = "$1" ]
}' '    [ -n "$answer" ]
}'
    mutant any_answer word '    [ "$answer" = "$1" ]
}' '    true
}'
    mutant early_word_counts word '        IFS= read -r -t "$PASTE_SILENCE_SECONDS" answer <&"$tty" || break' '        break'
    mutant first_look_dropped changed '    refuse_changes
    echo "upgrade: the platform stops"' '    echo "upgrade: the platform stops"'
    mutant second_look_dropped changed '    take_down
    refuse_changes
' '    take_down
'
    mutant look_by_content_date changed ' -cnewer ' ' -newer '
    mutant index_not_left_out changed ' ! -path "$clone/.git/index"' ''
    mutant feeds_not_left_out changed ' -o -path "$here/feeds"' ''
    mutant started_read_as_swapping started_ready '&& [ "$phase" = swapping ]; then' '; then'
    mutant ready_look_dropped started_ready '    if is_ready && sleep "$READY_PAUSE_SECONDS" && is_ready; then' '    if false; then'
    mutant one_reading_goes_on started_ready '    if is_ready && sleep "$READY_PAUSE_SECONDS" && is_ready; then' '    if is_ready; then'
    mutant second_backup newer 'if [ -n "$phase" ]; then former="$head"; else save; fi' 'if [ -n "$phase" ]; then former="$head"; fi; save'
    mutant former_forgotten newer 'then former="$head"; else save; fi' 'then :; else save; fi'
    mutant newer_not_offered newer '    if [ "$MODE" != --go-on ]; then' '    if false; then'
    mutant refusal_ends no_newer '        [ -z "$phase" ] || { keep_taken;' '        true || { keep_taken;'
    mutant former_not_read no_newer '&& [ "$head" != "$release" ] && [ "$head" != "$former" ]; then' '&& [ "$head" != "$release" ]; then'
    mutant head_not_read other_state '&& [ "$head" != "$release" ] && [ "$head" != "$former" ]; then' '&& false; then'
    mutant state_link_followed bad_state '"$(stat -c %u:%a:%h -- "$STATE_FILE")"' '"$(stat -L -c %u:%a:%h -- "$STATE_FILE")"'
    mutant state_mode_free bad_state ' && [ "$(stat -c %u:%a:%h -- "$STATE_FILE")" = 0:600:1 ]; then' '; then'
    mutant state_end_free bad_state '$BACKUP_NAME_RE"$'"'"')\n$'"'" '$BACKUP_NAME_RE"$'"'"')\n'"'"
    mutant state_place_free bad_state 'nbackup ('"'"'"$STATE_DIR/' 'nbackup ('"'"'".*/'
    mutant state_unreadable_dropped bad_state '    [ -n "$phase" ] || fail "$STATE_FILE cannot be read' '    [ -n "$phase" ] || say "$STATE_FILE cannot be read'
    mutant old_directory_runs old_directory '[[ $clone != *.before && $clone != *.new ]]' '[[ $clone != *.new ]]'
    mutant compose_file_stays clean '    [ ! -e "$before/${PUT_ASIDE%.before}" ] || mv' '    true || mv'
    mutant one_reading_enough ready 'round < READY_ROUNDS && good < 2 &&' 'round < READY_ROUNDS && good < 1 &&'
    mutant readings_not_in_a_row ready '            good=0
' ''
    mutant wait_without_an_end ready 'round < READY_ROUNDS && good < 2' 'round < READY_ROUNDS * 5 && good < 2'
    mutant own_lock_of_nobody locks 'take_lock 7 "$RUN_DIR"' 'take_lock 7 "$RUN_DIR.$$"'
    mutant own_word_accepted_by_hand old_directory 'flock -n 7 || fail' 'true || fail'
    mutant backup_lock_dropped locks '    take_lock 8 "$BACKUP_RUN_DIR" 0 "a backup runs"
    take_lock 9' '    take_lock 9'
    mutant feeds_lock_dropped locks '    take_lock 9 "$FEEDS_RUN_DIR" "$LOCK_SECONDS" "the feeds are being fetched"
    refuse_changes' '    refuse_changes'
    mutant backup_lock_let_go_early locks '    exec 9>&-
}

start()' '    exec 9>&- 8>&-
}

start()'
    mutant key_asked_once key 'readonly KEY_TRIES=3' 'readonly KEY_TRIES=1'
    mutant former_backup_removed_first key '    for ((tries = 1; tries <= KEY_TRIES; tries++)); do' '    find "$STATE_DIR" -name "ostyr-*" ! -name "${name##*/}" -delete; for ((tries = 1; tries <= KEY_TRIES; tries++)); do'
    mutant former_backup_kept started_ready '! -name "${name##*/}" -delete || fail' '-name "none" -delete || fail'
    mutant names_as_they_are names "    tr -cd '[:print:]\\n' | cut" '    cut'
    mutant names_not_counted names 'if (NR > most)' 'if (NR > 99)'
    mutant signals_not_ignored signals "    trap '' HUP INT QUIT TERM
    write_state swapping" '    write_state swapping'
    mutant stop_not_ended signals $'        (compose "$STOP_SECONDS" --profile \'*\' stop intel grc && take_down) >&2\n' ''
    mutant hangup_not_seen signals "trap leave EXIT
trap 'exit 1' HUP INT QUIT TERM" "trap leave EXIT
trap 'exit 1' INT QUIT TERM"
    mutant copy_left_after_a_stop fail_before '        drop_copy || say "$copy cannot be removed"
        ;;&' '        ;;&'
    mutant pulled_images_forgotten images '    copy | stopping)
        keep_taken' '    copy | stopping)'
    mutant list_not_given_to_the_copy images '&& cp -- "$KEPT_TAKEN" "$copy/$TAKEN" ||' '||'
    mutant absent_image_named images ' || ! bounded "$CALL_SECONDS" docker image inspect --format '"'{{.Id}}'"' "$line" >/dev/null 2>&1; then continue' '; then continue'
    mutant shared_image_removed images 'grep -qxF -- "$line" "$clone/$TAKEN" || ! bounded' '! bounded'
    mutant old_images_kept clean 'docker image rm "$line" >/dev/null' 'true "$line" >/dev/null'
    mutant any_name_removed images "readonly IMAGE_RE='[a-z0-9][A-Za-z0-9./:_-]{0,199}@" "readonly IMAGE_RE='[^@]*@"
    mutant sign_removed_first removal ' ! -path "$1/$2" \( ! -type d -o -empty \)' ' \( ! -type d -o -empty \)'
    mutant empty_directory_refused removal '{ [ -d "$1" ] && [ -z' '{ false && [ -z'
    mutant keys_not_said keys '    [[ $output != *"command keys upgraded"* ]] ||' '    true ||'
    mutant last_step_ignored last_steps '|| missing+="  cd $here && sudo ./$line"' '|| : "  cd $here && sudo ./$line"'
    mutant state_kept_by_a_failed_step last_steps '    rm -f -- "$KEPT_TAKEN" "$STATE_FILE" &&' '    [ -n "$missing" ] || rm -f -- "$KEPT_TAKEN" "$STATE_FILE" &&'
    mutant git_not_bounded fetch '    bounded "$CALL_SECONDS" git ' '    git '
    mutant lock_outlives_the_limit silent '"$@" 7>&- 8>&- 9>&-; exit $?)' '"$@" 8>&- 9>&-; exit $?)'
    mutant lock_of_the_backups_given clean '"$@" 7>&- 8>&- 9>&-; exit $?)' '"$@" 7>&- 9>&-; exit $?)'
    mutant lock_of_the_feeds_given clean '"$@" 7>&- 8>&- 9>&-; exit $?)' '"$@" 7>&- 8>&-; exit $?)'
    mutant lock_dies_with_the_script killed_lock '    ("${apart[@]}" timeout --foreground -k "$KILL_SECONDS" "$@" 7>&- 8>&- 9>&-; exit $?)' '    "${apart[@]}" timeout --foreground -k "$KILL_SECONDS" "$@" 7>&- 8>&- 9>&-'
    mutant restart_cut_by_ctrl_c ctrl_c '    apart=(setsid --wait)
' ''
    printf '%s mutants run\n' "$count"
    [[ -n "${UPGRADE_TEST_KEEP:-}" ]] || rm -rf -- "${scratch:?}"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
[[ "$failures" -eq 0 ]]
