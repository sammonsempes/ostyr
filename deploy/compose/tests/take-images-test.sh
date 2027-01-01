#!/usr/bin/env bash
# shellcheck disable=SC2016
# Usage: deploy/compose/tests/take-images-test.sh            (as root in a lab VM only: refused elsewhere; needs git)
#        deploy/compose/tests/take-images-test.sh mutants    (each mutated copy of take-images.sh must fail the check named for it, run alone; TAKE_TEST_ONLY=<regex on the mutant name> runs some)
# Runs take-images.sh in scratch clones made by the real git, with the real stack-watch.sh --check. docker, sync and perl are stubs that write each call with the names that images-taken held at that moment.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${TAKE_TEST_SCRIPT:-$COMPOSE_DIR/take-images.sh}"
readonly HANG_GUARD_SECONDS=120
readonly REGISTRY=ghcr.io/sammonsempes
readonly DIGESTS_NAME=deploy/compose/images.digests
readonly AGAIN_EN="Nothing that runs was changed. Run the same command again: the images that were taken are kept."
readonly AGAIN_FR="Rien de ce qui tourne n'a été modifié. Relancez la même commande : les images déjà prises sont gardées."
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${TAKE_TEST_CHECK:-}" || "$description" == "$TAKE_TEST_CHECK" ]] || return 0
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

# hex <character>: 64 times.
hex() {
    printf "$1%.0s" {1..64}
}

write_stubs() {
    mkdir "$work/bin"
    cat >"$work/bin/docker" <<STUB
#!/bin/bash
c=$work/case
STUB
    cat >>"$work/bin/docker" <<'STUB'
d="$c/docker"
last="${!#}"
taken="$(cat "$c/clone/target/deploy-compose/images-taken" 2>/dev/null | xargs)"
printf 'docker %s | %s\n' "$*" "$taken" >>"$c/log"
env >"$c/docker.env"
if [ -e "$c/when" ] && [[ "$*" =~ $(<"$c/when") ]]; then . "$c/do"; fi
known() { grep -m 1 -F -- "$1 " "$d/images" | grep "^$1 " | cut -d' ' -f2; }
forget() { grep -v "^$1 " "$d/images" >"$d/images.new"; mv "$d/images.new" "$d/images"; }
case "$*" in
"info --format {{.DockerRootDir}}") echo "$d/root" ;;
"compose --profile passkey config --images") cat "$c/config-images" ;;
"image inspect --format {{.Id}} "*) id="$(known "$last")"; if [ -n "$id" ]; then echo "$id"; else echo; echo "Error response from daemon: No such image: $last" >&2; exit 1; fi ;;
"image rm "*) if [ -n "$(known "$last")" ]; then forget "$last"; echo "Untagged: $last"; else echo "Error response from daemon: No such image: $last" >&2; exit 1; fi ;;
"image prune -f --filter label="*) rm -f -- "$d/held"; echo "Total reclaimed space: 0B" ;;
"pull -q "*) if [ -e "$d/held" ]; then echo "failed to register layer: failed to stat parent" >&2; exit 1; fi; forget "$last"; echo "$last ${last#*@}" >>"$d/images"; echo "$last" ;;
"tag "*) id="$(known "$2")"; [ -n "$id" ] || { echo "Error response from daemon: No such image: $2" >&2; exit 1; }; forget "$3"; echo "$3 $id" >>"$d/images" ;;
"create --network none --pull never "*" /none") [ -n "$(known "$6")" ] || { echo "Error response from daemon: No such image: $6" >&2; exit 125; }; id="$(printf '%064d' "$$")"; echo "$6" >"$d/container-$id"; echo "$id" ;;
"cp "*":/usr/share/ostyr/agent-linux "*) [ -e "$d/stage" ] || { echo "Error response from daemon: Could not find the file /usr/share/ostyr/agent-linux in container cccc" >&2; exit 1; }; cp -a "$d/stage" "$last" ;;
"cp "*":/usr/share/ostyr/agent-windows "*) [ -e "$d/windows" ] || { echo "Error response from daemon: Could not find the file /usr/share/ostyr/agent-windows in container cccc" >&2; exit 1; }; cp -a "$d/windows" "$last" ;;
"cp "*" -") tar -C "$d/program" -cf - ostyr-stack-watch ;;
"cp "*) cp -a "$d/program/ostyr-stack-watch" "$last" ;;
"rm "*) rm "$d/container-$last"; echo "$last" ;;
*) echo "unknown docker call: $*" >&2; exit 125 ;;
esac
STUB
    cat >"$work/bin/sync" <<STUB
#!/bin/bash
printf 'sync %s | %s\n' "\$*" "\$(cat "$work/case/clone/target/deploy-compose/images-taken" 2>/dev/null | xargs)" >>"$work/case/log"
if [ -e "$work/case/when" ] && [[ "sync \$*" =~ \$(<"$work/case/when") ]]; then . "$work/case/do"; fi
exec /usr/bin/sync "\$@"
STUB
    sed -e "s/^printf 'sync /printf 'perl /" -e 's/"sync /"perl /' -e 's|/usr/bin/sync|/usr/bin/perl|' "$work/bin/sync" >"$work/bin/perl"
    cat >"$work/bin/nth" <<STUB
#!/bin/bash
# nth <number> <regex>: this call is the one of that number among the calls of the log that fit.
[ "\$(grep -c -- "\$2" "$work/case/log")" -eq "\$1" ]
STUB
    cat >"$work/bin/kill-script" <<'STUB'
#!/bin/bash
# The process of the script itself: the last ancestor whose command line is that of the script.
p=$$ found=""
for i in {1..12}; do
    p="$(sed -n 's/^PPid:\t//p' "/proc/$p/status")"
    [ "${p:-0}" -gt 1 ] || break
    [[ "$(tr '\0' ' ' <"/proc/$p/cmdline")" != "/bin/bash -p "*/take-images.sh* ]] || found="$p"
done
kill -9 "$found"
STUB
    chmod 0755 "$work"/bin/*
}

seed() {
    git -C "$work/seed" "$@"
}

commit_all() {
    seed add -A && seed commit -qm "$1" && seed rev-parse HEAD
}

# digests <version> <commit>
digests() {
    printf 'version %s\ncommit %s\nostyr-platform sha256:%s\nostyr-waf sha256:%s\nostyr-zitadel-init sha256:%s\nostyr-crowdsec sha256:%s\n' "$1" "$2" "$(hex 1)" "$(hex 2)" "$(hex 3)" "$(hex 4)"
}

render() {
    sed -e "s|PATH=/usr/bin:/bin|PATH=$work/bin:/usr/bin:/bin|" -e "s|^readonly CONTAINERD_DIR=.*|readonly CONTAINERD_DIR=$work/case/docker/containerd|" -e "s|^readonly STAGES_DIR=.*|readonly STAGES_DIR=$work/case/srv|" -e "s|^readonly RUN_DIR=.*|readonly RUN_DIR=$work/case/run|" "$SCRIPT_UNDER_TEST" >"$1"
    chmod 0755 "$1"
    [[ "$(grep -c "$work" "$1")" -eq 5 ]] || { echo "the script was not rendered" >&2; exit 1; }
}

# setup: base (no file), first (the release of base), between (a setting and a program changed), second (the release of between), later.
setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/take-images-test.XXXXXX")"
    chmod 0755 "$work"
    write_stubs
    export GIT_CONFIG_GLOBAL="$work/gitconfig"
    printf '[user]\n\tname = lab\n\temail = lab@example.invalid\n[init]\n\tdefaultBranch = main\n' >"$GIT_CONFIG_GLOBAL"
    mkdir -p "$work/seed/deploy/compose/config" "$work/seed/crates/x" "$work/seed/docs"
    git init -q "$work/seed"
    printf '/target\n' >"$work/seed/.gitignore"
    printf 'secrets/\n' >"$work/seed/deploy/compose/.gitignore"
    echo one >"$work/seed/crates/x/lib.rs"
    echo one >"$work/seed/deploy/compose/config/a.yaml"
    echo one >"$work/seed/README.md"
    cp "$COMPOSE_DIR/config/stack-watch.yaml" "$work/seed/deploy/compose/config/"
    cp "$COMPOSE_DIR/stack-watch.sh" "$work/seed/deploy/compose/"
    render "$work/seed/deploy/compose/take-images.sh"
    base="$(commit_all base)"
    digests 0.1.0 "$base" >"$work/seed/$DIGESTS_NAME"
    echo two >"$work/seed/README.md"
    first="$(commit_all first)"
    echo two >"$work/seed/deploy/compose/config/a.yaml"
    echo two >"$work/seed/crates/x/lib.rs"
    between="$(commit_all between)"
    digests 0.2.0 "$between" >"$work/seed/$DIGESTS_NAME"
    second="$(commit_all second)"
    echo three >"$work/seed/crates/x/lib.rs"
    later="$(commit_all later)"
    mapfile -t own < <(for i in 'platform 1' 'waf 2' 'zitadel-init 3' 'crowdsec 4'; do printf '%s/ostyr-%s@sha256:%s\n' "$REGISTRY" "${i% *}" "$(hex "${i#* }")"; done)
    others=("nats:2.15.2-scratch@sha256:$(hex 5)" "postgres:16@sha256:$(hex 6)")
    everything="$(printf '%s\n' "${own[@]}" "${others[@]}")"
}

# make_stage <directory> <version> <commit>: what images.yml puts in the platform image.
make_stage() {
    mkdir -p "$1/usr/local/bin" "$1/usr/lib/ostyr/ebpf"
    : >"$1/.ostyr-agent-linux-stage"
    printf 'version %s\ncommit %s\n' "$2" "$3" >"$1/RELEASE"
    printf 'the agent of %s\n' "$2" >"$1/usr/local/bin/ostyr-agent-linux"
    chmod 0755 "$1/usr/local/bin/ostyr-agent-linux"
    echo licence >"$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"
    sums "$1"
}

# make_windows <directory> <version> <commit>: the Windows agent of the platform image.
make_windows() {
    mkdir -p "$1/stage"
    : >"$1/.ostyr-agent-windows-stage"
    printf 'version %s\ncommit %s\n' "$2" "$3" >"$1/RELEASE"
    printf 'the Windows agent of %s\n' "$2" >"$1/stage/ostyr-agent-windows.exe"
    (cd "$1/stage" && sha256sum ostyr-agent-windows.exe >SHA256SUMS)
}

sums() {
    (cd "$1" && sha256sum usr/local/bin/ostyr-agent-linux usr/lib/ostyr/ebpf/LICENSE-exec.o >SHA256SUMS)
}

# fresh <commit> [<tip of origin/main>]: a clone of root at this commit, and a Docker without an image.
fresh() {
    rm -rf -- "${work:?}/case"
    mkdir -p "$work/case/docker/root" "$work/case/docker/containerd" "$work/case/docker/program" "$work/case/srv"
    chmod 0755 "$work/case/srv"
    make_stage "$work/case/docker/stage" 0.2.0 "$between"
    make_windows "$work/case/docker/windows" 0.2.0 "$between"
    stage="$work/case/srv/ostyr-stage"
    windows="$work/case/srv/ostyr-windows"
    stage_work="$work/case/srv/.ostyr-stage.work"
    clone="$work/case/clone"
    compose="$clone/deploy/compose"
    seed branch -qf published "${2:-$later}"
    git clone -q --single-branch -b published "$work/seed" "$clone"
    git -C "$clone" update-ref refs/remotes/origin/main refs/remotes/origin/published
    git -C "$clone" checkout -qB main "$1"
    git -C "$clone" branch -qD published 2>/dev/null || true
    : >"$work/case/docker/images"
    : >"$work/case/log"
    printf '%s\n' "${others[1]}" ostyr-platform:local ostyr-waf:local ostyr-platform:local "${others[0]}" "${others[1]}" ostyr-zitadel-init:local ostyr-crowdsec:local >"$work/case/config-images"
    printf '#!/bin/true\nthe watch\n' >"$work/case/docker/program/ostyr-stack-watch"
    chmod 0755 "$work/case/docker/program/ostyr-stack-watch"
    taken_file="$clone/target/deploy-compose/images-taken"
    watch_file="$clone/target/deploy-compose/host/ostyr-stack-watch"
}

hook() {
    printf '%s' "$1" >"$work/case/when"
    printf '%s\n' "$2" >"$work/case/do"
}

unhook() {
    rm -f -- "$work/case/when" "$work/case/do"
}

take() {
    status=0
    : >"$work/case/log"
    timeout -k 5 "$HANG_GUARD_SECONDS" "$compose/take-images.sh" "$@" >"$work/case/out" 2>"$work/case/err" || status=$?
    split_words
}

# split_words: the lines that name the Windows stage go to out.windows and err.windows, so that each stage is judged by its own words.
split_words() {
    local file
    for file in out err; do
        cp "$work/case/$file" "$work/case/$file.all"
        grep -F -- "$windows" "$work/case/$file.all" >"$work/case/$file.windows" || true
        grep -vF -- "$windows" "$work/case/$file.all" >"$work/case/$file" || true
    done
}

said() {
    grep -qF -- "$1" "$work/case/err" || because "not said: $1 (status $status): $(tail -n 5 "$work/case/err" | tr '\n' '|')"
}

unsaid() {
    ! grep -hF -- "$1" "$work/case/err" "$work/case/out" >&2 || because "said: $1"
}

calls() {
    grep -cE -- "$1" "$work/case/log" || true
}

accepted() {
    [[ "$status" -eq 0 ]] || because "status $status: $(tail -n 3 "$work/case/err" | tr '\n' '|')"
}

# refused: exit 1, no call of Docker, nothing written.
refused() {
    [[ "$status" -eq 1 && ! -s "$work/case/log" && ! -e "$clone/target" ]] || because "status $status, calls: $(head -n 2 "$work/case/log" | tr '\n' '|')" || return 1
    said "nothing was changed"
}

file_is_checked() {
    local make good
    fresh "$second" && take --check && accepted || return 1
    good="$(cat "$compose/images.digests")"
    while IFS= read -r make; do
        printf '%s\n' "$good" >"$compose/images.digests"
        (cd "$compose" && eval "$make") || because "the case: $make" || return 1
        take --check && refused || because "file: $make" || return 1
        rm -rf -- "$compose/images.digests" "$work/case/log"
    done <<'CASES'
echo "x 1" >>images.digests
echo >>images.digests
{ echo x; cat images.digests; } >y; mv y images.digests
sed -i '3{h;d};4{G}' images.digests
sed -i '3s/.$//' images.digests
sed -i '6s/$/0/' images.digests
sed -i '4s/22$/2A/' images.digests
sed -i '2s/.$//' images.digests
sed -i '1s/0.2.0/0.2/' images.digests
sed -i '1s/0.2.0/0.2.0 /' images.digests
sed -i '3s/ostyr-platform/ostyr-platforn/' images.digests
sed -i "3s/platform/plat\x1bform/" images.digests
sed -i '3s/sha256:.*/sha256:$(id)/' images.digests
printf '%s' "$(cat images.digests)" >y; mv y images.digests
printf '\0' >>images.digests
head -c 2048 /dev/zero | tr '\0' '\n' >>images.digests
rm images.digests; mkfifo images.digests
mv images.digests ../y; ln -s ../y images.digests
rm images.digests; mkdir images.digests
rm images.digests
CASES
}

# The file is as large as it may be, or one byte more: the limit is read before the text is judged.
size_is_bounded() {
    fresh "$second" && head -c 200000000 /dev/zero >"$compose/images.digests" && (ulimit -v 200000 && take --check && refused)
}

fits_the_release() {
    fresh "$first" && take --check && accepted && [[ ! -s "$work/case/log" && ! -e "$clone/target" && "$(cat "$work/case/out")" == "take-images: this clone fits the images of 0.1.0" ]] || because "the release" || return 1
    echo mine >>"$compose/config/a.yaml"
    echo mine >"$compose/config/new.yaml"
    take --check && accepted || because "a setting that is not committed" || return 1
    for name in README.md docs/quickstart.md deploy/compose/README.md deploy/compose/install.sh deploy/compose/restore.sh deploy/compose/upgrade.sh deploy/compose/tests/a/b.sh; do
        mkdir -p "$clone/${name%/*}" 2>/dev/null || true
        echo x >>"$clone/$name"
        git -C "$clone" add -- "$name"
    done
    git -C "$clone" commit -qm host && take --check && accepted || because "a commit of files of the host"
}

# misfit <file>: one commit that changes this file alone.
misfit() {
    fresh "$first" || return 1
    mkdir -p "$(dirname "$clone/$1")"
    echo x >>"$clone/$1"
    git -C "$clone" add -- "$1" && git -C "$clone" commit -qm other && git -C "$clone" update-ref refs/remotes/origin/main HEAD && take --check && refused || because "a commit in $1"
}

other_commits_do_not_fit() {
    local name
    for name in deploy/compose/config/a.yaml crates/x/lib.rs deploy/compose/compose.yaml deploy/compose/init.sh deploy/compose/build.sh deploy/compose/backup.sh deploy/compose/stack-watch.sh deploy/compose/testsuite crates/README.md xREADME.md deploy/compose/README.md.bak $'deploy/compose/config/a\nREADME.md' 'deploy/compose/config/é'; do
        misfit "$name" || return 1
    done
    fresh "$first" && git -C "$clone" rm -q crates/x/lib.rs && git -C "$clone" commit -qm gone && take --check && refused || because "a removed file" || return 1
    # A rename out of the settings into the tests: both names count.
    fresh "$first" && mkdir -p "$compose/tests" && git -C "$clone" mv deploy/compose/config/a.yaml deploy/compose/tests/a.yaml && git -C "$clone" commit -qm moved && take --check && refused || because "a rename" || return 1
    # The commit counts, not the file on the disk.
    fresh "$between" && git -C "$clone" checkout -q "$first" -- . && git -C "$clone" reset -q && take --check && refused || because "the files of the release at another commit"
}

# printed: the command after "sudo", as the owner would paste it. Both languages name the same one.
printed() {
    local lines
    lines="$(grep -oE 'sudo git -C .*' "$work/case/err")"
    [[ "$(wc -l <<<"$lines")" -eq 2 && "$(uniq <<<"$lines" | wc -l)" -eq 1 ]] || because "commands: $lines" || return 1
    command="$(head -n 1 <<<"$lines")"
    command="${command#sudo }"
}

own_commit_gets_no_command() {
    local where
    for where in "$first" "$between" "$later"; do
        for secrets in no yes; do
            fresh "$where" && echo mine >>"$compose/config/a.yaml" && git -C "$clone" commit -qam mine || return 1
            [[ "$secrets" == no ]] || mkdir "$compose/secrets"
            take --check && refused && said 'Read "You made a commit in the clone" in deploy/compose/README.md.' && said 'Lisez « You made a commit in the clone » dans deploy/compose/README.md.' && said "--from-source" && unsaid "checkout" && unsaid "Upgrade" || because "his commit, secrets: $secrets" || return 1
        done
    done
}

newer_clone_never_goes_back() {
    local kind
    for kind in directory link; do
        fresh "$later" || return 1
        if [[ "$kind" == directory ]]; then mkdir "$compose/secrets"; else ln -s /none "$compose/secrets"; fi
        take --check && refused && said "This clone is newer than the last release: build, or wait for the next release." && said "Ce clone est plus récent que la dernière version" && unsaid checkout || because "a newer clone, secrets: $kind" || return 1
    done
}

older_installed_clone_upgrades() {
    fresh "$between" && mkdir "$compose/secrets" && take --check && refused && said 'Follow "Upgrade by hand" in deploy/compose/README.md.' && said 'Suivez « Upgrade by hand » dans deploy/compose/README.md.' && unsaid checkout
}

new_clone_gets_the_command() {
    local command
    for where in "$between" "$later"; do
        fresh "$where" && take --check && refused && printed && [[ "$command" == "git -C $clone checkout -B main $second" ]] || because "command: ${command:-none}" || return 1
        # shellcheck disable=SC2086
        command $command >/dev/null 2>&1 && take --check && accepted && [[ "$(git -C "$clone" rev-parse HEAD)" == "$second" ]] || because "after the printed command" || return 1
    done
    fresh "$between" && echo mine >>"$compose/images.digests" && take --check && refused && printed || return 1
    # shellcheck disable=SC2086
    ! command $command >/dev/null 2>&1 && grep -qx mine "$compose/images.digests" || because "his change was written over"
}

other_clones_get_a_way() {
    local command
    fresh "$base" "$base" && take --check && refused && said "There is no release with images in this clone" && said "Ce clone ne connaît aucune version avec des images" && printed && [[ "$command" == "git -C $clone fetch origin" ]] || because "no release" || return 1
    fresh "$second" && rm "$compose/images.digests" && take --check && refused && printed || return 1
    # shellcheck disable=SC2086
    command $command >/dev/null 2>&1 && take --check && accepted || because "after the file was put back: $command" || return 1
    fresh "$second" && rm -rf -- "${clone:?}" && git -C "$work/seed" branch -qf published "$second" && git clone -q --depth 1 -b published "file://$work/seed" "$clone" && git -C "$clone" update-ref refs/remotes/origin/main refs/remotes/origin/published || return 1
    take --check && refused && printed && [[ "$command" == "git -C $clone fetch --unshallow origin" ]] || because "a shallow clone" || return 1
    # shellcheck disable=SC2086
    command $command >/dev/null 2>&1 && take --check && accepted || because "after --unshallow"
}

in_place() {
    local i
    for i in "${!own[@]}"; do
        grep -qxF -- "$(sed -E 's|.*/([a-z-]+)@.*|\1|' <<<"${own[i]}"):local ${own[i]#*@}" "$work/case/docker/images" || because "the tag of ${own[i]}" || return 1
    done
    cmp -s "$watch_file" "$work/case/docker/program/ostyr-stack-watch" && [[ ! -L "$watch_file" && "$(stat -c %u:%g:%a "$watch_file")" == 0:0:755 && -z "$(find "$work/case/docker" -name 'container-*')" ]] || because "the watch" || return 1
    [[ "$(ls "${watch_file%/*}")" == ostyr-stack-watch && "$(cat "$taken_file")" == "$everything" ]] || because "left: $(ls "${watch_file%/*}") $(cat "$taken_file")"
}

# no_wide_call: nothing forced, no tag alone, no container touched. The one prune names a label that no image has.
no_wide_call() {
    ! grep -E 'latest| -f |--force|^docker (compose .*(up|start|stop|restart|down|rm|create)|image prune|run|start|stop|restart|kill|login|push|exec)' <<<"$(sed -E '/^sync/d; s/ \| .*//; /^docker image prune -f --filter label=ostyr\.no-image-has-it$/d' "$work/case/log")" >&2 \
        && ! sed 's/ | .*//' "$work/case/log" | grep '^docker pull' | grep -vE '^docker pull -q [^ ]+@sha256:[0-9a-f]{64}$' >&2 || because "a wide call"
}

takes_everything() {
    local name
    fresh "$second" && take && accepted && in_place && no_wide_call || return 1
    [[ "$(sed -n 's/^docker pull -q \([^ ]*\) .*/\1/p' "$work/case/log")" == "$everything" ]] || because "the pulls" || return 1
    # A name is written after the disks are synced, never before.
    while IFS= read -r name; do
        [[ "$(grep -A 1 -F "docker pull -q $name " "$work/case/log" | tail -n 1)" == "sync -f -- $work/case/docker/root $work/case/docker/containerd | "* ]] || because "no sync after $name" || return 1
        [[ "$(grep -A 1 -F "docker pull -q $name " "$work/case/log" | tail -n 1)" != *"| "*"$name"* ]] || because "$name was believed before the sync" || return 1
    done <<<"$everything"
    [[ "$(grep -nE '^docker tag' "$work/case/log" | head -n 1 | cut -d: -f1)" -gt "$(grep -nE '^(docker pull|sync -f -- [^ ]*/docker/)' "$work/case/log" | tail -n 1 | cut -d: -f1)" ]] || because "a tag before the last image"
}

pull_places_nothing() {
    fresh "$second" && take --pull && accepted && [[ "$(calls '^docker (tag|create|cp)')" -eq 0 && ! -e "$watch_file" && -z "$(ls -A "$work/case/srv")" && "$(cat "$taken_file")" == "$everything" ]] || because "--pull" || return 1
    take && accepted && in_place && [[ "$(calls '^docker (pull|image rm)')" -eq 0 ]] || because "after --pull"
}

failed_pull_moves_no_tag() {
    fresh "$second" && echo "ostyr-platform:local sha256:$(hex f)" >"$work/case/docker/images" && hook "^pull -q .*ostyr-zitadel-init@" 'echo "Error response from daemon: Get \"https://ghcr.io/v2/\": dial tcp: i/o timeout" >&2; exit 1' && take && [[ "$status" -eq 1 && "$(calls '^docker (tag|create|cp)')" -eq 0 ]] || because "status $status" || return 1
    grep -qxF "ostyr-platform:local sha256:$(hex f)" "$work/case/docker/images" && [[ "$(cat "$taken_file")" == "$(printf '%s\n' "${own[@]:0:2}")" && ! -e "$watch_file" ]] || because "taken: $(cat "$taken_file")" || return 1
    [[ "$(cat "$work/case/err")" == 'Error response from daemon: Get "https://ghcr.io/v2/": dial tcp: i/o timeout'$'\n'"take-images: error: ${own[2]} could not be taken"$'\n'"$AGAIN_EN"$'\n'"$AGAIN_FR" ]] || because "the words: $(cat "$work/case/err")" || return 1
    unhook
    take && accepted && in_place && [[ "$(calls '^docker pull')" -eq 4 && "$(calls "^docker (pull|image rm)[^|]*(platform|waf)@")" -eq 0 ]] || because "the same command again"
}

second_run_needs_no_network() {
    fresh "$second" && take && take && accepted && in_place && [[ "$(calls '^docker (pull|image rm)')" -eq 0 ]]
}

# What a cut in the middle of a pull leaves: damaged layers that no image names. The stub refuses each pull until a prune was asked.
cut_pull_is_cleaned() {
    local calls_made
    fresh "$second" && : >"$work/case/docker/held" && take && accepted && in_place && no_wide_call || because "layers held after a cut" || return 1
    calls_made="$(sed -nE 's/^docker (image prune|image rm|pull) .*/\1/p' "$work/case/log" | uniq)"
    [[ "$calls_made" == "$(for _ in {1..6}; do printf 'image prune\nimage rm\npull\n'; done)" ]] || because "the order: $(xargs <<<"$calls_made")" || return 1
    take && accepted && [[ "$(calls '^docker image prune')" -eq 0 ]] || because "a prune without a pull" || return 1
    fresh "$second" && hook '^image prune' 'echo "Error response from daemon: a prune operation is already running" >&2; exit 1' && take && [[ "$status" -eq 1 && "$(calls '^docker (image rm|pull|tag)')" -eq 0 && -z "$(cat "$taken_file")" ]] \
        && said "a prune operation is already running" && said "take-images: error: what a cut pull left cannot be removed" && said "$AGAIN_EN" && said "$AGAIN_FR" || because "a prune that fails"
}

# What a power cut leaves: the images are there for Docker, and no file says that they are whole.
unproven_images_are_taken_again() {
    local name
    fresh "$second" && while IFS= read -r name; do echo "$name ${name#*@}"; done <<<"$everything" >"$work/case/docker/images" || return 1
    take && accepted && in_place && [[ "$(calls '^docker image rm')" -eq 6 && "$(calls '^docker pull')" -eq 6 ]] || because "no file" || return 1
    while IFS= read -r name; do
        [[ "$(grep -E '^docker (image rm|pull)' "$work/case/log" | sed 's/|.*//' | grep -F " $name " | cut -d' ' -f2 | xargs)" == "image pull" ]] || because "$name was not removed first" || return 1
    done <<<"$everything"
    printf '%s\n' "$REGISTRY/ostyr-platform@sha256:$(hex 9)" "${own[1]}" >"$taken_file"
    echo "$REGISTRY/ostyr-platform@sha256:$(hex 9) sha256:$(hex 9)" >>"$work/case/docker/images"
    hook "^pull -q .*crowdsec" 'exit 1' && take && [[ "$status" -eq 1 && "$(head -n 1 "$taken_file")" == *"$(hex 9)" ]] || because "the names of the former release went before the end" || return 1
    unhook
    take && accepted && in_place && [[ "$(calls "^docker pull[^|]*ostyr-waf")" -eq 0 ]] || because "another list" || return 1
    rm "$taken_file" && ln -s "$work/case/list" "$taken_file" && echo "$everything" >"$work/case/list" && take && accepted && in_place && [[ "$(calls '^docker pull')" -eq 6 && "$(cat "$work/case/list")" == "$everything" ]] || because "a link in place of the file"
}

removed_image_is_taken_again() {
    fresh "$second" && take && sed -i '/^nats/d' "$work/case/docker/images" && take && accepted && in_place && [[ "$(calls '^docker pull')" -eq 1 ]] || because "one image removed" || return 1
    [[ "$(grep '^docker pull' "$work/case/log")" != *"| "*"${others[0]}"* ]] || because "still believed while it is taken"
}

failed_sync_is_not_believed() {
    fresh "$second" && hook '^sync -f' 'exit 1' && take && [[ "$status" -eq 1 && "$(calls '^docker tag')" -eq 0 && -z "$(cat "$taken_file")" ]] && said "$AGAIN_EN" || because "a sync that fails: $(cat "$taken_file")"
}

names_without_digest_are_left() {
    fresh "$second" && printf '%s\n' redis:latest registry.example/x >>"$work/case/config-images" && take && accepted && in_place && no_wide_call && grep -qxF 'take-images: redis:latest has no digest: left to docker compose' "$work/case/out" && grep -qF 'registry.example/x has no digest' "$work/case/out"
}

used_name_is_harmless() {
    fresh "$second" && hook '^image rm' 'echo "Error response from daemon: conflict: unable to delete $last (must be forced) - container bd501b27d44d is using its referenced image" >&2; exit 1' && take && accepted && in_place && unsaid conflict
}

hung_pull_ends() {
    fresh "$second" && sed -i -e 's/^readonly PULL_SECONDS=.*/readonly PULL_SECONDS=1/' -e 's/^readonly KILL_SECONDS=.*/readonly KILL_SECONDS=1/' "$compose/take-images.sh" && hook '^pull' 'trap "" TERM; exec sleep 600' && take && [[ "$status" -eq 1 ]] && said "${own[0]} could not be taken" && said "$AGAIN_FR"
}

limits_are_the_named_ones() {
    grep -qxF 'readonly PULL_SECONDS=1800' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly CALL_SECONDS=300' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly KILL_SECONDS=10' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly STAGE_SECONDS=60' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly DIGESTS_BYTES=1024' "$SCRIPT_UNDER_TEST"
}

words_of_docker_are_bounded() {
    fresh "$second" && hook '^pull' 'for i in $(seq 3000); do printf "\033[31mno\a %s\n" "$i"; done >&2; exit 1' && take && [[ "$status" -eq 1 && "$(stat -c %s "$work/case/err")" -lt 2600 ]] && ! grep -q '[[:cntrl:]]' "$work/case/err" && said "no 3000" || because "$(stat -c %s "$work/case/err") bytes"
}

dead_docker_loses_nothing() {
    fresh "$second" && take && accepted && hook '.' 'echo "Cannot connect to the Docker daemon" >&2; exit 1' && take && [[ "$status" -eq 1 && "$(cat "$taken_file")" == "$everything" ]] && said "Cannot connect" && said "Docker does not say where it keeps its data" && said "$AGAIN_EN" || because "$(cat "$taken_file")" || return 1
    hook '^compose' 'exit 1' && take && [[ "$status" -eq 1 && "$(cat "$taken_file")" == "$everything" ]] && said "docker compose refuses the files"
}

result_is_read_back() {
    local when action
    while IFS="|" read -r when action; do
        fresh "$second" && hook "$when" "$action" && take && [[ "$status" -eq 1 ]] && said "$AGAIN_EN" && unsaid "are in place" || because "$when: $action" || return 1
        [[ ! -d "${watch_file%/*}" || -z "$(find "${watch_file%/*}" -name '*.new')" ]] || because "a file is left: $when" || return 1
    done <<'CASES'
^tag .*waf:local|echo "ostyr-waf:local sha256:0" >>"$d/images"; exit 0
^tag .*crowdsec:local|exit 1
^create|exit 125
^cp .* -$|echo other >"$c/ostyr-stack-watch"; tar -C "$c" -cf - ostyr-stack-watch; exit 0
^cp .*watch\.|: >"$last"; exit 0
^cp .*watch\.|rm "$last"; ln -s /etc/hostname "$last"; exit 0
^cp .*watch\.|exit 1
CASES
    fresh "$second" && echo mine >"$work/case/mine" && chmod 0600 "$work/case/mine" && hook '^cp .*watch\.' 'rm "$last"; ln -s "$c/mine" "$last"; exit 0' && take && [[ "$status" -eq 1 && "$(stat -c %a "$work/case/mine")" == 600 ]] || because "the mode of a file behind a link of the image was changed"
}

links_are_not_followed() {
    fresh "$second" && mkdir -p "${watch_file%/*}" && echo mine >"$work/case/mine" && ln -s "$work/case/mine" "$watch_file" && take && accepted && in_place && [[ "$(cat "$work/case/mine")" == mine ]] || because "a link at the watch" || return 1
    for place in target target/deploy-compose target/deploy-compose/host; do
        fresh "$second" && mkdir "$work/case/away" && mkdir -p "$(dirname "$clone/$place")" && ln -s "$work/case/away" "$clone/$place" && take && [[ "$status" -eq 1 && ! -s "$work/case/log" && -z "$(ls "$work/case/away")" ]] && said "is not a real directory" || because "a link at $place" || return 1
    done
    fresh "$second" && mkdir "$clone/target" && chmod 0777 "$clone/target" && take && [[ "$status" -eq 1 && ! -s "$work/case/log" ]] && said "must be owned by root" || because "a directory that others can write"
}

environment_is_dropped() {
    fresh "$second" && echo 'echo hostile >"$BASH_ENV.ran"' >"$work/case/env" || return 1
    status=0
    env DOCKER_HOST=tcp://127.0.0.1:9 DOCKER_CONTEXT=x DOCKER_CONFIG=/hostile COMPOSE_FILE=/hostile COMPOSE_PROFILES=x GIT_DIR=/hostile GIT_WORK_TREE=/hostile GIT_INDEX_FILE=/x CDPATH=/etc POSIXLY_CORRECT=1 BASH_ENV="$work/case/env" PATH="/hostile:$PATH" \
        "$compose/take-images.sh" >"$work/case/out" 2>"$work/case/err" || status=$?
    accepted && in_place && [[ ! -e "$work/case/env.ran" ]] || return 1
    [[ "$(grep -vE '^(PWD|OLDPWD|SHLVL|_)=' "$work/case/docker.env" | sort | xargs)" == "HOME=/root LC_ALL=C OSTYR_TAKE_IMAGES_CLEAN=1 PATH=$work/bin:/usr/bin:/bin" ]] || because "$(sort "$work/case/docker.env" | xargs)" || return 1
    status=0
    (cd "$compose" && CDPATH=/etc bash take-images.sh --check) >"$work/case/out" 2>"$work/case/err" || status=$?
    accepted || return 1
    status=0
    mkdir -p "$work/case/away/deploy/compose"
    (cd "$clone" && CDPATH="$work/case/away" bash deploy/compose/take-images.sh --check) >"$work/case/out" 2>"$work/case/err" || status=$?
    accepted
}

caller_is_checked() {
    local arguments
    fresh "$second" || return 1
    for arguments in "--force" "--check --pull" "--pull x" "x"; do
        # shellcheck disable=SC2086
        take $arguments && [[ "$status" -eq 1 && ! -s "$work/case/log" && ! -e "$clone/target" ]] && said "usage: take-images.sh [--check | --pull]" || because "arguments: $arguments" || return 1
    done
    take "" && [[ "$status" -eq 1 ]] && said "usage:" || because "an empty argument" || return 1
    chmod 0755 "$work/case" && status=0
    setpriv --reuid 65534 --regid 65534 --clear-groups "$compose/take-images.sh" --check >"$work/case/out" 2>"$work/case/err" || status=$?
    [[ "$status" -eq 1 ]] && said "run as root" || return 1
    mkdir -m 0700 "$work/case/run" && exec {held}>"$work/case/run/images" && flock "$held" && take && [[ "$status" -eq 1 && ! -s "$work/case/log" ]] && said "another take-images.sh runs" || because "two at once" || return 1
    exec {held}<&-
}

# tree <path>: all of it, dates and inodes too.
tree() {
    [[ -e "$1" || -L "$1" ]] || { echo none; return 0; }
    find "$1" -printf '%P %y %l %U:%G %m %n %s %T@ %i\n' | sort
    find "$1" -type f -exec sha256sum {} + | sort
}

# windows_placed: the Windows stage of the image, with the modes that the ordinary account needs to copy it, and its words.
windows_placed() {
    diff -r "$work/case/docker/windows" "$windows" >&2 && [[ -z "$(find "$windows" \( ! -uid 0 -o ! -gid 0 -o -type f ! -perm 0644 -o -type d ! -perm 0755 \))" && ! -s "$work/case/err.windows" ]] || because "the Windows stage: $(cat "$work/case/err.windows")" || return 1
    [[ "$(cat "$work/case/out.windows")" == "take-images: the Windows agent of 0.2.0 is in $windows: copy it to your machines: docs/quickstart.md, section 3"$'\n'"take-images : l'agent Windows de la version 0.2.0 est dans $windows : copiez-le sur vos machines : docs/quickstart.md, section 3" ]] || because "the words: $(cat "$work/case/out.windows")"
}

# placed: the two stages of the image and nothing else in /srv; the last words of the script, on Linux first.
placed() {
    windows_placed && [[ "$(tail -n 2 "$work/case/out.all")" == "$(cat "$work/case/out.windows")" ]] || because "the Windows stage is not the last" || return 1
    diff -r "$work/case/docker/stage" "$stage" >&2 && [[ -z "$(find "$stage" \( ! -uid 0 -o ! -gid 0 -o -perm /022 \))" && "$(stat -c %a "$stage" "$stage/usr/local/bin/ostyr-agent-linux" | xargs)" == "755 755" && "$(ls -A "$work/case/srv")" == $'ostyr-stage\nostyr-windows' ]] || because "in /srv: $(find "$work/case/srv" -maxdepth 1 -printf '%f ')" || return 1
    [[ "$(tail -n 3 "$work/case/out")" == "take-images: the images of 0.2.0 are in place"$'\n'"take-images: the Linux agent of 0.2.0 is in $stage: copy it to your machines: docs/quickstart.md, section 3"$'\n'"take-images : l'agent Linux de la version 0.2.0 est dans $stage : copiez-le sur vos machines : docs/quickstart.md, section 3" ]] || because "the words: $(tail -n 3 "$work/case/out")"
}

# warned <what> <state in English> <in French>: the images are in place, the script ends well, its words are these and no more.
warned() {
    accepted && in_place && [[ "$(tail -n 1 "$work/case/out")" == "take-images: the images of 0.2.0 are in place" ]] || because "the images" || return 1
    [[ "$(grep -vE '^(Error response from daemon|sha256sum): ' "$work/case/err")" == "take-images: warning: the Linux agent was not put in $stage: $1"$'\n'"$2 The platform is not concerned. Run \`sudo ./take-images.sh\` again in deploy/compose."$'\n'"$3 La plateforme n'est pas concernée. Relancez \`sudo ./take-images.sh\` dans deploy/compose." ]] || because "the words: $(cat "$work/case/err")"
}

warned_former() {
    warned "$1" "The stage in $stage is not of this release: do not copy it." "Le contenu de $stage n'est pas celui de cette version : ne le copiez pas."
}

warned_none() {
    warned "$1" "There is no stage in $stage." "Il n'y a rien dans $stage."
}

stage_comes_last() {
    local calls_made
    fresh "$second" && take --check && accepted && [[ -z "$(ls -A "$work/case/srv")" ]] || because "--check" || return 1
    take --pull && accepted && [[ -z "$(ls -A "$work/case/srv")" && "$(calls '^(docker (create|cp|rm)|perl)')" -eq 0 ]] || because "--pull" || return 1
    take && accepted && in_place && placed && no_wide_call && [[ ! -s "$work/case/err" ]] || return 1
    calls_made="$(sed -nE -e 's/^docker (tag|create|cp|rm) .*/\1/p' -e 's/^(sync -f|perl) .*/\1/p' "$work/case/log" | uniq | xargs)"
    [[ "$calls_made" == "tag create cp rm create cp rm sync -f perl sync -f create cp rm sync -f perl sync -f" ]] || because "the order: $calls_made" || return 1
    [[ "$(grep -E '^sync -f' "$work/case/log" | sed 's/ | .*//' | xargs)" == "sync -f -- $stage_work sync -f -- $work/case/srv sync -f -- $stage_work sync -f -- $work/case/srv" ]] || because "the syncs" || return 1
    ! tail -n 4 "$work/case/out.all" | grep -qE '[0-9a-f]{16}|[0-9]+ ?[kMG]?B' || because "a digest or a size is shown"
}

former_stage_is_replaced() {
    local kind
    for kind in former empty changed; do
        fresh "$second" || return 1
        case "$kind" in
        former) make_stage "$stage" 0.1.0 "$base" && echo mine >"$stage/added" ;;
        empty) mkdir "$stage" ;;
        changed) make_stage "$stage" 0.2.0 "$between" && echo other >>"$stage/usr/local/bin/ostyr-agent-linux" ;;
        esac
        take && accepted && in_place && placed && [[ ! -s "$work/case/err" ]] || because "$kind" || return 1
    done
}

whole_stage_is_kept() {
    local before
    fresh "$second" && take && find "$stage" -exec touch -d 2020-01-01 {} + && before="$(tree "$stage")" && take && accepted && placed && [[ "$(tree "$stage")" == "$before" && "$(calls '^docker create')" -eq 1 && "$(calls '^perl')" -eq 0 ]] || because "written again"
}

# Nothing that the script did not put there is touched, whether Docker answers or not.
foreign_is_never_touched() {
    local make before broken
    while IFS= read -r make; do
        fresh "$second" && mkdir "$work/case/away" && make_stage "$work/case/away/stage" 0.1.0 "$base" && (cd "$work/case/srv" && eval "$make") && before="$(tree "$stage"; tree "$work/case/away")" || return 1
        for broken in no yes; do
            [[ "$broken" == no ]] || hook '^cp .*agent-linux' 'exit 1'
            take && accepted && in_place && [[ "$(tree "$stage"; tree "$work/case/away")" == "$before" && "$(calls 'docker cp .*agent-linux')" -eq 0 && "$(ls -A "$work/case/srv")" == $'ostyr-stage\nostyr-windows' ]] || because "touched: $make" || return 1
            [[ "$(cat "$work/case/err")" == "take-images: warning: $stage was not put there by this script and was not touched. To take the stage of 0.2.0: \`sudo mv $stage $stage.own\`, then \`sudo ./take-images.sh\` again."$'\n'"$stage n'a pas été mis là par ce script et n'a pas été touché. Pour prendre l'agent Linux de la version 0.2.0 : \`sudo mv $stage $stage.own\`, puis de nouveau \`sudo ./take-images.sh\`." ]] || because "the words: $(cat "$work/case/err")" || return 1
        done
        mv "$stage" "$stage.own" && unhook && take && accepted && [[ -f "$stage/RELEASE" && ! -s "$work/case/err" ]] || because "after the printed command: $make" || return 1
    done <<'CASES'
cp -a ../away/stage ostyr-stage; rm ostyr-stage/RELEASE
cp -a ../away/stage ostyr-stage; rm ostyr-stage/.ostyr-agent-linux-stage
cp -a ../away/stage ostyr-stage; ln -sf ../../away/stage/RELEASE ostyr-stage/RELEASE
cp -a ../away/stage ostyr-stage; ln -sf ../../away/stage/.ostyr-agent-linux-stage ostyr-stage/.ostyr-agent-linux-stage
cp -a ../away/stage ostyr-stage; rm ostyr-stage/RELEASE; mkdir ostyr-stage/RELEASE
mkdir ostyr-stage; echo mine >ostyr-stage/.hidden
ln -s ../away/stage ostyr-stage
ln -s ../nowhere ostyr-stage
echo mine >ostyr-stage
CASES
}

# Each step that fails: exit 0, the images in place, the former stage byte for byte, nothing left.
stage_failure_is_a_warning() {
    local when action what before former
    while IFS="|" read -r when action what; do
        for former in yes no; do
            fresh "$second" && if [[ "$former" == yes ]]; then make_stage "$stage" 0.1.0 "$base"; fi && before="$(tree "$stage")" && hook "$when" "$action" && take || return 1
            if [[ "$former" == yes ]]; then warned_former "$what"; else warned_none "$what"; fi || because "$when: $action" || return 1
            [[ "$(tree "$stage")" == "$before" && ! -e "$stage_work" ]] || because "/srv was changed: $when: $action" || return 1
            [[ "$(calls '^docker create')" -eq "$(calls '^docker rm')" || "$when" == '^create' ]] || because "a container is left: $when" || return 1
        done
    done <<'CASES'
^create|if [ "$(grep -c "^docker create" "$c/log")" -eq 2 ]; then exit 125; fi|Docker does not give it
^cp .*agent-linux|mv "$d/stage" "$d/gone"|Docker does not give it
^cp .*agent-linux|cp -a "$d/stage" "$last"; exit 1|Docker does not give it
^rm |if [ "$(grep -c "^docker rm" "$c/log")" -eq 2 ]; then rm "$d/container-$last"; exit 1; fi|Docker does not give it
^cp .*agent-linux|cp -a "$d/stage" "$last"; echo x >>"$last/RELEASE"; exit 0|the one of the image is not whole
^sync -f .*work$|exit 1|it cannot be written to the disk
^perl|exit 1|it cannot take its place
CASES
    fresh "$second" && make_stage "$stage" 0.1.0 "$base" && hook '^sync -f .*srv$' 'exit 1' && take && warned "it cannot be written to the disk" "The stage in $stage is the one of 0.2.0." "Le contenu de $stage est celui de la version 0.2.0." && diff -r "$work/case/docker/stage" "$stage" || because "the last sync"
}

bad_stage_is_refused() {
    local make before
    while IFS= read -r make; do
        fresh "$second" && make_stage "$stage" 0.1.0 "$base" && before="$(tree "$stage")" && (cd "$work/case/docker/stage" && eval "$make") && take && warned_former "the one of the image is not whole" && [[ "$(tree "$stage")" == "$before" && ! -e "$stage_work" ]] || because "the stage: $make" || return 1
    done <<'CASES'
ln -s /etc/passwd usr/link
mkfifo usr/pipe
ln usr/lib/ostyr/ebpf/LICENSE-exec.o usr/second
chmod 0777 usr/local/bin/ostyr-agent-linux
chmod 0775 usr
chown 1 usr/local/bin/ostyr-agent-linux
chgrp 1 usr
echo x >>usr/local/bin/ostyr-agent-linux
: >usr/local/bin/ostyr-agent-linux; sums .
rm usr/local/bin/ostyr-agent-linux; sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o >SHA256SUMS
rm usr/local/bin/ostyr-agent-linux; mkdir usr/local/bin/ostyr-agent-linux; sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o >SHA256SUMS
rm .ostyr-agent-linux-stage
rm RELEASE
rm SHA256SUMS
: >SHA256SUMS
echo "no sum" >>SHA256SUMS
sed -i 's/^version .*/version 0.1.0/' RELEASE
sed -i 's/^commit .*/commit 0000000000000000000000000000000000000000/' RELEASE
echo >>RELEASE
CASES
}

stage_places_are_checked() {
    local before change
    fresh "$second" && make_stage "$stage" 0.1.0 "$base" && mkdir "$stage_work" && echo half >"$stage_work/new" && take && accepted && placed || because "what a cut left" || return 1
    fresh "$second" && mkdir "$work/case/away" && echo mine >"$work/case/away/mine" && ln -s ../away "$stage_work" && take && warned_none "$stage_work cannot be removed" && [[ -L "$stage_work" && "$(cat "$work/case/away/mine")" == mine ]] || because "a link at the work directory" || return 1
    fresh "$second" && echo mine >"$stage_work" && take && warned_none "$stage_work cannot be removed" && [[ "$(cat "$stage_work")" == mine ]] || because "a file at the work directory" || return 1
    for change in "chmod 0777" "chmod 0775" "chown 1"; do
        fresh "$second" && make_stage "$stage" 0.2.0 "$between" && before="$(tree "$stage")" && $change "$work/case/srv" && take && warned_former "$work/case/srv must be a directory of root that nobody else can write" && [[ "$(tree "$stage")" == "$before" && "$(calls '^docker create')" -eq 1 ]] || because "$change" || return 1
    done
    fresh "$second" && mv "$work/case/srv" "$work/case/away" && ln -s away "$work/case/srv" && take && warned_none "$work/case/srv must be a directory of root that nobody else can write" && [[ -z "$(ls -A "$work/case/away")" ]] || because "a link in place of /srv" || return 1
    fresh "$second" && rmdir "$work/case/srv" && echo mine >"$work/case/srv" && take && warned_none "$work/case/srv must be a directory of root that nobody else can write" && [[ "$(cat "$work/case/srv")" == mine ]] || because "a file in place of /srv"
}

mounts_are_not_touched() {
    local place below copies
    for place in "$work/case/srv/ostyr-stage" "$work/case/srv/ostyr-stage/usr/lib" "$work/case/srv/.ostyr-stage.work/new"; do
        if [[ "$place" == *work* ]]; then copies=0; else copies=1; fi
        fresh "$second" && make_stage "$stage" 0.1.0 "$base" && mkdir -p "$place" && mount -t tmpfs none "$place" && echo mine >"$place/mine" && take || return 1
        below="$(cat "$place/mine" 2>&1 || true)"
        umount "$place" || return 1
        warned_former "something is mounted there" && [[ "$below" == mine && "$(calls '^docker cp .*agent-')" -eq "$copies" && "$(calls '^perl')" -eq "$copies" && "$(cat "$stage/RELEASE")" == "version 0.1.0"* ]] || because "mounted on $place" || return 1
    done
}

# What an account without rights can mount elsewhere: a source that names the stage, and a place whose name holds a space and the path of the stage.
mounts_elsewhere_do_nothing() {
    local other="$work/case/other" outcome=0
    fresh "$second" && make_stage "$stage" 0.1.0 "$base" && mkdir -p "$other" "$other $stage/x" && mount -t tmpfs "$stage" "$other" && mount -t tmpfs "$stage_work" "$other $stage/x" || return 1
    grep -qF " $stage " /proc/self/mountinfo && grep -qF "other\\040$stage/x " /proc/self/mountinfo || outcome=1
    take && accepted && placed || outcome=1
    umount "$other" "$other $stage/x"
    return "$outcome"
}

two_clones_place_one_stage() {
    local other
    fresh "$second" && cp -a "$clone" "$work/case/clone2" && make_stage "$stage" 0.1.0 "$base" && hook '^cp .*agent-linux' ': >"$c/inside"; for i in $(seq 600); do [ ! -e "$c/go" ] || break; sleep 0.1; done' || return 1
    "$work/case/clone2/deploy/compose/take-images.sh" >"$work/case/out2" 2>"$work/case/err2" &
    other=$!
    for _ in $(seq 600); do [[ ! -e "$work/case/inside" ]] || break; sleep 0.1; done
    status=0
    timeout 100 "$compose/take-images.sh" >"$work/case/out" 2>"$work/case/err" || status=$?
    split_words
    : >"$work/case/go"
    wait "$other" || because "the first run failed" || return 1
    warned_former "another take-images.sh writes there" || return 1
    cp "$work/case/out2" "$work/case/out" && cp "$work/case/err2" "$work/case/err" && split_words && placed && [[ ! -s "$work/case/err2" ]]
}

# An account without rights holds a shared lock on everything here that it can open, before a first run and before a second one, when the places of our locks are there: both go on.
locks_of_others_do_nothing() {
    local holder round
    fresh "$second" && chmod 0755 "$work/case" && make_stage "$stage" 0.1.0 "$base" && mkdir -p "$clone/target/deploy-compose" || return 1
    for round in first second; do
        setpriv --reuid 65534 --regid 65534 --clear-groups python3 -I - "$work/case" <"$TESTS_DIR/hold-locks.py" >"$work/case/held" 2>&1 &
        holder=$!
        for _ in $(seq 600); do [[ "$(tail -n 1 "$work/case/held")" != held ]] || break; sleep 0.1; done
        ! flock -n "$clone/target/deploy-compose" true && ! flock -n "$work/case/srv" true && ! grep -q "^$work/case/run/" "$work/case/held" || round="$round: what is held: $(head -n 3 "$work/case/held" | tr '\n' '|')"
        take
        kill "$holder"
        wait "$holder" 2>/dev/null
        accepted && in_place && placed && [[ "$round" != *:* && "$(stat -c %u:%a "$work/case/run")" == 0:700 ]] || because "the run: $round" || return 1
    done
}

# The script is killed at each action of the stage: the former stage or the new one is there, whole, and the same command ends the work.
killed_run_is_ended_by_the_next() {
    local when action
    while IFS="|" read -r when action; do
        fresh "$second" && make_stage "$stage" 0.1.0 "$base" && cp -a "$stage" "$work/case/former" && hook "$when" "$action" && take && [[ "$status" -ne 0 ]] || because "not killed: $when: $action" || return 1
        flock -w 20 "$work/case/run/stage" true && flock -w 20 "$work/case/run/images" true || because "a lock is held" || return 1
        find "$work/case/docker" -name 'container-*' -delete
        diff -r "$work/case/former" "$stage" >/dev/null 2>&1 || diff -r "$work/case/docker/stage" "$stage" >/dev/null 2>&1 || because "neither the former nor the new: $when: $action" || return 1
        unhook && take && accepted && in_place && placed || because "the same command after: $when: $action" || return 1
    done <<'CASES'
^create|if [ "$(grep -c "^docker create" "$c/log")" -eq 2 ]; then kill-script; fi
^cp .*agent-linux|kill-script
^cp .*agent-linux|mkdir "$last"; cp "$d/stage/RELEASE" "$last/"; kill-script; exit 1
^rm |if [ "$(grep -c "^docker rm" "$c/log")" -eq 2 ]; then kill-script; fi
^sync -f .*work$|kill-script
^perl|kill-script; exit 1
^perl|/usr/bin/perl "$@"; kill-script; exit 0
^sync -f .*srv$|kill-script
CASES
}

# windows_warned <what> <state in English> <in French>: the images and the Linux stage are in place, and these words are the only ones.
windows_warned() {
    accepted && in_place && [[ -z "$(grep -vE '^(Error response from daemon|sha256sum): ' "$work/case/err")" && ! -s "$work/case/out.windows" && ! -e "$stage_work" ]] && diff -r "$work/case/docker/stage" "$stage" >&2 && [[ "$(tail -n 1 "$work/case/out.all")" == *"l'agent Linux de la version 0.2.0 est dans $stage"* ]] || because "the Linux stage: $(cat "$work/case/err")" || return 1
    [[ "$(cat "$work/case/err.windows")" == "take-images: warning: the Windows agent was not put in $windows: $1"$'\n'"$2 The platform is not concerned. Run \`sudo ./take-images.sh\` again in deploy/compose."$'\n'"$3 La plateforme n'est pas concernée. Relancez \`sudo ./take-images.sh\` dans deploy/compose." ]] || because "the words: $(cat "$work/case/err.windows")"
}

windows_warned_former() {
    windows_warned "$1" "The stage in $windows is not of this release: do not copy it." "Le contenu de $windows n'est pas celui de cette version : ne le copiez pas."
}

# Each step of one stage that fails leaves that stage as it was, byte for byte, and the other one is put in place.
stages_fail_alone() {
    local when action what before former
    while IFS="|" read -r when action what; do
        for former in yes no; do
            fresh "$second" && if [[ "$former" == yes ]]; then make_windows "$windows" 0.1.0 "$base" && echo mine >"$windows/added"; fi && before="$(tree "$windows")" && hook "$when" "$action" && take 2>/dev/null || return 1
            sed -i -E '/^(Error response from daemon|sha256sum): /d' "$work/case/err"
            if [[ "$former" == yes ]]; then windows_warned_former "$what"; else windows_warned "$what" "There is no stage in $windows." "Il n'y a rien dans $windows."; fi || because "$when: $action" || return 1
            [[ "$(tree "$windows")" == "$before" ]] || because "the Windows stage was changed: $when: $action" || return 1
        done
        unhook && take && accepted && placed || because "the same command after: $when: $action" || return 1
    done <<'CASES'
^create|if nth 3 "^docker create"; then exit 125; fi|Docker does not give it
^cp .*agent-windows|exit 1|Docker does not give it
^cp .*agent-windows|cp -a "$d/windows" "$last"; exit 1|Docker does not give it
^rm |if nth 3 "^docker rm"; then rm "$d/container-$last"; exit 1; fi|Docker does not give it
^cp .*agent-windows|cp -a "$d/windows" "$last"; echo x >>"$last/RELEASE"; exit 0|the one of the image is not whole
^sync -f .*work$|if nth 2 "^sync -f .*work "; then exit 1; fi|it cannot be written to the disk
^perl|if nth 2 "^perl"; then exit 1; fi|it cannot take its place
CASES
    for when in '^create|if nth 2 "^docker create"; then exit 125; fi' '^cp .*agent-linux|exit 1' '^sync -f .*work$|if nth 1 "^sync -f .*work "; then exit 1; fi' '^perl|if nth 1 "^perl"; then exit 1; fi'; do
        fresh "$second" && make_stage "$stage" 0.1.0 "$base" && before="$(tree "$stage")" && hook "${when%%|*}" "${when#*|}" && take && accepted && in_place && windows_placed && said "the Linux agent was not put in $stage" && [[ "$(tree "$stage")" == "$before" && ! -e "$stage_work" ]] || because "the Linux stage alone: $when" || return 1
    done
}

# What install.ps1 or the ordinary account of the copy would refuse is refused here.
bad_windows_is_refused() {
    local make before
    while IFS= read -r make; do
        fresh "$second" && make_windows "$windows" 0.1.0 "$base" && before="$(tree "$windows")" && (cd "$work/case/docker/windows" && eval "$make") && take && windows_warned_former "the one of the image is not whole" && [[ "$(tree "$windows")" == "$before" ]] || because "the stage: $make" || return 1
    done <<'CASES'
echo third >stage/third.txt
mkdir stage/third
echo x >>stage/ostyr-agent-windows.exe
mv stage/SHA256SUMS SHA256SUMS
echo usr/local/bin/ostyr-agent-linux | sha256sum | sed 's|-$|usr/local/bin/ostyr-agent-linux|' >stage/SHA256SUMS
rm stage/ostyr-agent-windows.exe; echo x >stage/other.exe; (cd stage; sha256sum other.exe >SHA256SUMS)
rm .ostyr-agent-windows-stage; : >.ostyr-agent-linux-stage
chmod 0600 stage/ostyr-agent-windows.exe
chmod 0700 stage
chmod 0777 stage
sed -i 's/^version .*/version 0.1.0/' RELEASE
sed -i 's/^commit .*/commit 0000000000000000000000000000000000000000/' RELEASE
CASES
    fresh "$second" && take && echo mine >"$windows/stage/mine" && take && accepted && placed || because "a file added to the stage in place"
}

foreign_windows_is_never_touched() {
    local make before
    while IFS= read -r make; do
        fresh "$second" && mkdir "$work/case/away" && make_windows "$work/case/away/stage" 0.1.0 "$base" && (cd "$work/case/srv" && eval "$make") && before="$(tree "$windows"; tree "$work/case/away")" && take || return 1
        accepted && in_place && diff -r "$work/case/docker/stage" "$stage" && [[ "$(tree "$windows"; tree "$work/case/away")" == "$before" && "$(calls 'docker cp .*agent-windows')" -eq 0 && ! -s "$work/case/err" ]] || because "touched: $make" || return 1
        [[ "$(cat "$work/case/err.windows")" == "take-images: warning: $windows was not put there by this script and was not touched. To take the stage of 0.2.0: \`sudo mv $windows $windows.own\`, then \`sudo ./take-images.sh\` again."$'\n'"$windows n'a pas été mis là par ce script et n'a pas été touché. Pour prendre l'agent Windows de la version 0.2.0 : \`sudo mv $windows $windows.own\`, puis de nouveau \`sudo ./take-images.sh\`." ]] || because "the words: $(cat "$work/case/err.windows")" || return 1
    done <<'CASES'
cp -a ../away/stage ostyr-windows; rm ostyr-windows/RELEASE
cp -a ../away/stage/stage ostyr-windows
ln -s ../away/stage ostyr-windows
echo mine >ostyr-windows
CASES
}

# Killed between the two stages and at each action of the second one: the same command ends with two whole stages.
run_killed_between_the_stages() {
    local when action
    while IFS="|" read -r when action; do
        fresh "$second" && make_stage "$stage" 0.1.0 "$base" && make_windows "$windows" 0.1.0 "$base" && cp -a "$windows" "$work/case/former" && hook "$when" "$action" && take && [[ "$status" -ne 0 ]] && diff -r "$work/case/docker/stage" "$stage" >&2 || because "not killed after the Linux stage: $when" || return 1
        flock -w 20 "$work/case/run/stage" true && flock -w 20 "$work/case/run/images" true || because "a lock is held" || return 1
        find "$work/case/docker" -name 'container-*' -delete
        diff -r "$work/case/former" "$windows" >/dev/null 2>&1 || diff -r "$work/case/docker/windows" "$windows" >/dev/null 2>&1 || because "neither the former nor the new: $when" || return 1
        unhook && take && accepted && in_place && placed || because "the same command after: $when" || return 1
    done <<'CASES'
^create|if nth 3 "^docker create"; then kill-script; fi
^cp .*agent-windows|mkdir "$last"; cp "$d/windows/RELEASE" "$last/"; kill-script; exit 1
^sync -f .*work$|if nth 2 "^sync -f .*work "; then kill-script; fi
^perl|if nth 2 "^perl"; then kill-script; exit 1; fi
^perl|if nth 2 "^perl"; then /usr/bin/perl "$@"; kill-script; exit 0; fi
CASES
}

# What cannot be removed after the exchange is named by rm; the new stage is there and the script ends well.
undeletable_former_stage() {
    local result=0
    fresh "$second" && make_stage "$stage" 0.1.0 "$base" && chattr +i "$stage/RELEASE" && take || return 1
    accepted && in_place && diff -r "$work/case/docker/stage" "$stage" && said "Operation not permitted" && grep -qF "the Linux agent of 0.2.0 is in" "$work/case/out" || result=1
    take && accepted && said "$stage_work cannot be removed" && said "The stage in $stage is the one of 0.2.0." || result=1
    find "$work/case/srv" -name RELEASE -exec chattr -i {} + || result=1
    return "$result"
}

hung_stage_ends() {
    local when
    for when in '^cp .*agent-linux' '^create' 'sums'; do
        fresh "$second" && sed -i -e 's/^readonly STAGE_SECONDS=.*/readonly STAGE_SECONDS=1/' -e 's/^readonly KILL_SECONDS=.*/readonly KILL_SECONDS=1/' "$compose/take-images.sh" && make_stage "$stage" 0.1.0 "$base" || return 1
        if [[ "$when" == sums ]]; then
            printf '%s  /dev/zero\n' "$(hex 0)" >>"$work/case/docker/stage/SHA256SUMS"
        else
            hook "$when" 'if [ "$1" = cp ] || [ "$(grep -c "^docker create" "$c/log")" -eq 2 ]; then trap "" TERM; exec sleep 600; fi'
        fi
        take && if [[ "$when" == sums ]]; then warned_former "the one of the image is not whole"; else warned_former "Docker does not give it"; fi || because "$when" || return 1
    done
}

run_checks() {
    setup
    expect file file_is_checked
    expect size size_is_bounded
    expect fits fits_the_release
    expect misfits other_commits_do_not_fit
    expect own_commit own_commit_gets_no_command
    expect newer newer_clone_never_goes_back
    expect older older_installed_clone_upgrades
    expect command new_clone_gets_the_command
    expect other_ways other_clones_get_a_way
    expect everything takes_everything
    expect pull_only pull_places_nothing
    expect failed_pull failed_pull_moves_no_tag
    expect second_run second_run_needs_no_network
    expect unproven unproven_images_are_taken_again
    expect cut_pull cut_pull_is_cleaned
    expect removed removed_image_is_taken_again
    expect sync failed_sync_is_not_believed
    expect no_digest names_without_digest_are_left
    expect used used_name_is_harmless
    expect hung hung_pull_ends
    expect limits limits_are_the_named_ones
    expect words words_of_docker_are_bounded
    expect dead dead_docker_loses_nothing
    expect read_back result_is_read_back
    expect links links_are_not_followed
    expect environment environment_is_dropped
    expect caller caller_is_checked
    expect stage stage_comes_last
    expect stage_former former_stage_is_replaced
    expect stage_kept whole_stage_is_kept
    expect stage_foreign foreign_is_never_touched
    expect stage_failures stage_failure_is_a_warning
    expect stage_bad bad_stage_is_refused
    expect stage_places stage_places_are_checked
    expect stage_mounts mounts_are_not_touched
    expect stage_mounts_elsewhere mounts_elsewhere_do_nothing
    expect stage_two two_clones_place_one_stage
    expect others locks_of_others_do_nothing
    expect stage_killed killed_run_is_ended_by_the_next
    expect stages_alone stages_fail_alone
    expect windows_bad bad_windows_is_refused
    expect windows_foreign foreign_windows_is_never_touched
    expect windows_killed run_killed_between_the_stages
    expect stage_undeletable undeletable_former_stage
    expect stage_hung hung_stage_ends
    rm -rf -- "${work:?}"
}

# mutant <name> <check> <old> <new>
mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${TAKE_TEST_ONLY:-}" || "$name" =~ $TAKE_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$scratch/$name"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/take-images.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif TAKE_TEST_CHECK="$check" TAKE_TEST_SCRIPT="$mutated" "$TESTS_DIR/take-images-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep '^     ' "$mutated.log" | tail -n 1 | cut -c 6-150)"
    fi
}

run_mutants() {
    mkdir -p "$COMPOSE_DIR/../../target"
    scratch="$(mktemp -d "$COMPOSE_DIR/../../target/take-images-mutants.XXXXXX")"
    count=0
    local last put put_windows
    mutant end_not_anchored file '[0-9a-f]{64})\n$'"'" '[0-9a-f]{64})\n'"'"
    mutant start_not_anchored file "\$'^version" "\$'version"
    mutant version_free file '([0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4})' '([^\n]*)'
    mutant commit_free file 'commit ([0-9a-f]{40})' 'commit ([0-9a-f]+)'
    mutant platform_line_free file 'ostyr-platform (sha256:[0-9a-f]{64})' 'ostyr-platform ([^\n]*)'
    mutant platform_name_free file '\nostyr-platform (' '\n[a-z-]* ('
    mutant waf_line_free file 'ostyr-waf (sha256:[0-9a-f]{64})' 'ostyr-waf (sha256:[0-9a-zA-Z]{64})'
    mutant crowdsec_line_free file 'ostyr-crowdsec (sha256:[0-9a-f]{64})' 'ostyr-crowdsec (sha256:[0-9a-f]*)'
    mutant expression_always_true file ' && [[ $text =~ $DIGESTS_RE ]] || return 1' ' && { [[ $text =~ $DIGESTS_RE ]] || true; }'
    mutant link_followed file '[ ! -L "$DIGESTS_FILE" ] && ' ''
    mutant size_unbounded size 'head -c $((DIGESTS_BYTES + 1)) -- "$DIGESTS_FILE"' 'cat -- "$DIGESTS_FILE"'
    mutant fit_always_true misfits 'read_digests && fits ||' 'read_digests ||'
    mutant working_tree_judged misfits '"$commit" HEAD --)' '"$commit" --)'
    mutant working_tree_counts fits '"$commit" HEAD --)' '"$commit" --)'
    mutant settings_in_the_host_files misfits 'upgrade\.sh|tests/.*' 'upgrade\.sh|config/.*|tests/.*'
    mutant host_files_not_anchored misfits "HOST_FILES_RE='^(" "HOST_FILES_RE='.*("
    mutant renames_followed misfits ' --no-renames' ' -M'
    mutant host_files_forgotten fits 'grep -qvxE' 'grep -qE'
    mutant unreadable_commit_fits other_ways 'HEAD --)" || return 1' 'HEAD --)" || return 0'
    mutant own_commit_ignored own_commit 'if [ -n "$own" ]; then' 'if false; then'
    mutant newer_ignored newer 'elif git_clone merge-base --is-ancestor "$release" HEAD; then' 'elif false; then'
    mutant installed_gets_a_checkout older 'elif [ ! -e "$COMPOSE_DIR/secrets" ] && [ ! -L "$COMPOSE_DIR/secrets" ]; then' 'elif true; then'
    mutant linked_secrets_ignored newer ' && [ ! -L "$COMPOSE_DIR/secrets" ]; then' '; then'
    mutant shallow_ignored other_ways '!= false ]' '= maybe ]'
    mutant no_release_ignored other_ways 'elif [ -z "$release" ]; then' 'elif false; then'
    mutant same_commit_named_again other_ways 'elif [ "$release" = "$head" ]; then' 'elif false; then'
    mutant tip_in_place_of_the_release command '-- deploy/compose/images.digests 2>/dev/null)"' '2>/dev/null)"'
    mutant french_way_dropped command '"Allez à la dernière version, puis relancez la même commande : $git checkout -B main $release"' '""'
    mutant check_writes fits '[ "$MODE" != --check ] || exit 0' 'true'
    mutant pull_goes_on pull_only '[ "$MODE" != --pull ] || exit 0' 'true'
    mutant failed_pull_ignored failed_pull '|| fail_taking "$name could not be taken"' '|| true'
    mutant tag_after_each_pull failed_pull '        taken+=("$name")
        write_taken' '        taken+=("$name")
        docker_call tag "$name" ostyr-platform:local
        write_taken'
    mutant french_words_dropped failed_pull ' "Rien de ce qui tourne n'"'"'a été modifié. Relancez la même commande : les images déjà prises sont gardées."' ''
    mutant written_before_sync everything '        sync -f -- "${disks[@]}" &&' '        taken+=("$name"); write_taken; sync -f -- "${disks[@]}" &&'
    mutant not_synced everything 'sync -f -- "${disks[@]}" && ' ''
    mutant containerd_not_synced everything '|| disks+=("$CONTAINERD_DIR")' '|| true'
    mutant sync_failure_ignored sync '        sync -f -- "${disks[@]}" &&' '        { sync -f -- "${disks[@]}" || true; } &&'
    mutant prune_dropped cut_pull '        docker_call image prune -f --filter "label=$NO_IMAGE_LABEL" >/dev/null || fail_taking "what a cut pull left cannot be removed"
' ''
    mutant prune_unfiltered cut_pull ' --filter "label=$NO_IMAGE_LABEL"' ''
    mutant prune_of_another_label cut_pull 'NO_IMAGE_LABEL=ostyr.no-image-has-it' 'NO_IMAGE_LABEL=a'
    mutant prune_failure_ignored cut_pull '|| fail_taking "what a cut pull left cannot be removed"' '|| true'
    mutant prune_after_the_pull cut_pull '        docker_call image prune -f --filter "label=$NO_IMAGE_LABEL" >/dev/null || fail_taking "what a cut pull left cannot be removed"
        docker_call image rm "$name" >/dev/null 2>&1 || true
' '        docker_call image rm "$name" >/dev/null 2>&1 || true
        docker_call image prune -f --filter "label=$NO_IMAGE_LABEL" >/dev/null || fail_taking "what a cut pull left cannot be removed"
'
    mutant not_removed_first unproven '        docker_call image rm "$name" >/dev/null 2>&1 || true
' ''
    mutant present_is_enough unproven '[[ " ${taken[*]} " != *" $name "* ]] || continue' '! id_of "$name" >/dev/null || continue'
    mutant file_removed_first unproven '    write_taken
    for name in' '    taken=(); write_taken
    for name in'
    mutant list_not_cut unproven '    taken=("${wanted[@]}")
' ''
    mutant list_link_followed unproven 'if [ -f "$TAKEN_FILE" ] && [ ! -L "$TAKEN_FILE" ]; then' 'if [ -f "$TAKEN_FILE" ]; then'
    mutant image_not_looked_at removed ' && id_of "$name" >/dev/null; then taken+=' '; then taken+='
    mutant believed_while_taken removed '    write_taken
    for name in' '    for name in'
    mutant always_taken_again second_run '[[ " ${taken[*]} " != *" $name "* ]] || continue' 'true'
    mutant removal_forced everything 'image rm "$name"' 'image rm -f "$name"'
    mutant others_not_taken everything '            wanted+=("$name")' '            true'
    mutant tag_accepted no_digest 'if [[ $name =~ $NAME_RE ]]; then
            wanted' 'if [[ $name != *:local ]]; then
            wanted'
    mutant used_name_stops used '"$name" >/dev/null 2>&1 || true' '"$name" >/dev/null 2>&1'
    mutant pull_without_limit hung 'bounded "$PULL_SECONDS" docker pull' 'bounded 100000 docker pull'
    mutant pull_limit_x1000 limits 'PULL_SECONDS=1800' 'PULL_SECONDS=1800000'
    mutant call_limit_x1000 limits 'CALL_SECONDS=300' 'CALL_SECONDS=300000'
    mutant words_not_cut words 'tail -c "$SHOWN_BYTES"' 'cat'
    mutant words_raw words " | tr -cd '[:print:]\\n' >&2; }" ' >&2; }'
    mutant dead_docker_ignored dead '&& [[ $docker_root == /* ]] || fail_taking "Docker does not say where it keeps its data"' '|| docker_root=/'
    mutant tag_not_read_back read_back '[ "$(id_of "${IMAGES[i]}:local")" = "$id" ]' 'true'
    mutant watch_not_read_back read_back '| cmp -s - "$WATCH_BIN"' '| cat >/dev/null'
    mutant watch_link_accepted read_back '[ ! -L "$staged" ] && ' ''
    mutant watch_failure_ignored read_back '[ "$status" -eq 0 ] || fail_taking' 'true || fail_taking'
    mutant watch_not_executable everything 'chmod 0755 "$staged"' 'chmod 0600 "$staged"'
    mutant container_left everything '    docker_call rm "$container" >/dev/null || status=1
' ''
    mutant watch_moved_into_a_link links 'mv -T -- "$staged" "$WATCH_BIN"' 'cat "$staged" >"$WATCH_BIN"'
    mutant directories_not_judged links '"$BASH" -p "$COMPOSE_DIR/stack-watch.sh" --check >/dev/null ||' 'true ||'
    mutant environment_kept environment 'exec /usr/bin/env -i PATH' 'exec /usr/bin/env PATH'
    mutant cdpath_kept environment 'unset CDPATH' 'true'
    mutant argument_ignored caller '[[ $# -eq 0 || $MODE == --check || $MODE == --pull ]]' 'true'
    mutant two_arguments caller '[ $# -le 1 ] && ' ''
    mutant no_root caller '[ "$(id -u)" -eq 0 ] ||' 'true ||'
    mutant no_lock caller 'take_lock 9 images ||' 'true ||'
    mutant lock_of_the_images_at_the_old_place others 'take_lock 9 images ||' '{ exec 9<"$BUILD_DIR" && flock -n 9; } ||'
    mutant lock_of_the_stage_at_the_old_place others 'elif ! take_lock 8 stage; then' 'elif ! { exec 8<"$STAGES_DIR" && flock -n 8; }; then'
    mutant locks_that_others_open others 'install -d -m 0700' 'install -d -m 0755'
    mutant lock_of_the_images_kept stage_two 'exec 9>&-' 'true'
    last="$(sed -n '/^put_in_place$/,$p' "$COMPOSE_DIR/take-images.sh")"
    put="$(grep '^put_stage Linux ' <<<"$last")"
    put_windows="$(tail -n 1 <<<"$last")"
    mutant stage_first stage "$last" "$(sed 1,2d <<<"$last")"$'\n'"$(head -n 2 <<<"$last")"
    mutant pull_places_the_stage stage '[ "$MODE" != --pull ] || exit 0' '[ "$MODE" != --pull ] || { stages_refused=""; '"$put"'; exit 0; }'
    mutant stage_not_wired stage "$put" 'true'
    mutant windows_not_wired stage "$put_windows" 'true'
    mutant windows_first stage "$put"$'\n'"$put_windows" "$put_windows"$'\n'"$put"
    mutant pull_places_windows stage '[ "$MODE" != --pull ] || exit 0' '[ "$MODE" != --pull ] || { stages_refused=""; '"$put_windows"'; exit 0; }'
    mutant first_failure_ends_both stages_alone '-- "$STAGE_WORK"; return 0; }' '-- "$STAGE_WORK"; exit 0; }'
    mutant windows_failure_moves_it stages_alone '|| { stage_warns "$why"; rm' '|| { stage_warns "$why"; mv -- "$stage" "$stage.gone"; rm'
    mutant entries_not_counted windows_bad ' [ "$(find "$1" -mindepth 1 -printf x | wc -c)" -eq "$entries" ] &&' ''
    mutant files_only_counted windows_bad '-mindepth 1 -printf x' '-mindepth 1 -type f -printf xx'
    mutant modes_not_judged windows_bad ' && none_found "$1" \( -type f ! -perm 0644 -o -type d ! -perm 0755 \)' ''
    mutant directories_of_any_mode windows_bad ' -o -type d ! -perm 0755 \)' ' \)'
    mutant windows_list_not_checked windows_bad 'bounded "$STAGE_SECONDS" sha256sum -c --strict --status SHA256SUMS)' 'true)'
    mutant windows_always_whole windows_bad 'is_whole "$STAGE_WORK/new" || return 1' 'true'
    mutant list_of_linux_for_windows stage 'ostyr-agent-windows.exe stage 5' 'ostyr-agent-windows.exe . 5'
    mutant marker_of_linux_for_windows stage ' .ostyr-agent-windows-stage ' ' .ostyr-agent-linux-stage '
    mutant windows_without_a_count windows_bad 'ostyr-agent-windows.exe stage 5' 'ostyr-agent-windows.exe stage'
    mutant windows_release_not_asked_for windows_foreign '"$stage/$marker" "$stage/RELEASE" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 2 ]' '"$stage/$marker" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 1 ]'
    mutant windows_link_followed windows_foreign 'if [ -L "$stage" ] || {' 'if {'
    mutant work_not_cleaned_between windows_killed ' && rm -rf --one-file-system -- "$STAGE_WORK"; } ||' '; } ||'
    mutant windows_in_two_renames windows_killed 'fill_work && why="it cannot take its place"' 'fill_work && { [ "$system" = Linux ] || { mv -T -- "$stage" "$STAGE_WORK/old" && flag=1; }; } && why="it cannot take its place"'
    mutant stage_warning_stops stage_failures '-- "$STAGE_WORK"; return 0; }' '-- "$STAGE_WORK"; exit 1; }'
    mutant stage_failure_moves_it stage_failures '|| { stage_warns "$why"; rm' '|| { stage_warns "$why"; mv -- "$stage" "$stage.gone"; rm'
    mutant stage_failure_leaves_the_work stage_failures '|| { stage_warns "$why"; rm -rf --one-file-system -- "$STAGE_WORK"; return 0; }' '|| { stage_warns "$why"; return 0; }'
    mutant stage_container_left stage '    bounded "$STAGE_SECONDS" docker rm "$container" >/dev/null || status=1
' ''
    mutant stage_container_left_on_failure stage_failures '"$STAGE_WORK/new" >/dev/null || status=1' '"$STAGE_WORK/new" >/dev/null || return 1'
    mutant stage_copy_failure_ignored stage_failures '"$STAGE_WORK/new" >/dev/null || status=1' '"$STAGE_WORK/new" >/dev/null || true'
    mutant stage_rm_failure_ignored stage_failures '    bounded "$STAGE_SECONDS" docker rm "$container" >/dev/null || status=1' '    bounded "$STAGE_SECONDS" docker rm "$container" >/dev/null || true'
    mutant stage_english_dropped stage_failures '"$en The platform' '"The platform'
    mutant stage_french_dropped stage_failures '"$fr La plateforme' '"La plateforme'
    mutant placed_english_dropped stage '"take-images: the $system agent of $version is in $stage: copy it to your machines: docs/quickstart.md, section 3"' '""'
    mutant placed_french_dropped stage '"take-images : l'"'"'agent $system de la version $version est dans $stage : copiez-le sur vos machines : docs/quickstart.md, section 3"' '""'
    mutant foreign_french_dropped stage_foreign '"$stage n'"'"'a pas été mis là par ce script et n'"'"'a pas été touché. ' '"'
    mutant release_not_asked_for stage_foreign '"$stage/$marker" "$stage/RELEASE" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 2 ]' '"$stage/$marker" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 1 ]'
    mutant marker_not_asked_for stage_foreign '"$stage/$marker" "$stage/RELEASE" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 2 ]' '"$stage/RELEASE" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 1 ]'
    mutant links_in_the_stage_accepted stage_foreign '-maxdepth 0 -type f 2>/dev/null | wc -l' '-maxdepth 0 2>/dev/null | wc -l'
    mutant stage_link_followed stage_foreign 'if [ -L "$stage" ] || {' 'if {'
    mutant everything_is_foreign stage_former '-type f 2>/dev/null | wc -l)" -ne 2 ]; }; then' '-type f 2>/dev/null | wc -l)" -ne 9 ]; }; then'
    mutant empty_is_foreign stage_former ' && [ -z "$(find "$stage" -maxdepth 0 -type d -empty)" ]' ''
    mutant stage_always_replaced stage_kept 'if [ "$flag" -eq 1 ] || ! is_whole "$stage"; then' 'if true; then'
    mutant stage_never_replaced stage_former 'if [ "$flag" -eq 1 ] || ! is_whole "$stage"; then' 'if [ "$flag" -eq 1 ]; then'
    mutant release_not_compared stage_bad '"$version" "$commit" | cmp -s -- - "$1/RELEASE"' '"$version" "$commit" >/dev/null'
    mutant commit_not_compared stage_bad '"$version" "$commit" | cmp -s -- -' '"$version" "$(sed -n "s/^commit //p" "$1/RELEASE")" | cmp -s -- -'
    mutant version_not_compared stage_bad '"$version" "$commit" | cmp -s -- -' '"$(sed -n "s/^version //p" "$1/RELEASE")" "$commit" | cmp -s -- -'
    mutant kinds_not_judged stage_bad '"$1" \( ! -type f ! -type d -o ! -uid 0' '"$1" \( ! -uid 0'
    mutant pipes_accepted stage_bad '"$1" \( ! -type f ! -type d -o' '"$1" \( -type l -o'
    mutant owner_not_judged stage_bad ' ! -uid 0 -o ! -gid 0' ' ! -gid 0'
    mutant group_not_judged stage_bad ' -o ! -gid 0' ''
    mutant writable_accepted stage_bad ' -o -perm /022 -o -type f' ' -o -type f'
    mutant writable_by_the_group_accepted stage_bad ' -o -perm /022 -o -type f' ' -o -perm /002 -o -type f'
    mutant hard_links_accepted stage_bad ' -o -type f -links +1' ''
    mutant marker_not_judged stage_bad '[ -f "$1/$marker" ] && ' ''
    mutant program_not_judged stage_bad '[ -f "$1/$program" ] && [ -s "$1/$program" ]' 'true'
    mutant directory_as_program stage_bad '[ -f "$1/$program" ] && ' ''
    mutant empty_program_accepted stage_bad ' && [ -s "$1/$program" ]' ''
    mutant sums_not_checked stage_bad 'bounded "$STAGE_SECONDS" sha256sum -c --strict --status SHA256SUMS)' 'true)'
    mutant sums_not_strict stage_bad ' -c --strict ' ' -c '
    mutant new_stage_not_judged stage_bad 'is_whole "$STAGE_WORK/new" || return 1' 'true'
    mutant mounts_not_seen stage_mounts '{found = 1} END' '{found = 0} END'
    mutant mount_below_forgotten stage_mounts 'index(p, ENVIRON["at"]) == 1' 'p == ENVIRON["at"]'
    mutant mount_on_the_work_forgotten stage_mounts ' || index(p, ENVIRON["work"]) == 1' ''
    mutant mount_source_counts stage_mounts_elsewhere '{p = $5 "/"}' '{p = $0; sub(/^.* - [^ ]* /, "", p); sub(/ .*/, "/", p)}'
    mutant mount_text_counts stage_mounts_elsewhere 'index(p, ENVIRON["at"]) == 1' 'index($0 "/", ENVIRON["at"]) > 0'
    mutant work_link_followed stage_places '{ [ ! -L "$STAGE_WORK" ] && ' '{ '
    mutant work_file_removed stage_places '{ [ -d "$STAGE_WORK" ] || [ ! -e "$STAGE_WORK" ]; } && rm' 'rm'
    mutant work_not_cleaned stage_killed ' && rm -rf --one-file-system -- "$STAGE_WORK"; } ||' '; } ||'
    mutant srv_not_judged stage_places 'if ! none_found "$STAGES_DIR" -maxdepth 0 \( ! -type d -o ! -uid 0 -o -perm /022 \); then' 'if false; then'
    mutant srv_file_accepted stage_places '\( ! -type d -o ! -uid 0 -o -perm /022 \)' '\( ! -uid 0 -o -perm /022 \)'
    mutant srv_owner_ignored stage_places '\( ! -type d -o ! -uid 0 -o -perm /022 \)' '\( ! -type d -o -perm /022 \)'
    mutant srv_group_ignored stage_places '-uid 0 -o -perm /022 \)' '-uid 0 -o -perm /002 \)'
    mutant srv_refusal_not_in_the_words stage_places '[ -z "$stages_refused" ] && is_whole' 'is_whole'
    mutant no_lock_on_the_stage stage_two 'elif ! take_lock 8 stage; then' 'elif false; then'
    mutant two_renames stage_killed 'fill_work && why="it cannot take its place"' 'fill_work && mv -T -- "$stage" "$STAGE_WORK/old" && flag=1 && why="it cannot take its place"'
    mutant stage_synced_late stage '    sync -f -- "$STAGE_WORK"
' '    true
'
    mutant place_not_synced stage ' && sync -f -- "$STAGES_DIR" ||' ' ||'
    mutant sync_failure_of_the_stage_ignored stage_failures '    sync -f -- "$STAGE_WORK"
' '    sync -f -- "$STAGE_WORK" || true
'
    mutant exchange_failure_ignored stage_failures '$ARGV[2] + 0) == 0)' '$ARGV[2] + 0) == 7)'
    mutant stage_errors_stop stage_undeletable "$put" "${put% || true}"
    mutant stage_copy_without_limit stage_hung 'bounded "$STAGE_SECONDS" docker cp' 'bounded 100000 docker cp'
    mutant stage_create_without_limit stage_hung 'bounded "$STAGE_SECONDS" docker create' 'bounded 100000 docker create'
    mutant sums_without_limit stage_hung 'bounded "$STAGE_SECONDS" sha256sum' 'bounded 100000 sha256sum'
    mutant stage_limit_x1000 limits 'STAGE_SECONDS=60' 'STAGE_SECONDS=60000'
    rm -rf -- "${scratch:?}"
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
