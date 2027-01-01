#!/usr/bin/env bash
# shellcheck disable=SC2016
# Usage: deploy/compose/tests/take-images-test.sh            (as root in a lab VM only: refused elsewhere; needs git)
#        deploy/compose/tests/take-images-test.sh mutants    (each mutated copy of take-images.sh must fail the check named for it, run alone; TAKE_TEST_ONLY=<regex on the mutant name> runs some)
# Runs take-images.sh in scratch clones made by the real git, with the real stack-watch.sh --check. docker and sync are stubs that write each call with the names that images-taken held at that moment.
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
"create --network none --pull never "*" /none") [ -n "$(known "$6")" ] || { echo "Error response from daemon: No such image: $6" >&2; exit 125; }; echo "$6" >"$d/container"; hex=c; printf 'c%.0s' {1..64}; echo ;;
"cp "*" -") tar -C "$d/program" -cf - ostyr-stack-watch ;;
"cp "*) cp -a "$d/program/ostyr-stack-watch" "$last"; echo "Successfully copied 8.06MB to $last" >&2 ;;
"rm "*) rm "$d/container"; echo "$last" ;;
*) echo "unknown docker call: $*" >&2; exit 125 ;;
esac
STUB
    cat >"$work/bin/sync" <<STUB
#!/bin/bash
printf 'sync %s | %s\n' "\$*" "\$(cat "$work/case/clone/target/deploy-compose/images-taken" 2>/dev/null | xargs)" >>"$work/case/log"
if [ -e "$work/case/when" ] && [[ "sync \$*" =~ \$(<"$work/case/when") ]]; then . "$work/case/do"; fi
exec /usr/bin/sync "\$@"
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
    sed -e "s|PATH=/usr/bin:/bin|PATH=$work/bin:/usr/bin:/bin|" -e "s|^readonly CONTAINERD_DIR=.*|readonly CONTAINERD_DIR=$work/case/docker/containerd|" "$SCRIPT_UNDER_TEST" >"$1"
    chmod 0755 "$1"
    [[ "$(grep -c "$work" "$1")" -eq 3 ]] || { echo "the script was not rendered" >&2; exit 1; }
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

# fresh <commit> [<tip of origin/main>]: a clone of root at this commit, and a Docker without an image.
fresh() {
    rm -rf -- "${work:?}/case"
    mkdir -p "$work/case/docker/root" "$work/case/docker/containerd" "$work/case/docker/program"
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
    fresh "$between" && mkdir "$compose/secrets" && take --check && refused && said 'Follow "Upgrade" in deploy/compose/README.md.' && said 'Suivez « Upgrade » dans deploy/compose/README.md.' && unsaid checkout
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
    cmp -s "$watch_file" "$work/case/docker/program/ostyr-stack-watch" && [[ ! -L "$watch_file" && "$(stat -c %u:%g:%a "$watch_file")" == 0:0:755 && ! -e "$work/case/docker/container" ]] || because "the watch" || return 1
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
    [[ "$(grep -nE '^docker tag' "$work/case/log" | head -n 1 | cut -d: -f1)" -gt "$(grep -nE '^(docker pull|sync -f)' "$work/case/log" | tail -n 1 | cut -d: -f1)" ]] || because "a tag before the last image"
}

pull_places_nothing() {
    fresh "$second" && take --pull && accepted && [[ "$(calls '^docker (tag|create|cp)')" -eq 0 && ! -e "$watch_file" && "$(cat "$taken_file")" == "$everything" ]] || because "--pull" || return 1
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
    grep -qxF 'readonly PULL_SECONDS=1800' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly CALL_SECONDS=300' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly KILL_SECONDS=10' "$SCRIPT_UNDER_TEST" && grep -qxF 'readonly DIGESTS_BYTES=1024' "$SCRIPT_UNDER_TEST"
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
    mkdir -p "$clone/target/deploy-compose" && exec {held}<"$clone/target/deploy-compose" && flock "$held" && take && [[ "$status" -eq 1 && ! -s "$work/case/log" ]] && said "another take-images.sh runs" || because "two at once" || return 1
    exec {held}<&-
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
    mutant no_lock caller 'flock -n 9 ||' 'true ||'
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
