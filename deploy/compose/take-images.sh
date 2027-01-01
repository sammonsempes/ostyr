#!/bin/bash -p
# Usage: sudo deploy/compose/take-images.sh [--check | --pull]      (root, in a clone that stands on a release)
# Takes the images of a release by digest, in place of build.sh. --check: do the commits of this clone fit the images that images.digests names? Writes nothing. --pull: takes the images too.
# Without an argument it also gives them the names of compose.yaml and puts the watch of the host where stack-watch.sh takes it, and last the agents of the release: Linux in /srv/ostyr-stage, Windows in /srv/ostyr-windows. It never starts, stops or restarts a container.
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_TAKE_IMAGES_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_TAKE_IMAGES_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 022
exec </dev/null

readonly REGISTRY=ghcr.io/sammonsempes
readonly IMAGES=(ostyr-platform ostyr-waf ostyr-zitadel-init ostyr-crowdsec)
readonly DIGESTS_FILE="$COMPOSE_DIR/images.digests"
readonly DIGESTS_BYTES=1024
readonly DIGESTS_RE=$'^version ([0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4})\ncommit ([0-9a-f]{40})\nostyr-platform (sha256:[0-9a-f]{64})\nostyr-waf (sha256:[0-9a-f]{64})\nostyr-zitadel-init (sha256:[0-9a-f]{64})\nostyr-crowdsec (sha256:[0-9a-f]{64})\n$'
# What may differ from the commit of the images: nothing of it is in an image, and nothing of it is read by one.
readonly HOST_FILES_RE='^(README\.md|docs/quickstart\.md|deploy/compose/(README\.md|images\.digests|take-images\.sh|install\.sh|restore\.sh|upgrade\.sh|tests/.*))$'
readonly NAME_RE='^[a-z0-9][A-Za-z0-9./:_-]{0,199}@sha256:[0-9a-f]{64}$'
readonly REPO_DIR="${COMPOSE_DIR%/*/*}"
readonly BUILD_DIR="$REPO_DIR/target/deploy-compose"
readonly TAKEN_FILE="$BUILD_DIR/images-taken"
readonly TAKEN_BYTES=65536
readonly WATCH_BIN="$BUILD_DIR/host/ostyr-stack-watch"
readonly WATCH_IN_IMAGE=/usr/share/ostyr/ostyr-stack-watch
readonly CONTAINERD_DIR=/var/lib/containerd
readonly CALL_SECONDS=300
readonly PULL_SECONDS=1800
readonly KILL_SECONDS=10
readonly SHOWN_BYTES=2000
readonly STAGES_DIR=/srv
readonly RUN_DIR=/run/ostyr-take-images
readonly STAGE_WORK="$STAGES_DIR/.ostyr-stage.work"
readonly STAGE_SECONDS=60
readonly NO_IMAGE_LABEL=ostyr.no-image-has-it

# fail <what> [<English> <French>]
fail() {
    printf '%s\n' "take-images: error: $1" "${@:2}" >&2
    exit 1
}

# fail_taking <what>: after the words of Docker.
fail_taking() {
    fail "$1" "Nothing that runs was changed. Run the same command again: the images that were taken are kept." "Rien de ce qui tourne n'a été modifié. Relancez la même commande : les images déjà prises sont gardées."
}

# bounded <seconds> <command>...: its errors cut and made printable. In the foreground, so that Ctrl-C reaches the command.
bounded() {
    { timeout --foreground -k "$KILL_SECONDS" "$@" 2>&1 >&3 | tail -c "$SHOWN_BYTES" | tr -cd '[:print:]\n' >&2; } 3>&1
}

git_clone() {
    bounded "$CALL_SECONDS" git --no-optional-locks --no-replace-objects -C "$REPO_DIR" -c core.quotePath=true -c core.fsmonitor=false "$@"
}

# read_digests: one read; the digests that are checked, pulled and tagged are these variables.
read_digests() {
    local text i
    [ ! -L "$DIGESTS_FILE" ] && [ -f "$DIGESTS_FILE" ] || return 1
    text="$(head -c $((DIGESTS_BYTES + 1)) -- "$DIGESTS_FILE" | tr '\0' '?'; printf x)"
    text="${text%x}"
    (( ${#text} <= DIGESTS_BYTES )) && [[ $text =~ $DIGESTS_RE ]] || return 1
    version="${BASH_REMATCH[1]}"
    commit="${BASH_REMATCH[2]}"
    for i in "${!IMAGES[@]}"; do
        wanted+=("$REGISTRY/${IMAGES[i]}@${BASH_REMATCH[i + 3]}")
    done
}

# fits: the commits decide, not his uncommitted settings.
fits() {
    local changed
    changed="$(git_clone diff --name-only --no-renames --no-ext-diff "$commit" HEAD --)" || return 1
    [ -z "$changed" ] || ! grep -qvxE "$HOST_FILES_RE" <<<"$changed"
}

# refuse_clone: the first case that is true. A commit to check out is named only where nothing was ever installed: his settings and his data stay.
refuse_clone() {
    local own release head git="sudo git -C $REPO_DIR" way
    own="$(git_clone rev-list --max-count=1 HEAD --not --remotes)" && head="$(git_clone rev-parse HEAD)" || fail "git cannot read $REPO_DIR: nothing was changed"
    release="$(git_clone log -1 --format=%H refs/remotes/origin/main -- deploy/compose/images.digests 2>/dev/null)" || release=""
    if [ -n "$own" ]; then
        way=("No image holds your own commit. Read \"You made a commit in the clone\" in deploy/compose/README.md." "Aucune image ne contient votre propre commit. Lisez « You made a commit in the clone » dans deploy/compose/README.md.")
    elif [ "$(git_clone rev-parse --is-shallow-repository)" != false ]; then
        way=("This clone holds a part of the history only. Run this, then the same command again: $git fetch --unshallow origin" "Ce clone n'a qu'une partie de l'historique. Lancez ceci, puis la même commande : $git fetch --unshallow origin")
    elif [ -z "$release" ]; then
        way=("There is no release with images in this clone: $git fetch origin" "Ce clone ne connaît aucune version avec des images : $git fetch origin")
    elif [ "$release" = "$head" ]; then
        way=("This clone is the last release, but its images.digests cannot be used. Put it back: $git checkout HEAD -- deploy/compose/images.digests" "Ce clone est la dernière version, mais son images.digests ne peut pas servir. Remettez-le : $git checkout HEAD -- deploy/compose/images.digests")
    elif [ ! -e "$COMPOSE_DIR/secrets" ] && [ ! -L "$COMPOSE_DIR/secrets" ]; then
        way=("Go to the last release, then run the same command again: $git checkout -B main $release" "Allez à la dernière version, puis relancez la même commande : $git checkout -B main $release")
    elif git_clone merge-base --is-ancestor "$release" HEAD; then
        way=("This clone is newer than the last release: build, or wait for the next release." "Ce clone est plus récent que la dernière version : construisez, ou attendez la prochaine.")
    else
        way=("Follow \"Upgrade by hand\" in deploy/compose/README.md." "Suivez « Upgrade by hand » dans deploy/compose/README.md.")
    fi
    fail "this clone is not the one the images were built from: nothing was changed" "${way[@]}" \
        "Or build from source: ./install.sh <public-host> --from-source for a first installation, ./build.sh after it." "Ou construisez depuis les sources : ./install.sh <public-host> --from-source à la première installation, ./build.sh ensuite."
}

# take_lock <descriptor> <name>: whoever can open a file or a directory can hold its lock, so ours are in a directory of root alone.
take_lock() {
    install -d -m 0700 -- "$RUN_DIR" && [ ! -L "$RUN_DIR" ] && eval "exec $1>\"\$RUN_DIR/$2\"" && flock -n "$1"
}

docker_call() {
    bounded "$CALL_SECONDS" docker "$@"
}

id_of() {
    docker_call image inspect --format '{{.Id}}' "$1" 2>/dev/null
}

# write_taken: beside, synced, moved, synced: after a power cut the file is the old one or the new one.
write_taken() {
    rm -f -- "$TAKEN_FILE.new" && printf '%s\n' "${taken[@]}" >"$TAKEN_FILE.new" && sync -- "$TAKEN_FILE.new" && mv -T -- "$TAKEN_FILE.new" "$TAKEN_FILE" && sync -- "$BUILD_DIR" || fail_taking "$TAKEN_FILE cannot be written"
}

# take_images: a power cut leaves images that Docker calls present and whose files are empty. Only a name in TAKEN_FILE, written after the sync, is believed.
# A cut in the middle of a pull leaves damaged layers without an image, which Docker holds for 8 hours and uses again: any prune lets them go, and one whose filter fits no image removes no image.
take_images() {
    local docker_root listed name
    local -a disks
    "$BASH" -p "$COMPOSE_DIR/stack-watch.sh" --check >/dev/null || fail "this clone cannot be used: nothing was changed"
    mkdir -p -- "${WATCH_BIN%/*}"
    take_lock 9 images || fail "another take-images.sh runs: nothing was changed"
    docker_root="$(docker_call info --format '{{.DockerRootDir}}')" && [[ $docker_root == /* ]] || fail_taking "Docker does not say where it keeps its data"
    disks=("$docker_root")
    [ ! -d "$CONTAINERD_DIR" ] || disks+=("$CONTAINERD_DIR")
    listed="$(docker_call compose --profile passkey config --images | sort -u)" || fail_taking "docker compose refuses the files of this directory"
    while IFS= read -r name; do
        if [[ $name =~ $NAME_RE ]]; then
            wanted+=("$name")
        elif [[ $name != *:local ]]; then
            echo "take-images: $(tr -cd '[:print:]' <<<"$name") has no digest: left to docker compose"
        fi
    done <<<"$listed"
    if [ -f "$TAKEN_FILE" ] && [ ! -L "$TAKEN_FILE" ]; then
        while IFS= read -r name; do
            if [[ $name =~ $NAME_RE ]] && id_of "$name" >/dev/null; then taken+=("$name"); fi
        done < <(head -c "$TAKEN_BYTES" -- "$TAKEN_FILE")
    fi
    write_taken
    for name in "${wanted[@]}"; do
        [[ " ${taken[*]} " != *" $name "* ]] || continue
        echo "take-images: taking $name"
        docker_call image prune -f --filter "label=$NO_IMAGE_LABEL" >/dev/null || fail_taking "what a cut pull left cannot be removed"
        docker_call image rm "$name" >/dev/null 2>&1 || true
        bounded "$PULL_SECONDS" docker pull -q "$name" >/dev/null || fail_taking "$name could not be taken"
        sync -f -- "${disks[@]}" && id_of "$name" >/dev/null || fail_taking "$name could not be written to the disk"
        taken+=("$name")
        write_taken
    done
    taken=("${wanted[@]}")
    write_taken
}

put_in_place() {
    local i id container staged="$WATCH_BIN.new" status=0
    for i in "${!IMAGES[@]}"; do
        docker_call tag "${wanted[i]}" "${IMAGES[i]}:local" && id="$(id_of "${wanted[i]}")" && [ "$(id_of "${IMAGES[i]}:local")" = "$id" ] || fail_taking "${IMAGES[i]}:local is not the image of the release"
    done
    rm -f -- "$staged"
    container="$(docker_call create --network none --pull never "${wanted[0]}" /none)" || fail_taking "the watch cannot be read from its image"
    docker_call cp "$container:$WATCH_IN_IMAGE" "$staged" >/dev/null && [ ! -L "$staged" ] && [ -s "$staged" ] && chown root:root "$staged" && chmod 0755 "$staged" && sync -- "$staged" && mv -T -- "$staged" "$WATCH_BIN" \
        && docker_call cp "$container:$WATCH_IN_IMAGE" - | tar -xO | cmp -s - "$WATCH_BIN" || status=1
    rm -f -- "$staged"
    docker_call rm "$container" >/dev/null || status=1
    [ "$status" -eq 0 ] || fail_taking "$WATCH_BIN is not the program of the image"
}

# none_found <find expression>...: a search that fails is a no.
none_found() {
    local found
    found="$(find "$@" -print -quit)" && [ -z "$found" ]
}

# is_whole <directory>: files and directories of root alone, the program, RELEASE of this release (compared, never read), every sum. $marker and what follows it are those of put_stage.
# With a number of entries, the stage holds that many and no more, with the modes of the image: install.ps1 refuses any other file.
is_whole() {
    none_found "$1" \( ! -type f ! -type d -o ! -uid 0 -o ! -gid 0 -o -perm /022 -o -type f -links +1 \) && [ -f "$1/$marker" ] && [ -f "$1/$program" ] && [ -s "$1/$program" ] \
        && printf 2>/dev/null 'version %s\ncommit %s\n' "$version" "$commit" | cmp -s -- - "$1/RELEASE" \
        && { [ -z "$entries" ] || { [ "$(find "$1" -mindepth 1 -printf x | wc -c)" -eq "$entries" ] && none_found "$1" \( -type f ! -perm 0644 -o -type d ! -perm 0755 \); }; } && (cd -- "$1/$sums" && bounded "$STAGE_SECONDS" sha256sum -c --strict --status SHA256SUMS)
}

# stage_warns <what>: the platform does not need the stage, so the script ends well.
stage_warns() {
    local en="There is no stage in $stage." fr="Il n'y a rien dans $stage."
    if [ -z "$stages_refused" ] && is_whole "$stage" 2>/dev/null; then
        en="The stage in $stage is the one of $version." fr="Le contenu de $stage est celui de la version $version."
    elif [ -e "$stage" ] || [ -L "$stage" ]; then
        en="The stage in $stage is not of this release: do not copy it." fr="Le contenu de $stage n'est pas celui de cette version : ne le copiez pas."
    fi
    printf '%s\n' "take-images: warning: the $system agent was not put in $stage: $1" "$en The platform is not concerned. Run \`sudo ./take-images.sh\` again in deploy/compose." \
        "$fr La plateforme n'est pas concernée. Relancez \`sudo ./take-images.sh\` dans deploy/compose." >&2
}

# fill_work: the stage of the image, judged and on the disk before it takes a place.
fill_work() {
    local container status=0
    why="Docker does not give it"
    mkdir -m 0700 -- "$STAGE_WORK" && container="$(bounded "$STAGE_SECONDS" docker create --network none --pull never "${wanted[0]}" /none)" || return 1
    bounded "$STAGE_SECONDS" docker cp "$container:$in_image" "$STAGE_WORK/new" >/dev/null || status=1
    bounded "$STAGE_SECONDS" docker rm "$container" >/dev/null || status=1
    [ "$status" -eq 0 ] || return 1
    why="the one of the image is not whole"
    is_whole "$STAGE_WORK/new" || return 1
    why="it cannot be written to the disk"
    sync -f -- "$STAGE_WORK"
}

# put_stage <system> <directory in the image> <stage> <marker> <program> <directory of SHA256SUMS> [<number of entries>]: each failure is a warning, and what was in the stage is still there, byte for byte.
# The place is taken by renameat2: RENAME_EXCHANGE (2) of the former stage and the new one, RENAME_NOREPLACE (1) where there is none, so a cut leaves one or the other, whole.
put_stage() {
    local system="$1" in_image="$2" stage="$3" marker="$4" program="$5" sums="$6" entries="${7:-}" flag=1 why="$stages_refused"
    # Of a mount only its place counts (field 5, where the kernel writes a space as \040): its source is free text of whoever mounts.
    [ -n "$why" ] || at="$stage/" work="$STAGE_WORK/" awk '{p = $5 "/"} index(p, ENVIRON["at"]) == 1 || index(p, ENVIRON["work"]) == 1 {found = 1} END {exit found || !NR}' /proc/self/mountinfo || why="something is mounted there"
    [ -n "$why" ] || { [ ! -L "$STAGE_WORK" ] && { [ -d "$STAGE_WORK" ] || [ ! -e "$STAGE_WORK" ]; } && rm -rf --one-file-system -- "$STAGE_WORK"; } || why="$STAGE_WORK cannot be removed"
    [ -z "$why" ] || { stage_warns "$why"; return 0; }
    if [ -L "$stage" ] || { [ -e "$stage" ] && [ -z "$(find "$stage" -maxdepth 0 -type d -empty)" ] && [ "$(find "$stage/$marker" "$stage/RELEASE" -maxdepth 0 -type f 2>/dev/null | wc -l)" -ne 2 ]; }; then
        printf '%s\n' "take-images: warning: $stage was not put there by this script and was not touched. To take the stage of $version: \`sudo mv $stage $stage.own\`, then \`sudo ./take-images.sh\` again." \
            "$stage n'a pas été mis là par ce script et n'a pas été touché. Pour prendre l'agent $system de la version $version : \`sudo mv $stage $stage.own\`, puis de nouveau \`sudo ./take-images.sh\`." >&2
        return 0
    fi
    [ ! -e "$stage" ] || flag=2
    if [ "$flag" -eq 1 ] || ! is_whole "$stage"; then
        fill_work && why="it cannot take its place" && perl -e 'exit !(syscall(316, -100, $ARGV[0], -100, $ARGV[1], $ARGV[2] + 0) == 0)' "$STAGE_WORK/new" "$stage" "$flag" \
            && why="it cannot be written to the disk" && sync -f -- "$STAGES_DIR" || { stage_warns "$why"; rm -rf --one-file-system -- "$STAGE_WORK"; return 0; }
        rm -rf --one-file-system -- "$STAGE_WORK"
    fi
    printf '%s\n' "take-images: the $system agent of $version is in $stage: copy it to your machines: docs/quickstart.md, section 3" \
        "take-images : l'agent $system de la version $version est dans $stage : copiez-le sur vos machines : docs/quickstart.md, section 3"
}

readonly MODE="${1:-}"
[ $# -le 1 ] && [[ $# -eq 0 || $MODE == --check || $MODE == --pull ]] || fail "usage: take-images.sh [--check | --pull]"
[ "$(id -u)" -eq 0 ] || fail "run as root"
version="" commit="" wanted=() taken=()
read_digests && fits || refuse_clone
echo "take-images: this clone fits the images of $version"
[ "$MODE" != --check ] || exit 0
take_images
[ "$MODE" != --pull ] || exit 0
put_in_place
exec 9>&-
echo "take-images: the images of $version are in place"
stages_refused=""
if ! none_found "$STAGES_DIR" -maxdepth 0 \( ! -type d -o ! -uid 0 -o -perm /022 \); then
    stages_refused="$STAGES_DIR must be a directory of root that nobody else can write"
elif ! take_lock 8 stage; then
    stages_refused="another take-images.sh writes there"
fi
put_stage Linux /usr/share/ostyr/agent-linux "$STAGES_DIR/ostyr-stage" .ostyr-agent-linux-stage usr/local/bin/ostyr-agent-linux . || true
put_stage Windows /usr/share/ostyr/agent-windows "$STAGES_DIR/ostyr-windows" .ostyr-agent-windows-stage stage/ostyr-agent-windows.exe stage 5 || true
