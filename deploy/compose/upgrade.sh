#!/bin/bash -p
# Usage: cd /srv/ostyr/deploy/compose && sudo ./upgrade.sh      (root, at a terminal, on an installation that takes the published images)
# Brings the last release: a full copy of the clone gets the new version with the owner's changes in it, a backup is made and opened, the platform is stopped and the two directories change places.
# Until that exchange nothing of the clone is written, and a stop gives the old version back. After it there is one way, forward: the same command goes on.
# --from-copy and --go-on are the script's own: it hands over to the new version once the copy holds it, and goes back to the clone when that version is not taken.
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_UPGRADE_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C GIT_TERMINAL_PROMPT=0 OSTYR_UPGRADE_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 022
ulimit -c 0
exec </dev/null

readonly MODE="${1:-}"
clone="${COMPOSE_DIR%/*/*}"
[ "$MODE" != --from-copy ] || clone="${clone%.new}"
readonly clone copy="$clone.new" before="$clone.before" here="$clone/deploy/compose"
# The sign of a copy and the sign of a former clone: a directory without its sign is never removed.
readonly MARK=target/ostyr-upgrade-copy
readonly PUT_ASIDE=deploy/compose/compose.yaml.before
readonly KEYS_NOTE=target/ostyr-upgrade-keys
readonly TAKEN=target/deploy-compose/images-taken
readonly AGAIN="cd $here && sudo ./upgrade.sh"
readonly OLD_AGAIN="cd $here && sudo docker compose --profile passkey up -d"
readonly STATE_DIR=/var/lib/ostyr-upgrade
readonly STATE_FILE="$STATE_DIR/state"
readonly KEPT_TAKEN="$STATE_DIR/images-taken"
readonly STATE_BYTES=4096
readonly TAKEN_BYTES=65536
readonly BACKUP_NAME_RE='ostyr-[0-9]{8}T[0-9]{6}Z\.tar\.age'
readonly STATE_RE=$'^format 1\nrelease ([0-9a-f]{40})\n(former ([0-9a-f]{40})\n)?phase (swapping|started)\nbackup ('"$STATE_DIR/$BACKUP_NAME_RE"$')\n$'
readonly COMMIT_RE='^[0-9a-f]{40}$'
readonly NUMBER_RE='^[0-9]{1,18}$'
readonly HOST_LINE_RE='^host: ([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$'
readonly IMAGE_RE='[a-z0-9][A-Za-z0-9./:_-]{0,199}@sha256:[0-9a-f]{64}'
readonly PLAIN_RE='^[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}$'
readonly REGISTRY=ghcr.io/sammonsempes
readonly PROJECT_LABEL=com.docker.compose.project=ostyr
readonly RESTORE_MARKER=/var/lib/ostyr-restore/started
readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient
readonly RUN_DIR=/run/ostyr-upgrade
readonly BACKUP_RUN_DIR=/run/ostyr-backup
readonly FEEDS_RUN_DIR=/run/ostyr-fetch-feeds
# All nine images of a release take 3.8 GB; the ones in use stay beside them.
readonly IMAGES_BYTES=6442450944
readonly SPARE_BYTES=5368709120
readonly CALL_SECONDS=300
readonly COPY_SECONDS=3600
readonly IMAGES_SECONDS=21600
readonly BACKUP_SECONDS=20000
readonly LOCK_SECONDS=1800
readonly STOP_SECONDS=1800
readonly UP_SECONDS=3600
readonly UP_PAUSE_SECONDS=60
readonly READY_SECONDS=2700
readonly READY_ROUNDS=540
readonly READY_PAUSE_SECONDS=5
readonly LOG_AFTER_SECONDS=300
readonly KILL_SECONDS=10
readonly KEY_TRIES=3
readonly SHOWN_LINES=10
readonly LOG_LINES=200
readonly SHOWN_LOG_LINES=5
readonly PASTE_LINES=50
readonly PASTE_SILENCE_SECONDS=0.3

say() {
    printf 'upgrade: %s\n' "$1" >&2 || true
}

tell() {
    printf '%s\n' "$@" || true
}

# fail <what> [<English> <French>]...
fail() {
    printf '%s\n' "upgrade: error: $1" "${@:2}" >&2 || true
    exit 1
}

# printable: names and logs come from others: no byte of them reaches the terminal as it is.
printable() {
    tr -cd '[:print:]\n' | cut -c 1-200 | awk -v most="$SHOWN_LINES" 'NR <= most {print "  " $0} END {if (NR > most) print "  ... (+" (NR - most) ")"}'
}

# bounded <seconds> <command>...: the shell around it keeps the locks as long as the command runs, also when this script is killed. What the command leaves behind at its limit has none: it would hold them for ever.
bounded() {
    ("${apart[@]}" timeout --foreground -k "$KILL_SECONDS" "$@" 7>&- 8>&- 9>&-; exit $?)
}

# run <seconds> <script> [<argument>...]: a script of this directory or of the copy, with a path and a home and nothing else.
run() {
    bounded "$1" /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root /bin/bash -p "${@:2}"
}

compose() {
    (cd -- "$here" && bounded "$1" docker compose "${@:2}")
}

# git_in <directory> <argument>...: no hook, no maintenance left behind with the locks of this script, and never the files of another directory, whatever .git/config says.
git_in() {
    bounded "$CALL_SECONDS" git --no-replace-objects -C "$1" --git-dir=.git --work-tree=. -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.quotePath=true -c gc.auto=0 -c maintenance.auto=false -c advice.detachedHead=false "${@:2}"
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

# take_lock <descriptor> <directory> <seconds> <who holds it>
take_lock() {
    install -d -m 0700 -- "$2" && [ ! -L "$2" ] && eval "exec $1>\"\$2/lock\"" && { flock -n "$1" || { [ "$3" -gt 0 ] && say "$4: waiting for the end" && flock -w "$3" "$1"; }; } || fail "$4: nothing was changed, try again once it has ended" "Une autre tâche d'Ostyr est en cours : rien n'a été modifié, réessayez quand elle sera finie."
}

# keep_taken: what was pulled is remembered beside the copy: a try that is given up does not pull it again, and the last step finds every image to remove.
keep_taken() {
    { head -qc "$TAKEN_BYTES" -- "$clone/$TAKEN" "$copy/$TAKEN" "$before/$TAKEN" "$KEPT_TAKEN" 2>/dev/null || true; } | { grep -xE "$IMAGE_RE" || true; } | sort -u >"$KEPT_TAKEN.new" && mv -T -- "$KEPT_TAKEN.new" "$KEPT_TAKEN"
}

# is_ours <directory> <its sign>: not there, or with its sign, or without a single file: what is left when a removal was cut.
is_ours() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1/$2" ] || { [ -d "$1" ] && [ -z "$(find "$1" ! -type d -print -quit)" ]; }; }
}

# remove <directory> <its sign>: the sign goes last.
remove() {
    is_ours "$1" "$2" || return 1
    [ ! -d "$1" ] || { find "$1" -xdev -mindepth 1 ! -path "$1/$2" \( ! -type d -o -empty \) -delete && rm -rf --one-file-system -- "$1"; }
}

drop_copy() {
    remove "$copy" "$MARK"
}

# leave: at every end but SIGKILL: what runs now, and what to type. Docker ends a stop that it began even without its client, and would take down a service started meanwhile: the stop is ended first.
leave() {
    local status=$?
    trap '' HUP INT QUIT TERM
    trap - EXIT
    set +e
    # Ctrl-C again must not cut what follows: Docker takes it even where it is ignored, so its calls leave the terminal.
    apart=(setsid --wait)
    if [ "$stage" = stopping ]; then
        say "the former version is started again, once what is stopping has stopped: this can take minutes"
        (compose "$STOP_SECONDS" --profile '*' stop intel grc && take_down) >&2
        compose "$UP_SECONDS" --profile passkey up -d >&2 || tell "It did not start. Type: $OLD_AGAIN" "Elle n'a pas démarré. Tapez : $OLD_AGAIN" >&2
    fi
    case "$stage" in
    copy | stopping)
        keep_taken
        drop_copy || say "$copy cannot be removed"
        ;;&
    "" | copy | stopping) tell "The version that was there stays: none of its files was changed." "La version en place reste : aucun de ses fichiers n'a été modifié." >&2 ;;
    swapped) tell "The platform is stopped, and only the new version can start now. To go on, type: $AGAIN" "La plateforme est arrêtée, et seule la nouvelle version peut démarrer. Pour continuer, tapez : $AGAIN" >&2 ;;
    started) tell "The new version is in place. Restart nothing by hand. To go on, type: $AGAIN" "La nouvelle version est en place. Ne redémarrez rien à la main. Pour continuer, tapez : $AGAIN" >&2 ;;
    esac
    exit "$status"
}

# read_state: stat does not follow a link, whose mode is never 600.
read_state() {
    local text
    phase="" release="" former="" backup=""
    [ -e "$STATE_FILE" ] || [ -L "$STATE_FILE" ] || return 0
    if [ -f "$STATE_FILE" ] && [ "$(stat -c %u:%a:%h -- "$STATE_FILE")" = 0:600:1 ]; then
        text="$(head -c $((STATE_BYTES + 1)) -- "$STATE_FILE" | tr '\0' '?'; printf x)"
        text="${text%x}"
        if (( ${#text} <= STATE_BYTES )) && [[ $text =~ $STATE_RE ]]; then
            release="${BASH_REMATCH[1]}" former="${BASH_REMATCH[3]}" phase="${BASH_REMATCH[4]}" backup="${BASH_REMATCH[5]}"
        fi
    fi
    [ -n "$phase" ] || fail "$STATE_FILE cannot be read, so it is not known how far the last update came: nothing was changed" \
        "The backup made before it is in $STATE_DIR: keep it. \"Going back to the previous version\" in README.md uses it." "La sauvegarde faite avant est dans $STATE_DIR : gardez-la. « Going back to the previous version » dans README.md s'en sert."
}

write_state() {
    (umask 077 && printf 'format 1\nrelease %s\n%sphase %s\nbackup %s\n' "$release" "${former:+former $former$'\n'}" "$1" "$backup" >"$STATE_FILE.new") \
        && sync -- "$STATE_FILE.new" && mv -T -- "$STATE_FILE.new" "$STATE_FILE" && sync -- "$STATE_DIR" || fail "$STATE_FILE cannot be written"
}

# check_space: what the images, the copies of the clone and the backup ask, added up for each disk.
check_space() {
    local root data clone_bytes path device free
    local -A needed=()
    root="$(bounded "$CALL_SECONDS" docker info --format '{{.DockerRootDir}}')" && [[ $root == /* ]] || fail "Docker does not say where it keeps its data"
    data="$(find "$root/volumes" -mindepth 1 -maxdepth 1 -name 'ostyr_*' ! -name ostyr_chdata ! -name ostyr_natsdata -print0 | du -sc -B1 --files0-from=- 2>/dev/null | tail -n 1 | cut -f 1)" || true
    clone_bytes="$(du -s -B1 --exclude="$clone/target" -- "$clone" | cut -f 1)" && [[ $data =~ $NUMBER_RE && $clone_bytes =~ $NUMBER_RE ]] || fail "the size of the data cannot be read"
    for path in "$root $IMAGES_BYTES" "$clone $((2 * clone_bytes))" "$STATE_DIR $((4 * data + SPARE_BYTES))"; do
        device="$(stat -c %d -- "${path% *}")" && needed[$device]=$((${needed[$device]:-0} + ${path##* })) || fail "the disk of ${path% *} cannot be read"
    done
    for path in "$root" "$clone" "$STATE_DIR"; do
        device="$(stat -c %d -- "$path")" && free="$(df --output=avail -B1 -- "$path" | tail -n 1 | tr -d ' ')" && [[ $free =~ $NUMBER_RE ]] || fail "the free space of $path cannot be read"
        (( free >= needed[$device] )) || fail "too little free space on the disk of $path: $((free >> 30)) GiB, the update needs $((needed[$device] >> 30)) GiB" \
            "Free some space (\"After a full disk\" in README.md), then type the same command." "Libérez de la place (« After a full disk » dans README.md), puis retapez la même commande."
    done
}

# look: what must be true before anything is made.
look() {
    local name digest wanted found
    [ "$(uname -m)" = x86_64 ] || fail "this command works on x86-64 only: follow \"Upgrade by hand\" in $here/README.md"
    run "$CALL_SECONDS" "$here/backup.sh" --check >/dev/null || fail "this server cannot make its backup, and there is no update without one"
    is_ours "$copy" "$MARK" || fail "$copy was not made by this command: move it to another place, then type the same command"
    is_ours "$before" "$PUT_ASIDE" || fail "$before was not made by this command: move it to another place, then type the same command"
    # Of a mount only its place counts (field 5, where the kernel writes a space as \040): its source is free text of whoever mounts.
    [ -d "$clone/.git" ] && [ ! -L "$clone/.git" ] && [ "$(stat -c %d -- "$clone")" = "$(stat -c %d -- "${clone%/*}/")" ] && at="$clone/" awk '{p = $5 "/"} index(p, ENVIRON["at"]) == 1 {found = 1} END {exit found || !NR}' /proc/self/mountinfo || fail "$clone must be a plain directory on the disk of ${clone%/*}/, with no other disk mounted in it"
    [ -f "$RECIPIENT_FILE" ] || fail "there is no key for the backups, and there is no update without a backup: cd $here && sudo ./backup.sh --install"
    run "$CALL_SECONDS" "$here/take-images.sh" --check >/dev/null || fail "this clone does not stand on a release with images: follow \"Upgrade by hand\" in $here/README.md"
    while read -r name digest; do
        [[ $name == ostyr-* ]] || continue
        wanted="$(bounded "$CALL_SECONDS" docker image inspect --format '{{.Id}}' "$REGISTRY/$name@$digest" 2>/dev/null)" && found="$(bounded "$CALL_SECONDS" docker image inspect --format '{{.Id}}' "$name:local" 2>/dev/null)" && [ "$found" = "$wanted" ] \
            || fail "$name:local is not the image of the release: this installation was built on this server" "Follow \"Upgrade by hand\" in $here/README.md." "Suivez « Upgrade by hand » dans $here/README.md."
    done <"$here/images.digests"
    [ -n "$(bounded "$CALL_SECONDS" docker ps -q --filter "label=$PROJECT_LABEL" --filter label=com.docker.compose.service=postgres)" ] || fail "the service postgres is stopped, and the backup needs it" "Type: $OLD_AGAIN" "Tapez : $OLD_AGAIN"
    check_space
}

# refuse_conflict <file>...: the file of the owner stays where it is, and the lines are printed only for a name that a shell reads as it is.
refuse_conflict() {
    local name
    say "the new version and you changed the same place in:"
    printf '%s\n' "$@" | printable >&2
    tell "Keep your copy, then put back the shipped file. Until you make your change again, the shipped setting holds (config/oncall.yaml: no Discord message)." \
        "Gardez votre copie, puis remettez le fichier livré. Tant que vous n'avez pas refait votre changement, le réglage livré s'applique (config/oncall.yaml : aucun message Discord)." >&2
    for name in "${@:1:SHOWN_LINES}"; do
        [[ $name =~ $PLAIN_RE ]] || continue
        [ ! -e "$clone/$name" ] || tell "  sudo cp $clone/$name /root/" >&2
        if git_in "$clone" cat-file -e "HEAD:$name" 2>/dev/null; then
            tell "  sudo git -C $clone checkout HEAD -- $name" >&2
        else
            tell "  sudo git -C $clone rm -q --cached -- $name && sudo rm $clone/$name" >&2
        fi
    done
    fail "nothing was changed" "Then type the same command, and make your change again in the new file." "Puis retapez la même commande, et refaites votre changement dans le nouveau fichier."
}

# make_copy: what cp still writes after its limit is in the copy: it keeps the locks to its end.
make_copy() {
    drop_copy || fail "$copy cannot be removed"
    mkdir -- "$copy" "$copy/target" && : >"$copy/$MARK" && chmod --reference="$clone" -- "$copy" || fail "$copy cannot be made"
    take_lock 9 "$FEEDS_RUN_DIR" "$LOCK_SECONDS" "the feeds are being fetched"
    timeout --foreground -k "$KILL_SECONDS" "$COPY_SECONDS" find "$clone" -mindepth 1 -maxdepth 1 ! -name target -exec cp -a -t "$copy" -- {} + || fail "$clone cannot be copied"
    exec 9>&-
    keep_taken && mkdir -- "$copy/${TAKEN%/*}" && cp -- "$KEPT_TAKEN" "$copy/$TAKEN" || fail "$copy cannot be written"
}

# new_version: 3 when there is none. Git ends with 0 after a conflict of --autostash: the index and the stash tell.
new_version() {
    local head wanted mine in_the_way stashed output
    git_in "$copy" fetch -q --no-tags origin +refs/heads/main:refs/remotes/origin/main || fail "the new version cannot be fetched: is the network there?"
    wanted="$(git_in "$copy" log -1 --format=%H refs/remotes/origin/main -- :/deploy/compose/images.digests)" && [[ $wanted =~ $COMMIT_RE ]] && head="$(git_in "$copy" rev-parse HEAD)" || fail "no release with images was found"
    mine="$(git_in "$copy" rev-list --max-count=1 "$head" --not refs/remotes/origin/main)" || fail "the commits of the clone cannot be read"
    if [ -z "$mine" ] && git_in "$copy" merge-base --is-ancestor "$wanted" "$head"; then return 3; fi
    [ -z "$mine" ] && git_in "$copy" merge-base --is-ancestor "$head" "$wanted" || fail "the clone holds a commit that the new version has not" "Read \"You made a commit in the clone\" in $here/README.md." "Lisez « You made a commit in the clone » dans $here/README.md."
    # The script that was brought before its release, for the first update, is not a file of his: the merge brings the one of the release.
    git_in "$copy" cat-file -e HEAD:deploy/compose/upgrade.sh 2>/dev/null || rm -f -- "$copy/deploy/compose/upgrade.sh"
    in_the_way="$(comm -12 <(git_in "$copy" ls-files --others --exclude-standard | sort) <(git_in "$copy" ls-tree -r --name-only "$wanted" | sort))" || fail "the files of the clone cannot be listed"
    if [ -n "$in_the_way" ]; then
        printable <<<"$in_the_way" >&2
        fail "the new version brings a file of the same name as yours, named above" "Move yours, for example with sudo mv <file> /root/, in $clone. Then type the same command." "Déplacez le vôtre, par exemple avec sudo mv <fichier> /root/, dans $clone. Puis retapez la même commande."
    fi
    stashed="$(git_in "$copy" rev-parse -q --verify refs/stash || true)"
    output="$(git_in "$copy" merge -q --ff-only --autostash "$wanted" 2>&1)" || { printable <<<"$output" >&2; fail "the new version cannot be put in the copy"; }
    mapfile -t in_conflict < <(git_in "$copy" ls-files -u | cut -f 2 | sort -u)
    [ "${#in_conflict[@]}" -eq 0 ] || refuse_conflict "${in_conflict[@]}"
    [ "$(git_in "$copy" rev-parse HEAD)" = "$wanted" ] && [ "$(git_in "$copy" rev-parse -q --verify refs/stash || true)" = "$stashed" ] || fail "your changes could not be put in the new version"
    rm -f -- "$copy/deploy/compose/secrets/nats.conf" "$copy/deploy/compose/secrets/clickhouse_users" || fail "$copy cannot be written"
    output="$(run "$CALL_SECONDS" "$copy/deploy/compose/init.sh" "$host")" \
        || fail "init.sh of the new version refuses this installation: do what it says above in $here, not in $copy" "Then type the same command." "Faites ce qui est dit au-dessus dans $here, pas dans $copy, puis retapez la même commande."
    [[ $output != *"command keys upgraded"* ]] || : >"$copy/$KEYS_NOTE" || fail "$copy cannot be written"
}

prepare() {
    echo "upgrade: looking for a new version"
    make_copy && new_version
}

# hand_over: from here on the new version works: what is wrong in the steps that follow is repaired by the release after it.
hand_over() {
    trap - EXIT
    cd /
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C GIT_TERMINAL_PROMPT=0 OSTYR_UPGRADE_CLEAN=1 /bin/bash -p "$1/deploy/compose/upgrade.sh" "$2"
}

version_of() {
    sed -n '1s/^version \([0-9.]\{1,20\}\)$/\1/p' "$1/deploy/compose/images.digests"
}

# ask: before the backup, so that a refused try does not push out one of the seven that are kept.
ask() {
    local mine
    mine="$(git_in "$copy" status --porcelain | cut -c 4-)" || fail "your changes cannot be listed"
    tell "" "Update from $(version_of "$clone") to $(version_of "$copy"). What a version asks of you is in \"What a version asks of you\" of $copy/deploy/compose/README.md: read it first." \
        "Mise à jour de $(version_of "$clone") vers $(version_of "$copy"). Ce qu'une version vous demande est dans « What a version asks of you » de ce fichier : lisez-le d'abord."
    [ -z "$mine" ] || { tell "Your settings are kept / Vos réglages sont gardés :" && printable <<<"$mine"; }
    ! grep -q -e --ready -- "$here/install.sh" || is_ready || tell "Not ready now / Pas prêt en ce moment : $unready"
    tell "It takes about 15 minutes, about one of them without Ostyr, longer with a large database. Your phone may show messages." "Cela prend environ 15 minutes, dont environ une sans Ostyr, plus longtemps avec une grande base. Votre téléphone peut recevoir des messages."
    if [ -n "$phase" ]; then
        tell "The version in place is not ready. If a service still changes the database, that work starts again." "No new backup is made. The one kept is of $(backup_date): what came after it is lost if you go back." \
            "La version en place n'est pas prête. Si un service modifie encore la base, ce travail recommence." "Aucune nouvelle sauvegarde n'est faite. Celle qui est gardée date du $(backup_date) : ce qui est venu après est perdu si vous revenez en arrière."
    else
        tell "After it, going back to this version loses all events. Have the private key of your backups ready: it is asked." "Ensuite, revenir à cette version fait perdre tous les événements. Préparez la clé privée de vos sauvegardes : elle est demandée."
    fi
    ask_word update "Type update to go on / Tapez update pour continuer : "
}

backup_date() {
    sed -n 's/^.*-\([0-9]\{4\}\)\([0-9][0-9]\)\([0-9][0-9]\)T\([0-9][0-9]\)\([0-9][0-9]\).*$/\1-\2-\3 \4:\5 UTC/p' <<<"$backup"
}

# save: the file that is opened is the file that is kept, out of reach of the nightly backups. The former one goes only once this one has passed.
save() {
    local output name tries
    echo "upgrade: the backup"
    output="$(run "$BACKUP_SECONDS" "$here/backup.sh")" || fail "the backup failed"
    name="$(sed -n 's/^backup: wrote //p' <<<"$output")"
    [[ $name =~ ^/.*/$BACKUP_NAME_RE$ ]] || fail "backup.sh does not name its file"
    backup="$STATE_DIR/${name##*/}"
    install -m 0600 -- "$name" "$backup" && sync -- "$backup" "$STATE_DIR" || fail "the backup cannot be copied to $STATE_DIR"
    for ((tries = 1; tries <= KEY_TRIES; tries++)); do
        if /bin/bash -p "$here/restore.sh" --check "$backup"; then
            find "$STATE_DIR" -maxdepth 1 -name 'ostyr-*.tar.age' ! -name "${name##*/}" -delete || fail "the former backup of $STATE_DIR cannot be removed"
            return
        fi
    done
    rm -f -- "$backup"
    fail "the backup was not opened" "Without its key there is no way back, so there is no update." "Sans sa clé il n'y a pas de retour possible, donc pas de mise à jour."
}

# refuse_changes: the backup of step 5 writes .git/index when a file has a new date and the same content.
refuse_changes() {
    local changed
    changed="$(find "$clone" \( -path "$clone/target" -o -path "$here/feeds" -o -path "$here/intel-feeds" \) -prune -o -cnewer "$copy/$MARK" ! -path "$clone/.git" ! -path "$clone/.git/index" -print)" || fail "$clone cannot be read"
    [ -z "$changed" ] || { printable <<<"$changed" >&2; fail "these files changed since the copy was made: type the same command" "Ces fichiers ont changé depuis la copie : retapez la même commande."; }
}

take_down() {
    local left
    compose "$STOP_SECONDS" --profile '*' down || fail "Docker did not stop the platform"
    left="$(bounded "$CALL_SECONDS" docker ps -a -q --filter "label=$PROJECT_LABEL")" && [ -z "$left" ] || fail "containers of the platform are still there after the stop"
}

# finish_swap: what is left to do once the clone is the new version, also after a cut: the old directory has no mark. His shell still stands in it: without compose.yaml it cannot start the old programs.
finish_swap() {
    [ -f "$copy/$MARK" ] || [ ! -d "$copy" ] || mv -T -- "$copy" "$before" || fail "$copy cannot be renamed $before"
    [ ! -e "$before/${PUT_ASIDE%.before}" ] || mv -T -- "$before/${PUT_ASIDE%.before}" "$before/$PUT_ASIDE" || fail "$before/deploy/compose/compose.yaml cannot be renamed"
    rm -f -- "$clone/$MARK" && bounded "$CALL_SECONDS" sync -f -- "$clone" || fail "$clone cannot be written to its disk"
}

# swap: renameat2 with RENAME_EXCHANGE, so that the clone is never absent, not even after a power cut.
swap() {
    take_lock 8 "$BACKUP_RUN_DIR" 0 "a backup runs"
    take_lock 9 "$FEEDS_RUN_DIR" "$LOCK_SECONDS" "the feeds are being fetched"
    refuse_changes
    echo "upgrade: the platform stops"
    stage=stopping
    compose "$STOP_SECONDS" --profile '*' stop intel grc || fail "Docker did not stop intel and grc"
    take_down
    refuse_changes
    keep_taken && remove "$before" "$PUT_ASIDE" && bounded "$CALL_SECONDS" sync -f -- "$copy" || fail "$before cannot be removed, or the copy cannot be written to its disk"
    trap '' HUP INT QUIT TERM
    write_state swapping
    perl -e 'exit !(syscall(316, -100, $ARGV[0], -100, $ARGV[1], 2) == 0)' "$clone" "$copy" || fail "$clone and $copy cannot be exchanged"
    stage=swapped
    [ "$(git_in "$clone" rev-parse HEAD)" = "$release" ] && bounded "$CALL_SECONDS" sync -f -- "$clone" || fail "$clone cannot be written to its disk"
    finish_swap
    trap 'exit 1' HUP INT QUIT TERM
    exec 9>&-
}

start() {
    run "$IMAGES_SECONDS" "$here/take-images.sh" || fail "the images of the new version are not in place"
    write_state started
    stage=started
    up_and_wait
}

is_ready() {
    unready="$(run "$CALL_SECONDS" "$here/install.sh" "$host" --ready 2>/dev/null)" && return
    unready="$(printable <<<"${unready:-Docker}" | head -n 1)"
    unready="${unready#  }"
    return 1
}

# show_log: a service that refuses a setting starts again and again: its last lines are often those of the next start.
show_log() {
    { compose "$CALL_SECONDS" --profile passkey logs --no-log-prefix --tail "$LOG_LINES" "$unready" 2>&1 || true; } | { grep -avE '[^A-Z]INFO[^A-Z]' || true; } | tail -n "$SHOWN_LOG_LINES" | printable
}

# up_and_wait: two readings in a row, because a service that restarts is up for a moment. Docker waits up to a minute before it starts a service that failed again, a corrected one too: hence the second try.
up_and_wait() {
    local shown="" logged="" good=0 round began=$SECONDS
    echo "upgrade: the new version starts"
    compose "$UP_SECONDS" --profile passkey up -d || { say "Docker did not start everything, a second try in a minute" && sleep "$UP_PAUSE_SECONDS" && compose "$UP_SECONDS" --profile passkey up -d; } || { is_ready || show_log; fail "Docker did not start everything: the lines above name the cause" "If they name a setting of yours, correct it in $here/config." "Si elles nomment un de vos réglages, corrigez-le dans $here/config."; }
    for ((round = 0; round < READY_ROUNDS && good < 2 && SECONDS - began < READY_SECONDS; round++)); do
        if is_ready; then
            good=$((good + 1))
        else
            good=0
            [ "$unready" = "$shown" ] || echo "upgrade: waiting for $unready"
            shown="$unready"
            if (( SECONDS - began > LOG_AFTER_SECONDS )) && [ "$unready" != "$logged" ]; then
                show_log
                logged="$unready"
            fi
        fi
        sleep "$READY_PAUSE_SECONDS"
    done
    [ "$good" -eq 2 ] || fail "$unready is still not ready after $((READY_SECONDS / 60)) minutes" "A large database can need longer. If its log names a setting of yours, correct it in $here/config." "Une grande base peut demander plus de temps. Si son journal nomme un de vos réglages, corrigez-le dans $here/config."
}

# finish: a step that fails is named and does not keep the state: the release that repairs it must stay within reach.
finish() {
    local line missing="" words=()
    exec 8>&-
    echo "upgrade: the last steps"
    for line in "install.sh $host" stack-watch.sh feeds-timer.sh "backup.sh --install"; do
        read -r -a words <<<"$line"
        run "$BACKUP_SECONDS" "$here/${words[0]}" "${words[@]:1}" || missing+="  cd $here && sudo ./$line"$'\n'
    done
    keep_taken
    while IFS= read -r line; do
        if grep -qxF -- "$line" "$clone/$TAKEN" || ! bounded "$CALL_SECONDS" docker image inspect --format '{{.Id}}' "$line" >/dev/null 2>&1; then continue; fi
        bounded "$CALL_SECONDS" docker image rm "$line" >/dev/null 2>&1 || say "the old image $line stays"
    done <"$KEPT_TAKEN"
    rm -f -- "$KEPT_TAKEN" "$STATE_FILE" && sync -- "$STATE_DIR" || fail "$STATE_FILE cannot be removed"
    stage=over
    tell "" "Ostyr $(version_of "$clone") runs. Type this first, your shell still stands in the old directory: cd $here" "Ostyr $(version_of "$clone") tourne. Tapez d'abord ceci, votre terminal est encore dans l'ancien dossier : cd $here" \
        "The backup made before the update is $backup, on this disk: copy it to another machine." "La sauvegarde faite avant la mise à jour est $backup, sur ce disque : copiez-la sur une autre machine." \
        "The former version stays in $before until the next update. It holds a copy of your secrets." "L'ancienne version reste dans $before jusqu'à la prochaine mise à jour. Elle contient une copie de vos secrets." \
        "The agents are updated apart: \"Upgrade\" in README.md." "Les agents se mettent à jour à part : « Upgrade » dans README.md."
    [ ! -e "$clone/$KEYS_NOTE" ] || tell "New command keys were made: each machine needs its new agent, then a new bundle. Nothing is urgent." "De nouvelles clés de commande ont été créées : chaque machine a besoin du nouvel agent, puis d'un nouveau paquet. Rien n'est urgent."
    [ -z "$missing" ] || fail "the new version runs, but these steps failed: put right what their lines above name, then type them" "La nouvelle version tourne, mais ces étapes ont échoué : corrigez ce que disent leurs lignes au-dessus, puis tapez-les :" "${missing%$'\n'}"
}

# take_over: steps 3 to 9, by the new version, still in the copy. A state that is there belongs to a version that never became ready: its backup is the only good one.
take_over() {
    local status=0
    stage=copy
    ask || status=$?
    if [ "$status" -ne 0 ]; then
        [ -z "$phase" ] || { keep_taken; drop_copy || say "$copy cannot be removed"; hand_over "$clone" --go-on; }
        fail "stopped"
    fi
    release="$(git_in "$copy" rev-parse HEAD)" && [[ $release =~ $COMMIT_RE ]] || fail "the commit of $copy cannot be read"
    run "$IMAGES_SECONDS" "$copy/deploy/compose/take-images.sh" --pull || fail "the images of the new version are not there"
    if [ -n "$phase" ]; then former="$head"; else save; fi
    swap
    start
    finish
}

# go_on: a version is in place and was started. It is never stopped by itself: that would end a migration at work.
go_on() {
    stage=started
    if is_ready && sleep "$READY_PAUSE_SECONDS" && is_ready; then
        finish
        tell "Type the command again to look for a newer version." "Retapez la commande pour chercher une version plus récente."
        return
    fi
    if [ "$MODE" != --go-on ]; then
        if (prepare); then hand_over "$copy" --from-copy; fi
        keep_taken
        drop_copy || say "$copy cannot be removed"
    fi
    take_lock 8 "$BACKUP_RUN_DIR" 0 "a backup runs"
    up_and_wait
    finish
}

stage="" host="" unready="" apart=()
[ "$(id -u)" -eq 0 ] || fail "run as root"
[ $# -le 1 ] && [[ $# -eq 0 || $MODE == --from-copy || $MODE == --go-on ]] || fail "usage: upgrade.sh"
[[ $clone != *.before && $clone != *.new ]] || fail "this is not the directory of the platform" "Type: cd ${clone%.*}/deploy/compose && sudo ./upgrade.sh" "Tapez : cd ${clone%.*}/deploy/compose && sudo ./upgrade.sh"
[ -n "$MODE" ] || take_lock 7 "$RUN_DIR" 0 "another update runs"
flock -n 7 || fail "another update runs"
[ ! -e "$RESTORE_MARKER" ] && [ ! -L "$RESTORE_MARKER" ] || fail "a restore was begun here and is not finished: run restore.sh --start or restore.sh --discard-failed-restore"
trap leave EXIT
trap 'exit 1' HUP INT QUIT TERM
install -d -m 0700 -- "$STATE_DIR" && [ ! -L "$STATE_DIR" ] && [ "$(stat -c %u:%a -- "$STATE_DIR")" = 0:700 ] || fail "$STATE_DIR must be a directory of root, mode 700"
IFS= read -r line <"$here/secrets/install-done" && [[ $line =~ $HOST_LINE_RE ]] || fail "the installation is not finished: secrets/install-done names no host"
host="${BASH_REMATCH[1]}"
head="$(git_in "$clone" rev-parse HEAD)" && [[ $head =~ $COMMIT_RE ]] || fail "the commit of $clone cannot be read"
read_state
if [ -n "$phase" ] && [ "$head" != "$release" ] && [ "$head" != "$former" ]; then
    rm -f -- "$STATE_FILE" && sync -- "$STATE_DIR" || fail "$STATE_FILE cannot be removed"
    phase="" former="" backup=""
fi
if [ "$MODE" = --from-copy ]; then
    take_over
elif [ -z "$phase" ]; then
    look
    stage=copy
    status=0
    (prepare) || status=$?
    [ "$status" -ne 0 ] || hand_over "$copy" --from-copy
    [ "$status" -eq 3 ] || exit 1
    drop_copy || say "$copy cannot be removed"
    stage=over
    tell "There is no new version: $(version_of "$clone") is the last one." "Il n'y a pas de nouvelle version : $(version_of "$clone") est la dernière."
elif [ "$head" = "$release" ] && [ "$phase" = swapping ]; then
    stage=swapped
    take_lock 8 "$BACKUP_RUN_DIR" 0 "a backup runs"
    take_down
    finish_swap
    start
    finish
else
    go_on
fi
