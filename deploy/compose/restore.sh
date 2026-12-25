#!/bin/bash -p
# Usage: ./restore.sh --check <file>      (any user, any Linux machine with age and GNU tar: a copy of this script alone is enough)
# Proves that the owner's private key, typed or pasted at the terminal, opens a file of backup.sh and that the file is whole. Writes nothing (a here-string would: bash can put it in a file), asks nothing of Docker or of the network.
# It does not prove who made the file: compare the SHA-256 it prints with the one backup.sh printed, and read the date and the host.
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

terminal=""
terminal_state=""
key=""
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
    exit "$status"
}

# ask_key: fills key. The rest of a paste is read and thrown away before the terminal shows anything again, or the next program, a shell, would get it and keep it in its history.
# Byte by byte, with the line mode of the terminal off: with it on, a last line without its end is not seen here and waits for the next reader.
ask_key() {
    local thrown="" lines=0 count silent=0
    { exec {terminal}<>/dev/tty; } 2>/dev/null || fail "there is no terminal to type the key at"
    trap '' TSTP
    terminal_state="$(stty -g <&"$terminal")" && stty -echo <&"$terminal" || fail "the terminal cannot be told to hide the key"
    printf 'Private key of the backup (one line, AGE-SECRET-KEY-1...; it is not shown): ' >&"$terminal"
    IFS= read -r key <&"$terminal" || true
    stty -icanon min 1 time 0 <&"$terminal" || true
    for ((count = 0; count < PASTE_LINES * PASTE_LINE_BYTES && lines < PASTE_LINES; count++)); do
        IFS= read -r -t "$PASTE_SILENCE_SECONDS" -n 1 thrown <&"$terminal" || { silent=1; break; }
        [ -n "$thrown" ] || lines=$((lines + 1))
    done
    restore_terminal
    trap - TSTP
    printf '\n' >&"$terminal"
    exec {terminal}>&-
    [ "$silent" -eq 1 ] || say "more than $PASTE_LINES lines were pasted: the end of the paste goes to your shell"
    [[ $key =~ $KEY_RE ]] || fail "this is not a private key of age: one line, AGE-SECRET-KEY-1 and 58 capital letters and digits"
}

refuse_manifest() {
    fail "the manifest of this file $1: nothing is proved"
}

# read_manifest: the first member of the archive, from the first bytes only. age then ends on a closed pipe, so its exit code says nothing here: the text alone counts, and the second pass reads it again.
read_manifest() {
    manifest="$({ printf '%s\n' "$key" | age -d -i - "/dev/fd/$backup" | head -c $((MANIFEST_BYTES + TAR_SPARE_BYTES)) \
        | tar -x -O --occurrence=1 -f - manifest | head -c $((MANIFEST_BYTES + 1)) | tr '\0' '\1'; } 2>/dev/null)" || true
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
    coproc PASS { read_archive; }
    child=$PASS_PID
    from_pass="${PASS[0]}"
    to_pass="${PASS[1]}"
    set +m
    exec {listing}<&"$from_pass"
    trap '' PIPE
    printf '%s\n' "$key" >&"$to_pass" || true
    key=""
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
    echo "restore: the server had read both dumps to their end before it encrypted them; nothing was written here"
}

trap clean_up EXIT
trap 'exit 1' HUP INT QUIT TERM
if [ $# -ne 2 ] || [ "$1" != --check ]; then
    fail "usage: restore.sh --check <file>; the restore itself is not written yet"
fi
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
check_file "$2"
