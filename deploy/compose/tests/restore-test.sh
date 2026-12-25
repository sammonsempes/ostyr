#!/usr/bin/env bash
# Usage: deploy/compose/tests/restore-test.sh            (as root in a lab VM only: refused elsewhere; needs age, git and python3-pexpect)
#        deploy/compose/tests/restore-test.sh mutants    (each mutated copy of restore.sh must fail the check named for it, run alone; RESTORE_TEST_ONLY=<regex on the mutant name> runs some)
# restore.sh <file>, --start and --discard-failed-restore are in restore-run-test.sh.
# Runs restore.sh --check at a real terminal (at-terminal.py) on a backup that backup.sh made (backup-test.sh make), then on archives made from its members and encrypted for the same key.
# RESTORE_TEST_RIG=<directory> takes the backup of an earlier run. The programs are the real ones; for the search of the key they stand behind a wrapper that looks at every process and file first.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${RESTORE_TEST_SCRIPT:-$COMPOSE_DIR/restore.sh}"
readonly HANG_GUARD_SECONDS=120
readonly TOOLS=(age head sha256sum sort stat stty tar tee tr uniq)
readonly PROMPT="it is not shown"
readonly NOT_A_KEY="this is not a private key of age"
readonly MISPLACED="is not where the manifest says, or not as large"
readonly OTHER_DIGEST="has not the digest of the manifest"
readonly NOT_THE_END="the file holds more than its manifest names, or it cannot be read to its end"
readonly PLANTED=PLANTED-MARKER-OF-THE-TEST
readonly NOBODY=(/usr/bin/setpriv --reuid 65534 --regid 65534 --clear-groups)
failures=0

systemd-detect-virt --quiet --vm || { echo "this test makes hostile archives and runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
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

setup() {
    local tool
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/restore-test.XXXXXX")"
    chmod 0755 "$work"
    case_dir="$work/case"
    rig="${RESTORE_TEST_RIG:-$work/rig}"
    [[ -n "${RESTORE_TEST_RIG:-}" ]] || make_rig
    mkdir "$work/bin" "$work/searching"
    for tool in "${TOOLS[@]}"; do
        ln -s "/usr/bin/$tool" "$work/bin/$tool"
        cat >"$work/searching/$tool" <<STUB
#!/bin/bash
real=/usr/bin/$tool
case_dir=$case_dir
patterns=$rig/patterns
line="$tool \$*"
STUB
        cat >>"$work/searching/$tool" <<'STUB'
{
    printf 'program %s\ncore %s\n' "$line" "$(ulimit -c)"
    printf 'memory of %s: %s\n' "${line:0:10}" "$(ulimit -v)"
    /usr/bin/env
    /usr/bin/cat /proc/[0-9]*/cmdline 2>/dev/null | /usr/bin/tr '\0' ' '
    echo
} >>"$case_dir/seen"
/usr/bin/grep -rlaF -f "$patterns" /tmp /var/tmp /dev/shm /run "$case_dir/here" >>"$case_dir/files" 2>/dev/null
[ ! -e "$case_dir/hook" ] || . "$case_dir/hook"
exec "$real" "$@"
STUB
    done
    chmod 0755 "$work"/searching/*
}

# make_rig: the backup, its key, another key, and its members in clear.
make_rig() {
    mkdir -p "$rig/clear"
    chmod 0755 "$rig"
    "$TESTS_DIR/backup-test.sh" make "$rig" >"$rig/log" 2>&1 || { cat "$rig/log" >&2; exit 1; }
    mv "$rig"/ostyr-*.tar.age "$rig/good.age"
    grep '^AGE-SECRET-KEY-' "$rig/key" >"$rig/typed"
    age-keygen 2>/dev/null | grep '^AGE-SECRET-KEY-' >"$rig/other"
    { cat "$rig/typed" "$rig/other"; echo "$PLANTED"; } >"$rig/patterns"
    chmod 0644 "$rig"/*
    chmod 0755 "$rig/clear"
    age -d -i "$rig/key" "$rig/good.age" | tar -C "$rig/clear" -xf -
    age -d -i "$rig/key" "$rig/good.age" | tar -tf - >"$rig/order"
}

# fresh [bin|searching]: the script alone in a directory, with the programs it needs and no other one on its PATH.
fresh() {
    rm -rf -- "${case_dir:?}"
    mkdir "$case_dir" "$case_dir/here" "$case_dir/out"
    chmod 0777 "$case_dir" "$case_dir/out"
    : >"$case_dir/seen"
    : >"$case_dir/files"
    chmod 0666 "$case_dir/seen" "$case_dir/files"
    sed "s|^readonly CLEAN_PATH=.*|readonly CLEAN_PATH=$work/${1:-bin}|" "$SCRIPT_UNDER_TEST" >"$case_dir/here/restore.sh"
    chmod 0755 "$case_dir/here/restore.sh"
    [[ "$(grep -c "$work" "$case_dir/here/restore.sh")" -eq 1 ]] || because "the script was not rendered"
}

# at_terminal <step>... -- <command>...
at_terminal() {
    rm -rf -- "${case_dir:?}"/out/*
    (cd "$case_dir/here" && timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$case_dir/out" "$@") >"$case_dir/driver" 2>&1 || because "the terminal: $(tail -n 1 "$case_dir/driver")" || return 1
    status="$(cat "$case_dir/out/status")"
}

# check <file> [<file with what is typed>] [<command in front>...]
check() {
    local file="$1" typed="${2:-$rig/typed}"
    shift
    [[ $# -eq 0 ]] || shift
    at_terminal "wait:$PROMPT" "send:$typed" -- "$@" ./restore.sh --check "$file"
}

said() {
    grep -qF -- "$1" "$case_dir/out/stdout" "$case_dir/out/stderr" || because "not said: $1 (status $status): $(tail -n 2 "$case_dir/out/stderr" | cat -v | tr '\n' '|')"
}

# verdict <file>: accepted, with exactly the three lines and the digest.
verdict() {
    [[ "$status" -eq 0 ]] || because "status $status: $(tail -n 2 "$case_dir/out/stderr" | cat -v | tr '\n' '|')" || return 1
    [[ "$(head -n 1 "$case_dir/out/stdout")" == "restore: SHA-256 $(sha256sum <"$1" | cut -d' ' -f1)" && "$(wc -l <"$case_dir/out/stdout")" -eq 4 ]] || because "the digest or the verdict is wrong" || return 1
    said "restore: the file is whole: its $(wc -l <"$rig/order") members are what its manifest says"
}

# nothing_running: no process of the script is left; each has the directory of the case.
nothing_running() {
    local i
    for ((i = 0; i < 100; i++)); do
        [[ -n "$(find /proc/[0-9]*/cwd -maxdepth 0 -lname "$case_dir/here*" 2>/dev/null)" ]] || return 0
        sleep 0.1
    done
    because "a process is left"
}

echo_is_back() {
    grep -qE '(^| )echo( |$)' "$case_dir/out/terminal" && grep -qE '(^| )icanon( |$)' "$case_dir/out/terminal" || because "the terminal does not show what is typed"
}

# refused <text>: named, no verdict, nothing written, nothing of the archive on the terminal but printable text, no process left.
refused() {
    [[ "$status" -eq 1 ]] || because "status $status" || return 1
    said "$1" || return 1
    [[ "$(grep -vc '^restore: SHA-256 [0-9a-f]\{64\}$' "$case_dir/out/stdout")" -eq 0 ]] || because "something was printed beside the digest" || return 1
    [[ -z "$(cat "$case_dir/out/stdout" "$case_dir/out/stderr" | tr -d '[:print:]\n')" ]] || because "an unprintable byte is shown" || return 1
    [[ "$(ls -A "$case_dir/here")" == restore.sh ]] || because "something was written: $(ls -A "$case_dir/here" | cat -v)" || return 1
    nothing_running && echo_is_back
}

good_file() {
    local before
    before="$(sha256sum "$rig/good.age")"
    fresh && check "$rig/good.age" && verdict "$rig/good.age" || return 1
    said "restore: made on $(sed -n 's/^time \(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3 \4:\5:\6/p' "$rig/clear/manifest") UTC by lab.example, commit $(sed -n 's/^clone_head //p' "$rig/clear/manifest")" \
        && said "the server had read both dumps to their end before it encrypted them" || return 1
    cp "$case_dir/out/stdout" "$case_dir/first"
    check "$rig/good.age" && verdict "$rig/good.age" && cmp -s "$case_dir/first" "$case_dir/out/stdout" || because "a second run says something else" || return 1
    [[ "$(sha256sum "$rig/good.age")" == "$before" && "$(ls -A "$case_dir/here")" == restore.sh ]] && nothing_running && echo_is_back || because "a run changed something"
}

# Every mount read-only, an ordinary user, no other program than those of TOOLS.
nothing_is_written() {
    fresh || return 1
    cat >"$case_dir/read-only" <<'STUB'
#!/bin/bash
for place in $(/usr/bin/findmnt -rn -o TARGET | /usr/bin/tac); do /usr/bin/mount -o remount,bind,ro "$place" 2>/dev/null || true; done
for place in /tmp /var/tmp /dev/shm /run "$PWD"; do
    if /usr/bin/touch "$place/x" 2>/dev/null; then echo "$place can be written" >&2; exit 3; fi
done
exec "$@"
STUB
    chmod 0755 "$case_dir/read-only"
    check "$rig/good.age" "$rig/typed" /usr/bin/unshare --mount --propagation private "$case_dir/read-only" "${NOBODY[@]}" && verdict "$rig/good.age" || return 1
    cp "$case_dir/read-only" "$work/read-only"
    forge 'fill_manifest 65536' && check "$case_dir/forged.age" "$rig/typed" /usr/bin/unshare --mount --propagation private "$work/read-only" "${NOBODY[@]}" && verdict "$case_dir/forged.age" || because "a manifest of 64 KiB"
}

# searched <programs>: the search found the planted marker in a file and on a command line, and the key nowhere.
searched() {
    grep -qF "$PLANTED" "$case_dir/seen" && [[ "$(sort -u "$case_dir/files")" == "$planted_file" ]] || because "found in files: $(sort -u "$case_dir/files" | xargs)" || return 1
    [[ "$(grep -c '^core ' "$case_dir/seen")" -ge "$1" && "$(grep '^core ' "$case_dir/seen" | sort -u)" == "core 0" ]] || because "a core file could hold the key" || return 1
    ! grep -qaF -f "$rig/typed" -r "$case_dir" || because "the key is in $(grep -laF -f "$rig/typed" -r "$case_dir" | xargs)" || return 1
    ! grep -qaF -f "$rig/other" -r "$case_dir" || because "the wrong key is in $(grep -laF -f "$rig/other" -r "$case_dir" | xargs)"
}

key_is_nowhere() {
    local planted_file planted_process result=0
    planted_file="$(mktemp /tmp/restore-test.XXXXXX)"
    echo "$PLANTED" >"$planted_file"
    tail -n 0 -f "$planted_file" "/none/$PLANTED" >/dev/null 2>&1 &
    planted_process=$!
    {
        fresh searching && ulimit -c unlimited && at_terminal "wait:$PROMPT" "send:$rig/typed" -- /bin/bash -x ./restore.sh --check "$rig/good.age" && verdict "$rig/good.age" && searched 10 && grep -qx 'memory of tar -x -vv: 524288' "$case_dir/seen" \
            && fresh searching && check "$rig/good.age" "$rig/other" && refused "this key does not open this file" && searched 5
    } || result=1
    kill "$planted_process"
    wait "$planted_process" 2>/dev/null || true
    rm -f -- "$planted_file"
    return "$result"
}

# typed <printf format>: what is typed, in a file.
typed() {
    # shellcheck disable=SC2059
    printf "$1" >"$case_dir/typed"
}

# next_reader_gets_nothing: neither the next reader nor the screen has a word of the paste.
next_reader_gets_nothing() {
    [[ ! -s "$case_dir/out/next" ]] || because "the next reader got: $(head -c 100 "$case_dir/out/next" | cat -v)" || return 1
    ! grep -qaE 'AGE-SECRET-KEY-1[^.]|pasted' "$case_dir/out/screen" || because "the terminal shows the paste"
}

paste_is_thrown_away() {
    local text key
    key="$(cat "$rig/typed")"
    for text in "pasted one\npasted two\n$key\n" "pasted one\npasted two\n$key" "\n\n$key"; do
        fresh && typed "$text" && check "$rig/good.age" "$case_dir/typed" && refused "$NOT_A_KEY" && next_reader_gets_nothing || return 1
    done
    fresh && typed "$key\npasted two\npasted three" && check "$rig/good.age" "$case_dir/typed" && verdict "$rig/good.age" && next_reader_gets_nothing || return 1
    fresh && typed "pasted one\n" && printf '%s\npasted three' "$key" >"$case_dir/late" || return 1
    at_terminal "wait:$PROMPT" "send:$case_dir/typed" raw "send:$case_dir/late" -- ./restore.sh --check "$rig/good.age" && refused "$NOT_A_KEY" && next_reader_gets_nothing || because "the paste came in two parts" || return 1
    fresh searching && echo '[[ $line != "stty -echo"* ]] || /usr/bin/sleep 1' >"$case_dir/hook" && check "$rig/good.age" && verdict "$rig/good.age" && next_reader_gets_nothing || because "the terminal is slow to hide the key"
}

paste_has_a_limit() {
    fresh && seq -f 'pasted %g' 1 50 >"$case_dir/typed" && check "$rig/good.age" "$case_dir/typed" && refused "$NOT_A_KEY" && next_reader_gets_nothing || return 1
    ! said "lines were pasted" 2>/dev/null || because "fifty lines are called too many" || return 1
    fresh && seq -f 'pasted %g' 1 60 >"$case_dir/typed" && check "$rig/good.age" "$case_dir/typed" && refused "$NOT_A_KEY" && said "more than 50 lines were pasted: the end of the paste goes to your shell"
}

odd_keys_are_refused() {
    local key text
    key="$(cat "$rig/typed")"
    for text in "\n" " $key\n" "${key:0:40} ${key:40}\n" "$key \n" "${key%?}\n" "${key}Q\n" "${key,,}\n" "# $key\n" "\004"; do
        fresh && typed "$text" && check "$rig/good.age" "$case_dir/typed" && refused "$NOT_A_KEY" && next_reader_gets_nothing || because "typed: ${text/$key/<key>}" || return 1
    done
    fresh && check "$rig/good.age" "$rig/other" && refused "this key does not open this file" && next_reader_gets_nothing
}

prompt_can_be_left() {
    local signal
    fresh && typed '\003' && printf 'half a key' >"$case_dir/half" || return 1
    at_terminal "wait:$PROMPT" "send:$case_dir/half" "send:$case_dir/typed" -- ./restore.sh --check "$rig/good.age" && [[ "$status" -eq 1 && "$(cat "$case_dir/out/stdout")" == "restore: SHA-256 "* ]] && echo_is_back && nothing_running || because "Ctrl-C, or no digest before the prompt" || return 1
    for signal in TERM HUP QUIT INT; do
        fresh && at_terminal "wait:$PROMPT" "signal:$signal" -- ./restore.sh --check "$rig/good.age" && [[ "$status" -eq 1 ]] && echo_is_back && nothing_running || because "$signal: status $status" || return 1
    done
    fresh && typed '\032' && at_terminal "wait:$PROMPT" "send:$case_dir/typed" "send:$rig/typed" -- ./restore.sh --check "$rig/good.age" && verdict "$rig/good.age" || because "Ctrl-Z" || return 1
    fresh || return 1
    (cd "$case_dir/here" && timeout "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$case_dir/out" "wait:$PROMPT" close -- ./restore.sh --check "$rig/good.age") && nothing_running || because "a closed terminal"
}

# A run that is left while the whole file is read ends its programs too: they are in a process group of their own.
pass_can_be_left() {
    fresh searching || return 1
    # shellcheck disable=SC2016
    echo '[[ $line != "tar -x -vv"* ]] || { : >"$case_dir/out/reading"; exec /usr/bin/sleep 60; }' >"$case_dir/hook"
    at_terminal "wait:$PROMPT" "send:$rig/typed" exists:reading signal:INT -- ./restore.sh --check "$rig/good.age" && [[ "$status" -eq 1 && "$(wc -l <"$case_dir/out/stdout")" -eq 1 ]] && nothing_running
}

caller_is_checked() {
    local arguments
    fresh || return 1
    status=0
    (cd "$case_dir/here" && timeout "$HANG_GUARD_SECONDS" setsid -w ./restore.sh --check "$rig/good.age" <"$rig/typed") >"$case_dir/out/stdout" 2>"$case_dir/out/stderr" || status=$?
    [[ "$status" -eq 1 ]] && said "there is no terminal to type the key at" || return 1
    for arguments in "" "--check" "--check $rig/good.age x" "--force $rig/good.age"; do
        # shellcheck disable=SC2086
        fresh && at_terminal -- ./restore.sh $arguments && refused "usage: restore.sh --check <file>" || because "arguments: $arguments" || return 1
    done
    fresh && at_terminal -- "${NOBODY[@]}" ./restore.sh "$rig/good.age" && refused "run as root" || return 1
    fresh && mkfifo "$case_dir/pipe" || return 1
    for arguments in /none "$case_dir" "$case_dir/pipe" /dev/zero; do
        at_terminal -- ./restore.sh --check "$arguments" && refused "there is no such file" || because "file: $arguments" || return 1
    done
    fresh && install -m 0600 "$rig/good.age" "$case_dir/private" && at_terminal -- "${NOBODY[@]}" ./restore.sh --check "$case_dir/private" && refused "the file cannot be read" || return 1
    # shellcheck disable=SC2016
    fresh searching && echo '[[ $line != "stty -echo"* ]] || exit 1' >"$case_dir/hook" && at_terminal -- ./restore.sh --check "$rig/good.age" && refused "the terminal cannot be told to hide the key" && ! grep -qF "$PROMPT" "$case_dir/out/screen" || return 1
    # shellcheck disable=SC2016
    fresh searching && echo '[[ $line != "sha256sum "* ]] || exit 1' >"$case_dir/hook" && at_terminal -- ./restore.sh --check "$rig/good.age" && refused "the file cannot be read to its end" || return 1
    fresh && cp "$rig/good.age" "$case_dir/here/-d" && at_terminal "wait:$PROMPT" "send:$rig/typed" -- ./restore.sh --check -d && verdict "$rig/good.age" || return 1
    fresh && cp -a "$work/bin" "$case_dir/less" || return 1
    sed -i "s|^readonly CLEAN_PATH=.*|readonly CLEAN_PATH=$case_dir/less|" "$case_dir/here/restore.sh"
    rm "$case_dir/less/tar" && printf '#!/bin/sh\necho bsdtar 3.7.2\n' >"$case_dir/less/tar" && chmod 0755 "$case_dir/less/tar" || return 1
    at_terminal -- ./restore.sh --check "$rig/good.age" && refused "GNU tar is not installed" && rm "$case_dir/less/age" && at_terminal -- ./restore.sh --check "$rig/good.age" && refused "age is not installed (apt install age)"
}

# forge <commands>: an archive of the members of the good backup, changed by the commands, which run where the members are. order: what goes in, in this order.
forge() {
    local -a order options=()
    fresh || return 1
    cp -a "$rig/clear" "$case_dir/clear"
    mapfile -t order <"$rig/order"
    cd "$case_dir/clear"
    eval "$1"
    tar --create --numeric-owner --format=gnu -P "${options[@]}" -f "$case_dir/clear.tar" "${order[@]}" 2>/dev/null
    cd "$TESTS_DIR"
    age -R "$rig/recipient" -o "$case_dir/forged.age" "$case_dir/clear.tar"
    chmod 0644 "$case_dir/forged.age"
}

# name_again <member>: its line of the manifest says what the member is now.
name_again() {
    sed -i "s|^member $1 .*|member $1 $(stat -c %s "$1") $(sha256sum <"$1" | cut -d' ' -f1)|" manifest
}

# fill_manifest <size>
fill_manifest() {
    local line
    printf -v line 'clone_change %0*d' $(($1 - $(stat -c %s manifest) - 14)) 0
    echo "$line" >>manifest
    [[ "$(stat -c %s manifest)" -eq "$1" ]]
}

forged_is_refused() {
    forge "$1" && check "$case_dir/forged.age" && refused "$2" || because "archive: $1"
}

forged_is_good() {
    forge "$1" && check "$case_dir/forged.age" && verdict "$case_dir/forged.age" || because "archive: $1"
}

cut_file_is_refused() {
    local size cut
    fresh || return 1
    size="$(stat -c %s "$rig/good.age")"
    for cut in 1 17 2000; do
        head -c $((size - cut)) "$rig/good.age" >"$case_dir/cut.age"
        check "$case_dir/cut.age" && refused "the file is cut or damaged" || because "cut by $cut" || return 1
    done
    head -c $((size / 2)) "$rig/good.age" >"$case_dir/cut.age"
    check "$case_dir/cut.age" && refused "names more bytes than the file holds (is it cut?)" || return 1
    cp "$rig/good.age" "$case_dir/cut.age"
    printf X | dd of="$case_dir/cut.age" bs=1 seek=$((size - 40)) conv=notrunc status=none
    check "$case_dir/cut.age" && refused "the file is cut or damaged" || return 1
    printf X | cat "$rig/good.age" - >"$case_dir/cut.age"
    check "$case_dir/cut.age" && refused "the file is cut or damaged" || because "a byte more" || return 1
    head -c 100 "$rig/good.age" >"$case_dir/cut.age"
    check "$case_dir/cut.age" && refused "this key does not open this file, or the file is damaged at its start"
}

# fill_archive: clone.patch gets the size that puts nothing but zeros of the end of the archive in the last block that age encrypts, its last 2048 bytes.
fill_archive() {
    local name blocks=3 records=13
    for name in "${order[@]}"; do
        [[ "$name" == clone.patch ]] || blocks=$((blocks + 1 + ($(stat -c %s "$name") + 511) / 512))
    done
    ((records * 20 - 8 >= blocks)) || records=$((records + 32 * ((blocks + 8 - records * 20 + 639) / 640)))
    head -c $(((records * 20 - 8 - blocks) * 512)) /dev/zero >clone.patch
    name_again clone.patch
}

# Every member is right, only the exit code of age tells the damage. And age that is late with that last block is no damage.
end_of_the_file_counts() {
    forged_is_good fill_archive || return 1
    [[ $(($(stat -c %s "$case_dir/clear.tar") % 65536)) -eq 2048 && "$(tail -c 4096 "$case_dir/clear.tar" | tr -d '\0' | wc -c)" -eq 0 ]] || because "the last block holds more than zeros" || return 1
    head -c -20 "$case_dir/forged.age" >"$case_dir/cut.age"
    check "$case_dir/cut.age" && refused "$NOT_THE_END" || return 1
    mv "$case_dir/forged.age" "$work/filled.age"
    fresh searching || return 1
    # shellcheck disable=SC2016
    echo '[[ $line != "age -d -i - /dev/fd/"* ]] || { "$real" "$@" | { /usr/bin/head -c -2048; /usr/bin/sleep 1; /usr/bin/head -c 2048 /dev/zero; }; codes=("${PIPESTATUS[@]}"); exit $((codes[0] | codes[1])); }' >"$case_dir/hook"
    check "$work/filled.age" && verdict "$work/filled.age" || because "age was late"
}

# Another good backup takes the place of the bytes in the file while the key is typed; one that only takes the name of the file changes nothing.
changed_file_is_refused() {
    forge 'sed -i "s/^host .*/host evil.example/" manifest' || return 1
    mv "$case_dir/forged.age" "$work/evil.age"
    fresh searching && cp "$rig/good.age" "$case_dir/file.age" || return 1
    # shellcheck disable=SC2016
    printf '[[ $line != "stty -g"* ]] || /usr/bin/cp %q "$case_dir/file.age"\n' "$work/evil.age" >"$case_dir/hook"
    check "$case_dir/file.age" && refused "the file was changed while it was read" || return 1
    fresh searching && cp "$rig/good.age" "$case_dir/file.age" || return 1
    # shellcheck disable=SC2016
    printf '[[ $line != "stty -g"* ]] || /usr/bin/ln -f %q "$case_dir/file.age"\n' "$work/evil.age" >"$case_dir/hook"
    check "$case_dir/file.age" && verdict "$rig/good.age"
}

other_members_are_refused() {
    forged_is_good true && forged_is_refused 'order+=(ostyr.dump)' "$NOT_THE_END" && forged_is_refused 'order=("${order[@]:0:2}" ostyr.dump "${order[@]:2}")' "zitadel.dump $MISPLACED" \
        && forged_is_refused 'echo x >more; order+=(more)' "$NOT_THE_END" && forged_is_refused 'echo x >more; order=(manifest more "${order[@]:1}")' "ostyr.dump $MISPLACED" \
        && forged_is_refused 'order=("${order[@]:0:4}" "${order[@]:5}")' "$MISPLACED" && forged_is_refused 'unset "order[-1]"' "clone.patch $MISPLACED" \
        && forged_is_refused 'order[1]=zitadel.dump; order[2]=ostyr.dump' "ostyr.dump $MISPLACED" && forged_is_refused 'order+=(manifest)' "$NOT_THE_END"
}

other_contents_are_refused() {
    forged_is_refused 'echo >>zitadel.dump' "zitadel.dump $MISPLACED" && forged_is_refused 'truncate -s -1 zitadel.dump' "zitadel.dump $MISPLACED" \
        && forged_is_refused 'printf X | dd of=zitadel.dump bs=1 seek=9 conv=notrunc status=none' "zitadel.dump $OTHER_DIGEST" \
        && forged_is_good 'echo >>zitadel.dump; name_again zitadel.dump' && forged_is_good 'echo x >clone.patch; name_again clone.patch'
}

# What tar skips without a word.
odd_kinds_are_refused() {
    forged_is_refused 'ln -s /etc/passwd x; order+=(x)' "$NOT_THE_END" && forged_is_refused 'mkdir x; order+=(x)' "$NOT_THE_END" && forged_is_refused 'mkfifo x; order+=(x)' "$NOT_THE_END" \
        && forged_is_refused 'ln ostyr.dump x; order+=(x)' "$NOT_THE_END" && forged_is_refused 'mknod x c 1 3; order+=(x)' "$NOT_THE_END" \
        && forged_is_refused ': >clone.patch; name_again clone.patch; rm clone.patch; ln -s ostyr.dump clone.patch' "clone.patch $MISPLACED" \
        && forged_is_refused ': >clone.patch; name_again clone.patch; rm clone.patch; mkfifo clone.patch' "clone.patch $MISPLACED" \
        && forged_is_refused ': >clone.patch; name_again clone.patch; rm clone.patch; mkdir clone.patch' "clone.patch $MISPLACED" \
        && forged_is_refused 'ln -s /etc/passwd x; order=(manifest x "${order[@]:1}")' "ostyr.dump $MISPLACED"
}

odd_names_are_refused() {
    # shellcheck disable=SC2016
    forged_is_refused 'echo x >../x; order+=(../x)' "$NOT_THE_END" && forged_is_refused 'echo x >../x; order+=(../x); echo "member ../x 2 $(sha256sum <../x | cut -d" " -f1)" >>manifest' "holds a member line that cannot be read" \
        && forged_is_refused 'x="$(sha256sum </dev/null)"; echo "member x/../../y 0 ${x%% *}" >>manifest' "holds a member line that cannot be read" && forged_is_refused 'order[1]="$PWD/ostyr.dump"' "ostyr.dump $MISPLACED" && forged_is_refused 'order[1]=./ostyr.dump' "ostyr.dump $MISPLACED" \
        && forged_is_refused 'x=$(printf "x\ncodes 0 0\n\033[31mred"); echo >"$x"; order+=("$x")' "$NOT_THE_END" && forged_is_refused 'x=$(printf "ostyr.dump\n\033[31mred"); mv ostyr.dump "$x"; order[1]="$x"' "ostyr.dump $MISPLACED"
}

# A sparse member unfolds from nothing to a thousand billion bytes: it is refused before it is read.
sparse_members_are_refused() {
    forged_is_refused 'options=(--sparse); truncate -s 1T volume-state.tar' "volume-state.tar $MISPLACED" || return 1
    forged_is_refused 'options=(--sparse); truncate -s 1T volume-state.tar; sed -i "s/^member volume-state.tar [0-9]*/member volume-state.tar 1099511627776/" manifest' "names more bytes than the file holds" || return 1
    forged_is_refused 'options=(--sparse); truncate -s 1T manifest' "is larger than 65536 bytes"
}

odd_manifests_are_refused() {
    # shellcheck disable=SC2016
    forged_is_good 'fill_manifest 65536' && forged_is_refused 'fill_manifest 65537' "is larger than 65536 bytes" \
        && forged_is_refused 'echo "surprise 1" >>manifest' "holds the unknown key surprise" && forged_is_refused 'printf "\033[31mred 1\n" >>manifest' "holds a line without a key" && forged_is_refused 'echo >>manifest' "manifest $MISPLACED" \
        && forged_is_refused 'printf "\0" >>manifest' "holds a line without a key" && forged_is_refused 'sed -i "s/^host lab/&\x00/" manifest' "names no host" && forged_is_refused 'truncate -s -1 manifest' "manifest $MISPLACED" \
        && forged_is_refused 'sed -i "1s/1/2/" manifest' "does not start with 'ostyr-backup 1'" && forged_is_refused 'mv manifest x; order[0]=x' "this key does not open this file" \
        && forged_is_refused ': >manifest' "is no backup of Ostyr" && forged_is_refused 'truncate -s 0 clone.patch; name_again clone.patch; order=(clone.patch "${order[@]}")' "manifest $MISPLACED"
}

odd_facts_are_refused() {
    forged_is_refused 'sed -i "/^time /d" manifest' "names no time" && forged_is_refused 'sed -i "s/^time .*/time 20261324T030000Z/" manifest' "names no time" && forged_is_refused 'sed -i "s/^time .*/time 20261200T030000Z/" manifest' "names no time" && forged_is_refused 'sed -i "s/^time .*/&\x1b[31m/" manifest' "names no time" \
        && forged_is_refused 'sed -i "/^host /d" manifest' "names no host" && forged_is_refused 'sed -i "s/^host .*/host \x1b[31mred/" manifest' "names no host" && forged_is_refused 'echo "host other.example" >>manifest' "holds host twice" \
        && forged_is_refused 'sed -i "/^clone_head /d" manifest' "names no commit" && forged_is_refused 'sed -i "s/^clone_head .*/clone_head \x1b[31mred/" manifest' "names no commit"
}

# The manifest and the archive agree, and yet this is no whole backup.
other_lists_are_refused() {
    local incomplete="does not name the members of a backup, in their order" name
    for name in ostyr.dump zitadel.dump secrets.tar config.tar clone.patch; do
        forged_is_refused "sed -i '/^member $name /d' manifest; mapfile -t order < <(printf '%s\n' \"\${order[@]}\" | grep -vx $name)" "$incomplete" || return 1
    done
    # shellcheck disable=SC2016
    forged_is_refused 'sed -i "/^member volume-/d" manifest; mapfile -t order < <(printf "%s\n" "${order[@]}" | grep -v ^volume-)' "$incomplete" \
        && forged_is_refused 'sed -i "/^member /d" manifest; order=(manifest)' "$incomplete" \
        && forged_is_refused 'x="$(grep "^member ostyr.dump" manifest)"; sed -i "/^member ostyr.dump /d; s/^member zitadel.dump .*/&\n$x/" manifest; order[1]=zitadel.dump; order[2]=ostyr.dump' "$incomplete" \
        && forged_is_refused 'x="$(grep "^member volume-state.tar" manifest)"; sed -i "s/^member volume-state.tar .*/&\n$x/" manifest; mapfile -t order < <(printf "%s\n" "${order[@]}" | sed "s/^volume-state.tar$/&\n&/")' "names a member twice"
}

run_checks() {
    setup
    expect good_file good_file
    expect nothing_written nothing_is_written
    expect key_nowhere key_is_nowhere
    expect paste paste_is_thrown_away
    expect paste_limit paste_has_a_limit
    expect odd_keys odd_keys_are_refused
    expect left_prompt prompt_can_be_left
    expect left_pass pass_can_be_left
    expect caller caller_is_checked
    expect cut_file cut_file_is_refused
    expect cut_end end_of_the_file_counts
    expect changed_file changed_file_is_refused
    expect other_members other_members_are_refused
    expect other_contents other_contents_are_refused
    expect odd_kinds odd_kinds_are_refused
    expect odd_names odd_names_are_refused
    expect sparse sparse_members_are_refused
    expect odd_manifests odd_manifests_are_refused
    expect odd_facts odd_facts_are_refused
    expect other_lists other_lists_are_refused
    rm -rf -- "${work:?}"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated text
    [[ -z "${RESTORE_TEST_ONLY:-}" || "$name" =~ $RESTORE_TEST_ONLY ]] || return 0
    count=$((count + 1))
    text="$(<"$COMPOSE_DIR/restore.sh")"
    if [[ "${text#*"$old"}" == *"$old"* ]]; then
        printf 'FAIL mutant %s: the text to mutate is in the script more than once\n' "$name"
        failures=$((failures + 1))
        return 0
    fi
    mutated="$work/$name"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/restore.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif RESTORE_TEST_RIG="$rig" RESTORE_TEST_CHECK="$check" RESTORE_TEST_SCRIPT="$mutated" "$TESTS_DIR/restore-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep -m 1 '^     ' "$mutated.log" | cut -c 6-180)"
    fi
    rm -f -- /tmp/restore-mutant /tmp/restore-mutant-key
}

run_mutants() {
    local count=0
    setup
    run_mutant paste_kept paste 'count < PASTE_LINES * PASTE_LINE_BYTES' 'count < 0'
    run_mutant echo_back_first paste '    stty -icanon min 1' $'    stty echo <&"$terminal"\n    stty -icanon min 1'
    run_mutant paste_by_lines paste $'    stty -icanon min 1 time 0 <&"$terminal" || true\n    for ((count = 0; count < PASTE_LINES * PASTE_LINE_BYTES && lines < PASTE_LINES; count++)); do\n        IFS= read -r -t "$PASTE_SILENCE_SECONDS" -n 1' $'    for ((count = 0; count < PASTE_LINES; count++)); do\n        IFS= read -r -t "$PASTE_SILENCE_SECONDS"'
    run_mutant echo_never_off paste 'stty -echo <&' 'true <&'
    run_mutant prompt_before_the_echo_is_off paste ' && stty -echo <&"$terminal" || fail "the terminal cannot be told to hide the key"' ' || fail "the terminal cannot be told to hide the key"; { sleep 0; stty -echo <&"$terminal"; } &'
    run_mutant hiding_unchecked caller '&& stty -echo <&"$terminal" || fail' '&& { stty -echo <&"$terminal" || true; } || fail'
    run_mutant digest_after_the_key left_prompt $'    echo "restore: SHA-256 $file_digest"\n    say "compare it with the one backup.sh printed: the key proves that nobody changed the file, not who made it"\n    ask_key\n' $'    ask_key\n    echo "restore: SHA-256 $file_digest"\n'
    run_mutant unread_file_accepted caller '|| fail "the file cannot be read to its end"' '|| true'
    run_mutant paste_lines_x1000 paste_limit 'PASTE_LINES=50' 'PASTE_LINES=50000'
    run_mutant silence_x1000 paste 'PASTE_SILENCE_SECONDS=0.3' 'PASTE_SILENCE_SECONDS=300'
    run_mutant manifest_x1000 odd_manifests 'MANIFEST_BYTES=65536' 'MANIFEST_BYTES=65536000'
    run_mutant empty_manifest_unnamed odd_keys '[ -n "$manifest" ] ||' 'true ||'
    run_mutant paste_limit_unsaid paste_limit '[ "$silent" -eq 1 ] || say' '[ "$silent" -eq 2 ] && say'
    run_mutant paste_lines_uncounted paste_limit '[ -n "$thrown" ] || lines=$((lines + 1))' 'true'
    run_mutant key_unchecked odd_keys '[[ $key =~ $KEY_RE ]]' 'true'
    run_mutant key_loosely_checked odd_keys 'Z]{58}$' 'Z]{58}'
    run_mutant key_begin_unchecked odd_keys "KEY_RE='^AGE" "KEY_RE='AGE"
    run_mutant echo_stays_off left_prompt $'    restore_terminal\n    [ -z "$child" ]' '    [ -z "$child" ]'
    run_mutant signals_untrapped left_prompt "trap 'exit 1' HUP INT QUIT TERM" "true"
    run_mutant stop_allowed left_prompt "    trap '' TSTP" "    true"
    run_mutant programs_left left_pass 'kill -TERM -- "-$child"' 'true'
    run_mutant key_as_argument key_nowhere $'"$({ printf \'%s\\n\' "$key" | age' $'"$({ printf \'%s\\n\' "$key" | tee "/none/$key" | age'
    run_mutant key_in_a_file key_nowhere $'"$({ printf \'%s\\n\' "$key" | age' $'"$({ printf \'%s\\n\' "$key" | tee /tmp/restore-mutant-key | age'
    run_mutant key_in_the_environment key_nowhere $'\nkey=""\n' $'\nexport key=""\n'
    run_mutant core_allowed key_nowhere 'ulimit -c 0' 'true'
    run_mutant tar_memory_unbounded key_nowhere 'ulimit -v "$TAR_MEMORY_KIB"; exec tar' 'exec tar'
    run_mutant trace_kept key_nowhere 'if [ "${OSTYR_RESTORE_CLEAN:-}" != 1 ]; then' 'if false; then'
    run_mutant member_in_a_file nothing_written '; exec sha256sum' '; tee /tmp/restore-mutant | sha256sum; [ -s /tmp/restore-mutant ] || kill $PPID'
    run_mutant docker_asked nothing_written '    command -v age >/dev/null ||' '    command -v docker >/dev/null && command -v age >/dev/null ||'
    run_mutant codes_ignored cut_end '[ "$line" = "codes 0 0" ]' '[[ $line == codes* ]]'
    run_mutant verdict_before_the_codes cut_end $'    check_archive\n    echo "restore: the file is whole: its ${#names[@]} members are what its manifest says"' $'    echo "restore: the file is whole: its ${#names[@]} members are what its manifest says"\n    check_archive'
    run_mutant change_unseen changed_file '[ "$line" = "file $file_digest  -" ]' '[[ $line == file* ]]'
    run_mutant size_and_name_unchecked other_members '[ "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" = "${sizes[i]} ${names[i]}" ]' 'true'
    run_mutant name_unchecked other_members '[ "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" = "${sizes[i]} ${names[i]}" ]' '[ "${BASH_REMATCH[1]}" = "${sizes[i]}" ]'
    run_mutant size_unchecked sparse '[ "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}" = "${sizes[i]} ${names[i]}" ]' '[ "${BASH_REMATCH[2]}" = "${names[i]}" ]'
    run_mutant digest_unchecked other_contents '[ "$line" = "${names[i]} ${sizes[i]} ${digests[i]}  -" ]' 'true'
    run_mutant kind_unchecked odd_kinds "readonly LISTED_RE='^-[" "readonly LISTED_RE='^.["
    run_mutant more_members_accepted other_members $'    next_line || true\n' $'    next_line || true\n    [[ $line != -* ]] || { next_line; next_line; }\n'
    run_mutant skipped_member_accepted odd_kinds $'    next_line || true\n' $'    next_line || true\n    [[ $line != [lhpdc]* || $line == codes* ]] || next_line\n'
    run_mutant total_unbounded sparse '(( total <= file_bytes ))' 'true'
    run_mutant manifest_unbounded odd_manifests '(( ${#manifest} + 1 <= MANIFEST_BYTES ))' 'true'
    run_mutant manifest_short odd_manifests '<= MANIFEST_BYTES ))' '< MANIFEST_BYTES ))'
    run_mutant unknown_key_accepted odd_manifests '[[ $MANIFEST_KEYS == *" $name "* ]]' 'true'
    run_mutant key_form_unchecked odd_manifests '[[ $name =~ ^[a-z_]{1,32}$ ]]' 'true'
    run_mutant version_unchecked odd_manifests '[ "${lines[0]}" = "$FIRST_LINE" ]' 'true'
    run_mutant member_name_with_a_path odd_names 'a-z0-9.-]{0,99}) (0' 'a-z0-9./-]{0,99}) (0'
    run_mutant member_line_skipped odd_names '[[ ${line#* } =~ $MEMBER_RE ]] ||' '[[ ${line#* } =~ $MEMBER_RE ]] || continue ||'
    run_mutant line_shown_raw odd_manifests '"holds a line without a key"' '"holds a line without a key: $line"'
    run_mutant time_unchecked odd_facts '|| refuse_manifest "names no time"' '|| true'
    run_mutant host_unchecked odd_facts '|| refuse_manifest "names no host"' '|| true'
    run_mutant commit_unchecked odd_facts '|| refuse_manifest "names no commit"' '|| true'
    run_mutant fact_twice odd_facts '[ -z "${facts[$name]+given}" ]' 'true'
    run_mutant list_unchecked other_lists '[[ "${names[*]}" =~ $MEMBERS_RE ]]' 'true'
    run_mutant doubles_accepted other_lists '[ -z "$(printf '"'%s\\n'"' "${names[@]}" | sort | uniq -d)" ]' 'true'
    run_mutant terminal_not_asked caller '|| fail "there is no terminal to type the key at"' '|| terminal=0'
    run_mutant kind_of_file_unchecked caller '[ -f "$file" ] ||' 'true ||'
    run_mutant tar_unchecked caller '[[ "$(tar --version 2>/dev/null)" == *"GNU tar"* ]]' 'true'
    run_mutant age_unchecked caller 'command -v age >/dev/null ||' 'true ||'
    run_mutant usage_unchecked caller '[ $# -eq 2 ] && [ "$1" = --check ]' '[ "${1:-}" = --check ]'
    printf '%s mutants run\n' "$count"
    rm -rf -- "${work:?}"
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
