#!/usr/bin/env bash
# Usage: deploy/compose/tests/backup-key-test.sh            (as root in a lab VM only: refused elsewhere; needs age and python3-pexpect)
#        deploy/compose/tests/backup-key-test.sh mutants    (each mutated copy of backup.sh must fail the check named for it, run alone; BACKUP_KEY_TEST_ONLY=<regex on the mutant name> runs some)
# backup.sh --key at a real terminal (at-terminal.py) with the real age, and backup.sh --install and --check against a stub systemctl that loads the units at daemon-reload, takes the lock of the backup and writes its stamp.
# The backup itself is in backup-test.sh.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${BACKUP_KEY_TEST_SCRIPT:-$COMPOSE_DIR/backup.sh}"
readonly HANG_GUARD_SECONDS=120
readonly KEY_RE='AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}'
readonly READY="Press Enter when you are ready"
readonly PROMPT="it is not shown"
readonly NO_KEY="no key, so nothing is backed up: run sudo"
readonly OLD_DATE='2020-01-02 03:04:05'
readonly ENTER_SCREEN=$'\033[?1049h' LEAVE_SCREEN=$'\033[2J\033[H\033[?1049l'
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${BACKUP_KEY_TEST_CHECK:-}" || "$description" == "$BACKUP_KEY_TEST_CHECK" ]] || return 0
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

write_stubs() {
    cat >"$work/systemctl" <<'STUB'
#!/bin/bash
d="$(dirname "$0")/case"
echo "systemctl $*" >>"$d/calls"
mode="$(cat "$d/mode" 2>/dev/null || true)"
state() { cat "$d/sys/$1" 2>/dev/null || echo "$2"; }
case "$1" in
stop)
    [ "$2" != ostyr-backup.service ] || touch "$d/a-backup-was-stopped"
    [ -e "$d/units/$2" ] || { echo "Failed to stop $2: Unit $2 not loaded." >&2; exit 5; }
    echo inactive >"$d/sys/active.$2" ;;
reset-failed) [ -e "$d/sys/loaded.service" ] || exit 1 ;;
daemon-reload) cp "$d/units/ostyr-backup.service" "$d/sys/loaded.service" ;;
show)
    case "$*" in
    "show -p ActiveState --value "*) state "active.$5" inactive ;;
    "show -p ExecStart ostyr-backup.service")
        command="$(sed -n 's/^ExecStart=//p' "$d/sys/loaded.service")"
        [ "$mode" != dropin ] || command=/usr/bin/true
        echo "ExecStart={ path=${command%% *} ; argv[]=$command ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;
    *) echo "stub: $*" >&2; exit 1 ;;
    esac ;;
start)
    [ -e "$d/etc/recipient" ] || exit 1
    if [ -e "$d/run/lock" ] && ! flock -n "$d/run/lock" true; then echo "the lock is held" >>"$d/calls"; exit 1; fi
    if [ "$mode" = hold ]; then
        touch "$d/out/started"
        for ((i = 0; i < 3000; i++)); do [ ! -e "$d/go" ] || break; sleep 0.01; done
        exit 1
    fi
    [ "$mode" != fails ] || exit 1
    [ "$mode" != nostamp ] || exit 0
    echo "20261226T030000Z ostyr-20261226T030000Z.tar.age $RANDOM$RANDOM" >"$d/lib/last-success" ;;
enable) echo enabled >"$d/sys/enabled"; [ "$mode" = inactive ] || echo active >"$d/sys/active.${!#}"; [ "$mode" != disabled ] || echo disabled >"$d/sys/enabled" ;;
is-enabled) state enabled disabled ;;
is-active) state "active.$2" inactive ;;
esac
STUB
    # The clock of a limit: a start of the unit that lasts longer than its limit, as the file lasts says, is stopped at once.
    cat >"$work/timeout" <<'STUB'
#!/bin/bash
d="$(dirname "$0")/case"
[[ $1 != --kill-after=* ]] || shift
limit="$1"
shift
if [[ "$*" == *" start "* && -e "$d/lasts" && "$(<"$d/lasts")" -gt "$limit" ]]; then echo "stopped after $limit" >>"$d/calls"; exit 124; fi
exec "$@"
STUB
    printf '#!/bin/bash\necho "journalctl $*" >>"%s/case/calls"\necho "backup: error: the disk of /mnt/nas is not mounted"\n' "$work" >"$work/journalctl"
    chmod 0755 "$work/systemctl" "$work/timeout" "$work/journalctl"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/backup-key.XXXXXX")"
    chmod 0755 "$work"
    d="$work/case"
    write_stubs
    age-keygen 2>/dev/null | tail -n 1 >"$work/other"
    printf '\n' >"$work/enter"
    printf '\necho PASTED-TWO\necho PASTED-THREE\n' >"$work/lines"
    printf '\necho PASTED-TWO\necho PASTED-THREE' >"$work/open-end"
    { cat "$work/other"; printf 'echo PASTED-TWO\necho PASTED-THREE\n'; } >"$work/wrong"
    printf '\003' >"$work/ctrl-c"
    printf '\004' >"$work/ctrl-d"
}

# fresh: a finished installation without a key.
fresh() {
    local name
    rm -rf -- "${work:?}/case"
    compose="$d/clone/deploy/compose"
    mkdir -p "$compose/config" "$d/out" "$d/units" "$d/sys" "$d/run-systemd"
    install -d -m 0700 "$compose/secrets" "$d/lib" "$d/run"
    printf 'directory=/var/backups/ostyr\n' >"$compose/config/backup.conf"
    printf 'host: lab.example\n' >"$compose/secrets/install-done"
    printf '%37s' '' | tr ' ' '\n' >"$compose/secrets/command-keys.yaml"
    for name in command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed; do printf '%064d\n' 0 >"$compose/secrets/$name"; done
    chmod 0600 "$compose"/secrets/*
    echo "1000.50 0.00" >"$d/uptime"
    : >"$d/calls"
    sed -e "s|^readonly RECIPIENT_FILE=.*|readonly RECIPIENT_FILE=$d/etc/recipient|" -e "s|^readonly STATE_DIR=.*|readonly STATE_DIR=$d/lib|" -e "s|^readonly RUN_DIR=.*|readonly RUN_DIR=$d/run|" \
        -e "s|^readonly UPTIME_FILE=.*|readonly UPTIME_FILE=$d/uptime|" -e "s|^readonly UNIT_DIR=.*|readonly UNIT_DIR=$d/units|" -e "s|^readonly SYSTEMCTL=.*|readonly SYSTEMCTL=$work/systemctl|" \
        -e "s|^readonly JOURNALCTL=.*|readonly JOURNALCTL=$work/journalctl|" -e "s|^readonly TIMEOUT_BIN=.*|readonly TIMEOUT_BIN=$work/timeout|" -e "s|^readonly SYSTEMD_RUN_DIR=.*|readonly SYSTEMD_RUN_DIR=$d/run-systemd|" \
        "$SCRIPT_UNDER_TEST" >"$compose/backup.sh"
    chmod 0755 "$compose/backup.sh"
    [[ "$(grep -c "$work" "$compose/backup.sh")" -eq 9 ]] || because "the script was not rendered"
}

with_a_key() {
    fresh || return 1
    install -d -m 0700 "$d/etc"
    age-keygen -y "$work/other" >"$d/etc/recipient"
    chmod 0400 "$d/etc/recipient"
}

# at_terminal <step>... -- <argument of backup.sh>...
at_terminal() {
    local -a steps=()
    while [[ "$1" != -- ]]; do steps+=("$1"); shift; done
    shift
    rm -rf -- "${d:?}"/out/*
    timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$d/out" "${steps[@]}" -- /usr/bin/env -u TERM "$compose/backup.sh" "$@" >"$d/driver" 2>&1 || because "the terminal: $(tail -n 1 "$d/driver")" || return 1
    status="$(cat "$d/out/status")"
}

# without_a_terminal <argument>...
without_a_terminal() {
    status=0
    timeout -k 5 "$HANG_GUARD_SECONDS" setsid -w "$compose/backup.sh" "$@" >"$d/out/stdout" 2>"$d/out/stderr" </dev/null || status=$?
}

said() {
    grep -qhF -- "$1" "$d/out/stdout" "$d/out/stderr" || because "not said: $1 (status $status): $(tail -n 3 "$d/out/stderr" | tr '\n' '|')"
}

ended() {
    [[ "$status" -eq "$1" ]] || because "status $status, not $1: $(tail -n 3 "$d/out/stderr" | tr '\n' '|')"
}

no_recipient() {
    [[ ! -e "$d/etc/recipient" && ! -L "$d/etc/recipient" && ! -e "$d/etc/recipient.new" ]] || because "a recipient was written"
}

# terminal_is_clean: the next reader gets nothing, what is typed is shown again, and the key was wiped from the alternate screen, which was left.
terminal_is_clean() {
    local after
    [[ ! -s "$d/out/next" ]] || because "the next reader gets: $(head -c 80 "$d/out/next" | cat -v)" || return 1
    grep -qE '(^| )echo( |$)' "$d/out/terminal" && grep -qE '(^| )icanon( |$)' "$d/out/terminal" || because "the terminal hides what is typed" || return 1
    after="$(<"$d/out/screen")"
    [[ "$(grep -caE "$KEY_RE" "$d/out/screen")" -eq 1 ]] || because "the key is not on the screen exactly once" || return 1
    [[ "${after%%"$ENTER_SCREEN"*}" != "$after" && ! "${after%%"$ENTER_SCREEN"*}" =~ $KEY_RE ]] || because "the key is not on the alternate screen" || return 1
    after="${after#*"$ENTER_SCREEN"}"
    [[ "${after#*"$LEAVE_SCREEN"}" != "$after" && ! "${after#*"$LEAVE_SCREEN"}" =~ $KEY_RE && "$after" != *PASTED* ]] || because "the key is not wiped, or a paste is shown" || return 1
    ! grep -qE "$KEY_RE" "$d/out/stdout" "$d/out/stderr" || because "the key is in the output"
}

key_is_handed_over() {
    local ends shown
    for ends in lines open-end; do
        fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "key:$work/$ends" -- --key && ended 0 && said "you hold the key" || return 1
        shown="$(grep -aoE "$KEY_RE" "$d/out/screen" | head -n 1)"
        [[ "$(cat "$d/etc/recipient")" == "$(printf '%s\n' "$shown" | age-keygen -y)" && "$(stat -c %u:%a:%h "$d/etc/recipient")" == 0:400:1 && "$(stat -c %u:%a "$d/etc")" == 0:700 && "$(ls -A "$d/etc")" == recipient ]] \
            || because "the recipient is not that of the key" || return 1
        terminal_is_clean && grep -q "no backup was made since, forget it" "$d/out/screen" && grep -q "keep their key: only it opens them" "$d/out/screen" && ! grep -qi void "$d/out/screen" || because "the words on an earlier key" || return 1
    done
    # The rest of the paste arrives once the key is read: a longer silence is waited for, so that a slow machine changes nothing.
    fresh && sed -i 's/^readonly PASTE_SILENCE_SECONDS=.*/readonly PASTE_SILENCE_SECONDS=5/' "$compose/backup.sh" || return 1
    at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "key:$work/enter" raw "send:$work/lines" -- --key && ended 0 && terminal_is_clean
}

key_is_nowhere() {
    cat >"$work/search" <<'SEARCH'
#!/bin/bash
# The key is on the input. The first search has to find the planted copies, or the second proves nothing.
IFS= read -r key
d="${1%/out}"
look() {
    local file
    grep -rlaFf <(printf '%s\n' "$key") --exclude=screen "$d" /tmp /var/tmp /dev/shm /run /etc /root /var/log 2>/dev/null
    for file in /proc/[0-9]*/cmdline /proc/[0-9]*/environ; do
        tr '\0' '\n' 2>/dev/null <"$file" | grep -qaFf <(printf '%s\n' "$key") && echo "$file"
    done
    return 0
}
planted=("$d/planted" /dev/shm/ostyr-planted /run/ostyr-planted /tmp/ostyr-planted)
for place in "${planted[@]}"; do printf '%s\n' "$key" >"$place"; done
(exec -a "$key" sleep 60) &
look | sort -u >"$d/found-planted"
kill $!
wait $! 2>/dev/null
rm -f -- "${planted[@]}"
[ "$(grep -c planted "$d/found-planted")" -ge 4 ] && grep -q cmdline "$d/found-planted" || echo "the search does not find what is planted" >>"$d/found"
look >>"$d/found"
exit 0
SEARCH
    chmod 0755 "$work/search"
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "run:$work/search" "key:$work/lines" -- --key && ended 0 || return 1
    grep -aoE "$KEY_RE" "$d/out/screen" | head -n 1 | "$work/search" "$d/out" 2>/dev/null
    [[ -e "$d/found" && ! -s "$d/found" ]] || because "the key is in: $(sort -u "$d/found" | head -n 5 | tr '\n' ' ')"
}

# faulty: a terminal without a key whose script finds these ln, sync and rm first; the file fault says which one fails, or what happens right after ln.
faulty() {
    local name
    fresh && install -d "$d/bin" && echo "$1" >"$d/fault" || return 1
    cat >"$d/bin/ln" <<'STUB'
#!/bin/bash
d="${0%/bin/*}"
fault="$(<"$d/fault")"
case "$fault" in
ln-nothing) exit 1 ;;
ln-other) echo another >"${!#}"; exit 1 ;;
esac
/usr/bin/ln "$@" || exit
case "$fault" in
ln-status) exit 1 ;;
clock) echo "900000.50 0.00" >"$d/uptime" ;;
signal-*) kill -s "${fault#signal-}" "$PPID" ;;
esac
STUB
    cat >"$d/bin/sync" <<'STUB'
#!/bin/bash
case "$(<"${0%/bin/*}/fault") ${!#}" in
"sync-new "*/recipient.new | "sync-file "*/recipient | "sync-directory "*/etc) echo "sync: error syncing: Input/output error" >&2; exit 1 ;;
esac
exec /usr/bin/sync "$@"
STUB
    cat >"$d/bin/rm" <<'STUB'
#!/bin/bash
d="${0%/bin/*}"
[[ "$(<"$d/fault") ${!#}" != "rm-new "*/recipient.new || ! -e "$d/etc/recipient" ]] || exit 1
exec /usr/bin/rm "$@"
STUB
    chmod 0755 "$d"/bin/*
    sed -i "s|PATH=/usr/bin:/bin|PATH=$d/bin:/usr/bin:/bin|g" "$compose/backup.sh"
    [[ "$(grep -c "PATH=$d/bin:" "$compose/backup.sh")" -eq 2 ]] || because "the stubs are not on the path"
}

# hand_over [<step before the paste>]: the right key is pasted. shown is its public half.
hand_over() {
    at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" ${1:+"$1"} "key:$work/lines" -- --key && terminal_is_clean || return 1
    shown="$(grep -aoE "$KEY_RE" "$d/out/screen" | head -n 1 | age-keygen -y)"
}

recipient_is_the_shown_one() {
    [[ "$(cat "$d/etc/recipient")" == "$shown" && "$(stat -c %u:%a "$d/etc/recipient")" == 0:400 ]] || because "the recipient is not that of the key shown"
}

not_called_void() {
    ! grep -qi void "$d/out/stdout" "$d/out/stderr" || because "the key is called void: $(grep -hi void "$d/out/stderr" | head -n 1)"
}

# key_is_accepted_again: the next run finds the key, repairs the count of links and makes no other one.
key_is_accepted_again() {
    echo none >"$d/fault"
    echo "1000.50 0.00" >"$d/uptime"
    at_terminal -- --key && ended 0 && said "given earlier: it is the last one you pasted here, keep it" && recipient_is_the_shown_one && [[ "$(stat -c %h "$d/etc/recipient")" -eq 1 && "$(ls -A "$d/etc")" == recipient ]] || because "the next run does not take the key"
}

readonly IN_USE="THIS KEY IS IN USE: keep it. Its record may not be safe on the disk yet: run the same command again. Once a backup exists, sudo ./restore.sh --check <file> proves the key"
readonly NOT_KNOWN="it is not known whether this key is in use: KEEP IT and run the same command again. If that run says 'given earlier', this key is in use; if it shows a new key, forget this one"

fault_after_the_link_keeps_the_key() {
    local fault shown
    for fault in sync-directory rm-new clock; do
        faulty "$fault" && hand_over && ended 1 && said "$IN_USE" && not_called_void && recipient_is_the_shown_one && key_is_accepted_again || because "fault: $fault" || return 1
    done
    faulty ln-status && hand_over && ended 0 && said "you hold the key" && recipient_is_the_shown_one && key_is_accepted_again || because "ln made the name and says 1"
}

unread_record_is_not_known() {
    local fault shown
    for fault in ln-nothing ln-other; do
        faulty "$fault" && hand_over && ended 1 && said "$NOT_KNOWN" && not_called_void || because "fault: $fault" || return 1
    done
    faulty ln-nothing && hand_over && [[ ! -e "$d/etc/recipient" ]] && echo none >"$d/fault" && hand_over && ended 0 && recipient_is_the_shown_one || because "the next run shows no new key"
}

signal_after_the_link_waits() {
    local name shown
    for name in TERM HUP INT QUIT; do
        faulty "signal-$name" && hand_over && ended 0 && said "you hold the key" && recipient_is_the_shown_one && key_is_accepted_again || because "after SIG$name" || return 1
    done
    faulty signal-KILL && hand_over && ended 137 && recipient_is_the_shown_one && key_is_accepted_again || because "after SIGKILL"
}

fault_before_the_link_is_void() {
    local shown
    faulty sync-new && hand_over && ended 1 && said "cannot be written: the key shown before is void, nothing is backed up" && said "Input/output error" && [[ ! -e "$d/etc/recipient" ]] || because "the sync before ln"
}

# late_paste_is_recorded: the right key comes in the last second of the owner's time.
late_paste_is_recorded() {
    local shown
    faulty none || return 1
    printf '#!/bin/bash\necho "%s.50 0.00" >"%s/uptime"\n' $((1000 + $(sed -n 's/^readonly HANDOVER_SECONDS=//p' "$COMPOSE_DIR/backup.sh"))) "$d" >"$work/clock"
    chmod 0755 "$work/clock"
    hand_over "run:$work/clock" && ended 0 && said "you hold the key" && recipient_is_the_shown_one
}

earlier_key_is_synced() {
    local fault shown
    for fault in sync-file sync-directory; do
        faulty none && hand_over && ended 0 && echo "$fault" >"$d/fault" || return 1
        at_terminal -- --key && ended 1 && said "the key is in use, keep it, but its record may not be safe on the disk" && not_called_void && recipient_is_the_shown_one && key_is_accepted_again || because "fault: $fault" || return 1
    done
}

no_terminal_is_status_3() {
    fresh && without_a_terminal --key && ended 3 && said "there is no terminal to show the key at" && said "$NO_KEY" && no_recipient
}

wrong_copies_are_refused() {
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "send:$work/wrong" "wait:Tries left: 2" "wait:$PROMPT" "send:$work/wrong" "wait:Tries left: 1" "wait:$PROMPT" "send:$work/wrong" -- --key \
        && ended 3 && said "the key shown before is void" && said "$NO_KEY" && no_recipient && terminal_is_clean || return 1
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "send:$work/wrong" "wait:Tries left: 2" "wait:$PROMPT" "key:$work/lines" -- --key && ended 0 && [[ -e "$d/etc/recipient" ]] && terminal_is_clean
}

# time_ends_the_wait: the injected clock moves by the limit of production while the key is on the screen. In the second case one second is left, and the wait at the prompt ends by itself.
time_ends_the_wait() {
    local limit
    limit="$(sed -n 's/^readonly HANDOVER_SECONDS=//p' "$COMPOSE_DIR/backup.sh")"
    fresh || return 1
    printf '#!/bin/bash\necho "%s.50 0.00" >"%s/uptime"\n' $((1000 + limit)) "$d" >"$work/clock"
    chmod 0755 "$work/clock"
    at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "run:$work/clock" "send:$work/wrong" -- --key && ended 3 && said "the time is over: the key shown before is void" && no_recipient && terminal_is_clean || return 1
    fresh || return 1
    printf '#!/bin/bash\necho "%s.50 0.00" >"%s/uptime"\n' $((999 + limit)) "$d" >"$work/clock"
    at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "run:$work/clock" "send:$work/wrong" "wait:Tries left: 2" "wait:$PROMPT" -- --key && ended 3 && said "the time is over" && no_recipient && terminal_is_clean
}

signals_are_status_1() {
    local name
    for name in INT TERM HUP QUIT; do
        fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "signal:$name" -- --key && ended 1 && no_recipient && terminal_is_clean || because "after SIG$name" || return 1
    done
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "send:$work/ctrl-c" -- --key && ended 1 && no_recipient && terminal_is_clean || because "after Ctrl-C" || return 1
    fresh && at_terminal "wait:$READY" "send:$work/ctrl-c" -- --key && ended 1 && no_recipient
}

# An end of file (Ctrl-D) is what a closed terminal gives to a reader that lives on.
closed_terminal_is_status_1() {
    local i
    fresh && at_terminal "wait:$READY" "send:$work/ctrl-d" -- --key && ended 1 && said "the terminal was closed" && no_recipient || return 1
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "send:$work/ctrl-d" -- --key && ended 1 && said "the terminal was closed" && no_recipient && terminal_is_clean || return 1
    fresh && timeout "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$d/out" "wait:$READY" "send:$work/enter" "wait:$PROMPT" close -- "$compose/backup.sh" --key || return 1
    for ((i = 0; i < 1000; i++)); do
        [[ -e "/proc/$(<"$d/out/pid")" ]] || break
        sleep 0.01
    done
    [[ ! -e "/proc/$(<"$d/out/pid")" ]] && no_recipient && flock -n "$d/run/lock" true || because "the script lives on without its terminal"
}

# behind_a_pipe: sudo starts the command in the background of a terminal of its own when its output is no terminal, and passes on nothing that is typed until a program there asks for the foreground.
behind_a_pipe() {
    fresh || return 1
    grep -q '^Defaults.*use_pty' /etc/sudoers || because "sudo gives no terminal of its own here" || return 1
    printf '#!/bin/bash\nset -o pipefail\nsudo -n /usr/bin/env -u TERM "%s/backup.sh" --key 2>&1 | tee "%s/log"\n' "$compose" "$d" >"$work/piped"
    chmod 0755 "$work/piped"
    rm -rf -- "${d:?}"/out/*
    timeout -k 5 "$HANG_GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$d/out" "wait:$READY" "send:$work/enter" "wait:$PROMPT" "key:$work/lines" -- "$work/piped" >"$d/driver" 2>&1 || because "nothing typed arrives" || return 1
    [[ "$(<"$d/out/status")" -eq 0 && -e "$d/etc/recipient" ]] && grep -q "you hold the key" "$d/log" || because "status $(<"$d/out/status"): $(tail -n 2 "$d/log")" || return 1
    [[ "$(grep -caE "$KEY_RE" "$d/out/screen")" -eq 1 ]] && ! grep -qE "$KEY_RE" "$d/log" || because "the key is in the log, or on the screen twice"
}

second_key_is_never_made() {
    local before
    with_a_key && touch -d "$OLD_DATE" "$d/etc/recipient" "$d/etc" && before="$(stat -c '%i %Y %a' "$d/etc/recipient" "$d/etc"; cat "$d/etc/recipient")" || return 1
    at_terminal -- --key && ended 0 && said "the key of the backups was given earlier" || return 1
    [[ "$(stat -c '%i %Y %a' "$d/etc/recipient" "$d/etc"; cat "$d/etc/recipient")" == "$before" ]] && ! grep -q "$READY" "$d/out/screen" || because "a rerun changed the recipient or asked again" || return 1
    without_a_terminal --key && ended 0
}

two_at_once_give_one_key() {
    fresh || return 1
    printf '#!/bin/bash\nsetsid -w "%s/backup.sh" --key >"%s/second" 2>&1 </dev/null\necho "status $?" >>"%s/second"\n' "$compose" "$d" "$d" >"$work/second"
    chmod 0755 "$work/second"
    at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "run:$work/second" "key:$work/lines" -- --key && ended 0 || return 1
    grep -q "another backup runs: nothing was changed" "$d/second" && grep -qx "status 1" "$d/second" || because "the second one: $(tail -n 2 "$d/second" | tr '\n' '|')"
}

odd_recipient_is_refused() {
    local damage
    for damage in link owner lines mode dangling directory; do
        with_a_key || return 1
        case "$damage" in
        link) mv "$d/etc/recipient" "$d/etc/x" && ln -s x "$d/etc/recipient" ;;
        owner) chown 1000 "$d/etc/recipient" ;;
        lines) cat "$d/etc/recipient" "$d/etc/recipient" >"$d/two" && chmod 0400 "$d/two" && mv "$d/two" "$d/etc/recipient" ;;
        mode) chmod 0644 "$d/etc/recipient" ;;
        dangling) ln -sfn /none "$d/etc/recipient" ;;
        directory) chmod 0777 "$d/etc" ;;
        esac
        at_terminal -- --key && ended 1 && ! grep -q "$READY" "$d/out/screen" && ! grep -q "given earlier" "$d/out/stderr" || because "accepted: $damage" || return 1
    done
}

last_line() {
    tail -n 1 "$d/out/stdout"
}

changing_calls() {
    grep -E '^systemctl (stop|daemon-reload|start|enable)|^the lock|^stopped' "$d/calls" | tr '\n' ';'
}

readonly GOOD_CALLS='systemctl stop ostyr-backup.timer;systemctl daemon-reload;systemctl start ostyr-backup.service;systemctl enable --quiet --now ostyr-backup.timer;'

timer_is_on() {
    [[ "$(cat "$d/sys/enabled")" == enabled && "$(cat "$d/sys/active.ostyr-backup.timer")" == active ]] || because "the timer is not on"
}

units_are_installed() {
    local name
    for name in ostyr-backup.service ostyr-backup.timer; do
        cmp -s "$TESTS_DIR/expected/$name" <(sed "s|$d/clone|/srv/ostyr|" "$d/units/$name") && [[ "$(stat -c %u:%g:%a:%h "$d/units/$name")" == 0:0:644:1 ]] || because "$name is not the expected one" || return 1
    done
    [[ "$(find "$d/units" -mindepth 1 | wc -l)" -eq 2 ]] || because "another file is in the directory of the units"
}

no_units() {
    [[ -z "$(ls -A "$d/units")" && -z "$(changing_calls)" ]] || because "calls: $(changing_calls)"
}

install_makes_all() {
    fresh && at_terminal "wait:$READY" "send:$work/enter" "wait:$PROMPT" "key:$work/lines" -- --install && ended 0 && units_are_installed && timer_is_on || return 1
    [[ "$(changing_calls)" == "$GOOD_CALLS" ]] || because "calls: $(changing_calls)" || return 1
    [[ "$(last_line)" == "backup: sudo ./restore.sh --check /var/backups/ostyr/ostyr-20261226T030000Z.tar.age" ]] || because "last line: $(last_line)" || return 1
    terminal_is_clean && ! grep -rqaE "$KEY_RE" "$d/units" "$d/calls"
}

rerun_rewrites_nothing() {
    local before
    with_a_key && without_a_terminal --install && ended 0 || return 1
    find "$d/units" "$d/etc" -exec touch -d "$OLD_DATE" {} +
    before="$(find "$d/units" "$d/etc" -printf '%p %m %i %T@\n' | sort)"
    without_a_terminal --install && ended 0 && [[ "$(find "$d/units" "$d/etc" -printf '%p %m %i %T@\n' | sort)" == "$before" ]] && units_are_installed && timer_is_on || because "a rerun changed a file"
}

install_without_a_key_stops() {
    fresh && without_a_terminal --install && ended 1 && said "$NO_KEY" && no_recipient && no_units
}

failed_first_run_leaves_the_timer() {
    local mode
    for mode in fails nostamp; do
        with_a_key && echo "$mode" >"$d/mode" && echo "20261201T030000Z old.tar.age x" >"$d/lib/last-success" || return 1
        without_a_terminal --install && ended 1 && timer_is_on && said "the first backup failed" && said "the disk of /mnt/nas is not mounted" && said "no new backup is sure" || return 1
        ! grep -q 'restore.sh --check' "$d/out/stdout" || because "a backup that does not exist is claimed" || return 1
    done
}

signal_in_the_first_run() {
    local name
    for name in INT TERM; do
        with_a_key && echo hold >"$d/mode" && at_terminal exists:started "signal:$name" -- --install && ended 1 && timer_is_on || because "after SIG$name" || return 1
        [[ ! -e "$d/a-backup-was-stopped" ]] || because "the backup was stopped" || return 1
        touch "$d/go"
    done
}

long_first_run() {
    with_a_key || return 1
    sed -n -e '/^readonly RUN_SECONDS=/q' -e 's/^readonly \([A-Z_]*SECONDS=[0-9]*\)$/\1/p' "$COMPOSE_DIR/backup.sh" >"$work/limits"
    (. "$work/limits" && echo $((PREPARE_SECONDS + DUMP_SECONDS + PAUSE_SECONDS + UNPAUSE_SECONDS + COPY_SECONDS + CHECK_SECONDS + ENCRYPT_SECONDS + FINISH_SECONDS + PRUNE_SECONDS + 2 * UNPAUSE_SECONDS + 900)) >"$d/lasts")
    without_a_terminal --install && ended 0 || because "calls: $(changing_calls)"
}

running_backup_is_left_alone() {
    local state argument
    for state in activating active deactivating; do
        for argument in --install --check; do
            with_a_key && echo "$state" >"$d/sys/active.ostyr-backup.service" && without_a_terminal "$argument" && ended 1 && said "a backup runs" && no_units || because "$argument, $state" || return 1
        done
    done
    with_a_key || return 1
    exec 7>"$d/run/lock"
    flock 7
    without_a_terminal --install 7>&- && ended 1 && said "another backup runs" && no_units || { exec 7>&-; because "a backup by hand"; return 1; }
    exec 7>&-
}

changed_command_is_refused() {
    with_a_key && echo dropin >"$d/mode" && without_a_terminal --install && ended 1 && said "does not run exactly the installed command" && ! grep -q '^systemctl start' "$d/calls"
}

timer_is_read_back() {
    local mode
    for mode in inactive disabled; do
        with_a_key && echo "$mode" >"$d/mode" && without_a_terminal --install && ended 1 && said "not enabled and active" || return 1
    done
}

picture() {
    find "$d/clone" "$d/units" "$d/lib" "$d/run" "$d/etc" -printf '%p %m %i %T@\n' | sort
}

refused() {
    local argument before
    before="$(picture)"
    for argument in --check --install; do
        without_a_terminal "$argument"
        ended 1 && said "$1" || because "$argument" || return 1
    done
    [[ "$(picture)" == "$before" && -z "$(changing_calls)" ]] || because "something was changed: $1"
}

unsafe_places_are_refused() {
    local before
    with_a_key && before="$(picture)" && without_a_terminal --check && ended 0 && [[ "$(picture)" == "$before" ]] && no_units || return 1
    with_a_key && rm "$compose/secrets/install-done" && refused "the installation is not finished" || return 1
    with_a_key && rm "$compose/secrets/command_shell_seed" && refused "no backup is made: secrets/command_shell_seed is missing" || return 1
    with_a_key && rmdir "$d/run-systemd" && refused "does not run systemd" || return 1
    with_a_key && chmod 0775 "$d/units" && refused "units must be owned by root" || return 1
    with_a_key && ln -s /dev/null "$d/units/ostyr-backup.service" && refused "ostyr-backup.service exists and is not a regular file" || return 1
    with_a_key && ln -s /dev/null "$d/units/ostyr-backup.timer" && refused "ostyr-backup.timer exists and is not a regular file" || return 1
    with_a_key && chmod 0775 "$compose/backup.sh" && refused "backup.sh must be a file owned by root" || return 1
    with_a_key && chmod 0777 "$d/clone/deploy" && refused "/deploy must be owned by root" || return 1
    with_a_key && echo 'directory=relative' >"$compose/config/backup.conf" && refused "directory must be an absolute path"
}

run_checks() {
    setup
    expect handed_over key_is_handed_over
    expect nowhere key_is_nowhere
    expect no_terminal no_terminal_is_status_3
    expect wrong_copies wrong_copies_are_refused
    expect time_over time_ends_the_wait
    expect signals signals_are_status_1
    expect closed closed_terminal_is_status_1
    expect behind_a_pipe behind_a_pipe
    expect second_key second_key_is_never_made
    expect fault_after_the_link fault_after_the_link_keeps_the_key
    expect not_known unread_record_is_not_known
    expect signal_after_the_link signal_after_the_link_waits
    expect fault_before_the_link fault_before_the_link_is_void
    expect late_paste late_paste_is_recorded
    expect earlier_key_synced earlier_key_is_synced
    expect two_at_once two_at_once_give_one_key
    expect odd_recipient odd_recipient_is_refused
    expect install install_makes_all
    expect rerun rerun_rewrites_nothing
    expect install_without_a_key install_without_a_key_stops
    expect failed_first_run failed_first_run_leaves_the_timer
    expect signal_first_run signal_in_the_first_run
    expect long_first_run long_first_run
    expect running_backup running_backup_is_left_alone
    expect changed_command changed_command_is_refused
    expect timer_read_back timer_is_read_back
    expect unsafe_places unsafe_places_are_refused
    rm -rf -- "${work:?}"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated text
    [[ -z "${BACKUP_KEY_TEST_ONLY:-}" || "$name" =~ $BACKUP_KEY_TEST_ONLY ]] || return 0
    count=$((count + 1))
    text="$(<"$COMPOSE_DIR/backup.sh")"
    if [[ "${text#*"$old"}" == *"$old"* ]]; then
        printf 'FAIL mutant %s: the text to mutate is in the script more than once\n' "$name"
        failures=$((failures + 1))
        return 0
    fi
    mutated="$(mktemp "$COMPOSE_DIR/../../target/backup-key-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/backup.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif BACKUP_KEY_TEST_CHECK="$check" BACKUP_KEY_TEST_SCRIPT="$mutated" "$TESTS_DIR/backup-key-test.sh" >"$mutated.log" 2>&1; then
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

run_mutants() {
    local count=0
    run_mutant key_in_a_file nowhere $'    enter_screen\n    printf' $'    printf "%s\\n" "$private" >/dev/shm/ostyr-mutant\n    enter_screen\n    printf'
    run_mutant key_on_the_output handed_over $'    private=""\n    for' $'    echo "$private"\n    private=""\n    for'
    run_mutant key_as_argument nowhere $'    enter_screen\n    printf' $'    (exec -a "$private" sleep 20 8>&-) &\n    enter_screen\n    printf'
    run_mutant paste_kept handed_over 'count < PASTE_LINES * PASTE_LINE_BYTES' 'count < 0'
    run_mutant echo_back_first handed_over '    stty -icanon min 1' $'    stty echo <&"$terminal"\n    stty -icanon min 1'
    run_mutant screen_not_wiped handed_over "SCREEN_LEAVE=\$'\\033[2J\\033[H" "SCREEN_LEAVE=\$'"
    run_mutant echo_stays_off signals '    stty "$screen_state" <&"$terminal" 2>/dev/null || true' '    true'
    run_mutant screen_kept_on_a_signal signals $'    set +e\n    leave_screen' $'    set +e'
    run_mutant tput handed_over '    printf '"'%s'"' "$SCREEN_ENTER" >&"$terminal"' '    tput smcup >&"$terminal"'
    run_mutant comparison_always_true wrong_copies '        [ "$typed" != "$recipient" ] || break' '        typed="$recipient"; break'
    run_mutant recipient_first wrong_copies $'    enter_screen\n    printf' $'    record_key "$recipient"\n    enter_screen\n    printf'
    run_mutant void_after_the_link fault_after_the_link 'THIS KEY IS IN USE: keep it. Its record may not be safe on the disk yet: run the same command again.' '$RECIPIENT_FILE cannot be written: the key shown before is void, nothing is backed up.'
    run_mutant void_when_not_known not_known 'KEEP IT and run' 'it is void, run'
    run_mutant old_words_on_the_screen handed_over 'If a key was shown here before and no backup was made since, forget it.' 'If a key was shown here before, it is void.'
    run_mutant recording_without_its_time late_paste '    phase "recording of the key" "$PREPARE_SECONDS"' '    true'
    run_mutant signals_heard signal_after_the_link $'    trap \'\' HUP INT QUIT TERM\n    leave_screen\n    record_key' $'    leave_screen\n    record_key'
    run_mutant record_taken_as_right not_known 'cmp -s - "$RECIPIENT_FILE" \' 'cat >/dev/null \'
    run_mutant answer_of_ln_believed fault_after_the_link '"$RECIPIENT_FILE.new" "$RECIPIENT_FILE" || true' '"$RECIPIENT_FILE.new" "$RECIPIENT_FILE" || failed 1 "it cannot be written"'
    run_mutant earlier_file_not_synced earlier_key_synced 'bounded sync -- "$RECIPIENT_FILE" && bounded sync' 'bounded sync'
    run_mutant earlier_directory_not_synced earlier_key_synced 'bounded sync -- "$RECIPIENT_FILE" && bounded sync -- "${RECIPIENT_FILE%/*}"' 'bounded sync -- "$RECIPIENT_FILE"'
    run_mutant sync_before_the_link_dropped fault_before_the_link ' && bounded sync -- "$RECIPIENT_FILE.new"' ''
    run_mutant sync_after_the_link_dropped fault_after_the_link 'rm -f -- "$RECIPIENT_FILE.new" && bounded sync -- "${RECIPIENT_FILE%/*}"' 'rm -f -- "$RECIPIENT_FILE.new"'
    run_mutant tries_x1000 wrong_copies 'readonly PASTE_TRIES=3' 'readonly PASTE_TRIES=3000'
    run_mutant time_x1000 time_over 'readonly HANDOVER_SECONDS=900' 'readonly HANDOVER_SECONDS=900000'
    run_mutant read_without_a_limit time_over 'read_key "$left"' 'read_key ""'
    run_mutant status_3_for_a_signal signals $'    trap leave_key EXIT\n' $'    trap leave_key EXIT\n    trap "exit 3" HUP INT QUIT TERM\n'
    run_mutant status_3_for_a_closed_terminal closed '|| fail "the terminal was closed: the key' '|| no_key "the terminal was closed: the key'
    run_mutant status_3_for_a_closed_start closed '|| fail "the terminal was closed: no key' '|| no_key "the terminal was closed: no key'
    run_mutant no_terminal_is_1 no_terminal '|| no_key "there is no terminal' '|| fail "there is no terminal'
    run_mutant terminal_not_claimed behind_a_pipe '    claim_terminal || fail' '    true || fail'
    run_mutant look_dropped second_key 'if [ -e "$RECIPIENT_FILE" ] || [ -L "$RECIPIENT_FILE" ]; then' 'if false; then'
    run_mutant look_accepts_all odd_recipient $'        check_recipient\n        bounded sync' $'        bounded sync'
    run_mutant key_without_the_lock two_at_once 'flock -n 8 ||' '[ "$task" = "$KEY_FLAG" ] || flock -n 8 ||'
    run_mutant run_before_the_units install 'set_up_units && run_first' 'run_first && set_up_units'
    run_mutant timer_before_the_run install 'set_up_units && run_first' 'set_up_units && enable_timer && run_first'
    run_mutant units_before_the_key install_without_a_key '    /bin/bash -p "$EXEC_COMMAND" "$KEY_FLAG" || status=$?' $'    set_up_units\n    /bin/bash -p "$EXEC_COMMAND" "$KEY_FLAG" || status=$?'
    run_mutant lock_kept install '    set_up_units && run_first' $'    exec 6>"$RUN_DIR/lock"; flock 6\n    set_up_units && run_first'
    run_mutant trap_removed signal_first_run '    trap leave_timer_on EXIT' '    true'
    run_mutant failure_leaves_no_timer failed_first_run 'run_first || outcome=1' 'run_first || { trap - EXIT; exit 1; }'
    run_mutant stamp_unread failed_first_run '|| [ -z "$after" ] || [ "$after" = "$before" ]' ''
    run_mutant start_limit_of_the_rest long_first_run '"$FIRST_RUN_SECONDS" "$SYSTEMCTL" start' '"$SYSTEMCTL_TIMEOUT_SECONDS" "$SYSTEMCTL" start'
    run_mutant running_accepted running_backup $'    read_settings\n    refuse_running' $'    read_settings'
    run_mutant running_stopped running_backup $'    read_settings\n    refuse_running' $'    read_settings\n    stop_unit "$SERVICE"'
    run_mutant command_unread changed_command ' && reload_units && read_back_command' ' && reload_units'
    run_mutant timer_unread timer_read_back '    read_back_timer || outcome=1' '    true'
    run_mutant files_always_written rerun '    if [ -f "$destination" ] && "$@" 2>/dev/null | cmp' '    if false && "$@" | cmp'
    run_mutant unpause_dropped install $'ExecStopPost=$EXEC_COMMAND $UNPAUSE_FLAG\n' ''
    run_mutant unit_limit_lowered install 'readonly UNIT_START_SECONDS=17400' 'readonly UNIT_START_SECONDS=1740'
    run_mutant stop_limit_lowered install 'readonly UNIT_STOP_SECONDS=900' 'readonly UNIT_STOP_SECONDS=300'
    run_mutant host_unchecked unsafe_places '    check_clone && check_host ||' '    check_clone ||'
    run_mutant clone_unchecked unsafe_places '    check_clone && check_host ||' '    check_host ||'
    run_mutant install_unchecked unsafe_places $'    check_install\n    check_command_keys\n    check_clone && check_host' $'    check_command_keys\n    check_clone && check_host'
    run_mutant keys_unchecked unsafe_places $'    check_command_keys\n    check_clone && check_host' '    check_clone && check_host'
    run_mutant check_installs unsafe_places 'if [ "$task" = "$CHECK_FLAG" ]; then' 'if false; then'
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
