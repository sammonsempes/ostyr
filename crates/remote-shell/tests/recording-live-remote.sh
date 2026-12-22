#!/usr/bin/env bash
# Runs on the client VM, driven by recording-live.sh: state in $WORK, scratch database $DATABASE.
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

printf '%s' "$POSTGRES_PASSWORD" >"$WORK/password"
chmod 600 "$WORK/password"
cat >"$WORK/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
chmod +x "$WORK/rshell_recording" "$WORK/shell_record"
umask 022
mkdir -m 700 "$WORK/rec"
report="$(timeout 300 "$WORK/rshell_recording" live "$WORK/pg.yaml" "$WORK/rec" 2>&1)"
echo "$report"
starts() { grep -c "^$1" <<<"$report"; }
one="$(printf '%032x' 1)"
two="$(printf '%032x' 2)"
closed_refused="refused remote_shell_sessions: a row is closed once and only recording_deleted_at"
open_refused="refused remote_shell_sessions: a row is closed once, its open columns"
check "the populated table migrates to rshell_0013" "1" "$(starts 'migrated_populated applied=\["rshell_0013"\]$')"
check "the migration applies again" "1" "$(starts 'applied_again ok$')"
for name in closed_with_deleted_and_bytes closed_with_deleted_and_hash deleted_unset_on_unset deleted_second deleted_same_value_again deleted_unset; do
    check "a closed row refuses $name" "1" "$(starts "edit $name $closed_refused")"
done
check "a deletion before the close is refused" "1" "$(starts 'edit deleted_before_close refused .*deleted_after_close')"
check "the first deletion mark is accepted" "1" "$(starts 'edit deleted_first accepted changed=1$')"
check "an open row is never marked deleted" "1" "$(starts "edit open_marked_deleted $open_refused")"
check "a row is never closed and marked at once" "1" "$(starts "edit open_closed_and_marked $open_refused")"
check "an open row takes no partial hash" "1" "$(starts 'edit open_partial_hash refused .*partial_abandoned_only')"
check "only an abandoned row takes a partial hash" "1" "$(starts 'edit partial_not_abandoned refused .*partial_abandoned_only')"
check "a partial hash needs its byte count" "1" "$(starts 'edit partial_hash_alone refused .*partial_pair')"
check "an abandoned row takes its partial hash" "1" "$(starts 'edit partial_abandoned accepted changed=1$')"
columns="$(starts 'column ')"
check "every column of a closed row is refused" "$columns" "$(starts "column [a-z_]* $closed_refused")"
check "the table has its sixteen columns" "16" "$columns"
check "a row is never deleted" "1" "$(starts 'delete refused remote_shell_sessions: a row is evidence')"
check "one open session reserves 256 MiB" "1" "$(starts 'usage one_open used=268435456 open=true$')"
size="$(stat -c %s "$WORK/rec/$one.rec")"
check "a real session closes with its recording" "1" "$(starts "session acme $one reason=UserClose row=Closed { attempts: 1 } bytes=$size refusal=None audits=\[\]$")"
check "a closed session counts its file only" "1" "$(starts "usage after_close used=$size open=false$")"
check "the file is 0600 and the user's" "600 $(id -un)" "$(stat -c '%a %U' "$WORK/rec/$one.rec")"
echo "shell_record verify: $("$WORK/shell_record" verify "$WORK/rec/$one.rec")"
check "the recording verifies" "1" "$("$WORK/shell_record" verify "$WORK/rec/$one.rec" | grep -c '^valid frames=4 ')"
unproved="$(stat -c %s "$WORK/rec/$two.rec")"
check "a recording with no trailer closes recording_failed" "1" "$(starts "session acme $two reason=RecordingFailed .* bytes=$unproved refusal=None")"
check "a file with no hash counts in the budget" "1" "$(starts "usage after_unproved_close used=$((size + unproved)) open=false$")"
check "a second start of a closed session gets no file" "1" "$(starts "session acme $one reason=RecordingFailed .*no open row.*shell.recording_refused $one")"
check "the same id of another tenant never overwrites the file" "1" "$(starts "session globex $one reason=RecordingFailed .*already has a recording file.*shell.recording_refused $one")"
check "the first file is intact" "$size" "$(stat -c %s "$WORK/rec/$one.rec")"
six="$(printf '%032x' 6)"
check "a closed session beside an open one is not open" "1" "$(starts "session acme $six reason=RecordingFailed .*no open row")"
check "a closed session beside an open one gets no file" "absent" "$([[ -e "$WORK/rec/$six.rec" ]] && echo present || echo absent)"
check "a full tenant is refused by name" "1" "$(starts "session full $(printf '%032x' 3) reason=RecordingFailed .*budget full: 17448304640 bytes used or reserved, 17179869184 allowed.*shell.recording_refused")"
check "a full tenant got no file" "absent" "$([[ -e "$WORK/rec/$(printf '%032x' 3).rec" ]] && echo present || echo absent)"
check "another tenant is served meanwhile" "1" "$(starts "session acme $(printf '%032x' 4) reason=UserClose")"
check "a deleted file gives its room back" "1" "$(starts "session full $(printf '%032x' 5) reason=UserClose")"
ended() {
    local id file
    id="$(printf '%032x' "$1")"
    file="$WORK/rec/$id.rec"
    check "$2 ends $3" "1" "$(starts "session ends $id reason=$3 row=Closed { attempts: 1 } bytes=$(stat -c %s "$file") refusal=None audits=\[\]$")"
    check "$2 is announced once as $3" "1" "$(starts "announced ends $id \[$3\]$")"
    check "$2 leaves a valid file" "1" "$("$WORK/shell_record" verify "$file" | grep -c '^valid frames=4 ')"
    echo "$2: $("$WORK/shell_record" verify "$file")"
}
ended 8 "a frame error" FrameError
ended 9 "a browser close before a frame error" UserClose
ended 10 "an agent side oversized" ChannelDead
ended 11 "an agent side recording failure" ChannelDead
ended 12 "an agent side user close" ChannelDead
ended 13 "an agent exit" AgentExit
check "a second close is refused by the crate" "1" "$(starts 'second_close Some(.*closed')"
check "a second close is refused by the trigger" "1" "$(starts "second_close_by_hand $closed_refused")"
check "every slot is given back" "1" "$(starts 'slots_held 0$')"

echo "directory and link attacks:"
sudo useradd --system --no-create-home rshell-service 2>/dev/null
sudo rm -rf /srv/rshell-attack
sudo mkdir -m 755 /srv/rshell-attack
sudo install -m 755 "$WORK/rshell_recording" /srv/rshell-attack/tool
tool=/srv/rshell-attack/tool
base=/srv/rshell-attack
opened() { sudo -u "$1" timeout 20 "$tool" dir "$2" 2>&1; }
for user in root rshell-service; do
    other=rshell-service
    [[ "$user" == rshell-service ]] && other=root
    d="$base/$user"
    sudo install -d -m 755 -o "$user" "$d"
    sudo install -d -m 700 -o "$user" "$d/own"
    sudo install -d -m 755 -o "$user" "$d/wide"
    sudo install -d -m 700 -o "$other" "$d/foreign"
    sudo ln -s "$d/own" "$d/link"
    sudo mkfifo "$d/fifo"
    check "$user: its own 0700 directory opens" "opened" "$(opened "$user" "$d/own")"
    check "$user: a 0755 directory" "recordings directory refused: the group or others have access" "$(opened "$user" "$d/wide")"
    check "$user: a link" "recordings directory refused: not a directory, or a symbolic link" "$(opened "$user" "$d/link")"
    check "$user: a link with a trailing slash" "recordings directory refused: not a directory, or a symbolic link" "$(opened "$user" "$d/link/")"
    check "$user: a fifo does not block" "recordings directory refused: not a directory, or a symbolic link" "$(opened "$user" "$d/fifo")"
    check "$user: a missing path" "recordings directory refused: missing" "$(opened "$user" "$d/absent")"
    foreign="$(opened "$user" "$d/foreign")"
    if [[ "$user" == root ]]; then
        check "$user: another user's 0700 directory" "recordings directory refused: owned by another user" "$foreign"
    else
        check "$user: another user's 0700 directory" "recordings directory refused: cannot be opened: PermissionDenied" "$foreign"
        sudo install -d -m 755 -o root "$d/foreign-wide"
        check "$user: another user's readable directory" "recordings directory refused: owned by another user" "$(opened "$user" "$d/foreign-wide")"
    fi
    echo victim | sudo tee "$d/victim" >/dev/null
    sudo ln -s "$d/victim" "$d/own/$one.rec"
    sudo ln -s "$d/planted" "$d/own/$two.rec"
    hostile=("$one" "$two" "../x" "a/../../x" "-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "${one^^}Z" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "../aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    answers="$(sudo -u "$user" "$tool" create "$d/own" "${hostile[@]}" 2>&1)"
    echo "$answers"
    check "$user: planted links are refused" "2" "$(grep -c 'already has a recording file' <<<"$answers")"
    check "$user: hostile ids are refused" "6" "$(grep -c 'not 32 lowercase hexadecimal' <<<"$answers")"
    check "$user: the victim is unchanged" "victim" "$(sudo cat "$d/victim")"
    check "$user: nothing was made through the dangling link" "absent" "$(sudo test -e "$d/planted" && echo present || echo absent)"
    sudo install -d -m 700 -o "$user" "$d/held" "$d/lure"
    sudo -u "$user" "$tool" swap "$d/held" "$d/moved" "$d/lure" "$one"
    check "$user: after a swap the held directory still gets the file" "600 $user" "$(sudo stat -c '%a %U' "$d/moved/$one.rec")"
    check "$user: the lure stays empty" "0" "$(sudo ls -A "$d/lure" | wc -l)"
done
check "another user cannot read a recording" "denied" "$(sudo -u rshell-service cat "$base/root/moved/$one.rec" 2>/dev/null && echo read || echo denied)"
sudo rm -rf "$base"
echo "failures=$failures"
exit "$((failures > 0))"
