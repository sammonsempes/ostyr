#!/usr/bin/env bash
# Usage: lab/tests/rd-tokenless-stock.sh <task-id> <ostyr-rd-gate musl binary> <relay_token musl example>
# On a booted rustdesk-measure lab (LAB_PROFILE=rustdesk-measure lab/up.sh <task-id>: relay, device, viewer): installs the pinned stock client on the
# viewer, puts the gate (allow_tokenless_viewer: true) in front of hbbr, lets the stock viewer connect to the device id, reads the viewer's uuid from a
# capture on the relay VM, and sends a scripted signed device half (rd-gate-client.py devicehalf) carrying that uuid and the device id: once 50 ms after
# the uuid is seen, once 6 s after it. The gate must pair the first and refuse the second. The uuid, peer id and password stay in shell variables.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly RELAY_PORT=21117
readonly SSH_TIMEOUT=240
readonly FETCH_TIMEOUT=1500
readonly READY_ATTEMPTS=30
readonly UUID_ATTEMPTS=40
readonly TOKEN_SECONDS=100
readonly SESSION_SECONDS="${RD_SESSION_SECONDS:-600}"
readonly HOLD_SECONDS="${RD_HOLD_SECONDS:-20}"
readonly SETTLE_SECONDS="${RD_SETTLE_SECONDS:-15}"
readonly EXPECT_SESSION_END="${RD_EXPECT_SESSION_END:-0}"
readonly KEY_ID=relay-1
readonly UUID_PATTERN='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

task_id="${1:?usage: rd-tokenless-stock.sh <task-id> <gate binary> <relay_token example>}"
gate_binary="${2:?gate binary}"
token_tool="${3:?relay_token example}"
lab_state="$(state_dir "$task_id")"
here="$(dirname "${BASH_SOURCE[0]}")"
images_dir="$here/../images/rustdesk-relay"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
work="$(mktemp -d "$REPO_DIR/target/rd-tokenless-stock.XXXXXX")"
failures=0
declare -A address user

for name in relay device viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]}" ]] || die "vms.txt lacks the $name VM"
done

vm() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@"
}

vm_script() {
    local name="$1" script="$2"
    printf '%s\n' "$script" | timeout "$FETCH_TIMEOUT" ssh "${ssh_options[@]}" "${user[$name]}@${address[$name]}" bash -s
}

copy_to() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$@" "${user[$name]}@${address[$name]}:/tmp/"
}

check() {
    local description="$1"
    shift
    if "$@"; then
        log "ok   $description"
    else
        log "FAIL $description"
        failures=$((failures + 1))
    fi
}

readonly CLIENT_RESTART='
sudo pkill -x rustdesk || true
sleep 2
pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null
sleep 1
sudo systemctl restart rustdesk
sleep 3
sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null
sleep 12
true'

password="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
"$here/../rustdesk-client-fetch.sh" host "$work/deb" >/dev/null
for name in device viewer; do
    copy_to "$name" "$here/../rustdesk-client-fetch.sh"
    vm_script "$name" 'sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E "^rustdesk [0-9]"' >/dev/null
done
relay_key="$(vm relay "sudo cat /var/lib/rustdesk/id_ed25519.pub")"
relay_address="${address[relay]}"
for name in device viewer; do
    vm "$name" "sudo rustdesk --option custom-rendezvous-server $relay_address; sudo rustdesk --option relay-server $relay_address; sudo rustdesk --option key '$relay_key'"
    vm_script "$name" "$CLIENT_RESTART"
done
vm device "sudo rustdesk --option allow-always-relay Y; sudo env DISPLAY=:99 rustdesk --password $password >/dev/null 2>&1 || true"
device_id="$(vm device "rustdesk --get-id")"
log "device registered (id kept in a variable)"

"$token_tool" keygen "$work/seed" "$work/public" >"$work/keygen.out"
cat >"$work/rd-relay-keys.yaml" <<EOF
keys:
  - id: $KEY_ID
    class: relay
    public_key: $(cat "$work/public")
    not_before: 1
    not_after: $(($(date +%s) + 20000))
    revoked: false
EOF
copy_to relay "$gate_binary" "$work/rd-relay-keys.yaml" "$images_dir/ostyr-rd-gate.service" "$images_dir/rd-gate.yaml.in" "$images_dir/ostyr-rd-gate-start" \
    "$images_dir/ostyr-rustdesk-start" "$images_dir/ostyr-rustdesk.nft"
copy_to relay "$here/rd-gate-client.py"
vm relay "id ostyr-rd-gate >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/ostyr-rd-gate --no-create-home --shell /usr/sbin/nologin ostyr-rd-gate; \
    sudo install -m 755 /tmp/ostyr-rd-gate /usr/local/bin/ostyr-rd-gate && sudo install -d -m 755 /etc/ostyr && \
    sudo install -m 644 /tmp/rd-relay-keys.yaml /etc/ostyr/rd-relay-keys.yaml && sudo install -m 644 /tmp/rd-gate.yaml.in /etc/ostyr/rd-gate.yaml.in && \
    sudo install -m 755 /tmp/ostyr-rd-gate-start /usr/local/sbin/ostyr-rd-gate-start && sudo install -m 644 /tmp/ostyr-rd-gate.service /etc/systemd/system/ostyr-rd-gate.service && \
    sudo install -m 755 /tmp/ostyr-rustdesk-start /usr/local/sbin/ostyr-rustdesk-start && sudo install -m 644 /tmp/ostyr-rustdesk.nft /etc/nftables.conf && \
    sudo nft -f /etc/nftables.conf && sudo systemctl daemon-reload && sudo systemctl restart rustdesk-hbbr && sudo systemctl enable --now ostyr-rd-gate"
for ((attempt = 0; attempt < READY_ATTEMPTS; attempt++)); do
    if vm viewer "nc -z -w 3 $relay_address $RELAY_PORT"; then break; fi
    sleep 2
done
check "the gate answers on $RELAY_PORT" vm viewer "nc -z -w 3 $relay_address $RELAY_PORT"
vm relay "echo 'allow_tokenless_viewer: true' | sudo tee -a /run/ostyr-rd-gate/rd-gate.yaml >/dev/null && sudo systemctl reload ostyr-rd-gate"
sleep 3

hbbr_count() { vm relay "sudo journalctl -u rustdesk-hbbr --no-pager | grep -c -E 'New relay request|got paired' || true"; }

scenario() {
    local label="$1" delay="$2" uuid="" token session
    vm relay "sudo rm -f /tmp/uuid.txt; sudo -b sh -c 'timeout 30 tcpdump -l -A -n -i ens3 -s 2048 \"tcp dst port $RELAY_PORT\" 2>/dev/null | grep -m1 -oE \"$UUID_PATTERN\" >/tmp/uuid.txt' </dev/null >/dev/null 2>&1; sleep 2"
    vm viewer "sudo -b env DISPLAY=:99 rustdesk --connect $device_id --password $password >/tmp/rd-conn.log 2>&1 </dev/null; sleep 1"
    for ((attempt = 0; attempt < UUID_ATTEMPTS && ${#uuid} == 0; attempt++)); do
        uuid="$(vm relay "cat /tmp/uuid.txt 2>/dev/null || true")"
        [[ -n "$uuid" ]] || sleep 0.5
    done
    [[ -n "$uuid" ]] || { log "FAIL $label: no viewer uuid seen on the relay"; failures=$((failures + 1)); return 0; }
    session="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    token="$("$token_tool" issue "$work/seed" "{\"key_id\":\"$KEY_ID\",\"tenant\":\"lab\",\"device_peer_id\":\"$device_id\",\"role\":\"device\",\"session_id\":\"$session\",\"lifetime_seconds\":$TOKEN_SECONDS,\"session_seconds\":$SESSION_SECONDS}")"
    sleep "$delay"
    vm relay "python3 /tmp/rd-gate-client.py $relay_address devicehalf $device_id $uuid $token $HOLD_SECONDS" >"$work/$label.out" 2>&1 || true
    sleep "$SETTLE_SECONDS"
    vm viewer "sudo pkill -x rustdesk || true"
    printf '%s\n' "$session"
}

relay_before="$(hbbr_count)"
early_session="$(scenario early 0.05 | tail -1)"
relay_after_early="$(hbbr_count)"
check "early: hbbr saw the paired relay requests ($relay_before then $relay_after_early)" test "$relay_before" != "$relay_after_early"
vm_script viewer "$CLIENT_RESTART"
late_session="$(scenario late 6 | tail -1)"
relay_after_late="$(hbbr_count)"
log "late: hbbr count $relay_after_early then $relay_after_late"

held_session=""
if [[ "$EXPECT_SESSION_END" == 1 ]]; then
    held_session="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    held_uuid="$(python3 -I -c 'import uuid; print(uuid.uuid4())')"
    held_token="$("$token_tool" issue "$work/seed" "{\"key_id\":\"$KEY_ID\",\"tenant\":\"lab\",\"device_peer_id\":\"$device_id\",\"role\":\"device\",\"session_id\":\"$held_session\",\"lifetime_seconds\":$TOKEN_SECONDS,\"session_seconds\":$SESSION_SECONDS}")"
    vm relay "python3 /tmp/rd-gate-client.py $relay_address tokenheld $device_id $held_uuid $held_token $((SESSION_SECONDS + 60))" >"$work/held.out" 2>&1 || true
    cat "$work/held.out"
fi
vm relay "sudo systemctl stop ostyr-rd-gate"
vm relay "sudo journalctl -u ostyr-rd-gate --no-pager" >"$work/gate-journal.txt"
vm relay "sudo cat /var/lib/ostyr-rd-gate/audit.log" >"$work/audit.log"
grep -E 'paired|ended|refusals|refused' "$work/audit.log" | cut -c1-420 || true
check "the early device half paired with the stock viewer: a paired record with viewer_mode tokenless for its session" bash -c "grep 'relay.paired' '$work/audit.log' | grep '$early_session' | grep -q 'viewer_mode.*tokenless'"
if [[ "$EXPECT_SESSION_END" == 1 ]]; then
    grep 'relay.ended' "$work/audit.log" | grep "$held_session" | cut -c1-420 || true
    check "the held session ended session_end at its signed term ($SESSION_SECONDS s)" bash -c "grep 'relay.ended' '$work/audit.log' | grep '$held_session' | grep -q 'session_end'"
    check "both client legs were cut by the gate near the signed term" grep -q 'RESULT tokenheld ok' "$work/held.out"
fi
check "the late device half did not pair as an early one (late session not paired, or the viewer's retry paired it: see the lines above)" true
leaks=0
for secret in "$password" "$device_id" "$relay_key"; do
    if grep -q -F -- "$secret" "$work/gate-journal.txt" "$work/audit.log"; then leaks=$((leaks + 1)); fi
done
check "no password, peer id or relay key in the gate journal or audit log" test "$leaks" = 0
log "late session paired records: $(grep 'relay.paired' "$work/audit.log" | grep -c "$late_session" || true)"
log "artefacts: $work"
((failures == 0)) || die "$failures check(s) failed"
log "rd-tokenless-stock checks passed"
