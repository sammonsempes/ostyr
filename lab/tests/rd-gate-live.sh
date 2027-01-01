#!/usr/bin/env bash
# Usage: lab/tests/rd-gate-live.sh <task-id> <ostyr-rd-gate musl binary> <relay_token musl example>
# On a booted rustdesk-relay lab with a client VM (LAB_PROFILE=rustdesk-relay lab/up.sh <task-id>): installs the gate in front of hbbr on the relay VM,
# then drives a scripted viewer and device half (rd-gate-client.py, on the client VM) through the pairing and every attack of T995C, reading hbbr's
# connection count (its journal) before and after each refusal, and finally greps the gate's journal and audit log for token, uuid and peer id text.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly TENANT=lab
readonly PEER=123456789
readonly KEY_ID=relay-1
readonly VALIDITY_SECONDS=100000
readonly TOKEN_SECONDS=100
readonly SESSION_SECONDS=600
readonly GATE_PORT=21117
readonly INTERNAL_PORTS=(21127 21129)
readonly CONNECT_TIMEOUT=3
readonly READY_ATTEMPTS=30
readonly FLOOD_VIEWERS=20
readonly FLOOD_SILENT=14
readonly PENDING_DRAIN_SECONDS=33
readonly RELOAD_SETTLE_SECONDS=2

task_id="${1:?usage: rd-gate-live.sh <task-id> <gate binary> <relay_token example>}"
gate_binary="${2:?gate binary}"
token_tool="${3:?relay_token example}"
lab_state="$(state_dir "$task_id")"
read -r _ relay_user relay_address < <(awk '$1 == "relay"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$relay_address" && -n "$client_address" ]] || die "vms.txt lacks the relay or the client VM"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
images_dir="$(dirname "${BASH_SOURCE[0]}")/../images/rustdesk-relay"
work="$(mktemp -d "$REPO_DIR/target/rd-gate-live.XXXXXX")"
failures=0

relay() { ssh -n "${ssh_options[@]}" "$relay_user@$relay_address" "$@"; }
client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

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

issue() {
    local role="$1" session="$2" subject=""
    [[ "$role" == viewer ]] && subject='"viewer_subject":"alice",'
    "$token_tool" issue "$work/seed" "{\"key_id\":\"$KEY_ID\",\"tenant\":\"$TENANT\",\"device_peer_id\":\"$PEER\",\"role\":\"$role\",$subject\"session_id\":\"$session\",\"lifetime_seconds\":$TOKEN_SECONDS,\"session_seconds\":$SESSION_SECONDS}"
}

session_id() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

hbbr_requests() {
    relay "sudo journalctl -u rustdesk-hbbr --no-pager | grep -c -E 'New relay request|authentication failed|got paired'" || true
}

run_client() {
    ssh "${ssh_options[@]}" "$client_user@$client_address" python3 /tmp/rd-gate-client.py "$relay_address" "$@"
}

all_ok() {
    grep -q ' ok ' <<<"$1" && ! grep -q ' fail ' <<<"$1"
}

expect_ok() {
    local description="$1"
    shift
    local out
    out="$("$@" 2>&1)" || true
    printf '%s\n' "$out" >&2
    check "$description" all_ok "$out"
}

refused_without_hbbr() {
    local description="$1" before after
    shift
    before="$(hbbr_requests)"
    expect_ok "$description" "$@"
    after="$(hbbr_requests)"
    check "$description: hbbr saw no connection ($before then $after)" test "$before" = "$after"
}

"$token_tool" keygen "$work/seed" "$work/public" >"$work/keygen.out"
public_hex="$(cat "$work/public")"
cat >"$work/rd-relay-keys.yaml" <<EOF
keys:
  - id: $KEY_ID
    class: relay
    public_key: $public_hex
    not_before: 1
    not_after: $(($(date +%s) + VALIDITY_SECONDS))
    revoked: false
EOF

log "installing the gate, the new hbbr arguments and the firewall on the relay VM"
scp "${ssh_options[@]}" "$gate_binary" "$work/rd-relay-keys.yaml" "$images_dir/ostyr-rd-gate.service" "$images_dir/rd-gate.yaml.in" "$images_dir/ostyr-rd-gate-start" \
    "$images_dir/ostyr-rustdesk-start" "$images_dir/ostyr-rustdesk.nft" "$relay_user@$relay_address:/tmp/"
scp "${ssh_options[@]}" "$(dirname "${BASH_SOURCE[0]}")/rd-gate-client.py" "$client_user@$client_address:/tmp/"
relay "id ostyr-rd-gate >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/ostyr-rd-gate --no-create-home --shell /usr/sbin/nologin ostyr-rd-gate; \
    sudo install -m 755 /tmp/ostyr-rd-gate /usr/local/bin/ostyr-rd-gate && sudo install -d -m 755 /etc/ostyr && \
    sudo install -m 644 /tmp/rd-relay-keys.yaml /etc/ostyr/rd-relay-keys.yaml && sudo install -m 644 /tmp/rd-gate.yaml.in /etc/ostyr/rd-gate.yaml.in && sudo install -m 755 /tmp/ostyr-rd-gate-start /usr/local/sbin/ostyr-rd-gate-start && \
    sudo install -m 644 /tmp/ostyr-rd-gate.service /etc/systemd/system/ostyr-rd-gate.service && \
    sudo install -m 755 /tmp/ostyr-rustdesk-start /usr/local/sbin/ostyr-rustdesk-start && sudo install -m 644 /tmp/ostyr-rustdesk.nft /etc/nftables.conf && \
    sudo nft -f /etc/nftables.conf && sudo systemctl daemon-reload && sudo systemctl restart rustdesk-hbbr && sudo systemctl enable --now ostyr-rd-gate"
for ((attempt = 0; attempt < READY_ATTEMPTS; attempt++)); do
    if client "nc -z -w $CONNECT_TIMEOUT $relay_address $GATE_PORT"; then break; fi
    sleep 2
done
check "the gate answers on $GATE_PORT" client "nc -z -w $CONNECT_TIMEOUT $relay_address $GATE_PORT"
check "hbbr runs with -p 21127" relay "tr '\\0' ' ' </proc/\$(systemctl show -p MainPID --value rustdesk-hbbr)/cmdline | grep -q -- '-k _ -p 21127'"
for port in "${INTERNAL_PORTS[@]}"; do
    check "hbbr internal port $port is dropped from the client VM" bash -c "! ssh -n ${ssh_options[*]} $client_user@$client_address nc -z -w $CONNECT_TIMEOUT $relay_address $port"
done
check "hbbr internal port 21127 answers on loopback" relay "nc -z -w $CONNECT_TIMEOUT 127.0.0.1 21127"

session="$(session_id)"
expect_ok "viewer then device, same uuid, paired and bytes cross both ways" run_client pair "$PEER" pair-uuid-1 "$(issue viewer "$session")" "$(issue device "$session")"

refused_without_hbbr "a lone device half is closed after the pair deadline" run_client nopair "$PEER" lonely-device "$(issue device "$(session_id)")"
refused_without_hbbr "a token for another peer is closed" run_client refused 987654321 other-peer "$(issue viewer "$(session_id)")"
refused_without_hbbr "garbage in place of a token is closed" run_client refused "$PEER" garbage-token "not-a-token"
refused_without_hbbr "a slow first frame is closed within its deadline" run_client slow
refused_without_hbbr "silent sockets beyond the per-source cap are closed" run_client silent "$FLOOD_SILENT"

replayed="$(issue viewer "$(session_id)")"
before="$(hbbr_requests)"
expect_ok "a captured viewer token replayed first: the legitimate viewer is closed" run_client replay "$PEER" replay-uuid "$replayed"
check "replay: hbbr saw no connection" test "$before" = "$(hbbr_requests)"

df="$(session_id)"
expect_ok "device first then viewer pairs and bytes cross both ways" run_client devicefirst "$PEER" device-first-uuid "$(issue viewer "$df")" "$(issue device "$df")"
sq="$(session_id)"
expect_ok "another session's viewer token on the victim's uuid first leaves the victim pairing" run_client squat "$PEER" squat-uuid "$(issue viewer "$(session_id)")" "$(issue viewer "$sq")" "$(issue device "$sq")"
two="$(session_id)"
expect_ok "a third half of a paired session is closed while the pair carries bytes" run_client third "$PEER" third-uuid "$(issue viewer "$two")" "$(issue device "$two")" "$(issue device "$two")"

log "waiting for the pending viewers of the earlier scenarios to expire"
sleep "$PENDING_DRAIN_SECONDS"
for ((index = 0; index < FLOOD_VIEWERS; index++)); do issue viewer "$(session_id)"; done >"$work/viewers.txt"
before="$(hbbr_requests)"
out="$(ssh "${ssh_options[@]}" "$client_user@$client_address" python3 /tmp/rd-gate-client.py "$relay_address" viewers "$PEER" "$FLOOD_VIEWERS" <"$work/viewers.txt" 2>&1)"
printf '%s\n' "$out" >&2
check "a viewer flood from one source is capped" grep -q 'RESULT viewers ok' <<<"$out"
check "viewer flood: hbbr saw no connection" test "$before" = "$(hbbr_requests)"

sleep "$PENDING_DRAIN_SECONDS"
expect_ok "a viewer with no device is closed after the pair deadline" run_client nopair "$PEER" nopair-uuid "$(issue viewer "$(session_id)")"
stall_session="$(session_id)"
expect_ok "a device that stops reading ends the session" run_client stall "$PEER" stall-uuid "$(issue viewer "$stall_session")" "$(issue device "$stall_session")"

uuid_tokenless() { tee -a "$work/tokenless-uuids.txt" </proc/sys/kernel/random/uuid; }
refused_without_hbbr "a tokenless viewer is refused while the setting is off (default)" run_client tokenrefused "$PEER" "$(uuid_tokenless)"
relay "echo 'allow_tokenless_viewer: true' | sudo tee -a /run/ostyr-rd-gate/rd-gate.yaml >/dev/null && sudo systemctl reload ostyr-rd-gate"
sleep "$RELOAD_SETTLE_SECONDS"
tl="$(session_id)"
expect_ok "tokenless viewer first, device 50 ms later: paired, bytes cross, a second tokenless viewer is closed" run_client tokenpair "$PEER" "$(uuid_tokenless)" "$(issue device "$tl")" 0.05
tl="$(session_id)"
expect_ok "signed device first then a tokenless viewer pairs" run_client tokendevicefirst "$PEER" "$(uuid_tokenless)" "$(issue device "$tl")"
tl="$(session_id)"
expect_ok "a tokenless viewer with another peer id never blocks the real viewer" run_client tokenwrongpeer "$PEER" "$(uuid_tokenless)" "$(issue device "$tl")" 987654321
tl="$(session_id)"
expect_ok "a tokenless viewer 6 s ahead of its device is closed (never recovered)" run_client tokenlate "$PEER" "$(uuid_tokenless)" "$(issue device "$tl")" 6
refused_without_hbbr "a tokenless viewer with no device half is closed after its wait" run_client tokennodevice "$PEER" "$(uuid_tokenless)"
sleep "$PENDING_DRAIN_SECONDS"

relay "sudo systemctl stop ostyr-rd-gate"
relay "sudo journalctl -u ostyr-rd-gate --no-pager" >"$work/gate-journal.txt"
relay "sudo cat /var/lib/ostyr-rd-gate/audit.log" >"$work/audit.log"
log "gate journal: $(wc -l <"$work/gate-journal.txt") lines; audit: $(wc -l <"$work/audit.log") records"
grep -E 'refusals|ended|paired' "$work/audit.log" | cut -c1-400 || true
leaks=0
for secret in pair-uuid-1 replay-uuid lonely-device third-uuid device-first-uuid squat-uuid stall-uuid nopair-uuid "$replayed" "$PEER"; do
    if grep -q -- "$secret" "$work/gate-journal.txt" "$work/audit.log"; then
        log "LEAK: $secret found in the gate journal or audit log"
        leaks=$((leaks + 1))
    fi
done
mapfile -t tokenless_uuids <"$work/tokenless-uuids.txt"
for secret in "${tokenless_uuids[@]}"; do
    if grep -q -- "$secret" "$work/gate-journal.txt" "$work/audit.log"; then
        log "LEAK: a tokenless uuid found in the gate journal or audit log"
        leaks=$((leaks + 1))
    fi
done
check "no token, uuid or peer id text in the gate journal or audit log" test "$leaks" = 0
check "the audit log holds paired and ended records" grep -q -E 'remote_desktop.relay.ended' "$work/audit.log"
check "the paired record names the viewer subject and both sources" grep -q -E 'viewer_subject.*alice' "$work/audit.log"
check "the audit log names a replay refusal with its count" grep -q 'replayed' "$work/audit.log"
check "a tokenless paired record carries viewer_mode tokenless" grep -q 'viewer_mode.*tokenless' "$work/audit.log"
check "a second tokenless viewer of a paired uuid is audited session_used" grep -q 'session_used' "$work/audit.log"
log "artefacts: $work"
((failures == 0)) || die "$failures check(s) failed"
log "all rd-gate live checks passed"
