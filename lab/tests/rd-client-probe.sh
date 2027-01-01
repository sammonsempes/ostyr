#!/usr/bin/env bash
# Usage: lab/tests/rd-client-probe.sh <task-id> <ostyr-rd-gate musl binary> <relay_token musl example>
# On a booted rustdesk-measure lab (LAB_PROFILE=rustdesk-measure lab/up.sh <task-id>: relay, device, viewer): installs the pinned stock RustDesk client on
# the device and the viewer (lab/rustdesk-client-fetch.sh), points both at the relay VM, and records on stdout what the client sends to hbbr (field numbers,
# wire types and lengths only, through rd-frame-fields.py), which sockets each end opens, the local IPC sockets and files, the deep link forms and,
# last, the refusal of each stock half by ostyr-rd-gate. The password, peer id, uuid and RustDesk keys stay in the VMs and in shell variables: the whole
# output is checked for them before the script ends. The lab is left up: the caller runs lab/down.sh.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly RELAY_PORT=21117
readonly SSH_TIMEOUT=240
readonly FETCH_TIMEOUT=1500
readonly SESSION_WAIT=40
readonly REFUSAL_WAIT=30
readonly LINK_WAIT=15
readonly CAPTURE_SECONDS=1500
readonly OVERSIZE_FRAME_BYTES=65536
readonly CAP_FIELDS=40
readonly MIN_HEARTBEATS=10
readonly READY_ATTEMPTS=30
readonly AUDIT_ATTEMPTS=24
readonly AUDIT_DELAY_SECONDS=5
readonly HEARTBEAT_BYTES=21
readonly LAN_DISCOVERY_PORT=21119
readonly PRIVILEGED_PORT_LIMIT=1024
readonly MAX_RANDOM_UDP_PORTS=2
readonly RETRY_DELAYS="0 1 3 7 15"
readonly RETRY_TOLERANCE_SECONDS=0.5
readonly MIN_DISTINCT_OPENINGS=2
readonly WORLD_WRITABLE_SOCKETS=4
readonly LINK_FORMS=("connection/new/@ID@?password=@PASSWORD@" "@ID@" "connection/new/@ID@")

task_id="${1:?usage: rd-client-probe.sh <task-id> <gate binary> <relay_token example>}"
gate_binary="${2:?gate binary}"
token_tool="${3:?relay_token example}"
lab_state="$(state_dir "$task_id")"
here="$(dirname "${BASH_SOURCE[0]}")"
images_dir="$here/../images/rustdesk-relay"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
work="$(mktemp -d "$REPO_DIR/target/rd-client-probe.XXXXXX")"
output="$work/probe.out"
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

say() { printf '%s\n' "$*" | tee -a "$output"; }

check() {
    local description="$1"
    shift
    if "$@"; then
        say "ok   $description"
    else
        say "FAIL $description"
        failures=$((failures + 1))
    fi
}

relay_requests() { vm relay "grep -c 'New relay request' /tmp/m/hbbr-open.log || true"; }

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

readonly CLIENT_SERVICE_ONLY='
sudo pkill -x rustdesk || true
sleep 2
sudo systemctl restart rustdesk
sleep 3
true'

restart_client() { vm_script "$1" "$CLIENT_RESTART"; }

service_only() { vm_script "$1" "$CLIENT_SERVICE_ONLY"; }

listeners() {
    local name="$1" label="$2"
    vm "$name" "sudo ss -H -tulpn" | awk '$5 !~ /^(127\.|\[::1\]|::1)/ {name = $NF; sub(/.*\(\("/, "", name); sub(/".*/, "", name); print "  " $1, $2, $5, name}' | sort -u |
        tee -a "$output" >"$work/sockets-$name-$label.txt"
}

socket_set_ok() {
    awk -v mode="$2" -v discovery="$LAN_DISCOVERY_PORT" -v privileged="$PRIVILEGED_PORT_LIMIT" -v maxrandom="$MAX_RANDOM_UDP_PORTS" '
        { count = split($3, parts, ":"); port = parts[count] + 0
          if ($4 == "sshd" || $4 == "systemd-network") next
          rustdesk++
          if ($4 != "rustdesk" || $1 ~ /^tcp/) bad = 1; else if (port == discovery) found = 1; else if (port >= privileged) random++; else bad = 1 }
        END { if (mode == "none") exit !(!bad && rustdesk == 0); exit !(!bad && found && random >= 1 && random <= maxrandom) }' "$1"
}

retry_delays_ok() {
    sed -n -E 's/.* opened at \+([0-9.]+)s$/\1/p' "$1" | awk -v set="$RETRY_DELAYS" -v tolerance="$RETRY_TOLERANCE_SECONDS" -v minimum="$MIN_DISTINCT_OPENINGS" '
        BEGIN { members = split(set, allowed, " ") }
        { matched = 0; for (i = 1; i <= members; i++) { gap = $1 - allowed[i]; if (gap < 0) gap = -gap; if (gap <= tolerance) { matched = i } }
          if (!matched) bad = 1; else seen[matched] = 1 }
        END { for (key in seen) distinct++; exit !(NR > 0 && !bad && distinct >= minimum) }'
}

ipc_sockets_ok() {
    local socket found=0
    for socket in ipc_service ipc_uinput_control ipc_uinput_keyboard ipc_uinput_mouse; do
        if grep -q -E "^ +srw-rw-rw- root:root /tmp/RustDesk-service/$socket\$" "$1"; then
            found=$((found + 1))
        fi
    done
    test "$found" = "$WORLD_WRITABLE_SOCKETS"
}

copy_to() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$@" "${user[$name]}@${address[$name]}:/tmp/"
}

decode_on_relay() {
    copy_to relay "$here/rd-frame-fields.py"
    vm relay "sudo python3 -I /tmp/rd-frame-fields.py /tmp/m/$1 $RELAY_PORT"
}

extra_tcp_listeners() {
    vm "$1" "sudo ss -H -tlpn" | awk '$4 !~ /^(127\.|\[::1\])/ && $0 !~ /sshd/' | wc -l
}

capture_start() {
    local name="$1" file="$2" filter="$3"
    vm "$name" "sudo mkdir -p /tmp/m && sudo chmod 1777 /tmp/m && sudo -b timeout $CAPTURE_SECONDS tcpdump -i ens3 -n -U -s 2048 -w /tmp/m/$file '$filter' >/tmp/m/td-$file.log 2>&1 </dev/null; sleep 2"
}

stock_connect() {
    vm viewer "sudo env DISPLAY=:99 rustdesk --connect $device_id --password $password >/tmp/rd-conn.log 2>&1 </dev/null; sleep $1; true"
}

cleanup_leaks() {
    local secret leaks=0
    for secret in "$password" "$device_id" "$relay_key"; do
        if grep -q -F -- "$secret" "$output"; then
            leaks=$((leaks + 1))
        fi
    done
    check "no password, peer id or RustDesk key text in the probe output" test "$leaks" = 0
}

"$here/rd-probe-static.sh" "$here" || die "the static checks of the probe failed"
password="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"

say "== (a) pinned client: second channel on the host, then the release host from each VM"
"$here/../rustdesk-client-fetch.sh" host "$work/deb" | tee -a "$output"
for name in device viewer; do
    copy_to "$name" "$here/../rustdesk-client-fetch.sh"
    say "$name: $(vm_script "$name" 'sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E "^(rustdesk deb sha256|rustdesk [0-9])"' | tr '\n' ' ')"
done

relay_key="$(vm relay "sudo cat /var/lib/rustdesk/id_ed25519.pub")"
relay_address="${address[relay]}"
for name in device viewer; do
    vm "$name" "sudo rustdesk --option custom-rendezvous-server $relay_address; sudo rustdesk --option relay-server $relay_address; sudo rustdesk --option key '$relay_key'"
done

say "== (f) sockets at rest: the client service alone, default options"
for name in device viewer; do
    service_only "$name"
    say "$name service only:"
    listeners "$name" service
    check "$name: the service alone opens no socket off loopback" socket_set_ok "$work/sockets-$name-service.txt" none
done
say "== (f) the client UI started, default options"
for name in device viewer; do
    restart_client "$name"
    say "$name default options:"
    listeners "$name" default
    check "$name: the UI opens udp $LAN_DISCOVERY_PORT and random udp ports only, no tcp" socket_set_ok "$work/sockets-$name-default.txt" ui
done
for option in direct-server enable-lan-discovery; do
    for name in device viewer; do
        vm "$name" "sudo rustdesk --option $option N"
        restart_client "$name"
        say "$name with $option=N:"
        listeners "$name" "$option"
        check "$name with $option=N: the same socket set" socket_set_ok "$work/sockets-$name-$option.txt" ui
    done
done
vm device "sudo rustdesk --option allow-always-relay Y; sudo env DISPLAY=:99 rustdesk --password $password >/dev/null 2>&1 || true"
device_id="$(vm device "rustdesk --get-id")"

say "== (b)(c)(d)(e) first frames on port $RELAY_PORT against an hbbr that wants the key (-k _)"
vm relay "sudo mkdir -p /tmp/m && sudo chmod 1777 /tmp/m; P=\$(sudo ss -H -tlpn 'sport = :$RELAY_PORT' | sed -E 's/.*pid=([0-9]+).*/\\1/'); [ -z \"\$P\" ] || sudo kill \$P; sleep 1"
vm relay "cd /tmp/m && sudo -b timeout $CAPTURE_SECONDS /opt/ostyr/rustdesk/hbbr -k _ -p $RELAY_PORT >/tmp/m/hbbr-key.log 2>&1 </dev/null; sleep 1"
capture_start relay keyed.pcap "tcp port $RELAY_PORT"
stock_connect "$LINK_WAIT"
decode_on_relay keyed.pcap | tee -a "$output" >"$work/keyed.txt"
check "the connections open at the measured retry delays ($RETRY_DELAYS s)" retry_delays_ok "$work/keyed.txt"
check "hbbr with -k _ refuses the stock halves" vm relay "grep -q 'Relay authentication failed' /tmp/m/hbbr-key.log"
check "the device half sends no id (field 1) and no token (field 8) in its first frame" grep -q -E '^  first to-relay: frame length [0-9]+ fields 18:len=[0-9]+ \{2:len=36 6:len=44\}$' "$work/keyed.txt"
check "the viewer half sends id, uuid and licence key (fields 1, 2, 6)" grep -q -E '\{1:len=[0-9]+ 2:len=36 6:len=44\}' "$work/keyed.txt"
check "no frame carries fields 9, 10 or 11" bash -c "! grep -q -E '[{ ](9|10|11):' '$work/keyed.txt'"

say "== (e)(i) a paired session against an hbbr without a key, with a capture between the device and the viewer"
vm relay "P=\$(sudo ss -H -tlpn 'sport = :$RELAY_PORT' | sed -E 's/.*pid=([0-9]+).*/\\1/'); [ -z \"\$P\" ] || sudo kill \$P; sleep 1"
vm relay "cd /tmp/m && sudo -b timeout $CAPTURE_SECONDS /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1"
capture_start relay open.pcap "tcp port $RELAY_PORT"
capture_start viewer direct.pcap "host ${address[device]}"
before="$(relay_requests)"
stock_connect "$SESSION_WAIT"
say "viewer session: relay requests $before then $(relay_requests); both halves raw: $(vm relay "grep -c 'Both are raw' /tmp/m/hbbr-open.log || true")"
say "(f) during the session:"
for name in device viewer; do
    say "$name:"
    listeners "$name" session
    check "$name during the session: the same socket set" socket_set_ok "$work/sockets-$name-session.txt" ui
done
check "no tcp listener but sshd on the device and the viewer during the session" test "$(extra_tcp_listeners device)$(extra_tcp_listeners viewer)" = 00
decode_on_relay open.pcap | tee -a "$output" >"$work/open.txt"
check "an idle session sends $HEARTBEAT_BYTES-byte packets in both directions, about once a second" test "$(grep -o " [+0-9.s]*:[tf]$HEARTBEAT_BYTES" "$work/open.txt" | wc -l)" -ge "$MIN_HEARTBEATS"
packets_between="$(vm viewer "sudo tcpdump -nr /tmp/m/direct.pcap 2>/dev/null | wc -l")"
check "no packet between the device and the viewer during the session ($packets_between seen)" test "$packets_between" = 0

say "== the field reader on hostile first frames (a $OVERSIZE_FRAME_BYTES-byte frame and $CAP_FIELDS fields)"
capture_start relay hostile.pcap "tcp port $RELAY_PORT"
vm viewer "python3 -c '
import socket
for body in (b\"x\" * $OVERSIZE_FRAME_BYTES, b\"\\x08\\x01\" * $CAP_FIELDS):
    tagged = len(body) << 2 | 2
    s = socket.create_connection((\"$relay_address\", $RELAY_PORT), timeout=5)
    s.sendall(tagged.to_bytes(3, \"little\") + body)
    s.close()
'"
sleep 2
decode_on_relay hostile.pcap | tee -a "$output" >"$work/hostile.txt"
check "the oversize frame is refused by length" grep -q "refused: frame length $OVERSIZE_FRAME_BYTES over 1024" "$work/hostile.txt"
check "the frame with too many fields is not described" grep -q 'over the field cap' "$work/hostile.txt"

say "== (g) local IPC sockets and config files on the device (mode owner:group path)"
vm device "sudo find /tmp -maxdepth 2 -path '/tmp/RustDesk*' -printf '%M %u:%g %p\n' | sort | sed 's/^/  /'; sudo find /root/.config/rustdesk /home/ubuntu/.config/rustdesk -printf '%M %u:%g %p\n' | sort | sed 's/^/  /'" | tee -a "$output" >"$work/ipc.txt"
world_writable="$(vm device "sudo find /tmp -maxdepth 2 -path '/tmp/RustDesk*' -type s -perm -0002 | wc -l")"
say "world-writable sockets: $world_writable"
check "the four /tmp/RustDesk-service sockets are srw-rw-rw- as measured" ipc_sockets_ok "$work/ipc.txt"
check "exactly $WORLD_WRITABLE_SOCKETS world-writable sockets" test "$world_writable" = "$WORLD_WRITABLE_SOCKETS"

say "== (h) deep link forms on the viewer (relay requests before and after, where the password text lands)"
for form in "${LINK_FORMS[@]}"; do
    link="rustdesk://${form//@ID@/$device_id}"
    link="${link//@PASSWORD@/$password}"
    label="${form//@ID@/<id>}"
    restart_client viewer
    vm viewer "sudo rm -rf /root/.config/rustdesk/peers"
    before="$(relay_requests)"
    vm viewer "sudo env DISPLAY=:99 rustdesk '$link' >/tmp/rd-link.log 2>&1 </dev/null; sleep $LINK_WAIT; true"
    say "  rustdesk://${label//@PASSWORD@/<password>}: relay requests $before then $(relay_requests)"
    say "    files holding the password text: $(vm viewer "sudo grep -rl -F -e $password /root/.config /home/ubuntu/.config /root/.local /home/ubuntu/.local /tmp 2>/dev/null | tr '\n' ' '")"
    say "    peer record password field: $(vm viewer "sudo grep -h '^password' /root/.config/rustdesk/peers/$device_id.toml | sed -E 's/= \\[\\]$/= empty/; s/= \\[.+/= non-empty/'")"
done

say "== 4. the gate back in front of hbbr: stock halves refused, hbbr count unchanged"
vm relay "P=\$(sudo ss -H -tlpn 'sport = :$RELAY_PORT' | sed -E 's/.*pid=([0-9]+).*/\\1/'); [ -z \"\$P\" ] || sudo kill \$P; sleep 1"
"$token_tool" keygen "$work/seed" "$work/public" >"$work/keygen.out"
cat >"$work/rd-relay-keys.yaml" <<EOF
keys:
  - id: relay-1
    class: relay
    public_key: $(cat "$work/public")
    not_before: 1
    not_after: $(($(date +%s) + CAPTURE_SECONDS))
    revoked: false
EOF
copy_to relay "$gate_binary" "$work/rd-relay-keys.yaml" "$images_dir/ostyr-rd-gate.service" "$images_dir/rd-gate.yaml.in" "$images_dir/ostyr-rd-gate-start" \
    "$images_dir/ostyr-rustdesk-start" "$images_dir/ostyr-rustdesk.nft"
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
hbbr_count() { vm relay "sudo journalctl -u rustdesk-hbbr --no-pager | grep -c -E 'New relay request|authentication failed|got paired' || true"; }
before="$(hbbr_count)"
restart_client viewer
stock_connect "$REFUSAL_WAIT"
after="$(hbbr_count)"
check "hbbr saw no connection from the stock halves behind the gate ($before then $after)" test "$before" = "$after"
audit_reasons() { vm relay "sudo grep -o -E '\"reason\":\"[a-z_]+\"' /var/lib/ostyr-rd-gate/audit.log | sort | uniq -c | sed 's/^/  /'"; }
for ((attempt = 0; attempt < AUDIT_ATTEMPTS && $(audit_reasons | grep -c -E 'tokenless_disabled|frame_read') < 2; attempt++)); do
    sleep "$AUDIT_DELAY_SECONDS"
done
say "gate audit refusal reasons (the audit summarises refusals once a minute; the stock viewer sends no token):"
audit_reasons | tee -a "$output"
check "the audit names the token-less viewer refusals (tokenless_disabled, frame_read)" test "$(audit_reasons | grep -c -E 'tokenless_disabled|frame_read')" = 2

cleanup_leaks
check "no raw pcap, peer id, uuid or RustDesk key text in the host scratch directory" "$here/rd-scratch-check.sh" "$work" "$device_id" "$relay_key" "$password"
say "artefacts: $work"
((failures == 0)) || die "$failures check(s) failed"
say "all rd-client probe checks passed"
