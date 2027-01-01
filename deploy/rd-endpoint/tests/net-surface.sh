#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-surface.sh <task-id> <binary> [stock|patched]      (host side, on a booted rustdesk-measure lab)
# Runs the given RustDesk binary on the device VM, configured through its own service (rendezvous and relay server pointed at the relay VM, key, approve-mode
# password, direct-server Y, enable-lan-discovery Y, api-server unset), inside a harness-created systemd slice, and prints for each phase (at rest, in one password
# session opened by the stock viewer, after it) the socket listing (ss -H -tulpn) and the packets the slice sent, by destination, counted by an nftables output table
# loaded before the first start. `stock` expects the stock surface (the premise baseline), `patched` expects no socket of the binary in the listening set (its one UDP socket is connected to hbbs, which `ss -l` omits) and the allowed counters only;
# every FAIL line makes the exit status non-zero. The device log is never printed, only counted. Every wait is a capped poll.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-surface.sh <task-id> <binary> [stock|patched]"
readonly SSH_TIMEOUT=300
readonly FETCH_TIMEOUT=1500
readonly SLICE="ostyrcount"
readonly TABLE="ostyrcount"
readonly COUNTER_NAMES="hbbs_udp_21116 hbbs_tcp_21116 hbbr_tcp_21117 hbbs_21114 hbbs_21115 dns_53 other"
readonly REGISTRATION_PACKETS=1
readonly REST_HOLD_SECONDS=12
readonly REGISTRATION_ATTEMPTS=40
readonly REGISTRATION_DELAY_SECONDS=3
readonly PAIRING_ATTEMPTS=30
readonly PAIRING_DELAY_SECONDS=2
readonly SETTLE_SECONDS=8
readonly RELAY_PORT=21117
readonly DIRECT_PORT=21118
readonly DISCOVERY_PORT=21119
readonly SESSION_HOLD_SECONDS=20
readonly RUNTIME_PACKAGES="libvpx9 libopus0 libaom3 libyuv0 libxdo3 libpulse0"
readonly STARTUP_LOG_MARKER="Testing nat"
readonly CONTROL_PERSIST_SECONDS=10800
readonly APT_LOCK_SECONDS=1200
readonly UI_SETTLE_SECONDS=12
readonly SERVER_ATTEMPTS=30
readonly SERVER_DELAY_SECONDS=2
readonly UUID_REGEX='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}'
readonly UUID_SAMPLE="6f1d2c3a-5b4e-4f60-8a7b-9c0d1e2f3a4b"

task_id="${1:?$USAGE}"
binary="${2:?$USAGE}"
expect="${3:-patched}"
[[ "$expect" == stock || "$expect" == patched ]] || die "$USAGE"
[[ -f "$binary" ]] || die "no binary $binary"
binary="$(realpath "$binary")"
lab_state="$(state_dir "$task_id")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
lab_tests="$REPO_DIR/lab/tests"
control_dir="$(mktemp -d "$REPO_DIR/target/rdns.XXXX")"
cd "$control_dir"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ControlMaster=auto -o "ControlPath=ctl-%C" -o "ControlPersist=$CONTROL_PERSIST_SECONDS")
work="$(mktemp -d "$REPO_DIR/target/rd-net-surface.XXXXXX")"
output="$work/out.txt"
failures=0
declare -A address user

for name in relay device viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done
relay_address="${address[relay]}"
binary_digest="$(sha256sum "$binary" | cut -d' ' -f1)"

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
    timeout "$SSH_TIMEOUT" scp -q "${ssh_options[@]}" "$@" "${user[$name]}@${address[$name]}:/tmp/"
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

counter_table_rules() {
    cat <<RULES
table inet $TABLE {
    chain out {
        type filter hook output priority 0; policy accept;
        socket cgroupv2 level 1 "$SLICE.slice" ip daddr $relay_address udp dport 21116 counter accept comment "hbbs_udp_21116"
        socket cgroupv2 level 1 "$SLICE.slice" ip daddr $relay_address tcp dport 21116 counter accept comment "hbbs_tcp_21116"
        socket cgroupv2 level 1 "$SLICE.slice" ip daddr $relay_address tcp dport 21117 counter accept comment "hbbr_tcp_21117"
        socket cgroupv2 level 1 "$SLICE.slice" ip daddr $relay_address meta l4proto { tcp, udp } th dport 21114 counter accept comment "hbbs_21114"
        socket cgroupv2 level 1 "$SLICE.slice" ip daddr $relay_address meta l4proto { tcp, udp } th dport 21115 counter accept comment "hbbs_21115"
        socket cgroupv2 level 1 "$SLICE.slice" meta l4proto { tcp, udp } th dport 53 counter accept comment "dns_53"
        socket cgroupv2 level 1 "$SLICE.slice" counter accept comment "other"
    }
}
RULES
}

counters() {
    vm device "sudo nft list chain inet $TABLE out" | awk '
        { if (match($0, /packets [0-9]+/)) { packets = substr($0, RSTART + 8, RLENGTH - 8) }
          if (match($0, /comment "[a-z0-9_]+"/)) { print substr($0, RSTART + 9, RLENGTH - 10), packets } }'
}

counter_value() {
    awk -v name="$2" '$1 == name {print $2}' <<<"$1"
}

print_deltas() {
    local label="$1" before="$2" after="$3" name
    for name in $COUNTER_NAMES; do
        say "  $label $name: $(($(counter_value "$after" "$name") - $(counter_value "$before" "$name")))"
    done
}

delta() {
    echo $(($(counter_value "$3" "$1") - $(counter_value "$2" "$1")))
}

sockets() {
    vm device "sudo ss -H -tulpn" | awk '$5 !~ /^(127\.|\[::1\]|::1)/ {name = $NF; sub(/.*\(\("/, "", name); sub(/".*/, "", name); print "  " $1, $2, $5, name}' | sort -u
}

slice_inode() {
    vm device "stat -c %i /sys/fs/cgroup/$SLICE.slice"
}

check_every_process_counted() {
    vm_script device "
for pid in \$(pgrep -x rustdesk); do
    exe=\$(sudo readlink /proc/\$pid/exe)
    case \"\$exe\" in
    *rustdesk*) grep -q '/$SLICE.slice/' /proc/\$pid/cgroup || { echo \"uncounted process \$pid\"; exit 1; } ;;
    esac
done
echo all-counted"
}

wait_for_registration() {
    local attempt value
    for ((attempt = 0; attempt < REGISTRATION_ATTEMPTS; attempt++)); do
        value="$(counter_value "$(counters)" hbbs_udp_21116)"
        [[ "$value" -ge "$1" ]] && break
        sleep "$REGISTRATION_DELAY_SECONDS"
    done
    [[ "$value" -ge "$1" ]]
}

uuid_log_count() {
    vm device "{ sudo grep -r -h -o -E '$UUID_REGEX' /root/.local/share/logs/RustDesk /home/*/.local/share/logs/RustDesk 2>/dev/null; \
        sudo journalctl -u rustdesk --no-pager --since '$uuid_since' 2>/dev/null | grep -o -E '$UUID_REGEX'; } | wc -l"
}

relay_pairings() { vm relay "grep -c 'Both are raw' /tmp/m/hbbr-open.log || true"; }

socket_set_ok() {
    awk -v mode="$2" '
        { if ($4 == "sshd" || $4 == "systemd-network" || $4 == "systemd-resolve") next
          if ($4 != "rustdesk") next
          rustdesk++
        }
        END { if (mode == "patched") exit !(rustdesk == 0); exit 0 }' "$1"
}

registration_socket_connected() {
    local listing
    listing="$(vm device "sudo ss -H -uapn" | awk '$NF ~ /"rustdesk"/ {print $1, $5}')"
    [[ "$listing" == "ESTAB $relay_address:21116" ]]
}

stock_listeners_present() {
    grep -q ":$DIRECT_PORT " "$1" && grep -q ":$DISCOVERY_PORT " "$1"
}

check_counters() {
    local phase="$1" before="$2" after="$3" name allowed
    if [[ "$expect" == stock ]]; then
        if [[ "$phase" == rest ]]; then
            for name in hbbs_21114 hbbs_21115 dns_53; do
                check "stock $phase: $name above 0" test "$(delta "$name" "$before" "$after")" -gt 0
            done
        fi
    else
        for name in $COUNTER_NAMES; do
            allowed=0
            [[ "$name" == hbbs_udp_21116 ]] && allowed=1
            [[ "$phase" == session && ( "$name" == hbbs_tcp_21116 || "$name" == hbbr_tcp_21117 ) ]] && allowed=1
            if [[ "$allowed" == 0 ]]; then
                check "$phase: $name stays 0 (delta $(delta "$name" "$before" "$after"))" test "$(delta "$name" "$before" "$after")" -eq 0
            fi
        done
    fi
}

phase_report() {
    local phase="$1" before="$2" after="$3" file="$work/sockets-$1.txt"
    say "== phase $phase"
    sockets | tee -a "$output" "$file"
    print_deltas "$phase" "$before" "$after"
    check "$phase: every process of the binary is in the counted slice" test "$(check_every_process_counted | tail -n 1)" = all-counted
    if [[ "$expect" == stock ]]; then
        check "stock $phase: tcp $DIRECT_PORT and udp $DISCOVERY_PORT listen" stock_listeners_present "$file"
    else
        check "$phase: no socket of the binary in the ss -l set (tcp or udp)" socket_set_ok "$file" patched
        check "$phase: the only udp socket of the binary is connected to hbbs $relay_address:21116" registration_socket_connected
    fi
    check_counters "$phase" "$before" "$after"
}

install_clients() {
    local name package version
    "$here/../../../lab/rustdesk-client-fetch.sh" host "$work/deb" | tee -a "$output"
    for name in device viewer; do
        vm "$name" "sudo flock -w $APT_LOCK_SECONDS /var/lib/dpkg/lock-frontend true"
    done
    for name in device viewer; do
        copy_to "$name" "$REPO_DIR/lab/rustdesk-client-fetch.sh"
        say "$name: $(vm_script "$name" 'sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E "^(rustdesk deb sha256|rustdesk [0-9])"' | tr '\n' ' ')"
    done
    source "$REPO_DIR/lab/rd-build-pins.env"
    for package in "${RD_PACKAGES[@]}"; do
        name="${package%%=*}"
        version="${package#*=}"
        if [[ " $RUNTIME_PACKAGES " == *" $name "* ]]; then
            vm device "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades $name=$version >/dev/null"
        fi
    done
}

install_binary() {
    local target
    copy_to device "$binary"
    target="$(vm device "readlink -f /usr/bin/rustdesk")"
    say "device binary path: $target"
    vm device "sudo systemctl stop rustdesk; sudo pkill -x rustdesk || true; sudo install -m 755 /tmp/$(basename "$binary") $target"
    check "the binary on the device has the digest of the file on the host" test "$(vm device "sha256sum $target" | cut -d' ' -f1)" = "$binary_digest"
    vm device "sudo ldd $target | grep -c 'not found' || true" | grep -qx 0 || check "ldd prints no not found" false
    say "device ldd not-found count: $(vm device "sudo ldd $target | grep -c 'not found' || true")"
    vm device "sudo ostyr_binary=$target true"
}

configure_clients() {
    local name relay_key
    relay_key="$(vm relay "sudo cat /var/lib/rustdesk/id_ed25519.pub")"
    vm_script device "
sudo mkdir -p /etc/systemd/system/rustdesk.service.d
printf '[Service]\nSlice=$SLICE.slice\n' | sudo tee /etc/systemd/system/rustdesk.service.d/ostyr-slice.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl stop rustdesk; sudo pkill -x rustdesk || true
sudo rm -rf /root/.local/share/logs/RustDesk /home/ubuntu/.local/share/logs/RustDesk
sudo systemctl start $SLICE.slice
sudo nft delete table inet $TABLE 2>/dev/null || true"
    vm device 'grep -q " $(hostname)$" /etc/hosts || echo "127.0.1.1 $(hostname)" | sudo tee -a /etc/hosts >/dev/null'
    counter_table_rules >"$work/table.nft"
    copy_to device "$work/table.nft"
    vm device "sudo nft -f /tmp/table.nft"
    slice_at_load="$(slice_inode)"
    vm_script device "pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null; sleep 1; sudo systemctl restart rustdesk; sleep 5; true"
    vm viewer "sudo systemctl restart rustdesk; pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null; sleep 4; true"
    for name in device viewer; do
        vm "$name" "sudo rustdesk --option custom-rendezvous-server $relay_address; sudo rustdesk --option relay-server $relay_address; sudo rustdesk --option key '$relay_key'; \
            sudo rustdesk --option approve-mode password; sudo rustdesk --option allow-always-relay Y"
    done
    vm device "sudo rustdesk --option direct-server Y; sudo rustdesk --option enable-lan-discovery Y; sudo rustdesk --option api-server ''"
    vm viewer "sudo pkill -x rustdesk || true; sleep 2; sudo systemctl restart rustdesk; sleep 3; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep $UI_SETTLE_SECONDS; true"
    password="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    relay_key_text="$relay_key"
}

start_open_relay() {
    vm relay "sudo mkdir -p /tmp/m && sudo chmod 1777 /tmp/m; sudo systemctl stop rustdesk-hbbr || true; P=\$(sudo ss -H -tlpn 'sport = :$RELAY_PORT' | sed -E 's/.*pid=([0-9]+).*/\\1/'); \
        [ -z \"\$P\" ] || sudo kill \$P; sleep 1"
    vm relay "cd /tmp/m && sudo -b timeout 3600 /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1"
}

wait_for_server() {
    local attempt
    for ((attempt = 0; attempt < SERVER_ATTEMPTS; attempt++)); do
        vm device "pgrep -a -x rustdesk | grep -q -e '--server'" && return 0
        sleep "$SERVER_DELAY_SECONDS"
    done
    return 1
}

start_fake_cm() {
    local socket
    vm device "sudo systemctl stop ostyr-fake-cm 2>/dev/null; true"
    socket="$(vm device "ls -d /tmp/RustDesk-*/ipc | grep -v service | head -n 1" | sed 's|/ipc$|/ipc_cm|')"
    copy_to device "$lab_tests/rd-fake-cm.py"
    vm device "sudo systemd-run --slice=$SLICE.slice --unit=ostyr-fake-cm --uid=ubuntu python3 -I /tmp/rd-fake-cm.py $socket /tmp/fake-cm.log >/dev/null 2>&1; sleep 1"
}

restart_device_service() {
    vm device "sudo systemctl restart rustdesk"
    check "the server process of the binary runs under the service" wait_for_server
    start_fake_cm
    sleep "$SETTLE_SECONDS"
}

run_phases() {
    local before after pairings_before attempt pairings
    uuid_since="$(vm device "date '+%F %T'")"
    before="$(counters)"
    check "the slice inode is the one the counters were loaded for" test "$(slice_inode)" = "$slice_at_load"
    restart_device_service
    wait_for_registration "$REGISTRATION_PACKETS" || true
    check "positive control: the registration counter rose ($(delta hbbs_udp_21116 "$before" "$(counters)"))" test "$(delta hbbs_udp_21116 "$before" "$(counters)")" -ge "$REGISTRATION_PACKETS"
    sleep "$REST_HOLD_SECONDS"
    after="$(counters)"
    phase_report rest "$before" "$after"
    device_id="$(vm device "timeout 30 rustdesk --get-id")"
    vm device "sudo timeout 30 rustdesk --password $password >/dev/null 2>&1 || true"
    pairings_before="$(relay_pairings)"
    before="$(counters)"
    vm viewer "sudo env DISPLAY=:99 rustdesk --connect $device_id --password $password >/tmp/rd-conn.log 2>&1 </dev/null; true" || say "viewer connect command did not return"
    pairings="$pairings_before"
    for ((attempt = 0; attempt < PAIRING_ATTEMPTS; attempt++)); do
        pairings="$(relay_pairings)"
        [[ "$pairings" -gt "$pairings_before" ]] && break
        sleep "$PAIRING_DELAY_SECONDS"
    done
    check "the relay saw the pairing of one session ($pairings_before then $pairings)" test "$pairings" -gt "$pairings_before"
    sleep "$SESSION_HOLD_SECONDS"
    after="$(counters)"
    phase_report session "$before" "$after"
    vm viewer "sudo pkill -x rustdesk || true; sleep 2; sudo systemctl restart rustdesk; true"
    sleep "$SETTLE_SECONDS"
    before="$(counters)"
    wait_for_registration "$((REGISTRATION_PACKETS + $(counter_value "$before" hbbs_udp_21116)))" || true
    sleep "$REST_HOLD_SECONDS"
    after="$(counters)"
    phase_report after "$before" "$after"
    nat_lines="$(vm device "sudo grep -r -c -F '$STARTUP_LOG_MARKER' /root/.local/share/logs /home/ubuntu/.local/share/logs 2>/dev/null | awk -F: '{n += \$NF} END {print n + 0}'")"
    say "device log lines naming the NAT test: $nat_lines"
    if [[ "$expect" == patched ]]; then
        check "the device logs hold no $STARTUP_LOG_MARKER line" test "$nat_lines" -eq 0
    else
        check "stock: the device logs hold $STARTUP_LOG_MARKER lines" test "$nat_lines" -gt 0
    fi
    uuid_lines="$(uuid_log_count)"
    check "the uuid regex matches a v4 uuid and nothing else (control)" test "$(grep -c -E "$UUID_REGEX" <<<"$UUID_SAMPLE")" -eq 1
    if [[ "$expect" == patched ]]; then
        check "no uuid-v4 shaped text in any device log directory or the journal after a real session (count $uuid_lines)" test "$uuid_lines" -eq 0
    else
        check "stock: the device logs hold uuid-v4 shaped text (count $uuid_lines)" test "$uuid_lines" -gt 0
    fi
    say "global IPv6 addresses (device, viewer): $(vm device "ip -6 addr show scope global | grep -c inet6 || true") $(vm viewer "ip -6 addr show scope global | grep -c inet6 || true")"
    say "hosts line: $(vm device "grep '^hosts:' /etc/nsswitch.conf")"
}

say "== net-surface: binary $binary_digest, expectation $expect"
vm relay "true"
install_clients
install_binary
start_open_relay
configure_clients
run_phases
check "no password, peer id, relay key or uuid in the scratch directory" "$lab_tests/rd-scratch-check.sh" "$work" "${device_id:-}" "${relay_key_text:-}" "${password:-}"
say "artefacts: $work"
((failures == 0)) || die "$failures check(s) failed"
say "net-surface: all checks passed"
