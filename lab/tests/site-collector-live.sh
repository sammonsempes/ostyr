#!/usr/bin/env bash
# Usage: LAB_PROFILE=v0-pair lab/up.sh <task> && V0_FLOW_ONLY='^(prep_|1 |2 |3 copy|3 install)' lab/tests/v0-flow.sh <task> && lab/tests/site-collector-live.sh <task>
# Live proof of deploy/site (V5S1A) on the v0-pair lab after the V0 flow installed the agent on `client` and the platform on `server`: install.sh for the three
# listener kinds on `client`, datagrams sent from `server` (declared source) and from the host (undeclared), the events read back as the ClickHouse reader on
# `server`, the hardening read back from systemd, the health unit, the sandbox properties, the attacks. SITE_LIVE_ONLY=<regex on the step name> runs matching steps.
set -euo pipefail
umask 077

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$TESTS_DIR")")"
readonly TESTS_DIR REPO_DIR
readonly SSH_TIMEOUT=300
readonly POLL_ATTEMPTS=60
readonly POLL_PAUSE_SECONDS=5
readonly HEALTH_POLL_ATTEMPTS=60
readonly HEALTH_POLL_PAUSE_SECONDS=10
readonly FLOOD_COUNT=20000
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly STAGE_HOST="$REPO_DIR/target/v5s1a-stage"
readonly ONLY_PATTERN="${SITE_LIVE_ONLY:-.}"
readonly FIXTURES="$REPO_DIR/crates/site-collector/tests/fixtures/netflow"
task_id="${1:?usage: site-collector-live.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "site-live: no server and client in $lab_state/vms.txt" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
current_step=start
exec > >(tee "$lab_state/site-live.log") 2>&1
set -E
trap 'printf "FAIL step %s: a command failed at line %s\n" "$current_step" "$LINENO"' ERR

server() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
client() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
client_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
server_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }

step() {
    current_step="$1"
    printf '\n== step: %s\n' "$1"
    if [[ "$1" =~ $ONLY_PATTERN ]]; then
        shift
        "$@"
    else
        printf 'skipped (SITE_LIVE_ONLY)\n'
    fi
}

expect() {
    local description="$1"
    shift
    if "$@"; then printf 'ok   %s\n' "$description"; else printf 'FAIL %s\n' "$description"; exit 1; fi
}

reader_query() {
    local password
    password="$(server "sudo cat $COMPOSE_DIR/secrets/clickhouse_reader_password")"
    server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets:/s:ro --entrypoint curl \$(sudo docker images -q natsio/nats-box | head -n 1) -sS --max-time 20 --cacert /s/ca.crt -u reader:$password --data-binary ${1@Q} 'https://clickhouse:8443/?database=ostyr'"
}

wait_count() {
    local query="$1" minimum="$2" value=0 attempt
    for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
        value="$(reader_query "$query" | tr -d '\n')"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge "$minimum" ]]; then break; fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    printf '%s' "$value"
}

prep_stage() {
    [[ -d "$STAGE_HOST" ]] || (cd "$REPO_DIR" && deploy/site/build.sh "$STAGE_HOST") >/dev/null
    client 'sudo rm -rf /run/site-stage /run/site-install && sudo install -d -m 0755 /run/site-stage /run/site-install'
    tar -C "$STAGE_HOST" -cf - . | client_stdin 'sudo tar -C /run/site-stage -xpf -'
    tar -C "$REPO_DIR/deploy/site" -cf - install.sh | client_stdin 'sudo tar -C /run/site-install -xpf -'
    server_stdin 'cat >site-send.py' <"$TESTS_DIR/site-send.py"
    server_stdin 'mkdir -p fixtures && tar -C fixtures -xf -' < <(tar -C "$FIXTURES" -cf - .)
    client "sudo /usr/bin/stat -c '%U:%G %a %n' /etc/ostyr/agent.yaml /var/lib/ostyr-agent; sudo grep '^tenant' /etc/ostyr/agent.yaml"
}

install_kinds() {
    client "sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen $client_ip:514 --source $server_ip"
    client "sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind netflow --listen $client_ip:2055 --source $server_ip"
    client "sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind snmp_trap --listen $client_ip:162 --source $server_ip"
    sleep 5
    client 'systemctl is-active ostyr-site-collector@syslog ostyr-site-collector@netflow ostyr-site-collector@snmp_trap'
    client 'systemctl list-timers "ostyr-site-collector-health@*" --no-pager'
}

read_back_systemd() {
    local kind
    for kind in syslog netflow snmp_trap; do
        printf '%s\n' "-- $kind"
        client "systemctl show -p User,CapabilityBoundingSet,AmbientCapabilities,ReadWritePaths,RestrictAddressFamilies,SystemCallFilter,DropInPaths ostyr-site-collector@$kind.service | cut -c1-120"
        expect "kill and io_uring are outside the filter of $kind" test "$(client "systemctl show -p SystemCallFilter --value ostyr-site-collector@$kind.service | tr ' ' '\\n' | grep -cxE 'kill|tkill|tgkill|io_uring_setup|io_uring_enter|pidfd_send_signal|rt_sigqueueinfo' || true")" = 0
    done
    client 'sudo ss -lunp | grep ostyr-site'
    expect "the listeners are exactly the three declared ones" test "$(client 'sudo ss -lunpH | grep -c ostyr-site')" = 3
    client 'systemd-analyze security ostyr-site-collector@syslog.service --no-pager | tail -n 3'
    client 'systemd-analyze security ostyr-site-collector-health@syslog.service --no-pager | tail -n 1'
}

send_declared() {
    server "python3 -I site-send.py syslog $client_ip 514 3"
    server "python3 -I site-send.py flow $client_ip 2055 fixtures/v5-softflowd.bin"
    server "python3 -I site-send.py snmp $client_ip 162"
    expect "syslog events of tenant default (the platform keeps no syslog sender address)" test "$(wait_count "SELECT count() FROM events WHERE tenant='default' AND message LIKE '%v5s1a syslog%'" 3)" -ge 3
    reader_query "SELECT \`event.dataset\`, tenant, \`source.ip\`, count() FROM events WHERE \`event.dataset\` LIKE 'collector%' OR message LIKE '%v5s1a%' GROUP BY 1,2,3 FORMAT TSV"
    expect "a netflow event" test "$(wait_count "SELECT count() FROM events WHERE tenant='default' AND \`event.dataset\`='collector.netflow'" 1)" -ge 1
    expect "an snmp trap event" test "$(wait_count "SELECT count() FROM events WHERE tenant='default' AND \`event.dataset\`='collector.snmp_trap'" 1)" -ge 1
}

send_hostile() {
    python3 -I "$TESTS_DIR/site-send.py" syslog-flood "$client_ip" 514 5
    server "python3 -I site-send.py syslog-big $client_ip 514"
    server "python3 -I site-send.py snmp-big $client_ip 162"
    sleep 5
    client 'sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "dropped" | tail -n 3'
    client 'sudo journalctl -u ostyr-site-collector@snmp_trap --no-pager -o cat | grep -E "dropped" | tail -n 3'
    expect "no event came from the host (undeclared source)" test "$(reader_query "SELECT count() FROM events WHERE tenant='default' AND message LIKE '%v5s1a flood%'" | tr -d '\n')" = 0
}

health_check() {
    local attempt state pid
    pid="$(client 'systemctl show -p MainPID --value ostyr-site-collector@syslog.service')"
    client "sudo kill -STOP $pid"
    for attempt in $(seq 1 "$HEALTH_POLL_ATTEMPTS"); do
        state="$(client 'systemctl is-failed ostyr-site-collector-health@syslog.service || true')"
        if [[ "$state" == failed ]]; then break; fi
        sleep "$HEALTH_POLL_PAUSE_SECONDS"
    done
    printf 'health unit after %s polls: %s\n' "$attempt" "$state"
    client 'systemctl --failed --no-pager | head -n 5; sudo journalctl -u ostyr-site-collector-health@syslog.service --no-pager -o cat | tail -n 3'
    client "sudo kill -CONT $pid"
    expect "the health unit failed while the collector was stopped" test "$state" = failed
    client 'sudo systemctl restart ostyr-site-collector@syslog.service'
    for attempt in $(seq 1 "$HEALTH_POLL_ATTEMPTS"); do
        client 'sudo systemctl start ostyr-site-collector-health@syslog.service' && break
        sleep "$HEALTH_POLL_PAUSE_SECONDS"
    done
    expect "restart restores the health unit" test "$(client 'systemctl is-failed ostyr-site-collector-health@syslog.service || true')" != failed
}

agent_spool_bytes() {
    client 'sudo stat -c %s /var/lib/ostyr-agent/spool /var/lib/ostyr-agent/spool.sending 2>&1 | tr "\n" " "'
}

flood_and_priority() {
    local start now delay attempt seen=0 before pid
    pid="$(client 'systemctl show -p MainPID --value ostyr-site-collector@syslog.service')"
    printf 'agent spool bytes before: %s\n' "$(agent_spool_bytes)"
    server "for i in \$(seq 1 20); do python3 -I site-send.py syslog-flood $client_ip 514 $FLOOD_COUNT; done" &
    sleep 3
    start="$(date +%s)"
    before="$(reader_query "SELECT count() FROM events WHERE tenant='default' AND \`process.name\`='whoami'" | tr -d '\n')"
    client '/usr/bin/whoami'
    for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
        if [[ "$(reader_query "SELECT count() FROM events WHERE tenant='default' AND \`process.name\`='whoami'" | tr -d '\n')" -gt "$before" ]]; then
            seen=1
            break
        fi
        sleep 2
    done
    now="$(date +%s)"
    delay=$((now - start))
    printf 'exec event of the agent sensor visible after %s s under the flood (seen=%s)\n' "$delay" "$seen"
    client "sudo systemctl show -p MemoryCurrent,MemoryMax,TasksCurrent,TasksMax,LimitNOFILE ostyr-site-collector@syslog.service; sudo ls /proc/$pid/fd | wc -l; sudo grep -E 'VmRSS|Threads' /proc/$pid/status"
    wait
    sleep 5
    printf 'agent spool bytes after: %s\n' "$(agent_spool_bytes)"
    client 'sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "dropped|refused_full|spool is full|kernel dropped" | tail -n 6'
    expect "the exec event reached the platform" test "$seen" = 1
}

sandbox_run() {
    local agent_pid="$1"
    shift
    client "sudo systemd-run --wait --pipe -p CapabilityBoundingSet=CAP_NET_BIND_SERVICE -p NoNewPrivileges=yes -p ProtectSystem=strict -p ReadWritePaths=/var/lib/ostyr-agent \
-p 'RestrictAddressFamilies=AF_INET AF_INET6' -p SystemCallArchitectures=native -p SystemCallFilter=@system-service \
-p 'SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal' -p SystemCallErrorNumber=EPERM $* 2>&1 | grep -vE '^(CPU time|Memory|IO |IP |Finished|Running|Job)' | tail -n 4" || true
    printf '(agent pid %s)\n' "$agent_pid"
}

sandbox_proofs() {
    local agent_pid
    agent_pid="$(client 'systemctl show -p MainPID --value ostyr-agent-linux.service')"
    printf 'kill -STOP of the agent from the sandbox:\n'
    sandbox_run "$agent_pid" /bin/kill -STOP "$agent_pid"
    printf 'systemctl from the sandbox:\n'
    sandbox_run "$agent_pid" /bin/systemctl is-active ssh
    printf 'writes from the sandbox (etc, usr/local/bin, agent state):\n'
    sandbox_run "$agent_pid" /usr/bin/touch /etc/v5s1a-x
    sandbox_run "$agent_pid" /usr/bin/touch /usr/local/bin/v5s1a-x
    sandbox_run "$agent_pid" /usr/bin/touch /var/lib/ostyr-agent/v5s1a-x
    client 'sudo rm -f /var/lib/ostyr-agent/v5s1a-x /etc/v5s1a-x'
    expect "the agent is still running" test "$(client 'systemctl is-active ostyr-agent-linux')" = active
    printf 'reload and stop under the filters:\n'
    client 'sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@syslog.service; sleep 2; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | tail -n 3'
    client 'sudo systemctl restart ostyr-site-collector@syslog.service; sleep 2; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "stopped" | tail -n 1; systemctl show -p ExecMainStatus,Result ostyr-site-collector@syslog.service'
}

tenant_proofs() {
    local before after
    client "sudo sed -i 's/^tenant: .*/tenant: \"other\"/' /etc/ostyr-site/netflow.yaml; sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@netflow.service; sleep 3"
    client 'sudo journalctl -u ostyr-site-collector@netflow --no-pager -o cat | grep -iE "refused|denied" | tail -n 2; sudo grep -c denied /var/lib/ostyr-site/netflow/state/audit.log || true'
    client "sudo sed -i 's/^tenant: .*/tenant: \"default\"/' /etc/ostyr-site/netflow.yaml; sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@netflow.service"
    before="$(reader_query "SELECT count() FROM events WHERE tenant='default' AND message LIKE '%v5s1a syslog%'" | tr -d '\n')"
    client "sudo sed -i 's/^tenant: .*/tenant: \"other\"/' /etc/ostyr-site/syslog.yaml; sudo systemctl restart ostyr-site-collector@syslog.service; sleep 3"
    server "python3 -I site-send.py syslog $client_ip 514 4"
    after="$(wait_count "SELECT count() FROM events WHERE tenant='default' AND message LIKE '%v5s1a syslog%'" $((before + 4)))"
    printf 'tenant default rows %s -> %s; tenant other rows: %s\n' "$before" "$after" "$(reader_query "SELECT count() FROM events WHERE tenant='other'" | tr -d '\n')"
    client "sudo sed -i 's/^tenant: .*/tenant: \"default\"/' /etc/ostyr-site/syslog.yaml; sudo systemctl restart ostyr-site-collector@syslog.service"
    expect "a hand-written tenant other still lands in default" test "$after" -ge $((before + 4))
}

spoof_attack() {
    python3 -I - "$client_ip" "$server_ip" <<'PY' || true
import socket, struct, sys
dst, src = sys.argv[1], sys.argv[2]
payload = b"<14>1 2026-12-11T10:00:00Z spoof a - - - v5s1a spoofed"
udp = struct.pack("!HHHH", 40000, 514, 8 + len(payload), 0) + payload
header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.sendto(header + udp, (dst, 0))
print("spoofed datagram sent")
PY
    sleep 3
    printf 'spoofed rows read back: %s\n' "$(wait_count "SELECT count() FROM events WHERE message LIKE '%v5s1a spoofed%'" 1)"
}

attacks() {
    printf '1 spoofed source (raw socket from the host, source = declared server address):\n'
    spoof_attack
    printf '2 64 KB datagram:\n'
    server "python3 -I -c \"import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'<14>1 2026-12-11T10:00:00Z h a - - - ' + b'B'*60000, ('$client_ip', 514))\""
    printf '3 malformed NetFlow flood (random 1400-byte datagrams):\n'
    server "python3 -I -c \"import os, socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'\\\\x00\\\\x09' + os.urandom(1400), ('$client_ip', 2055)) for _ in range(5000)]\""
    sleep 5
    client 'sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "dropped" | tail -n 2; sudo journalctl -u ostyr-site-collector@netflow --no-pager -o cat | grep -E "dropped" | tail -n 2'
    client 'systemctl is-active ostyr-site-collector@syslog ostyr-site-collector@netflow ostyr-site-collector@snmp_trap'
    printf '4 modes of settings, state and spool:\n'
    client 'sudo stat -c "%U:%G %a %n" /etc/ostyr-site /etc/ostyr-site/syslog.yaml /etc/ostyr-site/netflow.yaml /etc/ostyr-site/snmp_trap.yaml /var/lib/ostyr-site /var/lib/ostyr-site/syslog /var/lib/ostyr-site/syslog/spool /var/lib/ostyr-site/syslog/state /usr/local/bin/ostyr-site-collector'
    printf '5 symlink planted at spool_dir:\n'
    client 'sudo systemctl stop ostyr-site-collector@syslog.service; sudo mv /var/lib/ostyr-site/syslog/spool /var/lib/ostyr-site/syslog/spool.real; sudo ln -s /tmp /var/lib/ostyr-site/syslog/spool; sudo systemctl restart ostyr-site-collector@syslog.service; sleep 3; systemctl is-active ostyr-site-collector@syslog || true; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | tail -n 2; ls /tmp | head -n 3'
    client 'sudo systemctl stop ostyr-site-collector@syslog.service; sudo rm /var/lib/ostyr-site/syslog/spool; sudo mv /var/lib/ostyr-site/syslog/spool.real /var/lib/ostyr-site/syslog/spool; sudo systemctl start ostyr-site-collector@syslog.service'
    printf '6 installer refusals on the VM (scratch root, then the real root):\n'
    client 'sudo rm -rf /run/site-root; sudo mkdir -p /run/site-root/etc/ostyr /run/site-root/var/lib/ostyr-agent; for t in a.b -x; do printf "tenant: \"%s\"\n" "$t" | sudo tee /run/site-root/etc/ostyr/agent.yaml >/dev/null; sudo env SITE_INSTALL_ROOT=/run/site-root /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen 10.0.0.5:514 2>&1 | tail -n 1; done; sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen 0.0.0.0:514 2>&1 | tail -n 1; sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen 10.0.0.5:514 2>&1 | tail -n 1; sudo rm -rf /run/site-root'
}


step prep_stage prep_stage
step install_kinds install_kinds
step read_back_systemd read_back_systemd
step send_declared send_declared
step send_hostile send_hostile
step health_check health_check
step flood_and_priority flood_and_priority
step sandbox_proofs sandbox_proofs
step tenant_proofs tenant_proofs
step attacks attacks
