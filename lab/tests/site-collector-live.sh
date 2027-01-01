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

readonly INSTANCES=(syslog netflow snmp-trap)
readonly INSTALL_CMD='sudo /bin/bash -p /run/site-install/install.sh /run/site-stage'

prep_helpers() {
    client_stdin 'sudo tee /usr/local/sbin/site-sandbox.sh >/dev/null && sudo chmod 0755 /usr/local/sbin/site-sandbox.sh' <<'SH'
#!/bin/bash
user="$1"
shift
exec systemd-run --wait --pipe --collect -q -p "User=ostyr-site-$user" -p CapabilityBoundingSet=CAP_NET_BIND_SERVICE -p AmbientCapabilities=CAP_NET_BIND_SERVICE \
    -p NoNewPrivileges=yes -p ProtectSystem=strict -p 'ReadOnlyPaths=/run /dev/shm' -p 'InaccessiblePaths=/etc/ostyr /var/lib/ostyr-agent' -p PrivateTmp=yes \
    -p ProtectProc=invisible -p 'RestrictAddressFamilies=AF_INET AF_INET6' \
    -p SystemCallArchitectures=native -p SystemCallFilter=@system-service \
    -p 'SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal' \
    -p SystemCallErrorNumber=EPERM $SANDBOX_EXTRA -- "$@"
SH
    client_stdin 'sudo tee /run/site-bind.py >/dev/null' <<'PY'
import socket, sys
for label, kind, port in (("udp:53", socket.SOCK_DGRAM, 53), ("tcp:22", socket.SOCK_STREAM, 22), ("udp:514", socket.SOCK_DGRAM, 514), ("udp:2055", socket.SOCK_DGRAM, 2055), ("udp:162", socket.SOCK_DGRAM, 162)):
    s = socket.socket(socket.AF_INET, kind)
    try:
        s.bind(("127.0.0.1", port))
        print(label, "bound")
    except OSError as error:
        print(label, "refused:", error)
    s.close()
PY
    client_stdin 'sudo tee /run/site-sigio.py >/dev/null' <"$TESTS_DIR/site-sigio.py"
    client 'sudo chmod 0644 /run/site-bind.py /run/site-sigio.py'
}

probe_bind() {
    printf 'systemd build and bind probe with SocketBindDeny=any plus one SocketBindAllow per rule (the probe of the S3 binding text):\n'
    client 'systemctl --version | tail -n 1 | tr " " "\n" | grep -i bpf'
    client 'sudo SANDBOX_EXTRA="-p SocketBindDeny=any -p SocketBindAllow=udp:514 -p SocketBindAllow=udp:162 -p SocketBindAllow=udp:1024-65535" /usr/local/sbin/site-sandbox.sh syslog /usr/bin/python3 -I /run/site-bind.py 2>&1' || true
}

install_kinds() {
    client "$INSTALL_CMD --kind syslog --listen $client_ip:514 --source $server_ip"
    client "$INSTALL_CMD --kind netflow --listen $client_ip:2055 --source $server_ip"
    client "$INSTALL_CMD --kind snmp_trap --listen $client_ip:162 --source $server_ip"
    sleep 5
    client 'systemctl is-active ostyr-site-collector@syslog ostyr-site-collector@netflow ostyr-site-collector@snmp-trap'
    client 'systemctl list-timers "ostyr-site-collector-health@*" --no-pager'
    printf 'rerun with the same arguments, then with others:\n'
    client "$INSTALL_CMD --kind syslog --listen $client_ip:514 --source $server_ip | tail -n 2"
    client "$INSTALL_CMD --kind syslog --listen $client_ip:5514 --source $server_ip 2>&1 | tail -n 1" || true
}

read_back_systemd() {
    local instance pid
    for instance in "${INSTANCES[@]}"; do
        printf '%s\n' "-- $instance"
        client "systemctl show -p User,Group,SupplementaryGroups,AmbientCapabilities,CapabilityBoundingSet,ReadOnlyPaths,InaccessiblePaths,FragmentPath,SourcePath,DropInPaths ostyr-site-collector@$instance.service | cut -c1-160"
        pid="$(client "systemctl show -p MainPID --value ostyr-site-collector@$instance.service")"
        client "sudo grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/$pid/status"
        client "systemctl show -p MemoryMax,TasksMax,LimitNOFILE ostyr-site-collector@$instance.service"
        client "sudo stat -c '%U:%G %a %n' /var/lib/ostyr-site/$instance /var/lib/ostyr-site/$instance/outbox /etc/ostyr-site/$instance.yaml; sudo ls -l /var/lib/ostyr-site/$instance/outbox; systemctl cat ostyr-site-collector@$instance.service | grep -c '^SocketBind' || true"
    done
    client 'sudo stat -c "%U:%G %a %n" /var/lib/ostyr-site /etc/ostyr-site; id ostyr-site-syslog ostyr-site-netflow ostyr-site-snmp-trap'
    client 'sudo ss -lunp | grep ostyr-site'
    expect "the listeners are exactly the three declared ones" test "$(client 'sudo ss -lunpH | grep -c ostyr-site')" = 3
    client 'systemd-analyze security ostyr-site-collector@syslog.service --no-pager | tail -n 3'
    client 'systemd-analyze security ostyr-site-collector-health@syslog.service --no-pager | tail -n 1'
    printf 'bind probe under the same properties, as the real unit:\n'
    client 'sudo /usr/local/sbin/site-sandbox.sh netflow /usr/bin/python3 -I /run/site-bind.py 2>&1' || true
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

drained_stamp() {
    local attempt seen=0
    client "sudo iptables -I OUTPUT -d $server_ip -p tcp --dport 7443 -j DROP"
    server "python3 -I site-send.py snmp $client_ip 162"
    sleep 3
    printf 'outbox after the trap, channel blocked (the unit refuses a manual stop):\n'
    client 'sudo stat -c "%U %s %n" /var/lib/ostyr-site/snmp-trap/outbox/events || true'
    for attempt in $(seq 1 30); do
        if [[ "$(client 'sudo cat /var/lib/ostyr-agent/spool | grep -c site-collector/snmp-trap' || true)" -gt 0 ]]; then
            seen=1
            break
        fi
        sleep 1
    done
    printf 'spool line stamped by the agent (seen=%s):\n' "$seen"
    client "sudo iptables -D OUTPUT -d $server_ip -p tcp --dport 7443 -j DROP"
    client 'sudo grep -h -o "ostyr_producer[^,}]*" /var/lib/ostyr-agent/spool /var/lib/ostyr-agent/spool.sending 2>/dev/null | sort | uniq -c' || true
    client 'sudo stat -c "%s %n" /var/lib/ostyr-site/snmp-trap/outbox/events; sudo journalctl -u ostyr-agent-linux --no-pager -o cat | grep -iE "site|outbox" | tail -n 4' || true
    expect "the real agent drained the outbox and stamped site-collector/snmp-trap" test "$seen" = 1
}

send_hostile() {
    python3 -I "$TESTS_DIR/site-send.py" syslog-flood "$client_ip" 514 5
    server "python3 -I site-send.py syslog-big $client_ip 514"
    server "python3 -I site-send.py snmp-big $client_ip 162"
    sleep 5
    client 'sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "dropped" | tail -n 3'
    client 'sudo journalctl -u ostyr-site-collector@snmp-trap --no-pager -o cat | grep -E "dropped" | tail -n 3'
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

health_hostile() {
    local shape result path=/var/lib/ostyr-site/syslog/state/heartbeat
    client 'sudo systemctl stop ostyr-site-collector@syslog.service'
    for shape in fifo symlink directory; do
        client "sudo rm -rf $path"
        case "$shape" in
            fifo) client "sudo -u ostyr-site-syslog mkfifo $path" ;;
            symlink) client "sudo -u ostyr-site-syslog ln -s /etc/hostname $path" ;;
            directory) client "sudo -u ostyr-site-syslog mkdir $path" ;;
        esac
        client 'sudo systemctl reset-failed ostyr-site-collector-health@syslog.service 2>/dev/null; true'
        client 'sudo systemctl start ostyr-site-collector-health@syslog.service' || true
        result="$(client 'systemctl show -p Result,ExecMainStatus --value ostyr-site-collector-health@syslog.service | tr "\n" " "')"
        printf 'heartbeat as %s: %s| %s\n' "$shape" "$result" "$(client 'sudo journalctl -u ostyr-site-collector-health@syslog.service --no-pager -o cat | tail -n 1')"
        expect "the health unit is failed (never healthy, never hung) for a $shape" test "$(client 'systemctl is-failed ostyr-site-collector-health@syslog.service || true')" = failed
    done
    client "sudo rm -rf $path; sudo systemctl start ostyr-site-collector@syslog.service"
    sleep 5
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
    printf 'exec event of the agent sensor visible after %s s under the flood (seen=%s) (a measurement, not a bound)\n' "$delay" "$seen"
    client "sudo systemctl show -p MemoryCurrent,MemoryMax,TasksCurrent,TasksMax,LimitNOFILE ostyr-site-collector@syslog.service; sudo ls /proc/$pid/fd | wc -l; sudo grep -E 'VmRSS|Threads' /proc/$pid/status"
    wait
    sleep 5
    printf 'agent spool bytes after: %s\n' "$(agent_spool_bytes)"
    client 'sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "dropped|refused_full|spool is full|kernel dropped" | tail -n 6'
    client 'sudo stat -c "%s %n" /var/lib/ostyr-site/syslog/outbox/events; sudo journalctl -u ostyr-agent-linux --no-pager -o cat | grep -iE "site|outbox" | tail -n 4' || true
    expect "the exec event reached the platform" test "$seen" = 1
}

sandbox_proofs() {
    local agent_pid
    agent_pid="$(client 'systemctl show -p MainPID --value ostyr-agent-linux.service')"
    printf 'kill -STOP of the agent from the sandbox, and the SIGIO route (uid ostyr-site-syslog, the unit properties):\n'
    client "sudo /usr/local/sbin/site-sandbox.sh syslog /usr/bin/python3 -I /run/site-sigio.py $agent_pid 2>&1" || true
    expect "the agent is not stopped after the SIGIO route and kill" test "$(client "sudo awk '/^State:/ {print \$2}' /proc/$agent_pid/status")" != T
    printf 'the same against the netflow collector:\n'
    client "sudo /usr/local/sbin/site-sandbox.sh syslog /usr/bin/python3 -I /run/site-sigio.py \$(systemctl show -p MainPID --value ostyr-site-collector@netflow.service) 2>&1" || true
    expect "the netflow collector is not stopped" test "$(client "sudo awk '/^State:/ {print \$2}' /proc/\$(systemctl show -p MainPID --value ostyr-site-collector@netflow.service)/status")" != T
    printf 'systemctl from the sandbox:\n'
    client 'sudo /usr/local/sbin/site-sandbox.sh syslog /bin/systemctl is-active ssh 2>&1 | tail -n 2' || true
    printf 'writes from the sandbox (etc, usr/local/bin, run, agent state, other kind, own state):\n'
    client 'for f in /etc/v5s1a-x /usr/local/bin/v5s1a-x /run/systemd/system/v5s1a-x.service /run/udev/rules.d/v5s1a-x /var/lib/ostyr-agent/v5s1a-x /var/lib/ostyr-site/netflow/outbox/v5s1a-x; do echo "$f:"; sudo /usr/local/sbin/site-sandbox.sh syslog /usr/bin/touch $f 2>&1 | tail -n 1; done' || true
    client 'sudo rm -f /var/lib/ostyr-agent/v5s1a-x /etc/v5s1a-x /run/systemd/system/v5s1a-x.service'
    printf 'reads from the sandbox (shadow, agent key, oom_score_adj):\n'
    client "for f in /etc/shadow /etc/ostyr/agent.key /proc/$agent_pid/oom_score_adj; do echo \"\$f:\"; sudo /usr/local/sbin/site-sandbox.sh syslog /usr/bin/cat \$f 2>&1 | tail -n 1; done" || true
    expect "the agent is still running" test "$(client 'systemctl is-active ostyr-agent-linux')" = active
    printf 'reload and stop under the filters:\n'
    client 'sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@syslog.service; sleep 2; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | tail -n 3'
    client 'sudo systemctl restart ostyr-site-collector@syslog.service; sleep 2; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | grep -E "stopped" | tail -n 1; systemctl show -p ExecMainStatus,Result ostyr-site-collector@syslog.service'
    printf 'reload to a refused privileged port (udp:53), old socket kept:\n'
    client "sudo sed -i 's/^listen: .*/listen: \"$client_ip:53\"/' /etc/ostyr-site/syslog.yaml; sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@syslog.service; sleep 3; sudo journalctl -u ostyr-site-collector@syslog --no-pager -o cat | tail -n 2; sudo grep -c denied /var/lib/ostyr-site/syslog/state/audit.log || true; sudo ss -lunpH | grep -c 'ostyr-site.*:514' || true"
    client "sudo sed -i 's/^listen: .*/listen: \"$client_ip:514\"/' /etc/ostyr-site/syslog.yaml; sudo systemctl kill -s HUP --kill-whom=main ostyr-site-collector@syslog.service; sleep 2"
}

disk_fill() {
    local before after attempt
    client 'sudo systemctl stop ostyr-site-collector@netflow.service; sudo mount -t tmpfs -o size=1m,nr_inodes=64,uid=$(id -u ostyr-site-netflow),mode=0700 tmpfs /var/lib/ostyr-site/netflow/outbox'
    client 'sudo systemctl start ostyr-site-collector@netflow.service; sleep 3; systemctl is-active ostyr-site-collector@netflow'
    printf 'agent spool bytes before the fill: %s\n' "$(agent_spool_bytes)"
    client 'sudo SANDBOX_EXTRA="-p ReadWritePaths=/var/lib/ostyr-site/netflow/outbox" /usr/local/sbin/site-sandbox.sh netflow /usr/bin/python3 -I -c "
import os
d = \"/var/lib/ostyr-site/netflow/outbox\"
blocks = 0
try:
    f = open(d + \"/blocks\", \"wb\")
    while True:
        f.write(b\"B\" * 65536); f.flush(); blocks += 1
except OSError as e:
    print(\"blocks: ENOSPC after\", blocks, \"writes:\", e)
inodes = 0
try:
    while True:
        open(d + \"/i%d\" % inodes, \"w\").close(); inodes += 1
except OSError as e:
    print(\"inodes: refused after\", inodes, \"files:\", e)
" 2>&1 | tail -n 3' || true
    client 'df -i /var/lib/ostyr-site/netflow/outbox | tail -n 1; df -k /var/lib/ostyr-site/netflow/outbox | tail -n 1'
    before="$(reader_query "SELECT count() FROM events WHERE tenant='default' AND \`process.name\`='whoami'" | tr -d '\n')"
    client '/usr/bin/whoami'
    after="$before"
    for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
        after="$(reader_query "SELECT count() FROM events WHERE tenant='default' AND \`process.name\`='whoami'" | tr -d '\n')"
        if [[ "$after" =~ ^[0-9]+$ && "$after" -gt "$before" ]]; then break; fi
        sleep 2
    done
    after="$(reader_query "SELECT count() FROM events WHERE tenant='default' AND \`process.name\`='whoami'" | tr -d '\n')"
    printf 'agent active: %s, whoami rows %s -> %s, agent spool bytes after: %s\n' "$(client 'systemctl is-active ostyr-agent-linux')" "$before" "$after" "$(agent_spool_bytes)"
    client 'sudo journalctl -u ostyr-agent-linux --no-pager -o cat | tail -n 4; sudo journalctl -u ostyr-site-collector@netflow --no-pager -o cat | tail -n 3'
    expect "the agent kept running and appending while the collector outbox was full" test "$after" -gt "$before"
    client 'sudo systemctl stop ostyr-site-collector@netflow.service; sudo umount /var/lib/ostyr-site/netflow/outbox; sudo systemctl start ostyr-site-collector@netflow.service; sleep 2; systemctl is-active ostyr-site-collector@netflow'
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
    printf 'spoofed rows read back (UDP carries no proof of origin: a named residual): %s\n' "$(wait_count "SELECT count() FROM events WHERE message LIKE '%v5s1a spoofed%'" 1)"
}

installer_refusals() {
    local line unit
    printf 'real-root installer refusals (each must print its refusal and change nothing):\n'
    client "$INSTALL_CMD --kind syslog --listen 0.0.0.0:514 2>&1 | tail -n 1" || true
    client "$INSTALL_CMD --kind syslog --listen 255.255.255.255:514 2>&1 | tail -n 1" || true
    client "$INSTALL_CMD --kind syslog --listen 224.0.0.1:514 2>&1 | tail -n 1" || true
    client "$INSTALL_CMD --kind syslog --listen $client_ip:53 2>&1 | tail -n 1" || true
    client "$INSTALL_CMD --kind netflow --listen $client_ip:514 2>&1 | tail -n 1" || true
    client "$INSTALL_CMD --kind other --listen $client_ip:514 2>&1 | tail -n 1" || true
    printf 'tenant grammar (scratch root, real script): a.b, -x, all, platform\n'
    client 'sudo rm -rf /run/site-root; sudo mkdir -p /run/site-root/etc/ostyr /run/site-root/var/lib/ostyr-agent; for t in a.b -x all platform; do printf "tenant: \"%s\"\n" "$t" | sudo tee /run/site-root/etc/ostyr/agent.yaml >/dev/null; sudo env SITE_INSTALL_ROOT=/run/site-root /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen 10.0.0.5:514 2>&1 | tail -n 1; done; sudo rm -rf /run/site-root' || true
    printf 'planted instance unit, drop-in, generator unit (each placed, refused, removed):\n'
    for line in /etc/systemd/system/ostyr-site-collector@syslog.service /usr/lib/systemd/system/ostyr-site-collector@netflow.service /run/systemd/system/ostyr-site-collector@snmp-trap.service \
        /etc/systemd/system/ostyr-site-collector@.service.d/x.conf /run/systemd/system/ostyr-site-collector-health@syslog.timer.d/x.conf /run/systemd/generator/ostyr-site-collector@syslog.service; do
        client "sudo mkdir -p \$(dirname $line) && sudo touch $line; $INSTALL_CMD --kind syslog --listen $client_ip:514 --source $server_ip 2>&1 | tail -n 1; sudo rm -rf $line; sudo rmdir \$(dirname $line) 2>/dev/null; true"
    done
    printf 'a drop-in written after the install is seen at the next installer run (DropInPaths):\n'
    client "sudo mkdir -p /etc/systemd/system/ostyr-site-collector@syslog.service.d && printf '[Service]\\nUser=root\\n' | sudo tee /etc/systemd/system/ostyr-site-collector@syslog.service.d/x.conf >/dev/null; $INSTALL_CMD --kind syslog --listen $client_ip:514 --source $server_ip 2>&1 | tail -n 1; sudo rm -rf /etc/systemd/system/ostyr-site-collector@syslog.service.d; sudo systemctl daemon-reload" || true
    printf 'pre-existing accounts (scratch root with a copy of the account files):\n'
    local passwd_shell group_members_value wheel_members
    for unit in shell supplementary members; do
        passwd_shell=/usr/sbin/nologin
        group_members_value=''
        wheel_members=''
        [[ "$unit" == shell ]] && passwd_shell=/bin/bash
        [[ "$unit" == members ]] && group_members_value=eve
        [[ "$unit" == supplementary ]] && wheel_members=ostyr-site-syslog
        client "sudo rm -rf /run/site-root; sudo mkdir -p /run/site-root/etc/ostyr /run/site-root/var/lib/ostyr-agent; printf 'tenant: \"default\"\\n' | sudo tee /run/site-root/etc/ostyr/agent.yaml >/dev/null; \
printf 'root:x:0:0:r:/root:/bin/bash\\nostyr-site-syslog:x:990:990::/n:$passwd_shell\\n' | sudo tee /run/site-root/etc/passwd >/dev/null; \
printf 'root:x:0:\\nostyr-site-syslog:x:990:$group_members_value\\nwheel:x:10:$wheel_members\\n' | sudo tee /run/site-root/etc/group >/dev/null; \
sudo env SITE_INSTALL_ROOT=/run/site-root /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen 10.0.0.5:514 2>&1 | tail -n 1; sudo rm -rf /run/site-root" || true
    done
}

b1_attack() {
    local base=/var/lib/ostyr-site target scratch name
    printf 'fs.protected_hardlinks: '
    client 'sysctl -n fs.protected_hardlinks'
    client 'sudo stat -c "%U:%G %a %n" /var/lib/ostyr-site /var/lib/ostyr-site/syslog /var/lib/ostyr-site/syslog/spool /var/lib/ostyr-site/syslog/state /var/lib/ostyr-site/syslog/outbox'
    for name in spool state outbox; do
        target="$base/syslog/$name"
        scratch="/var/lib/site-b1-$name"
        client "sudo rm -rf $scratch; sudo install -d -o 0 -g 0 -m 0755 $scratch; sudo install -d -o 0 -g 0 -m 0755 $scratch/inner"
        expect "the account cannot rename the leaf $name" client "! sudo -u ostyr-site-syslog mv $target $target.x 2>/dev/null && test -d $target"
        expect "the account cannot plant a symlink beside the leaf $name" client "! sudo -u ostyr-site-syslog ln -s $scratch $base/syslog/$name.link 2>/dev/null"
        client 'sudo systemctl kill -s KILL --kill-whom=main ostyr-site-collector@syslog.service; sleep 4; systemctl is-active ostyr-site-collector@syslog'
        expect "nothing under the scratch directory of $name changed owner" client "test -z \"\$(sudo find $scratch -maxdepth 2 ! -user root)\""
    done
    expect "the account cannot rename <kind>" client "! sudo -u ostyr-site-syslog mv $base/syslog $base/syslog.x 2>/dev/null && test -d $base/syslog"
    expect "the account cannot rename the state root" client "! sudo -u ostyr-site-syslog mv $base $base.x 2>/dev/null && test -d $base"
    expect "the account cannot plant a symlink beside <kind>" client "! sudo -u ostyr-site-syslog ln -s /var/lib/site-b1-spool $base/syslog.link 2>/dev/null"
    printf 'MEASUREMENT (root only, never the account): the leaf spool replaced by a symlink to a root scratch directory, then a forced restart:\n'
    scratch=/var/lib/site-b1-spool
    client "sudo systemctl stop ostyr-site-collector@syslog.service; sudo mv $base/syslog/spool $base/syslog/spool.real; sudo ln -s $scratch $base/syslog/spool; sudo systemctl start ostyr-site-collector@syslog.service; sleep 3; sudo find $scratch -maxdepth 2 -printf '%u:%g %p\\n'"
    client "sudo systemctl stop ostyr-site-collector@syslog.service; sudo rm $base/syslog/spool; sudo mv $base/syslog/spool.real $base/syslog/spool; sudo systemctl start ostyr-site-collector@syslog.service; sleep 2; systemctl is-active ostyr-site-collector@syslog; sudo rm -rf /var/lib/site-b1-spool /var/lib/site-b1-state /var/lib/site-b1-outbox"
    printf 'the installer refuses the planted state (leaf symlink, leaf root-owned, <kind> of the account):\n'
    client "sudo systemctl stop ostyr-site-collector@syslog.service; sudo chown ostyr-site-syslog $base/syslog; sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen $client_ip:514 --source $server_ip 2>&1 | tail -n 1; sudo chown root:root $base/syslog; sudo chown root:root $base/syslog/state; sudo /bin/bash -p /run/site-install/install.sh /run/site-stage --kind syslog --listen $client_ip:514 --source $server_ip 2>&1 | tail -n 1; sudo chown ostyr-site-syslog:ostyr-site-syslog $base/syslog/state; sudo systemctl start ostyr-site-collector@syslog.service"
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
    client 'systemctl is-active ostyr-site-collector@syslog ostyr-site-collector@netflow ostyr-site-collector@snmp-trap'
    printf '4 modes of settings, state and spool:\n'
    client 'sudo stat -c "%U:%G %a %n" /etc/ostyr-site /etc/ostyr-site/*.yaml /var/lib/ostyr-site /var/lib/ostyr-site/syslog /var/lib/ostyr-site/syslog/spool /var/lib/ostyr-site/syslog/state /var/lib/ostyr-site/syslog/outbox /usr/local/bin/ostyr-site-collector'
    printf '5 B1: the account renames each StateDirectory leaf, <kind> and the state root (must fail), then a forced restart and a read-back of every owner:\n'
    b1_attack
    printf '6 outbox events replaced by a symlink, a FIFO and a hard link (the agent must refuse each by name):\n'
    local out=/var/lib/ostyr-site/netflow/outbox shape
    client "sudo systemctl stop ostyr-site-collector@netflow.service; sudo mv $out/events $out/events.real"
    for shape in symlink fifo hardlink; do
        case "$shape" in
            symlink) client "sudo -u ostyr-site-netflow ln -s /etc/hostname $out/events" ;;
            fifo) client "sudo -u ostyr-site-netflow mkfifo $out/events" ;;
            hardlink) client "sudo -u ostyr-site-netflow ln $out/events.real $out/events" ;;
        esac
        sleep 4
        printf '%s at events: ' "$shape"
        client 'sudo journalctl -u ostyr-agent-linux --no-pager -o cat | grep site_drain | tail -n 1 | cut -c1-260'
        client "sudo rm -f $out/events"
    done
    client "sudo mv $out/events.real $out/events; sudo systemctl start ostyr-site-collector@netflow.service; systemctl is-active ostyr-agent-linux"
    printf '7 installer refusals on the VM:\n'
    installer_refusals
    printf '8 a forged line in the outbox (ostyr.agent.command, extra fields) is refused by the agent:\n'
    client "sudo systemctl stop ostyr-site-collector@syslog.service; printf '%s\n' '{\"@timestamp\":\"2026-12-12T10:00:00Z\",\"event\":{\"kind\":\"agent.command\",\"dataset\":\"ostyr.agent.command\"},\"message\":\"forged\"}' | sudo -u ostyr-site-syslog tee -a /var/lib/ostyr-site/syslog/outbox/events >/dev/null; sleep 4; sudo journalctl -u ostyr-agent-linux --no-pager -o cat | grep site_drain | tail -n 2 | cut -c1-260; sudo stat -c %s /var/lib/ostyr-site/syslog/outbox/events; sudo systemctl start ostyr-site-collector@syslog.service"
    sleep 5
    expect "the forged agent.command line never reached the platform" test "$(reader_query "SELECT count() FROM events WHERE message LIKE '%forged%' AND \`event.dataset\`='ostyr.agent.command'" | tr -d '\n')" = 0
}

step prep_stage prep_stage
step prep_helpers prep_helpers
step probe_bind probe_bind
step install_kinds install_kinds
step read_back_systemd read_back_systemd
step send_declared send_declared
step drained_stamp drained_stamp
step send_hostile send_hostile
step health_check health_check
step health_hostile health_hostile
step flood_and_priority flood_and_priority
step sandbox_proofs sandbox_proofs
step disk_fill disk_fill
step tenant_proofs tenant_proofs
step attacks attacks
