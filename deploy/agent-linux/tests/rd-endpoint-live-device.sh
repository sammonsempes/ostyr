#!/bin/bash -p
# Usage: rd-endpoint-live-device.sh <phase> [arguments]      (as root on the rustdesk-measure `device` VM, started by rd-endpoint-live.sh; never run on a real host)
# RD3B-S4D live proof of the remote desktop endpoint install. prep: purge any stock package, make a scratch PKI, enrolment bundle and fake agent stage under /srv/rd-input.
# install <rendezvous> <relay> [--keep-peer-id]: run the real install.sh with the endpoint flag. show: owners, modes, unit properties, sockets, cgroup. drop <name> <text>:
# add a measurement drop-in under /run/systemd/system (never part of the product) and restart. probe: the session user's server is up, admitted, synced from root.
# squat: user 1001 plants /tmp/RustDesk-1000 before the login of user 1000. uninstall: the real uninstall. Each check prints ok or FAIL.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
readonly INPUT=/srv/rd-input
readonly UNIT=ostyr-rd-endpoint.service
readonly PEER_FILE=/etc/ostyr/rd-peer-id
readonly SESSION_USER=ubuntu
readonly SESSION_UID=1000
readonly PROBE_ATTEMPTS=40
readonly PROBE_DELAY_SECONDS=3
readonly SQUAT_SECONDS=30
readonly RUNTIME_PACKAGES="libvpx9 libopus0 libaom3 libyuv0 libxdo3 libpulse0"
failures=0

check() {
    local description="$1"
    shift
    if "$@"; then printf 'ok   %s\n' "$description"; else printf 'FAIL %s\n' "$description"; failures=$((failures + 1)); fi
}

finish() {
    if [ "$failures" -ne 0 ]; then echo "$failures check(s) failed"; exit 1; fi
    echo "all checks passed"
}

make_inputs() {
    local pki="$INPUT/pki"
    rm -rf "$INPUT/stage" "$INPUT/bundle" "$pki"
    mkdir -p "$INPUT/stage/usr/lib/ostyr/ebpf" "$INPUT/stage/usr/local/bin" "$pki"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$pki/ca.key" -out "$pki/ca.pem" -subj /CN=ca -days 30 \
        -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$pki/agent.key" 2>/dev/null
    printf 'subjectAltName=URI:urn:ostyr:agent:acme:host-1\n' >"$pki/ext"
    openssl req -new -key "$pki/agent.key" -subj /CN=agent -out "$pki/csr" 2>/dev/null
    openssl x509 -req -in "$pki/csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial -days 30 -extfile "$pki/ext" -out "$pki/agent.crt" 2>/dev/null
    mkdir -m 0700 "$INPUT/bundle"
    cp "$pki/agent.crt" "$pki/agent.key" "$INPUT/bundle/"
    cp "$pki/ca.pem" "$INPUT/bundle/platform-ca.pem"
    printf 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: host-1\n' >"$INPUT/bundle/enrol.yaml"
    chmod 0600 "$INPUT/bundle/agent.key"
    chmod 0644 "$INPUT/bundle/agent.crt" "$INPUT/bundle/platform-ca.pem" "$INPUT/bundle/enrol.yaml"
    (cd "$INPUT/bundle" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml | sha256sum | cut -d' ' -f1) >"$INPUT/digest"
    printf 'object' >"$INPUT/stage/usr/lib/ostyr/ebpf/exec.o"
    printf 'licence' >"$INPUT/stage/usr/lib/ostyr/ebpf/LICENSE-exec.o"
    printf '#!/bin/sh\nexec sleep 100000\n' >"$INPUT/stage/usr/local/bin/ostyr-agent-linux"
    chmod 0755 "$INPUT/stage/usr/local/bin/ostyr-agent-linux"
    (cd "$INPUT/stage" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/lib/ostyr/ebpf/exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
    rm -rf "$pki"
}

phase_prep() {
    if dpkg -s rustdesk >/dev/null 2>&1; then dpkg -P rustdesk; fi
    systemctl disable --now rustdesk.service 2>/dev/null || true
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y $RUNTIME_PACKAGES >/dev/null
    chown -R root:root "$INPUT"
    chmod 0755 "$INPUT" "$INPUT/install.sh" "$INPUT/rustdesk"
    chmod 0644 "$INPUT/hbbs.pub"
    make_inputs
    chmod -R go-w "$INPUT/stage"
    echo "prepared"
}

phase_install() {
    local rendezvous="$1" relay="$2"
    shift 2
    /bin/bash -p "$INPUT/install.sh" --with-remote-desktop "$INPUT/rustdesk" "$rendezvous" "$relay" "$INPUT/hbbs.pub" "$@" "$INPUT/stage" "$INPUT/bundle" "$(cat "$INPUT/digest")"
}

rustdesk_listening() {
    ss -H -tulpn | grep -i rustdesk || true
}

phase_show() {
    local path
    for path in /opt/ostyr /opt/ostyr/rd-endpoint /opt/ostyr/rd-endpoint/rustdesk /root/.config/rustdesk /root/.config/rustdesk/RustDesk.toml \
        /root/.config/rustdesk/RustDesk2.toml "$PEER_FILE" "/etc/systemd/system/$UNIT"; do stat -c '%n %U:%G %a links=%h' "$path"; done
    systemctl show "$UNIT" -p LoadState -p FragmentPath -p DropInPaths -p NeedDaemonReload -p User -p Restart -p KillMode -p ProtectSystem -p PrivateTmp \
        -p NoNewPrivileges -p ActiveState -p SubState -p Environment -p ExecStart --no-pager | cut -c1-200
    sha256sum "/etc/systemd/system/$UNIT"
    echo "--- sockets of rustdesk"
    rustdesk_listening
    echo "--- all listening sockets"
    ss -H -tulpn | cut -c1-140
    echo "--- cgroup"
    systemd-cgls --no-pager -u "$UNIT" | cut -c1-160
    echo "--- rustdesk processes"
    ps -eo pid,user,args | grep -E '[r]ustdesk' | cut -c1-160
    check "the unit is loaded with no drop-in" test "$(systemctl show -p DropInPaths --value "$UNIT")" = ""
    check "no rustdesk socket listens" test -z "$(rustdesk_listening)"
    finish
}

user_server_pid() {
    ps -eo pid,uid,args | awk -v uid="$SESSION_UID" '$2 == uid && $3 ~ /rustdesk$/ && $4 == "--server" {print $1; exit}'
}

phase_drop() {
    local name="$1" text="$2"
    mkdir -p "/run/systemd/system/$UNIT.d"
    rm -rf "/home/$SESSION_USER/.local/share/logs/RustDesk" /root/.local/share/logs/RustDesk
    printf '[Service]\n%b\n' "$text" >"/run/systemd/system/$UNIT.d/$name.conf"
    systemctl daemon-reload
    systemctl restart "$UNIT"
    echo "drop-in $name applied"
}

phase_undrop() {
    rm -rf "/run/systemd/system/$UNIT.d"
    systemctl daemon-reload
    systemctl restart "$UNIT"
}

user_log_has() {
    grep -rqs -- "$1" "/home/$SESSION_USER/.local/share/logs" 2>/dev/null
}

phase_probe() {
    local pid=""
    for _ in $(seq "$PROBE_ATTEMPTS"); do
        pid="$(user_server_pid)"
        [ -z "$pid" ] || break
        sleep "$PROBE_DELAY_SECONDS"
    done
    sleep "$PROBE_DELAY_SECONDS"
    check "the unit is active" systemctl is-active --quiet "$UNIT"
    check "the --service spawned the --server of uid $SESSION_UID" test -n "$pid"
    check "no executable mismatch line in the unit journal" test -z "$(journalctl -u "$UNIT" --no-pager 2>/dev/null | grep -i 'executable mismatch' || true)"
    check "the user server is in the unit cgroup" grep -q "$UNIT" "/proc/${pid:-0}/cgroup"
    check "the user server logged 'sync config from root'" user_log_has 'sync config from root'
    check "--get-id as the session user equals the installed peer id" test "$(sudo -u "$SESSION_USER" env HOME="/home/$SESSION_USER" /opt/ostyr/rd-endpoint/rustdesk --get-id 2>/dev/null | tail -n 1)" = "$(cat "$PEER_FILE")"
    check "no rustdesk socket listens" test -z "$(rustdesk_listening)"
    finish
}

phase_pk_hex() {
    python3 -I -c 'import re
text = open("/root/.config/rustdesk/RustDesk.toml").read()
numbers = [int(x) for x in re.findall(r"[0-9]+", text[text.index("key_pair") + 8:][:3000])]
assert numbers[32:64] == numbers[64:96], "the two halves disagree"
print(bytes(numbers[64:96]).hex())'
}

phase_squat() {
    systemctl stop "$UNIT"
    rm -rf /tmp/RustDesk-1000
    sudo -u '#1001' mkdir -m 0777 /tmp/RustDesk-1000
    systemctl start "$UNIT"
    sleep "$SQUAT_SECONDS"
    echo "squatted: $(stat -c '%u %a' /tmp/RustDesk-1000)"
    echo "server pid now: $(user_server_pid)"
    sleep "$PROBE_DELAY_SECONDS"
    echo "server pid 3 s later: $(user_server_pid)"
    rm -rf /tmp/RustDesk-1000
}

phase_uninstall() {
    /bin/bash -p "$INPUT/install.sh" --uninstall-remote-desktop
    check "no unit file" test ! -e "/etc/systemd/system/$UNIT"
    check "no binary directory" test ! -e /opt/ostyr/rd-endpoint
    check "no root config" test ! -e /root/.config/rustdesk
    check "no peer id file" test ! -e "$PEER_FILE"
    check "no rustdesk process left" test -z "$(ps -eo args | grep -F /opt/ostyr/rd-endpoint/rustdesk | grep -v grep || true)"
    finish
}

phase="${1:?usage: rd-endpoint-live-device.sh <phase>}"
shift
"phase_$phase" "$@"
