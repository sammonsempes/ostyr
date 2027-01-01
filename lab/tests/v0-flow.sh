#!/usr/bin/env bash
# Usage: LAB_PROFILE=v0-pair lab/up.sh <task-id> && lab/tests/v0-flow.sh <task-id>
# The V0 flow of backlog/V0.md on two cold VMs, by the commands of docs/quickstart.md: install.sh on `server`, issue-agent.sh, the bundle moved to `client`,
# deploy/agent-linux/install.sh there, the first alert of the guide (a program of /tmp) on `client`, then the alert, the event and the agent's asset read back through the web-ui pages with a passkey session
# (software authenticator), one triage action on the alert, and the attacks of T1059 (changed bundle byte, revoked serial, pages with no session, a second tenant).
# Lab-only preparation (steps prep_*) is what the quickstart leaves to the reader: a name in /etc/hosts, the Rust toolchain copied from the host (the lab proxy does not allow
# static.rust-lang.org), the tree of this checkout in /srv/ostyr, and the agent stage built on the host (agent-linux/build.sh refuses the cargo config file that install.sh needs
# on the server). Every wait is a capped poll on a read-back state, every ssh call runs under timeout, the run stops at the first failing step and names it.
set -euo pipefail
umask 077

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$TESTS_DIR")")"
readonly TESTS_DIR REPO_DIR
readonly COMPOSE_TESTS_DIR="$REPO_DIR/deploy/compose/tests"
readonly SERVER_NAME=ostyr.lab
readonly TENANT=default
readonly AGENT_ID=pc01
readonly OTHER_TENANT=other
readonly OTHER_AGENT=pcx
readonly REVOKED_AGENT=pc03
readonly SSH_TIMEOUT=300
readonly COPY_TIMEOUT=900
readonly INSTALL_TIMEOUT=7200
readonly BUILD_TIMEOUT=5400
readonly POLL_ATTEMPTS=90
readonly POLL_PAUSE_SECONDS=10
HOST_STAGE="${V0_HOST_STAGE:-/srv/v0-stage-$("$TESTS_DIR/v0-stage-key.sh" "$REPO_DIR")}"
readonly HOST_STAGE
readonly LAB_NO_PROXY=172.29.0.0/16
readonly PINS_FILE="$REPO_DIR/lab/images/pins.tsv"
readonly DOWNLOAD_ROWS=(waf-go waf-crowdsec-deb)
readonly HOST_DOWNLOADS="$REPO_DIR/target/v0-flow-downloads"
readonly SERVER_DOWNLOADS=/srv/ostyr/target/deploy-compose/downloads
readonly CLIENT_DIR=/home/ubuntu/v0
readonly AGENT_HOST_NAME=client
readonly IDS_PORT=8088
readonly IDS_WEB_DIR=/home/ubuntu/v0/ids-web
readonly IDS_PROBE_URI=/ostyr-r01g-probe
readonly IDS_BENIGN_URI=/benign-r01g
readonly IDS_ALERT_TITLE='Suricata intrusion detection alert seen'
readonly IDS_RULES_FILE=/var/lib/suricata/rules/suricata.rules
readonly IDS_RULE='alert http any any -> any any (msg:"ET LAB Ostyr R01G probe"; flow:established,to_server; http.uri; content:"/ostyr-r01g-probe"; sid:9001601; rev:1;)'
readonly IDS_SERVER_SECONDS=900
readonly EVENT_MARKER="${V0_EVENT_MARKER:-ostyr-first-ale}"
readonly FIRST_ALERT_TITLE='Process run from tmp seen'
readonly FIRST_ALERT_PROGRAM=/tmp/ostyr-first-alert
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly REFUSED_LINE='revoked agent certificate refused serial='
readonly LINK_PATTERN='^https://ostyr\.lab:9445/enrol#default\.[A-Za-z0-9_-]{43}$'

readonly ONLY_PATTERN="${V0_FLOW_ONLY:-.}"
task_id="${1:?usage: v0-flow.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
transcript="$lab_state/v0-flow.log"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "v0-flow: $lab_state/vms.txt names no server and client" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
admin_link=""
manifest_digest=""
agent_serial=""
alert_id=""
current_step="start"
exec > >(tee "$transcript") 2>&1
set -E
trap 'printf "FAIL step %s: a command failed at line %s\n" "$current_step" "$LINENO"' ERR

server() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

client() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"
}

server_long() {
    local limit="$1"
    shift
    timeout "$limit" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

server_stdin() {
    timeout "$COPY_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

client_stdin() {
    timeout "$COPY_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"
}

step() {
    current_step="$1"
    printf '\n== step: %s\n' "$1"
    if [[ "$1" =~ $ONLY_PATTERN ]]; then
        shift
        "$@"
    else
        printf 'skipped (V0_FLOW_ONLY)\n'
    fi
}

fail() {
    printf 'FAIL step %s: %s\n' "$current_step" "$*"
    exit 1
}

mask() {
    sed -E 's|(enrol#[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]{43}|\1<code not shown>|'
}

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        fail "$description"
    fi
}

absent() {
    ! "$@"
}

poll() {
    local description="$1"
    shift
    local attempt
    for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
        if "$@"; then
            printf 'ok   %s (attempt %s)\n' "$description" "$attempt"
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    fail "$description: no read-back after $POLL_ATTEMPTS attempts"
}

web() {
    client "bash $CLIENT_DIR/v0-web-client.sh $CLIENT_DIR $*"
}

page_has() {
    web get "$1" | grep -q -e "$2"
}

prep_hosts() {
    server "echo '$server_ip $SERVER_NAME' | sudo tee -a /etc/hosts >/dev/null"
    client "echo '$server_ip $SERVER_NAME' | sudo tee -a /etc/hosts >/dev/null"
}

prep_requirements() {
    server "sudo apt-get update >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 curl build-essential protobuf-compiler cmake pkg-config git age >/dev/null 2>&1"
    client "sudo apt-get update >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3-cryptography curl openssl >/dev/null 2>&1"
    server "command -v docker && docker compose version | head -n 1"
}

prep_rust() {
    local channel proxy
    channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$REPO_DIR/rust-toolchain.toml")"
    [[ -n "$channel" ]] || fail "rust-toolchain.toml names no channel"
    tar -C /root -cf - ".rustup/toolchains/$channel-x86_64-unknown-linux-gnu" .rustup/settings.toml | server_stdin 'sudo tar -C /root -xpf -'
    tar -C /root -cf - --exclude=bpf-linker --exclude=cargo-llvm-cov --exclude=sccache .cargo/bin | server_stdin 'sudo tar -C /root -xpf -'
    proxy="$(server 'sed -n "s/^http_proxy=//p" /etc/environment')"
    [[ "$proxy" =~ ^http://[0-9.]+:3128$ ]] || fail "the VM names no lab proxy"
    server "printf '[http]\nproxy = \"%s\"\n' '$proxy' | sudo tee /root/.cargo/config.toml >/dev/null"
    server "sudo /root/.cargo/bin/cargo --version"
}

prep_docker_proxy() {
    local proxy services
    proxy="$(server 'sed -n "s/^http_proxy=//p" /etc/environment')"
    services="$(sed -n 's/^  \([a-z0-9]*\):$/\1/p' "$REPO_DIR/deploy/compose/compose.yaml" | grep -vx default | paste -sd, -)"
    server "sudo install -d -m 0700 /root/.docker && printf '{\"proxies\":{\"default\":{\"httpProxy\":\"%s\",\"httpsProxy\":\"%s\",\"noProxy\":\"localhost,127.0.0.1,%s,%s\"}}}\n' '$proxy' '$proxy' '$LAB_NO_PROXY' '$services' | sudo tee /root/.docker/config.json >/dev/null"
    server 'sudo test -s /root/.docker/config.json'
}

prep_tree() {
    local list
    list="$(mktemp "$lab_state/files.XXXXXX")"
    git -C "$REPO_DIR" ls-files -z >"$list"
    tar -C "$REPO_DIR" --null -T "$list" -cf - | server_stdin 'sudo install -d -m 0755 /srv/ostyr && sudo tar -C /srv/ostyr -xpf - --no-same-owner'
    rm -f "$list"
    server 'sudo chown -R root:root /srv/ostyr && sudo chmod -R go-w /srv/ostyr'
}

pin_field() {
    awk -F'\t' -v row="$1" -v field="$2" '$1 == row {print $field}' "$PINS_FILE"
}

seed_download() {
    local row="$1" sha256 name url file
    sha256="$(pin_field "$row" 2)"
    name="$(pin_field "$row" 3)"
    url="$(pin_field "$row" 5)"
    [[ -n "$sha256" && -n "$name" && -n "$url" ]] || fail "lab/images/pins.tsv has no complete row $row"
    file="$HOST_DOWNLOADS/$name"
    install -d -m 0700 "$HOST_DOWNLOADS"
    [[ -f "$file" ]] || { timeout "$COPY_TIMEOUT" curl --fail --silent --show-error --location --output "$file.part" "$url" && mv "$file.part" "$file"; }
    if [[ "$(sha256sum "$file" | cut -d' ' -f1)" != "$sha256" ]]; then
        rm -f "$file"
        fail "$name does not match the SHA-256 pinned for $row in lab/images/pins.tsv, deleted"
    fi
    server_stdin "sudo install -d -m 0755 $SERVER_DOWNLOADS && sudo tee $SERVER_DOWNLOADS/$name >/dev/null" <"$file"
    server "test \"\$(sha256sum $SERVER_DOWNLOADS/$name | cut -d' ' -f1)\" = $sha256"
    printf 'ok   %s seeded and checked against %s\n' "$name" "$row"
}

prep_downloads() {
    local row
    for row in "${DOWNLOAD_ROWS[@]}"; do
        seed_download "$row"
    done
}

prep_endpoint_alias() {
    ssh "${ssh_options[@]}" -n "ubuntu@$server_ip" 'install -d -m 0700 ~/.ssh' </dev/null
    server_stdin 'cat >~/.ssh/lab_key && chmod 0600 ~/.ssh/lab_key' <"$lab_state/id_ed25519"
    server "printf 'Host endpoint\n  HostName %s\n  User ubuntu\n  IdentityFile ~/.ssh/lab_key\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n' '$client_ip' >~/.ssh/config && chmod 0600 ~/.ssh/config"
    server 'ssh -n endpoint hostname'
}

install_server() {
    local output status=0
    output="$(server_long "$INSTALL_TIMEOUT" "cd $COMPOSE_DIR && sudo ./install.sh $SERVER_NAME" 2>&1)" || status=$?
    printf '%s\n' "$output" | mask | grep -E '^(install:|web:|ca_file_to_trust|admin_user|admin_enrolment_link)' || true
    [[ "$status" -eq 0 ]] || fail "install.sh exited $status: $(printf '%s' "$output" | tail -n 3 | mask)"
    admin_link="$(printf '%s\n' "$output" | sed -n 's/^admin_enrolment_link: //p')"
    expect "install.sh printed one enrolment link of this host" test "$(grep -cE "$LINK_PATTERN" <<<"$admin_link")" = 1
    expect "install.sh ended with install: done" grep -qx 'install: done' <<<"$output"
    expect "install.sh without a terminal says last that there is no backup" test "$(tail -n 1 <<<"$output")" = "install: NO BACKUP: run sudo ./backup.sh --install from a terminal"
}

issue_bundle() {
    local output
    output="$(server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $TENANT $AGENT_ID /root/bundle-$AGENT_ID $server_ip")"
    printf '%s\n' "$output"
    manifest_digest="$(sed -n 's/^manifest_digest: //p' <<<"$output")"
    expect "issue-agent.sh printed a manifest digest" grep -qE '^[0-9a-f]{64}$' <<<"$manifest_digest"
    agent_serial="$(sed -n 's/^serial: //p' <<<"$output")"
    expect "issue-agent.sh printed a lowercase hex serial" grep -qE '^[0-9a-f]{32}$' <<<"$agent_serial"
}

copy_stage() {
    local limit="$COPY_TIMEOUT"
    [[ -f "$HOST_STAGE/SHA256SUMS" ]] || (cd "$REPO_DIR" && timeout "$BUILD_TIMEOUT" deploy/agent-linux/build.sh "$HOST_STAGE") >/dev/null
    tar -C "$HOST_STAGE" -cf - . | timeout "$limit" ssh "${ssh_options[@]}" "ubuntu@$client_ip" 'sudo install -d -m 0755 /srv/ostyr-stage && sudo tar -C /srv/ostyr-stage -xpf -'
    tar -C "$REPO_DIR/deploy/agent-linux" -cf - install.sh | client_stdin 'sudo install -d -m 0755 /srv/ostyr-agent && sudo tar -C /srv/ostyr-agent -xpf -'
}

move_bundle() {
    local agent="$1" directory="$2"
    server "sudo tar -C /root/bundle-$agent -cf - . | ssh endpoint 'sudo install -d -m 0700 $directory && sudo tar -C $directory -xpf -'"
}

tamper_attack() {
    local output
    move_bundle "$AGENT_ID" /root/ostyr-bundle-bad
    client "printf x | sudo tee -a /root/ostyr-bundle-bad/platform-ca.pem >/dev/null"
    output="$(client "cd /srv/ostyr-agent && sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle-bad $manifest_digest 2>&1" || true)"
    printf '%s\n' "$output" | tail -n 3
    expect "the installer refused the bundle with a changed byte" grep -qi 'digest' <<<"$output"
    expect "nothing was installed from the changed bundle" absent client 'test -e /etc/ostyr/agent.yaml'
    client 'sudo rm -rf /root/ostyr-bundle-bad'
}

install_agent() {
    move_bundle "$AGENT_ID" /root/ostyr-bundle
    client "cd /srv/ostyr-agent && sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle $manifest_digest"
    expect "the agent service is active" test "$(client 'systemctl is-active ostyr-agent-linux')" = active
}

run_first_alert() {
    first_from_ms="$(client 'date +%s%3N')"
    client "cp /usr/bin/true $FIRST_ALERT_PROGRAM && $FIRST_ALERT_PROGRAM && rm $FIRST_ALERT_PROGRAM"
    first_to_ms="$(client 'date +%s%3N')"
}

passkey_enrol() {
    local ca_file
    ca_file="$(mktemp "$lab_state/ca.XXXXXX")"
    server "sudo cat $COMPOSE_DIR/secrets/ca.crt" >"$ca_file"
    client "install -d -m 0700 $CLIENT_DIR"
    client_stdin "cat >$CLIENT_DIR/ca.crt" <"$ca_file"
    rm -f "$ca_file"
    client_stdin "cat >$CLIENT_DIR/v0-web-client.sh" <"$TESTS_DIR/v0-web-client.sh"
    client_stdin "cat >$CLIENT_DIR/lab-passkey.py" <"$COMPOSE_TESTS_DIR/lab-passkey.py"
    client_stdin "cat >$CLIENT_DIR/softauth.py" <"$COMPOSE_TESTS_DIR/softauth.py"
    web anonymous /alerts
    web anonymous /events
    web anonymous /assets
    expect "the three pages refuse a request with no session" test "$(web anonymous /alerts | cut -c1-3)$(web anonymous /events | cut -c1-3)$(web anonymous /assets | cut -c1-3)" = 303303303
    printf '%s\n' "$admin_link" | client_stdin "bash $CLIENT_DIR/v0-web-client.sh $CLIENT_DIR enrol $server_ip" | mask
    expect "the passkey was registered through the link" client "test -s $CLIENT_DIR/admin.json"
}

web_login() {
    local output
    output="$(web login "$server_ip")"
    printf '%s\n' "$output"
    expect "the passkey login answered" grep -qE '^login_status (200|204|303)$' <<<"$output"
    expect "/alerts opens with the session" page_has /alerts 'status 200'
}

page_rows() {
    web get "$1" | sed 's|<tr>|\n<tr>|g' | grep -e "$2" | head -n 3 | cut -c1-700
}

read_pages() {
    poll "the web-ui /alerts lists the first alert" page_has /alerts "$FIRST_ALERT_TITLE"
    page_rows /alerts "$FIRST_ALERT_TITLE"
    poll "the web-ui /events lists the process event of the first alert" web find-event "$EVENT_MARKER" "$first_from_ms" "$first_to_ms"
    poll "the web-ui /assets lists the enrolled agent" page_has /assets "name:agent:$AGENT_ID"
    page_rows /assets "name:agent:$AGENT_ID"
    alert_id="$(web get /alerts | sed -n "s|.*action=\"/alerts/\([0-9a-f]*\)\" class=\"go\"><button type=\"submit\">$FIRST_ALERT_TITLE.*|\1|p" | head -n 1)"
    expect "the alert row links its detail page" test -n "$alert_id"
}

triage_alert() {
    local output
    output="$(web triage "$alert_id" acknowledged)"
    printf '%s\n' "$output"
    expect "the triage form was accepted" grep -qx 'triage_status 303' <<<"$output"
    expect "the triage answer leads back to the alert" grep -qxF "triage_location /alerts/$alert_id?done=saved" <<<"$output"
    expect "the alert page reads back the acknowledged state" page_has "/alerts/$alert_id" '<dt>Status</dt><dd>Acknowledged</dd>'
    web get "/alerts/$alert_id" | grep -o '<h2>Triage</h2><dl>.*</dl>' | cut -c1-500
}

second_tenant() {
    server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $OTHER_TENANT $OTHER_AGENT /root/bundle-$OTHER_AGENT $server_ip" | sed -n 's/^serial: /other bundle serial: /p'
    sleep "$POLL_PAUSE_SECONDS"
    local path
    for path in /alerts /events /assets; do
        expect "$path shows nothing of tenant $OTHER_TENANT" test "$(web get "$path" | grep -c -e "$OTHER_AGENT" -e ">$OTHER_TENANT<" -e "agent:$OTHER_TENANT" || true)" = 0
    done
}

gateway_refusals() {
    server "cd $COMPOSE_DIR && sudo docker compose --profile passkey logs gateway 2>&1 | grep -cF '$REFUSED_LINE$1' || true"
}

try_relay() {
    client "sudo openssl s_client -connect $server_ip:7443 -tls1_3 -servername gateway -cert $1/agent.crt -key $1/agent.key -CAfile $1/platform-ca.pem -quiet </dev/null >/dev/null 2>&1 || true"
}

revoked_attack() {
    local serial after
    server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $TENANT $REVOKED_AGENT /root/bundle-$REVOKED_AGENT $server_ip" >"$lab_state/revoked-issue.txt"
    serial="$(sed -n 's/^serial: //p' "$lab_state/revoked-issue.txt")"
    rm -f "$lab_state/revoked-issue.txt"
    expect "the serial to revoke is lowercase hex" grep -qE '^[0-9a-f]{32}$' <<<"$serial"
    move_bundle "$REVOKED_AGENT" /root/ostyr-bundle-revoked
    try_relay /root/ostyr-bundle-revoked
    expect "the gateway does not refuse the serial before it is listed" test "$(gateway_refusals "$serial")" = 0
    server "printf 'revoked_serials: [\"%s\"]\n' '$serial' | sudo tee $COMPOSE_DIR/config/revoked.yaml >/dev/null"
    sleep "$POLL_PAUSE_SECONDS"
    try_relay /root/ostyr-bundle-revoked
    after="$(gateway_refusals "$serial")"
    expect "the gateway refused the revoked serial ($after refusals logged)" test "$after" -ge 1
    try_relay /root/ostyr-bundle
    expect "the enrolled agent's own serial is never refused" test "$(gateway_refusals "$agent_serial")" = 0
    server "printf 'revoked_serials: []\n' | sudo tee $COMPOSE_DIR/config/revoked.yaml >/dev/null"
}

ids_interface() {
    client "ip -o route get $server_ip" | sed -n 's/.* dev \([a-z0-9._-]*\) .*/\1/p' | head -n 1
}

ids_setup() {
    local interface
    interface="$(ids_interface)"
    expect "the client interface towards the server is named" test -n "$interface"
    client "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq suricata ethtool >/dev/null"
    client "sudo ethtool -K $interface rx off tx off gro off lro off gso off tso off >/dev/null"
    client "sudo install -d -m 0755 /var/lib/suricata/rules"
    printf '%s\n' "$IDS_RULE" | client_stdin "sudo tee $IDS_RULES_FILE >/dev/null"
    client_stdin "cat >$CLIENT_DIR/suricata.sh" <"$REPO_DIR/deploy/agent-linux/suricata.sh"
    client "sudo /bin/bash -p $CLIENT_DIR/suricata.sh --interface $interface"
    expect "suricata is active" test "$(client 'systemctl is-active suricata')" = active
    expect "the agent suricata section is on" client "sudo grep -q 'enabled: true' /etc/ostyr/linux.yaml"
    sleep "$POLL_PAUSE_SECONDS"
    ids_serve
}

ids_serve() {
    server "mkdir -p $IDS_WEB_DIR"
    server "nohup timeout $IDS_SERVER_SECONDS python3 -m http.server $IDS_PORT --bind $server_ip --directory $IDS_WEB_DIR </dev/null >/dev/null 2>&1 &"
    sleep "$POLL_PAUSE_SECONDS"
}

ids_request() {
    client "curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\\n' http://$server_ip:$IDS_PORT$1 || true"
}

ids_rows() {
    { web get /alerts | grep -o "$IDS_ALERT_TITLE" || true; } | wc -l
}

ids_alert() {
    local before after
    before="$(ids_rows)"
    expect "no Suricata alert row exists before the probe" test "$before" = 0
    ids_request "$IDS_BENIGN_URI"
    sleep "$((POLL_PAUSE_SECONDS * 3))"
    expect "a benign request raises no ids-alert row" test "$(ids_rows)" = 0
    ids_request "$IDS_PROBE_URI"
    poll "the web-ui /alerts lists the ids-alert row" page_has /alerts "$IDS_ALERT_TITLE"
    page_rows /alerts "$IDS_ALERT_TITLE"
    after="$(ids_rows)"
    expect "exactly one row for the one rule name" test "$after" = 1
}

ids_host_rows() {
    local query="SELECT count() FROM ostyr.events WHERE \"event.dataset\" = 'suricata.alert' AND \"host.name\" = '$AGENT_HOST_NAME'"
    server "cd $COMPOSE_DIR && ip=\$(sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \$(sudo docker compose ps -q clickhouse) | cut -d' ' -f1) && sudo curl -sS --noproxy '*' --max-time 20 --cacert secrets/ca.crt --resolve clickhouse:8443:\$ip -u events:\$(sudo cat secrets/clickhouse_events_password) --data-binary \"$query\" https://clickhouse:8443/"
}

ids_host_found() {
    [[ "$(ids_host_rows)" =~ ^[1-9][0-9]*$ ]]
}

ids_host() {
    poll "a suricata.alert row in ClickHouse carries host.name $AGENT_HOST_NAME" ids_host_found
}

secret_scan() {
    local code
    code="${admin_link##*.}"
    expect "the enrolment code is in no line of the transcript" absent grep -qF -- "$code" "$transcript"
    expect "the transcript holds no private key" absent grep -q 'PRIVATE KEY' "$transcript"
}

step prep_hosts prep_hosts
step prep_requirements prep_requirements
step prep_rust prep_rust
step prep_docker_proxy prep_docker_proxy
step prep_tree prep_tree
step prep_downloads prep_downloads
step prep_endpoint_alias prep_endpoint_alias
step "1 install the server" install_server
step "2 issue the enrolment bundle" issue_bundle
step "3 copy the agent stage" copy_stage
step "3 changed bundle refused" tamper_attack
step "3 install the agent" install_agent
step "4 raise the alert" run_first_alert
step "4 register the administrator passkey" passkey_enrol
step "4 sign in" web_login
step "4 read the three pages" read_pages
step "4 triage the alert" triage_alert
step "5 install suricata on the agent" ids_setup
step "5 ids alert" ids_alert
step "5 ids host name" ids_host
step "attack: second tenant" second_tenant
step "attack: revoked serial" revoked_attack
step "attack: secrets in the transcript" secret_scan
printf '\nv0-flow: all steps passed\n'
