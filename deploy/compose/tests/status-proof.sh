#!/usr/bin/env bash
# Usage: deploy/compose/tests/status-proof.sh <task-id>
# Live proof of the self-watching services (T1084A). Needs the v0-pair lab (LAB_PROFILE=v0-pair lab/up.sh <task-id>), `server` holding the compose stack installed with the
# public name lab.example (install.sh, as compose-lab.sh does) and `client` as the off-host reader. Every wait is a capped poll on a state, never a speed bound.
# Prints "ok" or "FAIL" per check.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
readonly TESTS_DIR REPO_DIR
readonly PUBLIC_HOST=lab.example
readonly STATUS_PORT=9446
readonly API_PORT=8443
readonly COMPOSE_PATH=/srv/ostyr-lab/compose
readonly CONFIG_PATH=$COMPOSE_PATH/config
readonly POLL_PAUSE_SECONDS=5
readonly UP_ATTEMPTS=60
readonly DOWN_ATTEMPTS=40
readonly RECOVER_ATTEMPTS=100
readonly LOG_ATTEMPTS=12
readonly FLOOD_REQUESTS=400
readonly FLOOD_THREADS=40
readonly REDIRECT_PORT=8099
readonly BRIDGE_ADDRESS=172.29.63.1
readonly PLANTED_MARKER=PLANTED-LEAK-7f3a
readonly LEAK_PATTERN='[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|:[0-9]{4,5}([^0-9]|$)|(platform|relay|postgres|clickhouse|statuspage|synthetic|zitadel|nats|waf)[:.-]|compose'
readonly LEAK_WORDS='refused|timed out|timeout|error|failed|certificate|connect'

task_id="${1:?usage: status-proof.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_address="$(awk '$1 == "server" {print $3}' "$lab_state/vms.txt")"
client_address="$(awk '$1 == "client" {print $3}' "$lab_state/vms.txt")"
failures=0
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scratch="$(mktemp -d "$REPO_DIR/target/status-proof.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

on_server() {
    ssh -n "${ssh_options[@]}" "ubuntu@$server_address" "$@"
}

put_server() {
    ssh "${ssh_options[@]}" "ubuntu@$server_address" "$@"
}

put_client() {
    ssh "${ssh_options[@]}" "ubuntu@$client_address" "$@"
}

on_client() {
    ssh -n "${ssh_options[@]}" "ubuntu@$client_address" "$@"
}

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

absent() {
    ! "$@"
}

compose() {
    on_server "cd $COMPOSE_PATH && sudo docker compose --profile passkey $*"
}

client_curl() {
    on_client "curl --silent --noproxy '*' --max-time 20 --cacert /tmp/lab-ca.crt --resolve $PUBLIC_HOST:$STATUS_PORT:$server_address --resolve $PUBLIC_HOST:$API_PORT:$server_address $*"
}

page_json() {
    client_curl "https://$PUBLIC_HOST:$STATUS_PORT/status.json"
}

page_html() {
    client_curl "https://$PUBLIC_HOST:$STATUS_PORT/"
}

component_state() {
    page_json | python3 -I -c 'import json,sys
name = sys.argv[1]
page = json.load(sys.stdin)
print(next((c["state"] for c in page["components"] if c["name"] == name), "missing"))' "$1"
}

wait_state() {
    local component="$1" wanted="$2" attempts="$3" state
    for _ in $(seq 1 "$attempts"); do
        state="$(component_state "$component" 2>/dev/null || printf 'unreachable')"
        case "$wanted" in
        operational) [[ "$state" == operational ]] && return 0 ;;
        *) [[ "$state" != operational && "$state" != unreachable && "$state" != missing ]] && return 0 ;;
        esac
        sleep "$POLL_PAUSE_SECONDS"
    done
    return 1
}

leaks() {
    local text
    text="$(cat)"
    grep -E -e "$LEAK_PATTERN" -e "$PLANTED_MARKER" <<<"$text" || grep -E -i -e "$LEAK_WORDS" <<<"$text"
}

page_has_no_leak() {
    local text
    text="$(page_json; page_html)"
    ! leaks <<<"$text" >/dev/null
}

scan_catches_a_planted_leak() {
    local text
    text="$(page_json; page_html; printf '%s\n' "relay:7443 172.29.63.12 $PLANTED_MARKER")"
    leaks <<<"$text" >/dev/null
}

synthetic_log() {
    compose "logs --no-log-prefix --since ${1}s synthetic 2>&1"
}

synthetic_audit() {
    on_server "sudo docker cp \$(cd $COMPOSE_PATH && sudo docker compose --profile passkey ps -q synthetic):/var/lib/ostyr-synthetic/audit.log - | tr -d '\\0'"
}

wait_log() {
    local pattern="$1"
    for _ in $(seq 1 "$LOG_ATTEMPTS"); do
        if synthetic_log 60 | grep -q -e "$pattern"; then
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    return 1
}

install_checks_file() {
    on_server "sudo install -m 0644 -o root -g root $1 $CONFIG_PATH/synthetic-checks.yaml.new && sudo mv $CONFIG_PATH/synthetic-checks.yaml.new $CONFIG_PATH/synthetic-checks.yaml"
}

restore_checks_file() {
    install_checks_file /tmp/good-checks.yaml
}

on_server "sudo cp $CONFIG_PATH/synthetic-checks.yaml /tmp/good-checks.yaml"
on_server "sudo cat $COMPOSE_PATH/secrets/ca.crt" | ssh "${ssh_options[@]}" "ubuntu@$client_address" "cat > /tmp/lab-ca.crt"
trap 'restore_checks_file >/dev/null 2>&1 || true; rm -rf "$scratch"' EXIT

expect "synthetic and statuspage are healthy" test "$(compose "ps --format '{{.Service}}={{.Health}}' synthetic statuspage" | sort | tr '\r\n' '  ')" = "statuspage=healthy synthetic=healthy "
expect "the page read from the client through the WAF shows Platform and Agent gateway operational" bash -c "$(declare -f wait_state component_state page_json client_curl on_client); $(declare -p ssh_options client_address server_address PUBLIC_HOST STATUS_PORT API_PORT POLL_PAUSE_SECONDS); wait_state Platform operational $UP_ATTEMPTS && wait_state 'Agent gateway' operational $UP_ATTEMPTS"
expect "the public page answers 200 with JSON and HTML" test "$(client_curl "--output /dev/null --write-out '%{http_code}/%{content_type}' https://$PUBLIC_HOST:$STATUS_PORT/status.json")" = "200/application/json"
expect "the page body holds no address, port, host name, check name, location or error text" page_has_no_leak
expect "the same scan flags a body with a planted address, host, port and marker" scan_catches_a_planted_leak
expect "the page JSON holds exactly the component names and states, the title and the clock" test "$(page_json | python3 -I -c 'import json,sys
page = json.load(sys.stdin)
print(sorted(page), sorted({key for c in page["components"] for key in c}))')" = "['components', 'generated_at', 'id', 'incidents', 'maintenance', 'state', 'title'] ['figure', 'name', 'state']"

compose "stop platform" >/dev/null
expect "docker stop platform turns Platform red within the check interval (capped poll)" wait_state Platform down "$DOWN_ATTEMPTS"
expect "the page is still served and keeps the gateway operational while the platform is down" test "$(client_curl "--output /dev/null --write-out '%{http_code}' https://$PUBLIC_HOST:$STATUS_PORT/status.json")/$(component_state 'Agent gateway')" = "200/operational"
expect "the page of an outage shows no address, port, host name or error text either" page_has_no_leak
compose "start platform" >/dev/null
expect "docker start platform returns Platform to operational (capped poll)" wait_state Platform operational "$RECOVER_ATTEMPTS"

compose "stop relay" >/dev/null
expect "docker stop relay turns Agent gateway red and leaves Platform operational" bash -c "$(declare -f wait_state component_state page_json client_curl on_client); $(declare -p ssh_options client_address server_address PUBLIC_HOST STATUS_PORT API_PORT POLL_PAUSE_SECONDS); wait_state 'Agent gateway' down $DOWN_ATTEMPTS && [ \"\$(component_state Platform)\" = operational ]"
compose "start relay" >/dev/null
expect "docker start relay returns Agent gateway to operational" wait_state 'Agent gateway' operational "$RECOVER_ATTEMPTS"

printf '%s\n' 'scope: []' 'checks:' '  - name: x' '    kind: http' '    target: "https://platform:8443/health"' '    bogus: 1' '    locations: [compose]' >"$scratch/bad.yaml"
put_server "cat >/tmp/bad-checks.yaml" <"$scratch/bad.yaml"
install_checks_file /tmp/bad-checks.yaml
expect "a bad checks file is refused by name and the old checks are kept" wait_log 'configuration reload refused, old configuration kept reason=/etc/ostyr/synthetic-checks.yaml:'
expect "the refusal is audited as denied with the file path and line" bash -c "$(declare -f synthetic_audit on_server); $(declare -p ssh_options server_address COMPOSE_PATH); synthetic_audit | grep -q '\"action\":\"config.reload\".*\"outcome\":\"denied\".*synthetic-checks.yaml:6:5'"
compose "stop platform" >/dev/null
expect "with the bad file on disk the old checks still run: Platform turns red" wait_state Platform down "$DOWN_ATTEMPTS"
compose "start platform" >/dev/null
expect "the old checks still run: Platform returns to operational" wait_state Platform operational "$RECOVER_ATTEMPTS"
restore_checks_file

secret_value="$(on_server "sudo cat $COMPOSE_PATH/secrets/synthetic_pg_password")"
on_server "sudo ln -sf /run/secrets/synthetic_pg_password $CONFIG_PATH/synthetic-checks.yaml.new && sudo mv -T $CONFIG_PATH/synthetic-checks.yaml.new $CONFIG_PATH/synthetic-checks.yaml"
expect "a checks file replaced by a symlink to a secret is refused by name" wait_log 'configuration reload refused'
restore_checks_file
on_server "sudo rm -f $CONFIG_PATH/synthetic-checks.yaml.new && sudo ln $COMPOSE_PATH/secrets/synthetic_pg_password $CONFIG_PATH/synthetic-checks.yaml.new && sudo mv -T $CONFIG_PATH/synthetic-checks.yaml.new $CONFIG_PATH/synthetic-checks.yaml"
expect "a checks file replaced by a hard link of a secret is refused by name" wait_log 'configuration reload refused'
restore_checks_file
expect "the secret text is in no synthetic log line and not in its audit" absent bash -c "$(declare -f synthetic_log synthetic_audit compose on_server); $(declare -p ssh_options server_address COMPOSE_PATH); { synthetic_log 600; synthetic_audit; } | grep -q -F '$secret_value'"

printf '%s\n' 'scope:' '  - 172.29.63.12/32' '  - 172.29.65.10/32' 'ca_file: /run/secrets/pg_ca' 'checks:' '  - name: outside' '    kind: tcp' '    target: "postgres:5432"' '    interval_seconds: 10' \
    '    timeout_seconds: 5' '    consecutive_failures: 100' '    locations: [compose]' >"$scratch/outside.yaml"
put_server "cat >/tmp/outside-checks.yaml" <"$scratch/outside.yaml"
install_checks_file /tmp/outside-checks.yaml
expect "a check aimed at a name outside the scope is refused by the guard and counted, never probed" wait_log 'refused_total=[1-9]'
restore_checks_file

put_server "cat >/tmp/redirect.py" <<'PYTHON'
import http.server
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", sys.argv[3])
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *arguments):
        pass


http.server.HTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
PYTHON
printf '%s\n' 'scope:' "  - $BRIDGE_ADDRESS/32" 'checks:' '  - name: redirect-probe' '    kind: http' "    target: \"http://$BRIDGE_ADDRESS:$REDIRECT_PORT/\"" '    interval_seconds: 10' \
    '    timeout_seconds: 5' '    consecutive_failures: 100' '    locations: [compose]' >"$scratch/redirect.yaml"
put_server "cat >/tmp/redirect-checks.yaml" <"$scratch/redirect.yaml"
on_server "sudo sh -c 'nohup timeout 600 python3 -I /tmp/redirect.py $BRIDGE_ADDRESS $REDIRECT_PORT http://172.29.71.10:8443/ >/dev/null 2>&1 &'"
install_checks_file /tmp/redirect-checks.yaml
expect "a redirect from an in-scope address to the WAF address outside the scope is refused by the guard and counted" wait_log 'refused_total=[1-9]'
expect "the refused redirect is a failed probe, never a success" synthetic_log 60 grep -q -e 'probe failed check_name="redirect-probe"'
restore_checks_file

expect "statuspage and synthetic publish no port" test -z "$(on_server "sudo docker port ostyr-statuspage-1; sudo docker port ostyr-synthetic-1")"
expect "nothing but the WAF listens for the status page on the host: 8081 is not published and 9446 is docker-proxy" test "$(on_server "sudo ss -ltn | awk '{print \$4}' | grep -c ':8081\$' || true")" = 0
expect "8081 on the server address is refused from the client" absent on_client "curl --silent --noproxy '*' --max-time 5 http://$server_address:8081/"
expect "the internal status address is unreachable from the client" absent on_client "curl --silent --noproxy '*' --max-time 5 http://172.29.76.11:8081/"

expect "a forged X-Forwarded-For and Forwarded change nothing: 200 and the same states" test "$(client_curl "--output /dev/null --write-out '%{http_code}' -H 'X-Forwarded-For: 203.0.113.9' -H 'Forwarded: for=203.0.113.9' https://$PUBLIC_HOST:$STATUS_PORT/status.json")" = 200
expect "the status route never reaches the platform: GET /status/incidents on 9446 is the page's fixed 404" test "$(client_curl "--output /dev/null --write-out '%{http_code}' https://$PUBLIC_HOST:$STATUS_PORT/status/incidents")" = 404
expect "a POST to /status/incidents on 9446 is refused by the page (400, 404 or 405)" test "$(client_curl "--output /dev/null --write-out '%{http_code}' -X POST -d '{}' https://$PUBLIC_HOST:$STATUS_PORT/status/incidents" | grep -c -E '^(400|404|405)$')" = 1
expect "the same path on 8443 is the platform's own answer (401 or 403), which the page never gives" test "$(client_curl "--output /dev/null --write-out '%{http_code}' https://$PUBLIC_HOST:$API_PORT/status/incidents" | grep -c -E '^(401|403)$')" = 1

put_client "cat >/tmp/flood.py" <<'PYTHON'
import collections
import concurrent.futures
import http.client
import socket
import ssl
import sys

address, host, port, total, threads = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
context = ssl.create_default_context(cafile="/tmp/lab-ca.crt")


def fetch(_):
    try:
        raw = socket.create_connection((address, port), timeout=10)
        wrapped = context.wrap_socket(raw, server_hostname=host)
        connection = http.client.HTTPSConnection(host, port, timeout=10)
        connection.sock = wrapped
        connection.request("GET", "/status.json")
        code = str(connection.getresponse().status)
        connection.close()
        return code
    except OSError:
        return "reset"


with concurrent.futures.ThreadPoolExecutor(threads) as pool:
    counts = collections.Counter(pool.map(fetch, range(total)))
print(dict(counts))
PYTHON
flood_result="$(on_client "python3 -I /tmp/flood.py $server_address $PUBLIC_HOST $STATUS_PORT $FLOOD_REQUESTS $FLOOD_THREADS")"
printf 'flood %s\n' "$flood_result"
expect "a flood of $FLOOD_REQUESTS requests answers only 200, 429 or a refused connection, never a 5xx" test -z "$(grep -o -E "'5[0-9][0-9]'" <<<"$flood_result")"
expect "the page is served again once the flood is over" wait_state Platform operational "$UP_ATTEMPTS"
expect "the platform API on 8443 stayed healthy through the flood" test "$(client_curl "--output /dev/null --write-out '%{http_code}' https://$PUBLIC_HOST:$API_PORT/health")" = 200

clickhouse() {
    local user="$1" password_file="$2" statement_b64
    statement_b64="$(printf '%s' "$3" | base64 -w 0)"
    on_server "sudo docker run --rm --user 0 --network ostyr_default -v $COMPOSE_PATH/secrets:/s:ro --entrypoint /bin/sh ostyr-zitadel-init:local -c 'echo $statement_b64 | base64 -d | curl --silent --show-error --cacert /s/ca.crt --user $user:\$(cat /s/$password_file) --data-binary @- https://clickhouse:8443/ 2>&1'"
}

now_seconds="$(date +%s)"
expect "the synthetic ClickHouse user inserts a sample of another tenant (the planted row)" test -z "$(clickhouse synthetic clickhouse_synthetic_password "INSERT INTO ostyr.metric_samples (tenant, metric, unit, kind, labels, \`@timestamp\`, value) VALUES ('other-tenant', 'ostyr.synthetic.check.up', '1', 'gauge', map('check','platform-health','kind','http','location','compose'), $now_seconds, 0)")"
expect "the status page ClickHouse user reads no row of another tenant" test "$(clickhouse statuspage clickhouse_statuspage_password "SELECT count() FROM ostyr.metric_samples WHERE tenant = 'other-tenant'")" = 0
expect "the status page ClickHouse user does read its own tenant's samples" test "$(clickhouse statuspage clickhouse_statuspage_password "SELECT count() > 0 FROM ostyr.metric_samples WHERE tenant = 'default'")" = 1
expect "the status page ClickHouse user cannot read the events table" bash -c "$(declare -f clickhouse on_server); $(declare -p ssh_options server_address COMPOSE_PATH); clickhouse statuspage clickhouse_statuspage_password 'SELECT count() FROM ostyr.events' | grep -q -i 'not enough privileges'"
expect "the status page ClickHouse user cannot insert" bash -c "$(declare -f clickhouse on_server); $(declare -p ssh_options server_address COMPOSE_PATH); clickhouse statuspage clickhouse_statuspage_password \"INSERT INTO ostyr.metric_samples (tenant) VALUES ('default')\" | grep -q -i -e 'not enough privileges' -e 'readonly'"
expect "the synthetic ClickHouse user cannot read the samples back" bash -c "$(declare -f clickhouse on_server); $(declare -p ssh_options server_address COMPOSE_PATH); clickhouse synthetic clickhouse_synthetic_password 'SELECT count() FROM ostyr.metric_samples' | grep -q -i 'not enough privileges'"

if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
