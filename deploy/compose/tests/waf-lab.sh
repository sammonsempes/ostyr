#!/usr/bin/env bash
# Usage: deploy/compose/tests/waf-lab.sh <task-id>
# Live proof of the WAF in front of the platform and the web UI. Needs the v0-pair lab (LAB_PROFILE=v0-pair lab/up.sh <task-id>), `server` holding the compose stack
# installed by compose-lab.sh (COMPOSE_LAB_VM=server) with the public name lab.example, and `client` as the off-host peer. Prints "ok" or "FAIL" per check.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
readonly TESTS_DIR REPO_DIR
readonly PUBLIC_HOST=lab.example
readonly API_PORT=8443
readonly WEB_PORT=9443
readonly PASSKEY_PORT=9445
readonly PASSKEY_BACKEND=172.29.73.11:8443
readonly BAD_CODE=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
readonly WAF_API_ADDRESS=172.29.71.10
readonly WAF_PASSKEY_ADDRESS=172.29.73.10
readonly LOGIN_ATTEMPTS=20
readonly REAPPLY_ATTEMPTS=40
readonly REAPPLY_PAUSE_SECONDS=2
readonly COMPOSE_PATH=/srv/ostyr-lab/compose
readonly WAF_AUDIT=/var/lib/ostyr-waf/audit/waf-audit.log

task_id="${1:?usage: waf-lab.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_address="$(awk '$1 == "server" {print $3}' "$lab_state/vms.txt")"
client_address="$(awk '$1 == "client" {print $3}' "$lab_state/vms.txt")"
failures=0
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

on_server() {
    ssh -n "${ssh_options[@]}" "ubuntu@$server_address" "$@"
}

on_client() {
    ssh -n "${ssh_options[@]}" "ubuntu@$client_address" "$@"
}

compose() {
    on_server "cd $COMPOSE_PATH && sudo docker compose --profile passkey $*"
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

container_of() {
    compose "ps -q $1" | tr -d '\r'
}

in_namespace() {
    local service="$1" pid
    shift
    pid="$(on_server "sudo docker inspect -f '{{.State.Pid}}' $(container_of "$service")")"
    on_server "sudo nsenter -t $pid -n $*"
}

client_curl() {
    on_client "curl --silent --noproxy '*' --cacert /tmp/lab-ca.crt --resolve $PUBLIC_HOST:$API_PORT:$server_address --resolve $PUBLIC_HOST:$WEB_PORT:$server_address --resolve $PUBLIC_HOST:$PASSKEY_PORT:$server_address $*"
}

file_tail() {
    on_server "sudo docker cp $(container_of "$1"):$2 - | tr -d '\0' | tail -n $3"
}

has_via() {
    grep -qi '^via: [0-9.]* Caddy' <<<"$1" && grep -q '^HTTP/[12.]* 200' <<<"$1"
}

audit_names_client_and_waf() {
    grep -q "$client_address" <<<"$1" && grep -q "$WAF_API_ADDRESS" <<<"$1" && ! grep -q '1\.2\.3\.4' <<<"$1" && ! grep -q '5\.6\.7\.8' <<<"$1"
}

has_refusal() {
    grep -q -e denied -e refused <<<"$1"
}

both_served() {
    [[ "$1" == 200 && "$2" == 200 ]]
}

applied_in_place() {
    [[ "$1" == 1 && "$2" == "$3" ]]
}

ssh "${ssh_options[@]}" "ubuntu@$server_address" "sudo cat $COMPOSE_PATH/secrets/ca.crt" | ssh "${ssh_options[@]}" "ubuntu@$client_address" 'cat >/tmp/lab-ca.crt'

listeners="$(in_namespace waf "ss -ltnH" | awk '$4 !~ /^127.0.0.11:/ {print $4}' | sed 's/.*://' | sort -un | xargs)"
printf 'info waf listeners: %s\n' "$listeners"
expect "the waf namespace listens on exactly 80, 443, 7422, 8443, 9443, 9445 and 9446, never 2019" test "$listeners" = "80 443 7422 8443 9443 9445 9446"
expect "the AppSec server of the waf listens on the loopback only" test "$(in_namespace waf "ss -ltnH" | awk '$4 ~ /:7422$/ {print $4}' | xargs)" = 127.0.0.1:7422
expect "the waf namespace has no UDP listener (Docker's own DNS at 127.0.0.11 aside)" test -z "$(in_namespace waf 'ss -lunH' | grep -v '127.0.0.11:' || true)"

api_headers="$(client_curl "-D - -o /dev/null https://$PUBLIC_HOST:$API_PORT/health" | tr -d '\r')"
printf '%s\n' "$api_headers"
expect "the API answers 200 through the WAF to the off-host client with a Via marker" has_via "$api_headers"
web_headers="$(client_curl "-D - -o /dev/null https://$PUBLIC_HOST:$WEB_PORT/login" | tr -d '\r')"
expect "the web UI answers 200 through the WAF with a Via marker" has_via "$web_headers"
expect "the WAF sends no alt-svc header" absent grep -qi '^alt-svc' <<<"$api_headers"

expect "docker compose port prints 127.0.0.1:18443 for the platform" test "$(compose 'port platform 8443')" = "127.0.0.1:18443"
expect "docker compose port prints 127.0.0.1:19443 for the web UI" test "$(compose 'port web 9443')" = "127.0.0.1:19443"
expect "docker compose port prints 0.0.0.0:8443, 0.0.0.0:9443 and 0.0.0.0:9445 for the waf and no host port (:0) for passkeyenrol" test "$(compose 'port waf 8443')/$(compose 'port waf 9443')/$(compose 'port waf 9445')/$(compose 'port passkeyenrol 8443')" = "0.0.0.0:8443/0.0.0.0:9443/0.0.0.0:9445/:0"
expect "the host listens on 127.0.0.1 only for 18443 and 19443" test "$(on_server "sudo ss -ltnH | awk '{print \$4}' | grep -E ':(18443|19443)\$' | sort | xargs")" = "127.0.0.1:18443 127.0.0.1:19443"
expect "the platform answers on its loopback port from the server" on_server "sudo curl --silent --noproxy '*' --fail --cacert $COMPOSE_PATH/secrets/ca.crt https://localhost:18443/health >/dev/null"
expect "the web UI answers on its loopback port from the server" on_server "sudo curl --silent --noproxy '*' --fail --cacert $COMPOSE_PATH/secrets/ca.crt https://localhost:19443/login >/dev/null"
expect "the loopback break-glass ports are not reachable from the client" absent on_client "curl --silent --noproxy '*' --max-time 5 -k https://$server_address:18443/health"

rendered="$(on_server "sudo docker cp $(container_of wafapply):/var/lib/ostyr-waf/out/caddy.json - | tr -d '\0'")"
expect "no Caddy listener and no rendered route names 7443" absent grep -q 7443 <<<"$listeners$rendered"

for service in waf wafapply platform web postgres passkeyenrol; do
    expect "ip_forward is 0 in the $service namespace" test "$(in_namespace "$service" 'cat /proc/sys/net/ipv4/ip_forward')" = 0
done
for target in "postgres 5432" "clickhouse 8443" "nats 4222"; do
    read -r name port <<<"$target"
    address="$(on_server "sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $(container_of "$name")" | awk '{print $1}')"
    expect "the waf namespace cannot connect to $name at $address:$port" absent in_namespace waf "timeout 4 bash -c 'exec 3<>/dev/tcp/$address/$port'"
done

forged="$(client_curl "-H 'Forwarded: for=1.2.3.4' -H 'X-Forwarded-For: 5.6.7.8' -H 'Authorization: Bearer forged' -o /dev/null -w '%{http_code}' https://$PUBLIC_HOST:$API_PORT/alerts")"
expect "a forged Forwarded and X-Forwarded-For through the WAF on the API path get 401" test "$forged" = 401
api_audit="$(file_tail platform /var/lib/ostyr/audit.log 6)"
printf 'info API path audit tail (forwarded_by is the waf address):\n%s\n' "$(tail -n 2 <<<"$api_audit" | cut -c1-400)"
expect "the API audit names the client address and the waf address as forwarder, never the forged addresses" audit_names_client_and_waf "$api_audit"

passkey_status() {
    client_curl "-o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'Forwarded: for=203.0.113.9' -H 'X-Forwarded-For: 203.0.113.9' --data '{\"tenant\":\"default\",\"code\":\"$BAD_CODE\"}' https://$PUBLIC_HOST:$PASSKEY_PORT/enrol/start"
}

audit_names_client_only() {
    grep -q "$client_address" <<<"$1" && grep -q "$WAF_PASSKEY_ADDRESS" <<<"$1" && ! grep -q '203\.113\.9' <<<"$1"
}

passkey_headers="$(client_curl "-D - -o /dev/null https://$PUBLIC_HOST:$PASSKEY_PORT/enrol" | tr -d '\r')"
expect "the enrolment page answers 200 through the WAF on 9445 with a Via marker" has_via "$passkey_headers"
expect "a wrong code through the WAF on 9445 is 400 with forged Forwarded and X-Forwarded-For headers" test "$(passkey_status)" = 400
passkey_audit="$(file_tail passkeyenrol /var/lib/ostyr-passkey-enrol/audit.log 6)"
printf 'info passkey audit tail:\n%s\n' "$(tail -n 2 <<<"$passkey_audit" | cut -c1-400)"
expect "the enrolment audit names the client address and the waf address as forwarder, never the forged address" audit_names_client_only "$passkey_audit"
expect "the host's route_localnet is 0 so 127.0.0.1 is no path to a container" test "$(on_server 'sysctl -n net.ipv4.conf.all.route_localnet')" = 0
for target in "172.29.71.11 8443" "172.29.72.11 9443" "172.29.71.10 8443" "172.29.72.10 9443"; do
    read -r address port <<<"$target"
    expect "the passkeyenrol namespace cannot connect to $address:$port on the other WAF networks" absent in_namespace passkeyenrol "timeout 4 bash -c 'exec 3<>/dev/tcp/$address/$port'"
done

start_attempt() {
    local jar="$1" csrf
    csrf="$(sed -n 's/.*data-csrf="\([^"]*\)".*/\1/p' <<<"$("$2" "-c $jar https://$PUBLIC_HOST:$WEB_PORT/login")" | head -n 1)"
    "$2" "-b $jar -c $jar -o /dev/null -w '%{http_code}' -H 'X-CSRF-Token: $csrf' -H 'Content-Type: application/json' -H 'Forwarded: for=9.9.9.9' --data '{\"username\":\"nobody\"}' https://$PUBLIC_HOST:$WEB_PORT/login/passkey/start"
}

server_curl() {
    on_server "sudo curl --silent --noproxy '*' --cacert $COMPOSE_PATH/secrets/ca.crt --resolve $PUBLIC_HOST:$API_PORT:$server_address --resolve $PUBLIC_HOST:$WEB_PORT:$server_address $*"
}

statuses=""
for _ in $(seq "$LOGIN_ATTEMPTS"); do
    statuses+="$(start_attempt /tmp/lab-jar client_curl) "
done
printf 'info %s failed logins from the client (UI path): %s\n' "$LOGIN_ATTEMPTS" "$statuses"
expect "twenty failed logins from the client through the WAF end in 429" grep -q 429 <<<"$statuses"
own="$(start_attempt /tmp/lab-own-jar-$$ server_curl)"
printf "info server own status: %s\n" "$own"
expect "the server's own address still gets 200 on a login start while the client is limited" test "$own" = 200
printf 'info web audit tail (UI path):\n%s\n' "$(file_tail web /var/lib/ostyr/web-audit.log 2 | cut -c1-400)"

on_client "sudo ip route replace 172.29.63.0/24 via $server_address; sudo ip route replace 172.29.71.0/24 via $server_address; sudo ip route replace 172.29.73.0/24 via $server_address"
for backend in 172.29.63.10:9443 172.29.71.11:8443 $PASSKEY_BACKEND; do
    expect "the client routed through the server cannot reach the backend $backend" absent on_client "curl --silent --noproxy '*' --max-time 6 -k -o /dev/null https://$backend/health"
done
on_client "sudo ip route del 172.29.63.0/24; sudo ip route del 172.29.71.0/24; sudo ip route del 172.29.73.0/24"

routes="$COMPOSE_PATH/secrets/waf/routes.yaml"
started_before="$(on_server "sudo docker inspect -f '{{.State.StartedAt}}' $(container_of waf) $(container_of wafapply)" | tr '\n' ' ')"
routes_before="$(on_server "sudo md5sum $routes")"
on_server "sudo cp -p $routes /tmp/routes.keep && sudo sed 's/interval_seconds: 10/interval_seconds: 20/' /tmp/routes.keep | sudo tee $routes.new >/dev/null && sudo chmod 0644 $routes.new && sudo mv $routes.new $routes"
applied=0
for _ in $(seq "$REAPPLY_ATTEMPTS"); do
    if [[ "$(file_tail wafapply "$WAF_AUDIT" 40 | grep -c applied || true)" -ge 2 ]]; then
        applied=1
        break
    fi
    sleep "$REAPPLY_PAUSE_SECONDS"
done
printf 'info waf audit tail:\n%s\n' "$(file_tail wafapply "$WAF_AUDIT" 2 | cut -c1-300)"
started_after="$(on_server "sudo docker inspect -f '{{.State.StartedAt}}' $(container_of waf) $(container_of wafapply)" | tr '\n' ' ')"
expect "a routes change renamed into place is applied without a restart of either container" applied_in_place "$applied" "$started_before" "$started_after"
on_server "sudo sed 's#certificate_file: /etc/ostyr-waf/routes/front.crt#certificate_file: /etc/ostyr-waf/routes/upstream-ca.crt#' $routes | sudo tee $routes.bad >/dev/null && sudo chmod 0644 $routes.bad && sudo mv $routes.bad $routes"
refusal=""
for _ in $(seq "$REAPPLY_ATTEMPTS"); do
    refusal="$(file_tail wafapply "$WAF_AUDIT" 5)"
    if has_refusal "$refusal"; then
        break
    fi
    sleep "$REAPPLY_PAUSE_SECONDS"
done
printf 'info audit after the bad tls section:\n%s\n' "$(tail -n 2 <<<"$refusal" | cut -c1-300)"
expect "a bad tls section is refused in the audit" has_refusal "$refusal"
expect "the old routes keep being served whole after the bad tls section" both_served "$(client_curl "-o /dev/null -w '%{http_code}' https://$PUBLIC_HOST:$API_PORT/health")" "$(client_curl "-o /dev/null -w '%{http_code}' https://$PUBLIC_HOST:$WEB_PORT/login")"
on_server "sudo cp -p /tmp/routes.keep $routes.restore && sudo mv $routes.restore $routes"
expect "the routes file is restored byte for byte" test "$(on_server "sudo md5sum $routes")" = "$routes_before"

printf '%s check(s) failed\n' "$failures"
exit "$((failures != 0))"
