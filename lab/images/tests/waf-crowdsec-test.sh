#!/usr/bin/env bash
# Usage: lab/images/tests/waf-crowdsec-test.sh <task-id>
# On a booted waf-crowdsec lab (LAB_PROFILE=waf-crowdsec lab/up.sh <task-id>): CrowdSec LAPI and AppSec and Caddy (bouncer modules) listen only where
# the design says, nothing leaves the lab subnet, nothing phones home, the spec collections are installed, and a CRS test request is blocked (403) and
# logged through a hand-written Caddy JSON (the ostyr-waf rendering is T988B). Stopping CrowdSec makes Caddy fail open and log it.
# Caddy's admin API is a Unix socket in a 0700 directory of the caddy user: nobody gets no answer there and nothing listens on 2019. Every DNS name the
# VM asks (systemd-resolved debug log, plus the nft counter on 127.0.0.53) is listed and none may end in crowdsec.net.
# WAF_TEST_EXTRA_LISTENER=1 opens an extra listener, WAF_TEST_OUTSIDE_PROBE=1 makes one outside connection and WAF_TEST_DNS_PROBE=1 resolves a
# crowdsec.net name: each only proves its check bites.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"

readonly CONNECT_TIMEOUT=3
readonly READY_ATTEMPTS=60
readonly READY_DELAY_SECONDS=2
readonly CROWDSEC_ADDRESS=172.29.75.11
readonly KEY_FILE=/etc/ostyr-waf/crowdsec/bouncer.key
readonly LAPI_PORT=8081
readonly APPSEC_PORT=7422
readonly ADMIN_PORT=2019
readonly EXTRA_LISTENER_PORT=9999
readonly OUTSIDE_ADDRESS=1.1.1.1
readonly ALLOWED_PUBLIC_PORTS='22 80 443'
readonly ADMIN_SOCKET=/run/ostyr-waf/caddy-admin.sock
readonly ALLOWED_LOOPBACK_PORTS="$APPSEC_PORT $LAPI_PORT"
readonly DNS_PROBE_NAME=hub-data.crowdsec.net
readonly VISIBILITY_NAME=ostyr-visibility-probe.invalid
readonly EXPECTED_COLLECTIONS='crowdsecurity/appsec-crs-inband crowdsecurity/appsec-generic-rules crowdsecurity/appsec-virtual-patching
crowdsecurity/base-http-scenarios crowdsecurity/caddy crowdsecurity/http-cve crowdsecurity/http-dos crowdsecurity/http-extended-context
crowdsecurity/whitelist-good-actors'
readonly XSS_QUERY='q=%3Cscript%3Ealert(1)%3C/script%3E'
CADDY_CONFIG="$(dirname "${BASH_SOURCE[0]}")/waf-crowdsec-caddy.json"
readonly CADDY_CONFIG

task_id="${1:?usage: waf-crowdsec-test.sh <task-id>}"
lab_state="$(state_dir "$task_id")"
read -r _ waf_user waf_address < <(awk '$1 == "waf"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$waf_address" && -n "$client_address" ]] || die "vms.txt lacks the waf or client VM"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

failures=0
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

waf() {
    ssh -n "${ssh_options[@]}" "$waf_user@$waf_address" "$@"
}

waf_stdin() {
    ssh "${ssh_options[@]}" "$waf_user@$waf_address" "$@"
}

client() {
    ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"
}

wait_for() {
    local attempt
    for ((attempt = 0; attempt < READY_ATTEMPTS; attempt++)); do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep "$READY_DELAY_SECONDS"
    done
    return 1
}

lapi_ready() {
    waf sudo cscli lapi status
}

appsec_ready() {
    waf "curl --silent --output /dev/null --max-time $CONNECT_TIMEOUT http://$CROWDSEC_ADDRESS:$APPSEC_PORT/"
}

caddy_serves() {
    test "$(client "curl --silent --output /dev/null --max-time $CONNECT_TIMEOUT --write-out '%{http_code}' http://$waf_address/")" = 200
}

client_status() {
    client "curl --silent --output /dev/null --max-time $CONNECT_TIMEOUT --write-out '%{http_code}' 'http://$waf_address/?$1'"
}

listener_ports() {
    local scope="$1" filter
    if [[ "$scope" == public ]]; then
        filter='$4 !~ /^(127\.|172\.29\.75\.11:|\[::1\])/'
    else
        filter='$4 ~ /^(127\.0\.0\.1|172\.29\.75\.11|\[::1\]):/ && $4 !~ /:53$/'
    fi
    waf "sudo ss -H -l -n -t | awk '$filter {n = split(\$4, parts, \":\"); print parts[n]}' | sort -un | tr '\n' ' '"
}

outside_listeners_ok() {
    local port seen=" "
    for port in $(listener_ports public); do
        [[ " $ALLOWED_PUBLIC_PORTS " == *" $port "* ]] || return 1
        seen="$seen$port "
    done
    [[ "$seen" == *" 22 "* && "$seen" == *" 80 "* ]]
}

collections_exact() {
    test "$(waf "sudo cscli collections list -o raw | awk -F, 'NR > 1 {print \$1}' | sort | tr '\n' ' '")" = "$(tr '\n' ' ' <<<"$EXPECTED_COLLECTIONS" | sed 's/  */ /g')"
}

port_closed_from_client() {
    ! client "nc -z -w $CONNECT_TIMEOUT $waf_address $1"
}

phone_home_absent() {
    waf "! sudo grep -q online_client /etc/crowdsec/config.yaml && ! sudo test -e /etc/crowdsec/online_api_credentials.yaml && \
        ! sudo cscli capi status >/dev/null 2>&1 && \
        test \"\$(systemctl is-enabled crowdsec-hubupdate.timer 2>&1)\" = masked && ! systemctl list-timers --all --no-legend | grep -qi crowdsec && \
        ! grep -rqi crowdsec /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly 2>/dev/null"
}

admin_socket_closed_to_others() {
    waf "test \"\$(sudo stat -c '%a %U' /run/ostyr-waf)\" = '700 caddy' && sudo test -S $ADMIN_SOCKET && \
        ! sudo -u nobody curl --silent --max-time $CONNECT_TIMEOUT --unix-socket $ADMIN_SOCKET --output /dev/null http://localhost/config/ && \
        ! curl --silent --max-time $CONNECT_TIMEOUT --output /dev/null http://127.0.0.1:$ADMIN_PORT/config/"
}

queried_names() {
    waf "sudo journalctl -u systemd-resolved --since '$dns_since' --no-pager -o cat | sed -n 's/.*Looking up RR for \\([^ ]*\\) IN.*/\\1/p' | tr 'A-Z' 'a-z' | sort -u"
}

dns_names_clean() {
    local names
    names="$(queried_names)"
    log "dns names asked: $(tr '\n' ' ' <<<"$names")"
    log "dns queries seen on 127.0.0.53: $(waf "sudo nft list counter inet ostyr_waf dns_queries" | grep -o 'packets [0-9]*')"
    grep -qx "$VISIBILITY_NAME" <<<"$names" && ! grep -q 'crowdsec\.net' <<<"$names"
}

egress_clean() {
    waf "sudo nft list counter inet ostyr_waf egress_outside | grep -q 'packets 0 '"
}

alert_logged() {
    waf "sudo cscli alerts list -o raw | grep -q 'anomaly score block: xss'"
}

blocked_and_logged() {
    test "$(client_status "$XSS_QUERY")" = 403 && wait_for alert_logged
}

fail_open_and_logged() {
    local status
    waf sudo systemctl stop crowdsec
    status="$(client_status "$XSS_QUERY")"
    waf sudo systemctl start crowdsec
    log "request with crowdsec stopped: $status"
    [[ "$status" == 200 ]] && waf "sudo grep -q 'appsec component unavailable' /var/log/caddy/caddy.log"
}

gateway="${waf_address%.*}.1"
dns_since="$(waf "date '+%Y-%m-%d %H:%M:%S'")"
waf "sudo resolvectl log-level debug"
waf "getent hosts $VISIBILITY_NAME || true"
waf "sudo ip route replace default via $gateway"
waf sudo systemctl restart crowdsec
wait_for waf sudo systemctl is-active --quiet crowdsec || die "crowdsec did not start"
wait_for lapi_ready || die "LAPI did not answer"
wait_for appsec_ready || die "AppSec did not answer"
waf "sudo install -m 640 -o caddy -g caddy /dev/null /var/log/caddy/caddy.log && sudo cscli alerts delete --all"
waf_stdin "sudo install -d -m 755 /etc/caddy && sudo tee /etc/caddy/caddy.json >/dev/null" <"$CADDY_CONFIG"
waf sudo systemctl restart caddy
wait_for caddy_serves || die "caddy did not serve"

if [[ "${WAF_TEST_EXTRA_LISTENER:-0}" == 1 ]]; then
    waf "sudo systemd-run --unit ostyr-extra-listener nc -l -p $EXTRA_LISTENER_PORT"
fi
if [[ "${WAF_TEST_DNS_PROBE:-0}" == 1 ]]; then
    waf "getent hosts $DNS_PROBE_NAME || true"
fi
if [[ "${WAF_TEST_OUTSIDE_PROBE:-0}" == 1 ]]; then
    waf "nc -z -w $CONNECT_TIMEOUT $OUTSIDE_ADDRESS 443 || echo 'outside probe refused'"
fi

check "caddy is a real file with the crowdsec and appsec modules" waf "test -f /usr/bin/caddy && ! test -L /usr/bin/caddy && \
    /usr/bin/caddy list-modules | grep -q '^http.handlers.appsec' && /usr/bin/caddy list-modules | grep -q '^http.handlers.crowdsec'"
check "collections are exactly the spec list" collections_exact
check "phone-home absences (online_client, capi credentials, capi status, hub timer, cron)" phone_home_absent
log "tcp listeners outside loopback: $(listener_ports public)"
log "tcp listeners on loopback: $(listener_ports loopback)"
check "outside listeners are within 22 80 443 and include ssh and http" outside_listeners_ok
check "loopback listeners are AppSec and LAPI only (no 2019)" test "$(listener_ports loopback)" = "$ALLOWED_LOOPBACK_PORTS "
for port in "$LAPI_PORT" "$APPSEC_PORT" "$ADMIN_PORT" 8080 6060; do
    check "client cannot reach tcp $port" port_closed_from_client "$port"
done
check "bouncer key file is 0440 root:caddy with no newline, local credentials are root 0600, no key in the unit environment" waf \
    "test \"\$(sudo stat -c '%a %U:%G' $KEY_FILE)\" = '440 root:caddy' && test \"\$(sudo stat -c '%a %U' /etc/crowdsec/local_api_credentials.yaml)\" = '600 root' && \
    test \"\$(sudo tail -c 1 $KEY_FILE | wc -l)\" = 0 && ! test -e /etc/caddy/crowdsec.env && ! sudo cat /proc/\$(systemctl show -p MainPID --value caddy)/environ | grep -q CROWDSEC_API_KEY"
check "crowdsec listens on dummy0 $CROWDSEC_ADDRESS, never on loopback" waf "ip -4 addr show dummy0 | grep -q 'inet $CROWDSEC_ADDRESS/32' && ! curl --silent --max-time $CONNECT_TIMEOUT --output /dev/null http://127.0.0.1:$LAPI_PORT/"
check "the key never reaches a caddy log" waf \
    "! sudo grep -rqF -f $KEY_FILE /var/log/caddy /var/log/auth.log && ! sudo journalctl --no-pager | sudo grep -qF -f $KEY_FILE"
check "a benign request is served" test "$(client_status 'q=hello')" = 200
check "a CRS test request gets 403 and an AppSec event is logged" blocked_and_logged
check "admin API is a 0700 caddy-owned Unix socket: nobody gets no answer, 2019 is closed" admin_socket_closed_to_others
check "no connection left the lab subnet (nft counter)" egress_clean
check "no crowdsec.net name was asked and the DNS log sees names (port 53 on 127.0.0.53)" dns_names_clean
check "crowdsec stopped: request served (fail open) and caddy logged it" fail_open_and_logged
((failures == 0)) || die "$failures check(s) failed"
log "all waf-crowdsec checks passed"
