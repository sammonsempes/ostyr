#!/usr/bin/env bash
# Usage: intel-proof.sh <ca-file> <nats-box image> <work-dir>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users; <work-dir> must be
# reachable by uid 61199, so not under /root, with 1 GiB free; needs python3 and openssl, installs jq when it is missing)
# Live proof of the intel service (R01TI5) on a stack whose intel-feeds/ is empty. No vendor is contacted and the keys are TEST keys written here: a lab copy of fetch-feeds.sh reaches a
# local TLS server that serves the 194 265-row archive of make-threatfox-zips.py, two OTX pages and a Feodo list (otx.json is fetched, never loaded). Prints "name value" lines for the caller to compare.
# Cut in the VM copy only, put back at the end, with the service recreated from compose.yaml: the two round intervals (3600 to 85 s for the feeds and 60 s for the match: equal short ones can meet at every round, while the feed round makes the dictionary again), the heartbeat age (5100 to 150 s) and the times of the stack watch (to 60 s).
# INTEL_PROOF_WATCH=0 leaves out the stack watch. Every wait is a capped poll.
set -uo pipefail
umask 022

readonly CA="${1:?usage: intel-proof.sh <ca-file> <nats-box image> <work-dir>}"
readonly IMAGE="${2:?usage: intel-proof.sh <ca-file> <nats-box image> <work-dir>}"
readonly WORK="${3:?usage: intel-proof.sh <ca-file> <nats-box image> <work-dir>}"
readonly BASE=https://localhost:18443
readonly INTEL=ostyr-intel-1
readonly SETTINGS=config/intel.yaml
readonly FEEDS_FILE=config/intel-feeds.yaml
readonly WATCH_FILE=config/stack-watch.yaml
readonly FEEDS=intel-feeds
readonly LAB_FETCH=fetch-feeds-lab.sh
readonly CURL_WRAPPER=/usr/local/bin/ostyr-curl-intel
readonly WEBHOOK=secrets/oncall_discord_webhook
readonly TEST_ABUSECH_KEY=PROOFKEYabusech51170
readonly TEST_OTX_KEY=PROOFKEYotx51170
readonly PATTERN="$WORK/pattern"
readonly ATTEMPTS=120
readonly PAUSE=2
readonly TOLD_INTEL='\\nintel: (unhealthy|not steady|no container) for '
readonly SAMPLE_ROUNDS=600
readonly SERVER_SECONDS=5400
readonly STEADY_ROUNDS=60
readonly CONTROL_ROUNDS=15
readonly LISTED=198.51.100.201
readonly UNLISTED=198.51.100.202
readonly PRIVATE=10.0.0.5
readonly RULE=intel.retro_match.ip
since=1970-01-01T00:00:00Z
server=""

# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

rm -rf "$WORK"
install -d -m 0755 "$WORK" "$WORK/keep" "$WORK/archives"
cp -p "$SETTINGS" "$FEEDS_FILE" "$WATCH_FILE" "$WORK/keep/"
cp -p "$WEBHOOK" "$WORK/keep/webhook"

put_back() {
    [[ -z "$server" ]] || kill "$server" 2>/dev/null
    cat "$WORK/keep/intel.yaml" >"$SETTINGS"
    cat "$WORK/keep/intel-feeds.yaml" >"$FEEDS_FILE"
    cat "$WORK/keep/stack-watch.yaml" >"$WATCH_FILE"
    cat "$WORK/keep/webhook" >"$WEBHOOK"
    sed -i '/ discord.com # ostyr intel proof$/d' /etc/hosts
    rm -rf "$LAB_FETCH" "$CURL_WRAPPER" secrets/abusech_auth_key secrets/otx_api_key /run/ostyr-fetch-feeds "${FEEDS:?}"/*
    docker compose --profile passkey up -d --no-deps intel >/dev/null 2>&1 </dev/null
}
trap put_back EXIT

clean_log() {
    docker logs --since "$since" "$INTEL" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'
}

from_now() {
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    sleep 1
}

logged() {
    for _ in $(seq 1 "${2:-$ATTEMPTS}"); do
        if [[ "$(clean_log | grep -c -E -e "$1")" -gt 0 ]]; then
            printf 1
            return 0
        fi
        sleep "$PAUSE"
    done
    printf 0
}

last_line() {
    clean_log | grep -E -e "$1" | tail -n 1 | sed 's/^[^ ]* *//' | cut -c1-420
}

compose() {
    docker compose --profile passkey "$@" </dev/null
}

cut_up() {
    compose -f compose.yaml -f "$WORK/override.yaml" up -d --no-deps intel >/dev/null 2>&1
}

health() {
    docker inspect --format '{{.State.Health.Status}}' "$INTEL"
}

wait_health() {
    local value=none
    for _ in $(seq 1 "$ATTEMPTS"); do
        value="$(health)"
        [[ "$value" != "$1" ]] || break
        sleep "$PAUSE"
    done
    printf '%s' "$value"
}

wait_serving() {
    local value=none
    for _ in $(seq 1 "$ATTEMPTS"); do
        value="$(docker inspect --format '{{.State.Health.Status}}' "$1")"
        [[ "$value" != healthy ]] || return 0
        sleep "$PAUSE"
    done
    return 1
}

as_user() {
    printf 'user = "%s:%s"\n' "$1" "$(cat "secrets/clickhouse_$1_password")" \
        | docker run --rm -i --network ostyr_default -v "$PWD/$CA:/ca.crt:ro" "$IMAGE" curl -sS --max-time 60 --cacert /ca.crt --config - --data-binary "$2" 'https://clickhouse:8443/?database=ostyr' 2>/dev/null
}

stored() {
    as_user reader "SELECT feed, count() FROM iocs_v2 FINAL WHERE expires_at > now() GROUP BY feed ORDER BY feed FORMAT TSV" | tr '\t\n' '= ' | sed 's/ $//'
}

sql() {
    compose exec -T postgres psql -X -U postgres -d ostyr -At -F ' ' -c "$1" 2>/dev/null
}

nats_admin() {
    docker run --rm --network ostyr_default -v "$PWD/$CA:/ca.crt:ro" "$IMAGE" nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin --password "$(cat secrets/nats_admin_password)" "$@" 2>&1
}

event_json() {
    printf '{"@timestamp":"%s","ecs":{"version":"8.11"},"event":{"id":"%s","kind":"event","category":["network"],"type":["connection"]},"source":{"ip":"192.0.2.77"},"destination":{"ip":"%s"},"host":{"name":"%s"},"tenant":"%s"}' \
        "$(date -u -d '-3 hours' +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$4"
}

hits_of() {
    grep -c -a -F -f "$PATTERN" || true
}

# starts_seen <rounds>: how often Docker started the container again in that many pauses, "stopped" when it does not run at the end, "replaced" when it is another container or somebody started it.
starts_seen() {
    local before after
    before="$(docker inspect --format '{{.RestartCount}} {{.Id}}' "$INTEL")"
    for _ in $(seq 1 "$1"); do
        sleep "$PAUSE"
    done
    after="$(docker inspect --format '{{.RestartCount}} {{.Id}}' "$INTEL")"
    if [[ "$(docker inspect --format '{{.State.Running}}' "$INTEL")" != true ]]; then
        printf 'stopped'
    elif [[ "${before#* }" == "${after#* }" && "${after%% *}" -ge "${before%% *}" ]]; then
        printf '%s' "$((${after%% *} - ${before%% *}))"
    else
        printf 'replaced'
    fi
}

audit_text() {
    docker run --rm -v ostyr_intelstate:/s:ro "$IMAGE" cat /s/audit.log
}

audit_count() {
    audit_text | grep -c -E -e "$1"
}

send_hup() {
    docker kill -s HUP "$INTEL" >/dev/null
}

# keep_feeds <name>...: only these feeds of the shipped file, in its order; reload_feeds then applies it.
keep_feeds() {
    python3 -I - "$WORK/feeds-60.yaml" "$FEEDS_FILE" "$@" <<'PY'
import sys
source, target, keep = sys.argv[1], sys.argv[2], sys.argv[3:]
text = open(source).read()
head, rest = text.split("feeds:\n", 1)
body, tail = rest.split("clickhouse:\n", 1)
blocks = ["  - name: " + part for part in body.split("  - name: ")[1:]]
local = "  - name: local\n    format: csv\n    path: /var/lib/ostyr-intel-feeds/local.csv\n    mapping:\n      value: indicator\n      ioc_type: kind\n    default_confidence: 90\n    tlp: green\n    ttl_seconds: 604800\n"
chosen = [block for block in blocks + [local] if block.split("\n")[0].split(": ")[1] in keep]
open(target, "w").write(head + "feeds:\n" + "".join(chosen) + "clickhouse:\n" + tail)
PY
}

round_after_reload() {
    from_now
    send_hup
    logged 'config.*reload|intel round (done|failed)' >/dev/null
    from_now
    logged 'intel round (done|failed)' >/dev/null
    from_now
    logged 'intel round (done|failed)' >/dev/null
}

peak_bytes() {
    cat "/sys/fs/cgroup/system.slice/docker-$(docker inspect --format '{{.Id}}' "$INTEL").scope/memory.peak"
}

milliseconds() {
    printf '%s' "$(($(date +%s%N) / 1000000))"
}

printf '== 1. no feed file, no key\n'
printf 'cold_running %s\n' "$(docker inspect --format '{{.State.Running}}' "$INTEL")"
printf 'cold_restarts %s\n' "$(docker inspect --format '{{.RestartCount}}' "$INTEL")"
for feed in threatfox feodo; do
    printf 'cold_missing_%s %s\n' "$feed" "$(logged "intel feed failed.*feed=\"?$feed\"?" 10)"
done
printf 'cold_round %s\n' "$(last_line 'intel round failed')"
printf 'cold_health_line %s\n' "$(last_line 'intel health changed')"
printf 'cold_probe %s\n' "$(docker inspect --format '{{range .State.Health.Log}}{{.Output}}{{"\n"}}{{end}}' "$INTEL" | grep -v '^$' | tail -n 1)"
printf 'cold_health %s\n' "$(health)"
printf 'cold_age_seconds %s\n' "$(($(date +%s) - $(date -d "$(docker inspect --format '{{.State.StartedAt}}' "$INTEL")" +%s)))"
printf 'feeds_dir %s\n' "$(stat -c '%a %u:%g' "$FEEDS")"
printf 'intel_mounts %s\n' "$(docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$INTEL" | sort | xargs)"
printf 'feeds_mount_rw %s\n' "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/ostyr-intel-feeds"}}{{.RW}}{{end}}{{end}}' "$INTEL")"
printf 'limits %s\n' "$(docker inspect --format '{{.Config.User}} {{.HostConfig.Memory}} {{.Config.StopTimeout}} {{.Config.Healthcheck.StartPeriod}}' "$INTEL")"

printf '== 2. the cut intervals, and the fetch\n'
sed -i 's/^interval_seconds: 3600$/interval_seconds: 85/' "$SETTINGS"
sed '/^retro:/,$s/^  interval_seconds: 3600$/  interval_seconds: 60/' "$FEEDS_FILE" >"$WORK/feeds-60.yaml"
cat "$WORK/feeds-60.yaml" >"$FEEDS_FILE"
cat >"$WORK/override.yaml" <<'YAML'
services:
  intel:
    healthcheck:
      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "file-age", "/run/ostyr-heartbeat/intel", "150"]
      interval: 5s
      timeout: 5s
      retries: 3
      start_period: 1s
YAML
command -v jq >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y jq >/dev/null 2>&1
python3 -I "${BASH_SOURCE[0]%/*}/make-threatfox-zips.py" "$WORK/archives" full >/dev/null
find "$WORK/archives" -type f ! -name 'full_copy.*' -delete
python3 -I - "$WORK" <<'PY'
import datetime, json, sys
work = sys.argv[1]
now = datetime.datetime.now(datetime.timezone.utc)


def pulse(number, days):
    stamp = (now - datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000000")
    address = "203.0.113.%d" % (200 + number)
    entry = {"id": number, "indicator": address, "type": "IPv4", "created": stamp[:19], "content": "", "title": "", "description": "", "expiration": None, "is_active": 1, "role": None}
    return {"id": "%024x" % number, "name": "pulse %d" % number, "description": "", "author_name": "lab", "modified": stamp, "created": stamp, "revision": 1, "tlp": "white", "public": 1,
            "adversary": "", "indicators": [entry], "tags": [], "targeted_countries": [], "malware_families": [], "attack_ids": [], "references": [], "industries": []}


open(work + "/otx-1", "w").write(json.dumps([pulse(1, 0), pulse(2, 6)]))
open(work + "/otx-2", "w").write(json.dumps([pulse(3, 20)]))
day = now.strftime("%Y-%m-%d")
open(work + "/feodo", "w").write('# Feodo Tracker lab copy\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
                                 + "".join('"%s 01:02:03","203.0.113.%d","443","online","%s","QakBot"\n' % (day, host, day) for host in (101, 102, 103)))
PY
(
    cd "$WORK" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=lab-intel-ca -keyout ca.key -out ca.crt 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj /CN=lab -keyout server.key -out server.csr 2>/dev/null
    printf 'subjectAltName=DNS:threatfox-api.abuse.ch,DNS:feodotracker.abuse.ch,DNS:otx.alienvault.com,DNS:discord.com\n' >server.ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 2 -extfile server.ext -out server.crt 2>/dev/null
    chmod 0644 ca.crt
)
cat >"$WORK/server.py" <<'PY'
import http.server, json, ssl, sys, time

work = sys.argv[1]
PIECES = 40


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *arguments):
        pass

    def answer(self, body, pause=0):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        step = len(body) // PIECES + 1
        for start in range(0, len(body), step):
            self.wfile.write(body[start:start + step])
            self.wfile.flush()
            time.sleep(pause)

    def do_GET(self):
        host = self.headers["Host"]
        open(work + "/requests", "a").write(host + "\n")
        if host.startswith("feodotracker"):
            self.answer(open(work + "/feodo", "rb").read())
        elif host.startswith("threatfox"):
            self.answer(open(work + "/archives/full_copy.zip", "rb").read(), 0.1)
        else:
            second = "&page=2" in self.path
            page = {"results": json.load(open(work + ("/otx-2" if second else "/otx-1"))), "count": 3, "previous": None,
                    "next": None if second else "https://" + host + self.path + "&page=2"}
            self.answer(json.dumps(page).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        open(work + "/posts", "a").write(body.decode() + "\n")
        self.send_response(204)
        self.end_headers()


server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(work + "/server.crt", work + "/server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
: >"$WORK/posts"
: >"$WORK/requests"
timeout "$SERVER_SECONDS" python3 -I "$WORK/server.py" "$WORK" &
server=$!
cat >"$CURL_WRAPPER" <<WRAP
#!/bin/bash
exec /usr/bin/curl --resolve threatfox-api.abuse.ch:443:127.0.0.1 --resolve feodotracker.abuse.ch:443:127.0.0.1 --resolve otx.alienvault.com:443:127.0.0.1 --cacert $WORK/ca.crt "\$@"
WRAP
chmod 0755 "$CURL_WRAPPER"
sed -e "s|^readonly CURL=.*|readonly CURL=$CURL_WRAPPER|" -e '/^run_feed fetch_osv /d' -e '/^run_feed fetch_kev$/d' -e '/^run_feed fetch_epss$/d' -e '/^run_feed fetch_urlhaus$/d' fetch-feeds.sh >"$LAB_FETCH"
chmod 0755 "$LAB_FETCH"
printf 'lab_fetch_differs_by_lines %s\n' "$(diff fetch-feeds.sh "$LAB_FETCH" | grep -c '^[<>]')"

fetch() {
    env -i PATH=/usr/bin:/bin "$PWD/$LAB_FETCH" >>"$WORK/fetch.log" 2>&1 </dev/null
    printf '%s' "$?"
}

install -m 0600 /dev/null "$PATTERN"
printf '%s\n%s\n' "$TEST_ABUSECH_KEY" "$TEST_OTX_KEY" >"$PATTERN"
for secret in intel_pg_password clickhouse_intelload_password clickhouse_intelread_password; do
    printf '%s\n' "$(cat "secrets/$secret")" >>"$PATTERN"
done
printf 'pattern %s empty=%s mode=%s\n' "$(grep -c . "$PATTERN")" "$(grep -c '^$' "$PATTERN")" "$(stat -c '%a %u' "$PATTERN")"

printf '== 3. no key: feodo alone\n'
cut_up
printf 'keyless_fetch_exit %s\n' "$(fetch)"
printf 'keyless_files %s\n' "$(find "$FEEDS" -type f -printf '%f\n' | sort | xargs)"
printf 'keyless_health_with_both %s\n' "$(wait_health unhealthy)"
keep_feeds feodo
round_after_reload
printf 'feodo_alone_round %s\n' "$(last_line 'intel round')"
printf 'feodo_alone_health %s\n' "$(wait_health healthy)"
printf 'feodo_alone_reload_audited %s\n' "$(audit_count 'config.reload')"
# A new start first: Docker never starts a container again once it got a signal through "docker kill", a SIGHUP included, so the reload above would hide a crash from the count.
compose restart intel >/dev/null 2>&1
printf 'steady_first_health %s\n' "$(wait_health healthy)"
printf 'restarts_after_first_healthy %s\n' "$(starts_seen "$STEADY_ROUNDS")"
printf 'health_after_steady %s\n' "$(health)"
(
    sleep "$((PAUSE * 2))"
    kill -KILL "$(docker inspect --format '{{.State.Pid}}' "$INTEL")"
) &
printf 'restarts_control %s\n' "$(starts_seen "$CONTROL_ROUNDS")"
wait "$!"

printf '== 4. test keys: three files fetched, two feeds loaded\n'
install -m 0600 /dev/null secrets/abusech_auth_key
install -m 0600 /dev/null secrets/otx_api_key
printf '%s\n' "$TEST_ABUSECH_KEY" >secrets/abusech_auth_key
printf '%s\n' "$TEST_OTX_KEY" >secrets/otx_api_key
sample_processes() {
    for _ in $(seq 1 "$SAMPLE_ROUNDS"); do
        ps -eo pid,user,args >>"$WORK/samples"
        [[ ! -e "$WORK/stop-sampling" ]] || return 0
        sleep 0.1
    done
}
: >"$WORK/samples"
sample_processes &
sampler=$!
rm -rf /run/ostyr-fetch-feeds
printf 'keyed_fetch_exit %s\n' "$(fetch)"
: >"$WORK/stop-sampling"
wait "$sampler"
printf 'keyed_files %s\n' "$(find "$FEEDS" -type f -printf '%f\n' | sort | xargs)"
printf 'keyed_pin %s\n' "$([[ "sha256 $(sha256sum "$FEEDS/threatfox.csv" | cut -d' ' -f1)" == "$(head -n 1 "$FEEDS/threatfox.pin")" ]] && printf equal || printf differs)"
printf 'keyed_rows %s\n' "$(grep -c -v '^#' "$FEEDS/threatfox.csv")"
printf 'keyed_hosts %s\n' "$(sort "$WORK/requests" | uniq -c | xargs)"
cat "$WORK/feeds-60.yaml" >"$FEEDS_FILE"
from_now
started="$(milliseconds)"
compose restart intel >/dev/null 2>&1
printf 'full_round_done %s\n' "$(logged 'intel round done')"
printf 'full_round_ms_from_restart %s\n' "$(($(milliseconds) - started))"
clean_log | grep -E 'intel feed (read|failed)' | tail -n 2 | sed 's/^[^ ]* *//' | cut -c1-260
printf 'full_round %s\n' "$(last_line 'intel round')"
printf 'full_health %s\n' "$(wait_health healthy)"
printf 'full_stored %s\n' "$(stored)"
printf 'full_live_rows %s\n' "$(as_user reader 'SELECT count() FROM iocs_v2 FINAL WHERE expires_at > now()')"
printf 'full_otx %s\n' "$(as_user reader "SELECT count() FROM iocs_v2 WHERE feed = 'otx' OR value IN ('203.0.113.201', '203.0.113.202', '203.0.113.203')")"
from_now
logged 'intel round done' >/dev/null
printf 'full_peak_bytes %s\n' "$(peak_bytes)"
printf 'full_oom %s\n' "$(docker inspect --format '{{.State.OOMKilled}} {{.RestartCount}}' "$INTEL")"

printf '== 5. stop during a round\n'
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
compose restart intel >/dev/null 2>&1
sleep 3
printf 'stop_busy_round_was_running %s\n' "$([[ "$(clean_log | grep -c -E 'intel round (done|failed)')" == 0 ]] && printf 1 || printf 0)"
started="$(milliseconds)"
compose stop intel >/dev/null 2>&1
printf 'stop_busy_ms %s\n' "$(($(milliseconds) - started))"
printf 'stop_busy_state %s\n' "$(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$INTEL")"
printf 'stop_busy_round_ended %s\n' "$(clean_log | grep -c 'intel round done')"

printf '== 6. a local feed: refresh, then the match\n'
keep_feeds feodo local
printf 'indicator,kind\n%s,ipv4\n198.51.100.210,ipv4\n10.0.0.0/8,cidr\n' "$LISTED" >"$FEEDS/local.csv"
from_now
cut_up
printf 'local_round_done %s\n' "$(logged 'intel round done')"
local_rows() { as_user reader "SELECT value FROM iocs_v2 FINAL WHERE feed = 'local' AND expires_at > now() ORDER BY value FORMAT TSV" | xargs; }
printf 'local_rows %s\n' "$(local_rows)"
printf 'indicator,kind\n%s,ipv4\n198.51.100.211,ipv4\n10.0.0.0/8,cidr\n' "$LISTED" >"$FEEDS/local.csv"
from_now
logged 'intel round done' >/dev/null
from_now
logged 'intel round done' >/dev/null
printf 'refreshed_rows %s\n' "$(local_rows)"
printf 'alerts_before %s\n' "$(sql "select count(*) from alerts where rule_id like 'intel%'")"
for row in "ti5-1 $LISTED listed-host default" "ti5-2 $UNLISTED unlisted-host default" "ti5-3 $PRIVATE private-host default" "ti5-4 $LISTED other-tenant-host other"; do
    read -r id address host tenant <<<"$row"
    nats_admin pub "events.$tenant" "$(event_json "$id" "$address" "$host" "$tenant")" >/dev/null
done
for _ in $(seq 1 300); do
    [[ "$(sql "select count(*) from alerts where rule_id = '$RULE'")" == 0 ]] || break
    sleep "$PAUSE"
done
for _ in $(seq 1 "$ATTEMPTS"); do
    [[ "$(as_user reader "SELECT count() FROM events WHERE destination.ip IN ('$LISTED','$UNLISTED','$PRIVATE')")" != 4 ]] || break
    sleep "$PAUSE"
done
printf 'events_stored %s\n' "$(as_user reader "SELECT tenant, count() FROM events WHERE destination.ip IN ('$LISTED','$UNLISTED','$PRIVATE') GROUP BY tenant ORDER BY tenant FORMAT TSV" | tr '\t\n' '= ')"
printf 'alert_rows %s\n' "$(sql "select tenant, rule_id, severity, host_name from alerts where rule_id like 'intel%'")"
install -m 0600 /dev/null "$WORK/analyst"
lab_login_header lab-analyst "$CA" "$BASE" "$WORK/analyst"
printf 'alerts_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK/analyst" -o "$WORK/alerts.json" -w '%{http_code}' "$BASE/alerts?limit=100")"
rm -f "$WORK/analyst"
printf 'alerts_api %s\n' "$(python3 -I - "$WORK/alerts.json" "$RULE" <<'PY'
import json, sys


def walk(node):
    if isinstance(node, dict):
        if node.get("rule_id") == sys.argv[2]:
            yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


for alert in walk(json.load(open(sys.argv[1]))):
    summary = alert["summary"] if isinstance(alert["summary"], dict) else json.loads(alert["summary"])
    print(alert["rule_id"], summary["indicator"], summary["feed"], summary["matched_ip"], summary["tlp"])
PY
)"
from_now
logged 'retro round done' >/dev/null
from_now
logged 'retro round done' >/dev/null
printf 'alerts_after_two_rounds %s\n' "$(sql "select count(*) from alerts where rule_id like 'intel%'")"
from_now
started="$(milliseconds)"
compose stop intel >/dev/null 2>&1
printf 'stop_idle_ms %s\n' "$(($(milliseconds) - started))"
printf 'stop_idle_state %s\n' "$(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$INTEL")"
cut_up
logged 'retro round done' >/dev/null
printf 'resumed %s\n' "$(logged ' resumed' 5)"
printf 'alerts_after_restart %s\n' "$(sql "select count(*) from alerts where rule_id like 'intel%'")"

printf '== 7. PostgreSQL, then ClickHouse stopped (heartbeat age cut to 150 s)\n'
printf 'before_stops %s\n' "$(wait_health healthy)"
from_now
compose stop postgres >/dev/null 2>&1
printf 'postgres_stopped_health %s\n' "$(wait_health unhealthy)"
printf 'postgres_stopped_class %s\n' "$(last_line 'health changed')"
compose start postgres >/dev/null 2>&1
wait_serving ostyr-postgres-1
printf 'postgres_back_health %s\n' "$(wait_health healthy)"
from_now
compose stop clickhouse >/dev/null 2>&1
printf 'clickhouse_stopped_health %s\n' "$(wait_health unhealthy)"
printf 'clickhouse_stopped_class %s\n' "$(clean_log | grep 'intel health changed' | tail -n 1 | sed 's/^[^ ]* *//')"
compose start clickhouse >/dev/null 2>&1
wait_serving ostyr-clickhouse-1
printf 'clickhouse_back_health %s\n' "$(wait_health healthy)"
mv "$FEEDS/feodo.csv" "$WORK/feodo.csv"
from_now
printf 'missing_feed_class %s\n' "$(logged 'intel health changed.*to="?feed_failed')"
compose stop clickhouse >/dev/null 2>&1
printf 'missing_feed_then_clickhouse_class %s\n' "$(logged 'intel health changed.*from="?feed_failed"? to="?stored_unreadable')"
compose start clickhouse >/dev/null 2>&1
wait_serving ostyr-clickhouse-1
mv "$WORK/feodo.csv" "$FEEDS/feodo.csv"
printf 'after_both_health %s\n' "$(wait_health healthy)"

printf '== 8. hostile feed files, one round each; feodo loads beside each of them\n'
hostile() {
    from_now
    logged 'intel round (done|failed)' >/dev/null
    from_now
    logged 'intel round (done|failed)' >/dev/null
    printf 'hostile_%s feodo_read=%s state=%s %s\n' "$1" "$(clean_log | grep -c -E 'intel feed read.*feed="?feodo')" "$(docker inspect --format '{{.State.Running}}/{{.State.OOMKilled}}/{{.RestartCount}}' "$INTEL")" \
        "$(last_line 'intel feed (failed|read).*feed="?local')"
    clean_log | grep -E 'intel feed (failed|read).*feed="?local' | hits_of | sed "s/^/hostile_${1}_secret_hits /"
    rm -f "$FEEDS/local.csv"
}
printf 'indicator,kind\n0.0.0.0/0,cidr\n%s,ipv4\n' "$LISTED" >"$FEEDS/local.csv"
hostile too_broad
printf 'too_broad_not_stored %s\n' "$(as_user reader "SELECT count() FROM iocs_v2 FINAL WHERE value LIKE '0.0.0.0%' OR value LIKE '::%'")"
rm -f "$FEEDS/local.csv"
truncate -s 1G "$FEEDS/local.csv"
hostile one_gib
{ printf 'indicator,kind\n'; yes x; } 2>/dev/null | head -c 268435456 >"$FEEDS/local.csv"
printf 'x_lines_bytes %s\n' "$(stat -c %s "$FEEDS/local.csv")"
hostile x_lines
mkfifo "$FEEDS/local.csv"
hostile fifo
ln -s /run/secrets/intel_pg_password "$FEEDS/local.csv"
hostile symlink
printf 'hostile_peak_bytes %s\n' "$(peak_bytes)"

printf '== 9. a feeds file that names another tenant, or the loader as the reader, is refused\n'
refused_reload() {
    local before
    before="$(audit_count '"denied"')"
    send_hup
    sleep 5
    printf 'refused_%s audited=%s running=%s\n' "$1" "$(($(audit_count '"denied"') - before))" "$(docker inspect --format '{{.State.Running}}' "$INTEL")"
}
keep_feeds feodo
cp "$FEEDS_FILE" "$WORK/feodo-only.yaml"
sed -i 's/^\( *\)tenant: default$/\1tenant: other/' "$FEEDS_FILE"
refused_reload both_tenants
cat "$WORK/feodo-only.yaml" >"$FEEDS_FILE"
sed -i '/^retro:/,$s/^\( *\)tenant: default$/\1tenant: other/' "$FEEDS_FILE"
refused_reload reader_tenant
cat "$WORK/feodo-only.yaml" >"$FEEDS_FILE"
sed -i -e 's/^    user: intelread$/    user: intelload/' -e 's/clickhouse_intelread_password/clickhouse_intelload_password/' "$FEEDS_FILE"
refused_reload reader_is_loader
cat "$WORK/feodo-only.yaml" >"$FEEDS_FILE"
send_hup
sleep 5
printf 'reload_after_refusals %s\n' "$(audit_text | tail -n 1 | grep -c '"denied"')"
printf 'health_after_refusals %s\n' "$(wait_health healthy)"

if [[ "${INTEL_PROOF_WATCH:-1}" == 1 ]]; then
    printf '== 10. the stack watch tells a stopped intel (its times cut to 60 s)\n'
    printf '127.0.0.1 discord.com # ostyr intel proof\n' >>/etc/hosts
    printf '1234567890/FAKEtoken_intel_proof' >"$WEBHOOK"
    sed -i -e 's/^\([a-z_]*_after_seconds\): .*/\1: 60/' "$WATCH_FILE"
    printf 'ca_file: %s/ca.crt\n' "$WORK" >>"$WATCH_FILE"
    for _ in $(seq 1 "$ATTEMPTS"); do
        [[ ! -s "$WORK/posts" ]] || break
        sleep "$PAUSE"
    done
    sleep 90
    printf 'watch_posts_before %s intel=%s\n' "$(grep -c . "$WORK/posts")" "$(grep -c -E "$TOLD_INTEL" "$WORK/posts")"
    compose stop intel >/dev/null 2>&1
    for _ in $(seq 1 "$((ATTEMPTS * 2))"); do
        ! grep -q -E "$TOLD_INTEL" "$WORK/posts" || break
        sleep "$PAUSE"
    done
    printf 'watch_told %s\n' "$(grep -E "$TOLD_INTEL" "$WORK/posts" | head -n 1 | cut -c1-300)"
fi

printf '== 11. no secret text anywhere\n'
printf 'positive_control %s\n' "$(printf 'x %s y\nx %s y\n' "$TEST_OTX_KEY" "$(cat secrets/clickhouse_intelload_password)" | hits_of)"
printf 'sampled_rounds_saw_keyed_curl %s\n' "$(grep -c -e '--config -' "$WORK/samples" | awk '{print ($1 >= 1)}')"
mapfile -t containers < <(docker ps -aq)
{ for id in "${containers[@]}"; do docker logs "$id" 2>&1; done; } | hits_of | sed 's/^/secret_logs /'
docker inspect "${containers[@]}" | hits_of | sed 's/^/secret_inspect /'
compose config | hits_of | sed 's/^/secret_config /'
journalctl --no-pager -a 2>/dev/null | hits_of | sed 's/^/secret_journal /'
audit_text | hits_of | sed 's/^/secret_audit /'
hits_of <"$WORK/samples" | sed 's/^/secret_ps /'
hits_of <"$WORK/fetch.log" | sed 's/^/secret_fetch_log /'
cat "$FEEDS"/* 2>/dev/null | hits_of | sed 's/^/secret_feeds /'
docker save ostyr-platform:local | python3 -I -c '
import gzip, sys, tarfile
needles = [line.encode() for line in open(sys.argv[1]).read().splitlines()]
control = b"/usr/local/bin/ostyr-intel"[1:]
found = seen = files = 0
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
    for member in archive:
        if member.isfile():
            data = archive.extractfile(member).read()
            data = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
            files += 1
            seen += control in data
            found += sum(needle in data for needle in needles)
print("secret_image", found, "control", int(seen > 0), "members", files)
' "$PATTERN"
printf 'containers_scanned %s\n' "${#containers[@]}"
printf 'proof_end 1\n'
