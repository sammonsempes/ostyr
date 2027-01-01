#!/bin/bash
# Run as root on an ubuntu-docker VM: GET /health/database over a real PostgreSQL 16 that is stopped, paused, restarted and given an ended certificate (R01AV10C).
# Usage: live-database-health.sh <bin-dir with ostyr-platform, ostyr-auth and ostyr-web-ui> [ostyr-platform of another commit, whose pages are compared]
set -uo pipefail
BIN=$1
OTHER=${2:-}
IMAGE=postgres:16@sha256:dd2bf3ce2dc83a81674cf7f217fcfd8a5009a4b325dda5b843bfee82a06cff6f
WORK=$(mktemp -d)
PIDS=""
trap 'kill $PIDS 2>/dev/null; docker unpause ostyr-pg >/dev/null 2>&1; docker rm -f -v ostyr-pg >/dev/null 2>&1; rm -rf "$WORK"' EXIT
umask 077
failures=0
PORT=18443
WEB=19443
U=http://127.0.0.1:$PORT
ROUTE=$U/health/database
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
at_most() { if ((10#$3 <= $2)); then echo "PASS $1: $3 (at most $2)"; else echo "FAIL $1: $3, at most $2"; failures=$((failures + 1)); fi; }
at_least() { if ((10#$3 >= $2)); then echo "PASS $1: $3 (at least $2)"; else echo "FAIL $1: $3, at least $2"; failures=$((failures + 1)); fi; }

mkdir "$WORK/pki" "$WORK/ca"
cat >"$WORK/ca.cnf" <<EOT
[ca]
default_ca = lab
[lab]
dir = $WORK/ca
new_certs_dir = $WORK/ca
database = $WORK/ca/index
serial = $WORK/ca/serial
default_md = sha256
policy = any
unique_subject = no
x509_extensions = leaf
[any]
commonName = supplied
[leaf]
subjectAltName = IP:127.0.0.1
basicConstraints = critical,CA:FALSE
EOT
: >"$WORK/ca/index"
echo 01 >"$WORK/ca/serial"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=lab-ca -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=lab-server -keyout "$WORK/pki/server.key" -out "$WORK/server.csr" 2>/dev/null
sign() { openssl ca -batch -notext -config "$WORK/ca.cnf" -cert "$WORK/ca.pem" -keyfile "$WORK/ca.key" -in "$WORK/server.csr" -out "$1" -startdate "$2" -enddate "$3" 2>/dev/null; }
sign "$WORK/good.crt" "$(date -u -d '-1 day' +%Y%m%d%H%M%SZ)" "$(date -u -d '+7 days' +%Y%m%d%H%M%SZ)"
sign "$WORK/ended.crt" "$(date -u -d '-3 days' +%Y%m%d%H%M%SZ)" "$(date -u -d '-1 hour' +%Y%m%d%H%M%SZ)"
install -m 0600 "$WORK/pki/server.key" "$WORK/web.key"
cp "$WORK/good.crt" "$WORK/pki/server.crt"
chown -R 999:999 "$WORK/pki"
chmod 0755 "$WORK" "$WORK/pki"

openssl rand -hex 16 | tr -d '\n' >"$WORK/pg.password"
printf 'POSTGRES_PASSWORD=%s\nPOSTGRES_USER=ostyr\nPOSTGRES_DB=ostyr\n' "$(cat "$WORK/pg.password")" >"$WORK/pg.env"
docker rm -f -v ostyr-pg >/dev/null 2>&1
docker run -d --name ostyr-pg --env-file "$WORK/pg.env" -p 127.0.0.1:15432:5432 -v "$WORK/pki:/pki:ro" "$IMAGE" -c ssl=on -c ssl_cert_file=/pki/server.crt \
    -c ssl_key_file=/pki/server.key -c max_connections=200 -c log_connections=on -c log_statement=all >/dev/null || exit 1
sql() { docker exec -i ostyr-pg psql -h 127.0.0.1 -U ostyr -d ostyr -qtAX "$@"; }
reload_pg() { check config-reload t "$(sql -c 'SELECT pg_reload_conf()')"; }
pg_up() { for _ in $(seq 1 120); do docker exec ostyr-pg pg_isready -q -h 127.0.0.1 && break; sleep 0.5; done; }
pg_up
queries() { docker logs ostyr-pg 2>&1 | grep -c 'statement: SELECT 1$'; }

cat >"$WORK/pg.yaml" <<EOT
host: 127.0.0.1
port: 15432
database: ostyr
user: ostyr
password_file: $WORK/pg.password
ca_file: $WORK/ca.pem
EOT
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
PASSWORD='Lab-Admin-Pass-1'
USERPASS='Lab-User-Pass-123'
secret=$($AUTH <<<"bootstrap admin $PASSWORD" | awk '$1 == "secret" {print $2}')
CODE=$($AUTH <<<"totp $secret")
coproc AP { $AUTH; }
echo "login admin $PASSWORD 127.0.0.1 $CODE" >&"${AP[1]}"
read -r -t 30 -u "${AP[0]}" _ admin_token
echo "create $admin_token alice $USERPASS analyst" >&"${AP[1]}"
read -r -t 30 -u "${AP[0]}" created
check create-alice ok "$created"
exec {AP[1]}>&-
module() {
    cat >"$WORK/module.yaml.new" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "alerts, cases, cmdb"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  rate_max_requests: $1
EOT
    mv "$WORK/module.yaml.new" "$WORK/module.yaml"
}
module 30
cat >"$WORK/web.yaml" <<EOT
listen: 127.0.0.1:$WEB
tls:
  certificate: $WORK/good.crt
  key: $WORK/web.key
api:
  base_url: $U
  timeout_seconds: 10
audit_file: $WORK/web-audit.log
EOT
timeout 1h "$BIN/ostyr-web-ui" "$WORK/web.yaml" >"$WORK/web.log" 2>&1 &
WEB_PID=$!
PIDS=$WEB_PID
start() {
    timeout 1h "$1" "$WORK/module.yaml" >"$WORK/$2.log" 2>&1 &
    PLATFORM=$!
    PIDS="$WEB_PID $PLATFORM"
    for _ in $(seq 1 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
    curl -s -o /dev/null "$U/health" || { echo "FAIL start"; tail -n 5 "$WORK/$2.log"; exit 1; }
}

# Each call of `from` takes the next loopback address, so the request limit of one address never answers for the route.
SOURCE=0
from() { SOURCE=$((SOURCE + 1)); ADDRESS="127.0.$((10 + SOURCE / 200)).$((1 + SOURCE % 200))"; }
: >"$WORK/bodies"
line() {
    from
    word=$(curl -s --interface "$ADDRESS" -w ' %{http_code} %{time_total}' "$ROUTE")
    echo "${word%% *}" >>"$WORK/bodies"
    alive=$(curl -s -o /dev/null -w '%{http_code}' "$U/health")
    [[ "$alive" == 200 ]] || { echo "FAIL health: $alive"; failures=$((failures + 1)); }
    CODE_NOW=$(awk '{print $2}' <<<"$word")
}
# until_code <name> <code> <most seconds>: asks each second, prints each change with its time
until_code() {
    local begun last="" i
    begun=$(date +%s%N)
    for i in $(seq 1 "$3"); do
        line
        [[ "$word" == "$last" ]] || printf '  %s t=%s ms: %s, /health %s\n' "$1" "$((($(date +%s%N) - begun) / 1000000))" "$word" "$alive"
        last=$word
        [[ "$CODE_NOW" == "$2" ]] && break
        sleep 1
    done
    check "$1" "$2" "$CODE_NOW"
}
# The platform's own sockets to PostgreSQL, none of docker's
sockets() { ss -Htnp "( dport = :15432 )" | grep -c ostyr-platform; }
changes() { echo "$(grep -c 'the database does not answer' "$WORK/platform.log") $(grep -c 'the database answers again' "$WORK/platform.log")"; }

pages() {
    local page
    for page in /login /alerts /cases /assets; do printf '%s=%s ' "$page" "$(curl -s -b "$WORK/jar" --cacert "$WORK/ca.pem" --max-time 30 -o "$WORK/page" -w '%{http_code}' "https://127.0.0.1:$WEB$page")"; done
    grep -oiE 'health|SELECT 1' "$WORK/page" | sort -u
}
sign_in() {
    rm -f "$WORK/jar"
    csrf=$(curl -s -c "$WORK/jar" --cacert "$WORK/ca.pem" "https://127.0.0.1:$WEB/login" | grep -oE 'name="csrf[a-z_]*" value="[^"]*"' | head -n 1)
    field=$(cut -d'"' -f2 <<<"$csrf")
    value=$(cut -d'"' -f4 <<<"$csrf")
    check web-login 303 "$(curl -s -b "$WORK/jar" -c "$WORK/jar" --cacert "$WORK/ca.pem" -H "Origin: https://127.0.0.1:$WEB" -o /dev/null -w '%{http_code}' \
        --data-urlencode "$field=$value" --data-urlencode "username=alice" --data-urlencode "password=$USERPASS" --data-urlencode 'totp_code=' "https://127.0.0.1:$WEB/login")"
}
if [[ -n "$OTHER" ]]; then
    echo "--- the pages of the other commit"
    module 100000
    start "$OTHER" other
    check other-has-no-route 401 "$(curl -s -o /dev/null -w '%{http_code}' "$ROUTE")"
    sign_in
    OTHER_UP=$(pages)
    docker stop -t 5 ostyr-pg >/dev/null
    OTHER_DOWN=$(pages)
    docker start ostyr-pg >/dev/null
    pg_up
    echo "  up: $OTHER_UP"
    echo "  stopped: $OTHER_DOWN"
    kill "$PLATFORM"
    timeout 60 tail --pid="$PLATFORM" -f /dev/null
    module 30
fi
start "$BIN/ostyr-platform" platform
sign_in
TOKEN=$(curl -s -X POST -H 'content-type: application/json' -d "{\"username\":\"alice\",\"password\":\"$USERPASS\"}" "$U/auth/login" | jq -r .token)

echo "--- database up"
until_code up 200 1
echo "  headers and body:"
from
curl -s -i --interface "$ADDRESS" "$ROUTE" | sed 's/^/    /'
echo
check first-good-answer-has-no-line "0 0" "$(changes)"
UP_PAGES=$(pages)
echo "  pages: $UP_PAGES"

echo "--- attack 1: one stranger for a minute, then clients that leave at once"
sleep 11
before=$(queries)
end=$((SECONDS + 60))
sent=0
: >"$WORK/codes"
while ((SECONDS < end && sent < 100000)); do curl -s -o /dev/null -w '%{http_code}\n' --interface 127.0.9.9 "$ROUTE" >>"$WORK/codes"; sent=$((sent + 1)); done
echo "  $sent requests: $(sort "$WORK/codes" | uniq -c | tr -s ' \n' ' ')"
at_most queries-in-a-minute-under-the-limit 7 "$(($(queries) - before))"
at_least limited-requests 1 "$(grep -c 429 "$WORK/codes")"
echo "  the limit raised to 100000 by a live reload: only the route's own bound is left"
module 100000
kill -HUP "$(pgrep -P "$PLATFORM")"
sleep 11
before=$(queries)
end=$((SECONDS + 60))
sent=0
: >"$WORK/codes"
while ((SECONDS < end && sent < 100000)); do curl -s -o /dev/null -w '%{http_code}\n' --interface 127.0.9.9 "$ROUTE" >>"$WORK/codes"; sent=$((sent + 1)); done
echo "  $sent requests: $(sort "$WORK/codes" | uniq -c | tr -s ' \n' ' ')"
check none-limited 0 "$(grep -c 429 "$WORK/codes")"
at_most queries-in-a-minute 7 "$(($(queries) - before))"
at_least queries-in-a-minute 6 "$(($(queries) - before))"
sleep 11
before=$(queries)
for i in $(seq 1 400); do
    exec 9<>"/dev/tcp/127.0.0.1/$PORT" && printf 'GET /health/database HTTP/1.1\r\nHost: x\r\n\r\n' >&9
    exec 9>&-
done
sleep 1
at_least queries-of-400-clients-that-left 1 "$(($(queries) - before))"
at_most queries-of-400-clients-that-left 2 "$(($(queries) - before))"
sleep 11

echo "--- attack 2: paused"
line
docker pause ostyr-pg >/dev/null
until_code paused 503 20
sleep 12
for i in 1 2 3; do
    from
    curl -s -o /dev/null --interface "$ADDRESS" "$ROUTE" &
    ASKED=$!
    sleep 1
    check "connections-during-frozen-query-$i" 1 "$(sockets)"
    wait "$ASKED"
    sleep 0.5
    check "connections-after-frozen-query-$i" 0 "$(sockets)"
    sleep 9
done
docker unpause ostyr-pg >/dev/null
until_code released 200 20
check lines-after-pause "1 1" "$(changes)"

echo "--- stopped, started"
docker stop -t 5 ostyr-pg >/dev/null
until_code stopped 503 20
DOWN_PAGES=$(pages)
echo "  pages: $DOWN_PAGES"
[[ -z "$OTHER" ]] || { check pages-stopped-as-the-other-commit "$OTHER_DOWN" "$DOWN_PAGES"; check pages-up-as-the-other-commit "$OTHER_UP" "$UP_PAGES"; }
echo "--- the first two requests after a silence longer than 20 s"
docker start ostyr-pg >/dev/null
pg_up
until_code started 200 20
docker stop -t 5 ostyr-pg >/dev/null
sleep 25
for i in 1 2; do from; curl -s --interface "$ADDRESS" -o /dev/null -w '%{http_code}\n' "$ROUTE" >"$WORK/pair-$i" & PAIR="${PAIR:-} $!"; done
wait $PAIR
check two-after-a-silence "503 503" "$(cat "$WORK/pair-1") $(cat "$WORK/pair-2")"
docker start ostyr-pg >/dev/null
pg_up
until_code restarted 200 20
check pages-after "$UP_PAGES" "$(pages)"

echo "--- attack 3: ended certificate"
cp "$WORK/ended.crt" "$WORK/pki/server.crt"
reload_pg
until_code ended 503 20
grep 'the database does not answer' "$WORK/platform.log" | tail -n 1 | sed 's/^/  /'
cp "$WORK/good.crt" "$WORK/pki/server.crt"
reload_pg
until_code renewed 200 20

echo "--- attack 4: every permit of the modules held"
tables=$(sql -c "SELECT string_agg(format('%I.%I', schemaname, tablename), ', ') FROM pg_tables WHERE schemaname = 'public'")
sql -c "BEGIN; LOCK TABLE $tables IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(25); COMMIT" >/dev/null &
sleep 2
HOLD=""
for spec in "alerts 8" "cases 8" "assets 4"; do
    set -- $spec
    for i in $(seq 1 "$2"); do curl -s -o /dev/null --interface 127.0.8.1 -H "Authorization: Bearer $TOKEN" "$U/$1" & HOLD="$HOLD $!"; done
done
sleep 2
for path in alerts cases assets; do check "$path-pool-full" 429 "$(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.8.2 -H "Authorization: Bearer $TOKEN" "$U/$path")"; done
sleep 7
before=$(queries)
line
check health-with-every-permit-held 200 "$CODE_NOW"
check a-new-query-was-made 1 "$(($(queries) - before))"
wait $HOLD

echo "--- whole run"
echo "  bodies: $(sort "$WORK/bodies" | uniq -c | tr -s ' \n' ' ')"
check only-the-two-bodies '{"status":"database"} {"status":"ok"}' "$(sort -u "$WORK/bodies" | tr '\n' ' ' | sed 's/ $//')"
check a-line-per-change "4 4" "$(changes)"
grep -E 'the database (does not answer|answers again)' "$WORK/platform.log" | sed 's/^/  /'
check audit-lines-of-the-route 0 "$(grep -c 'health/database' "$WORK/audit.log")"
check method-head 401 "$(curl -s -I -o /dev/null -w '%{http_code}' --interface 127.0.8.3 "$ROUTE")"
check no-password-in-the-log 0 "$(grep -cF "$(cat "$WORK/pg.password")" "$WORK/platform.log")"
sleep 2
echo "  sessions left: $(sql -c "SELECT pid, application_name, state, backend_start, left(query, 60) FROM pg_stat_activity WHERE usename = 'ostyr' AND pid <> pg_backend_pid()")"
check platform-sockets-left 0 "$(sockets)"
echo "failures: $failures"
exit "$((failures > 0))"
