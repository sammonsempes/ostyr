#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, one stage per call: live-service.remote.sh <setup|A|B|C-down|C-up|D-start|D-down|D-up> (driven by live-service.sh).
set -euo pipefail

readonly DIR=/tmp/t989b
readonly CA=/etc/ostyr-lab/ca.pem
readonly CH_URL=https://datastore.lab.test:8443
readonly S3_URL=https://datastore.lab.test:3910
readonly CURL_CONNECT_TIMEOUT=5
readonly CURL_MAX_TIME=60
readonly WAIT_POLLS=150
readonly WAIT_SECONDS=2
readonly FLOOD_OBJECTS=10100
readonly FLOOD_PARALLEL=16
readonly BIG_ROWS=600000
readonly BIG_ACCOUNTS=5000
readonly BIG_DAYS=28
readonly BIG_PAIRS=35000
readonly POLL_LOAD_ATTEMPTS=4000

cd "$DIR"
stage="${1:?stage}"
month="$(date -u +%Y-%m)"
fail() { printf 'FAIL %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok %s\n' "$1"; }

admin_password() { sudo sed -n 's/^CLICKHOUSE_PASSWORD=//p' /etc/ostyr-lab/datastore.env; }
pg_password() { sudo sed -n 's/^POSTGRES_PASSWORD=//p' /etc/ostyr-lab/datastore.env; }
ch() {
    curl -sS --fail --connect-timeout "$CURL_CONNECT_TIMEOUT" --max-time "$CURL_MAX_TIME" --cacert "$CA" -u "ostyr:$(admin_password)" "$CH_URL/" --data-binary "$1"
}
chw() {
    curl -sS --fail --connect-timeout "$CURL_CONNECT_TIMEOUT" --max-time "$CURL_MAX_TIME" --cacert "$CA" -u "cost_writer:$(cat ch.password)" "$CH_URL/" --data-binary "$1"
}
pg() {
    PGPASSWORD="$(pg_password)" psql "host=datastore.lab.test port=5432 user=ostyr dbname=ostyr sslmode=verify-full sslrootcert=$CA" --tuples-only --no-align --quiet -c "$1"
}
s3put() {
    curl -sS --fail --connect-timeout "$CURL_CONNECT_TIMEOUT" --max-time "$CURL_MAX_TIME" --cacert "$CA" --aws-sigv4 "aws:amz:garage:s3" \
        --user "$(sudo cat /etc/ostyr-lab/s3-access-key):$(sudo cat /etc/ostyr-lab/s3-secret-key)" -T "$2" "$S3_URL/ostyr/$1" >/dev/null
}
export -f s3put
export CA S3_URL CURL_CONNECT_TIMEOUT CURL_MAX_TIME

header='BilledCost,BillingCurrency,BillingAccountId,ChargePeriodStart,ServiceName,Tags'
csv_one() { printf '%s\n%s,USD,%s,%s-%sT00:00:00Z,compute,\n' "$header" "$1" "$2" "$month" "$3" >"$4"; }

rounds() { grep -c 'round done' service.log || true; }
wait_rounds() {
    local wanted="$1" polls
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        [[ "$(rounds)" -ge "$wanted" ]] && return 0
        sleep "$WAIT_SECONDS"
    done
    fail "fewer than $wanted rounds in the log"
}
field() { grep 'round done' service.log | sed -n "$1p" | grep -o " $2 [0-9]*" | head -n 1 | sed 's/^ //' | cut -d' ' -f2; }
expect() { [[ "$2" == "$3" ]] || fail "$1: got '$2', wanted '$3'"; ok "$1 = $3"; }
start_service() {
    : >service.log
    ./ostyr-cost service.yaml >/dev/null 2>service.log </dev/null &
    echo $! >service.pid
}
stop_service() {
    local pid polls
    pid="$(cat service.pid)"
    kill -TERM "$pid"
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep "$WAIT_SECONDS"
    done
    set +e
    wait "$pid"
    exit_code=$?
    set -e
}

reset_state() {
    ch 'DROP DATABASE IF EXISTS t989b SYNC'
    pg 'DROP TABLE IF EXISTS cloud_cost_objects, cloud_cost_cursors, cloud_cost_seen, cloud_cost_rotation CASCADE'
    pg "DELETE FROM alerts WHERE tenant = 'acme'" || true
    ch 'CREATE DATABASE t989b'
    ch 'DROP USER IF EXISTS cost_writer'
    ch "CREATE USER cost_writer IDENTIFIED WITH sha256_password BY '$(cat ch.password)'"
    ch 'GRANT SELECT, INSERT, ALTER DELETE, CREATE DATABASE, CREATE TABLE ON t989b.* TO cost_writer'
}

setup() {
    mkdir -p secrets/acme
    sudo cat /etc/ostyr-lab/s3-access-key >secrets/acme/s3.key
    printf '\n' >>secrets/acme/s3.key
    sudo cat /etc/ostyr-lab/s3-secret-key >>secrets/acme/s3.key
    printf '\n' >>secrets/acme/s3.key
    chmod 600 secrets/acme/s3.key
    pg_password | tr -d '\n' >pg.password
    chmod 600 pg.password
    head -c 18 /dev/urandom | base64 | tr -d '/+=\n' >ch.password
    chmod 600 ch.password
    reset_state
    printf '%s\n' 'SHOW GRANTS FOR cost_writer:' && ch 'SHOW GRANTS FOR cost_writer'
    cat >pg.yaml <<YAML
host: datastore.lab.test
port: 5432
database: ostyr
user: ostyr
password_file: $DIR/pg.password
ca_file: $CA
YAML
    cat >clickhouse.yaml <<YAML
url: $CH_URL
user: cost_writer
password_file: $DIR/ch.password
ca_file: $CA
database: t989b
table: cloud_cost_daily
tenant: acme
timeout_ms: 60000
YAML
    {
        printf 'secrets_dir: %s/secrets\nsources:\n' "$DIR"
        for source in "main exports/ acme" "flood flood/ acme" "theirs theirs/ globex"; do
            read -r id prefix tenant <<<"$source"
            printf '  - id: %s\n    tenant: %s\n    endpoint: %s\n    region: garage\n    bucket: ostyr\n    prefix: %s\n    credentials: %s/s3.key\n    ca_file: %s\n' \
                "$id" "$tenant" "$S3_URL" "$prefix" "$tenant" "$CA"
        done
    } >sources.yaml
    printf 'budgets:\n  - name: cloud\n    scope: all\n    monthly: 100\n    currency: USD\n    thresholds: [50, 100]\n    daily_change: {factor: 2, min_amount: 0}\n' >budgets.yaml
    cat >service.yaml <<YAML
tenant: acme
pg_settings: $DIR/pg.yaml
audit_file: $DIR/audit.log
sources_file: $DIR/sources.yaml
budgets_file: $DIR/budgets.yaml
clickhouse_settings: $DIR/clickhouse.yaml
interval_seconds: 60
YAML
    chmod 600 service.yaml pg.yaml clickhouse.yaml sources.yaml budgets.yaml
    csv_one 30 a 02 nov-a.csv
    csv_one 40 b 03 nov-b.csv
    csv_one 1 c 04 hostile.csv
    s3put exports/nov-a.csv nov-a.csv
    s3put exports/nov-b.csv nov-b.csv
    s3put "exports/x%27%3Bid%3B%27.csv" hostile.csv
    s3put 'exports/esc%1Bred.csv' hostile.csv
    s3put 'exports/b%E2%80%AEevil.csv' hostile.csv
    s3put theirs/x.csv hostile.csv
    head -c 629145600 /dev/zero | gzip -1 >bomb.csv.gz
    s3put exports/bomb.csv.gz bomb.csv.gz
    printf '%s\n' "$header" >empty.csv
    seq 1 "$FLOOD_OBJECTS" | xargs -P "$FLOOD_PARALLEL" -I{} bash -c 's3put "flood/p$(printf %05d {}).csv" empty.csv'
    ok "setup: grants listed above, $(($FLOOD_OBJECTS)) flood objects, hostile and foreign objects uploaded"
}

stage_a() {
    start_service
    wait_rounds 1
    grep 'round done' service.log | head -n 1
    grep 'round incomplete' service.log | head -n 1
    expect "round 1 loaded (3 main + 100 flood)" "$(field 1 loaded)" 103
    expect "round 1 skipped_key (ESC key, bidi key)" "$(field 1 skipped_key)" 2
    expect "round 1 permanent_refused (gzip bomb over the cap)" "$(field 1 permanent_refused)" 1
    expect "round 1 incomplete_listings (flood over the page cap)" "$(field 1 incomplete_listings)" 1
    grep -q 'foreign_sources' service.log || fail "foreign source not named"
    ok "foreign source named"
    expect "daily rows (3 accounts)" "$(chw "SELECT count() FROM t989b.cloud_cost_daily FINAL WHERE tenant = 'acme' AND dimension = 'total'")" 3
    expect "no row of another tenant" "$(chw "SELECT count() FROM t989b.cloud_cost_daily FINAL WHERE tenant != 'acme'")" 0
    expect "ledger rows of the foreign tenant" "$(pg "SELECT count(*) FROM cloud_cost_objects WHERE tenant = 'globex'")" 0
    ./cost_read clickhouse.yaml acme "$month-01" "$month-28" total | tee read.out
    grep -q 'rows 3' read.out || fail "cost_read does not show 3 rows"
    grep -q '	30	USD' read.out && grep -q '	40	USD' read.out || fail "cost_read amounts differ"
    ok "cost_read matches the exports"
    expect "budget alerts after round 1" "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = 'cost.budget_threshold'")" 1
    pg "SELECT id, severity, rule_title FROM alerts WHERE tenant = 'acme'"
    wait_rounds 2
    grep 'round done' service.log | sed -n 2p
    expect "round 2 loaded none of the main exports again: main ledger rows" "$(pg "SELECT count(*) FROM cloud_cost_objects WHERE tenant = 'acme' AND source_id = 'main'")" 4
    expect "daily rows after round 2" "$(chw "SELECT count() FROM t989b.cloud_cost_daily FINAL WHERE tenant = 'acme' AND dimension = 'total'")" 3
    expect "budget alerts after round 2 (same id, no duplicate)" "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = 'cost.budget_threshold'")" 1
    expect "no raw key, ESC, credential or URL in the log" "$(grep -c -e "';id" -e $'\x1b' -e 'X-Amz' -e "$(sudo cat /etc/ostyr-lab/s3-access-key)" -e "$(cat ch.password)" -e 'datastore.lab.test:3910' service.log || true)" 0
    mv budgets.yaml budgets.orig
    mkfifo budgets.yaml
    kill -HUP "$(cat service.pid)"
    kill -HUP "$(cat service.pid)"
    sleep 5
    grep -c '"denied"\|denied' audit.log || true
    grep -q denied audit.log || fail "the FIFO budgets file was not refused in the audit"
    ok "FIFO budgets file refused, audited denied, old budgets kept"
    rm budgets.yaml
    sed 's/monthly: 100/monthly: 200/' budgets.orig >budgets.yaml
    chmod 600 budgets.yaml
    kill -HUP "$(cat service.pid)"
    sleep 5
    grep -q applied audit.log || fail "the edited budgets were not applied"
    ok "edited budgets applied and audited"
    kill -0 "$(cat service.pid)" || fail "the service died during the reload attacks"
    stop_service
    expect "exit code after SIGTERM between rounds" "$exit_code" 0
    cp budgets.orig budgets.yaml
}

stage_b() {
    awk -v rows="$BIG_ROWS" -v accounts="$BIG_ACCOUNTS" -v days="$BIG_DAYS" -v month="$month" -v header="$header" \
        'BEGIN { print header; for (i = 0; i < rows; i++) printf "1,USD,acc%d,%s-%02dT00:00:00Z,compute,\n", i % accounts, month, (i % days) + 1 }' >big.csv
    s3put exports/big.csv big.csv
    start_service
    local seen=0 polls
    for ((polls = 0; polls < POLL_LOAD_ATTEMPTS; polls++)); do
        if [[ "$(chw "SELECT count() FROM t989b.cloud_cost_daily_load_state FINAL WHERE tenant = 'acme' AND state = 'in_progress'" 2>/dev/null || echo 0)" -ge 1 ]]; then
            seen=1
            break
        fi
    done
    [[ "$seen" == 1 ]] || fail "no in_progress load seen"
    kill -TERM "$(cat service.pid)"
    ok "SIGTERM sent while a load was in_progress"
    stop_service
    expect "exit code after SIGTERM during a load" "$exit_code" 0
    expect "no load left in_progress" "$(chw "SELECT count() FROM t989b.cloud_cost_daily_load_state FINAL WHERE tenant = 'acme' AND state = 'in_progress'")" 0
    digest="$(sha256sum big.csv | cut -d' ' -f1)"
    expect "the interrupted load finished whole (rows of big.csv)" \
        "$(chw "SELECT count() FROM t989b.cloud_cost_daily FINAL WHERE tenant = 'acme' AND dimension = 'total' AND source = '$digest'")" "$BIG_PAIRS"
    expect "its ledger row exists" "$(pg "SELECT count(*) FROM cloud_cost_objects WHERE tenant = 'acme' AND key = 'exports/big.csv' AND sha256 = '$digest'")" 1
    grep 'round done' service.log | tail -n 1
}

stage_c_down() {
    pg "DELETE FROM cloud_cost_objects WHERE tenant = 'acme' AND key = 'exports/down.csv'"
    csv_one 5 d 05 down.csv
    s3put exports/down.csv down.csv
    start_service
    wait_rounds 1
    grep -e 'load_failed' -e 'load_unknown' -e 'ledger_' service.log | head -n 3
    grep 'round done' service.log | head -n 1
    expect "transient refusals" "$(field 1 transient_refused)" 1
    expect "ledger row of down.csv is a transient refusal" "$(pg "SELECT count(*) FROM cloud_cost_objects WHERE tenant = 'acme' AND key = 'exports/down.csv' AND sha256 LIKE 'transient:%'")" 1
    wait_rounds 2
    grep 'round done' service.log | sed -n 2p
    expect "second round: in_backoff" "$(field 2 in_backoff)" 1
    stop_service
    expect "exit code" "$exit_code" 0
}

stage_c_up() {
    local polls
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        ch 'SELECT 1' >/dev/null 2>&1 && break
        sleep "$WAIT_SECONDS"
    done
    ch 'SELECT 1' >/dev/null
    pg "UPDATE cloud_cost_objects SET sha256 = 'transient:' || split_part(sha256, ':', 2) || ':' || split_part(sha256, ':', 3) || ':' || ((extract(epoch from now()) - 3600) * 1000)::bigint WHERE tenant = 'acme' AND key = 'exports/down.csv' AND sha256 LIKE 'transient:%'"
    start_service
    wait_rounds 1
    grep 'round done' service.log | head -n 1
    digest="$(sha256sum down.csv | cut -d' ' -f1)"
    expect "ledger row is now the digest" "$(pg "SELECT count(*) FROM cloud_cost_objects WHERE tenant = 'acme' AND key = 'exports/down.csv' AND sha256 = '$digest'")" 1
    stop_service
    expect "exit code" "$exit_code" 0
}

stage_d_start() {
    local previous
    previous="$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m)"
    pg "DELETE FROM alerts WHERE tenant = 'acme'" || true
    ch 'ALTER USER cost_writer SETTINGS max_threads = 3'
    printf '%s\n' "$header" "60,USD,pastacct,$previous-10T00:00:00Z,compute," >past.csv
    s3put past/past.csv past.csv
    sed 's#id: main#id: past#; s#prefix: exports/#prefix: past/#' sources.yaml | awk '/id: flood/ { skip = 1 } !skip { print }' >sources-d.yaml
    sed "s#sources.yaml#sources-d.yaml#; s#audit.log#audit-d.log#" service.yaml >service-d.yaml
    chmod 600 sources-d.yaml service-d.yaml
    : >service.log
    ./ostyr-cost service-d.yaml >/dev/null 2>service.log </dev/null &
    echo $! >service.pid
    wait_rounds 1
    grep -e 'budgets_unevaluated' -e 'budgets evaluated' service.log | head -n 3
    grep -q 'budgets_unevaluated' service.log || fail "the unpinned setting did not make a month unevaluated"
    expect "no alert yet" "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = 'cost.budget_threshold'")" 0
    echo "$previous" >previous.month
}

stage_d_down() {
    local polls
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        grep -q 'store_unreachable' service.log && break
        sleep "$WAIT_SECONDS"
    done
    grep 'store_unreachable' service.log | head -n 1
    grep -q 'store_unreachable' service.log || fail "no round without PostgreSQL"
    ch 'ALTER USER cost_writer SETTINGS NONE'
    ok "a round ran without PostgreSQL and the unpinned setting is removed"
}

stage_d_up() {
    local polls previous
    previous="$(cat previous.month)"
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        [[ "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = 'cost.budget_threshold'" 2>/dev/null || echo 0)" -ge 1 ]] && break
        sleep "$WAIT_SECONDS"
    done
    pg "SELECT id, rule_title FROM alerts WHERE tenant = 'acme'"
    expect "the past month alert was stored after the retry" "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_title LIKE '%in $previous%'")" 1
    kill -TERM "$(cat service.pid)"
    for ((polls = 0; polls < WAIT_POLLS; polls++)); do
        kill -0 "$(cat service.pid)" 2>/dev/null || break
        sleep "$WAIT_SECONDS"
    done
    kill -0 "$(cat service.pid)" 2>/dev/null && fail "the service did not stop on SIGTERM"
    ok "the service stopped on SIGTERM"
}

stage_e() {
    mkdir -p secrets/lab
    cp secrets/acme/s3.key secrets/lab/s3.key
    chmod 600 secrets/lab/s3.key
    {
        printf 'secrets_dir: %s/secrets\nsources:\n' "$DIR"
        printf '  - id: lab\n    tenant: lab\n    endpoint: %s\n    region: garage\n    bucket: ostyr\n    prefix: lab-exports/\n    credentials: lab/s3.key\n    ca_file: %s\n' "$S3_URL" "$CA"
    } >sources-lab.yaml
    sed 's/tenant: acme/tenant: lab/' clickhouse.yaml >clickhouse-lab.yaml
    sed "s#sources.yaml#sources-lab.yaml#; s#clickhouse.yaml#clickhouse-lab.yaml#; s#audit.log#audit-lab.log#; s#tenant: acme#tenant: lab#" service.yaml >service-lab.yaml
    chmod 600 sources-lab.yaml clickhouse-lab.yaml service-lab.yaml
    pg "DELETE FROM alerts WHERE tenant = 'lab' AND rule_id = 'cost.budget_threshold'"
    csv_one 60 a 02 lab-a.csv
    csv_one 30 b 03 lab-b.csv
    s3put lab-exports/lab-a.csv lab-a.csv
    s3put lab-exports/lab-b.csv lab-b.csv
    : >service.log
    ./ostyr-cost service-lab.yaml >/dev/null 2>service.log </dev/null &
    echo $! >service.pid
    wait_rounds 1
    grep 'round done' service.log | head -n 1
    expect "tenant lab: exports loaded" "$(field 1 loaded)" 2
    expect "tenant lab: budget alert stored" "$(pg "SELECT count(*) FROM alerts WHERE tenant = 'lab' AND rule_id = 'cost.budget_threshold'")" 1
    stop_service
    expect "exit code" "$exit_code" 0
}

case "$stage" in
    D-start) stage_d_start ;;
    D-down) stage_d_down ;;
    D-up) stage_d_up ;;
    E) stage_e ;;
    setup) setup ;;
    reset) reset_state ;;
    A) stage_a ;;
    B) stage_b ;;
    C-down) stage_c_down ;;
    C-up) stage_c_up ;;
    *) fail "unknown stage $stage" ;;
esac
