#!/usr/bin/env bash
# Usage: vuln-proof.sh <ca-file> <vuln-container> <curl-image> <fixtures-dir>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users)
# Live proof of the vuln service (V5C5A2). <fixtures-dir> holds kev_sample.json and epss_sample.csv of the vuln-match crate. Prints "name value" lines for the caller to compare:
# the state with no feed ("feed not loaded" by name, health Output `missing`, no finding), the seeded package inventory of tenants default and other (ingest, package summary and
# package rows), one Debian:12 record in a small OSV archive, the feed pin set in the VM copy of config/vuln.yaml only and a SIGHUP, the one finding of tenant default read through
# GET /vulnerabilities/findings, none for other, a Debian:13 device named as a release_not_in_feed gap (never a silent clean scan), the mounts, the SIGTERM stop and the secret scan.
# Every wait is a capped poll.
set -uo pipefail
umask 022

readonly CA="${1:?usage: vuln-proof.sh <ca-file> <vuln-container> <curl-image> <fixtures-dir>}"
readonly VULN_CONTAINER="${2:?usage: vuln-proof.sh <ca-file> <vuln-container> <curl-image> <fixtures-dir>}"
readonly IMAGE="${3:?usage: vuln-proof.sh <ca-file> <vuln-container> <curl-image> <fixtures-dir>}"
readonly FIXTURES="${4:?usage: vuln-proof.sh <ca-file> <vuln-container> <curl-image> <fixtures-dir>}"
readonly BASE=https://localhost:18443
readonly SECRETS="$PWD/secrets"
readonly FEEDS="$PWD/feeds"
readonly SETTINGS=config/vuln.yaml
readonly ATTEMPTS=90
readonly RETRY_ATTEMPTS=200
LOG_SINCE=1970-01-01T00:00:00Z
readonly PAUSE=2
readonly OLD_SECONDS=300
WORK_DIR="$(mktemp -d)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

clean_log() {
    docker logs --since "$LOG_SINCE" "$VULN_CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'
}

wait_for_log() {
    local pattern="$1" attempts="${2:-$ATTEMPTS}" text
    for _ in $(seq 1 "$attempts"); do
        text="$(clean_log)"
        if grep -q -E -e "$pattern" <<<"$text"; then
            return 0
        fi
        sleep "$PAUSE"
    done
    return 1
}

count_logs() {
    clean_log | grep -c -E -e "$1"
}

psql_value() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At -c \"$1\""
    docker compose exec -T postgres bash -s <<<"$script" 2>&1 | tr -d '\n'
}

wait_for_value() {
    local want="$1" value="none"
    shift
    for _ in $(seq 1 "${WAIT_ATTEMPTS:-$ATTEMPTS}"); do
        value="$("$@")"
        if [[ "$value" =~ ^[0-9]+$ && "$value" -ge "$want" ]]; then
            break
        fi
        sleep "$PAUSE"
    done
    printf '%s' "$value"
}

wait_health() {
    local value=none
    for _ in $(seq 1 "$ATTEMPTS"); do
        value="$(docker inspect --format '{{.State.Health.Status}}' "$VULN_CONTAINER")"
        [[ "$value" != healthy ]] || break
        sleep "$PAUSE"
    done
    printf '%s' "$value"
}

insert_events() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 30 --cacert /s/ca.crt -u "ingest:$(cat /s/clickhouse_ingest_password)" --data-binary "$1" "https://clickhouse:8443/?database=ostyr&query=INSERT%20INTO%20events%20FORMAT%20JSONEachRow" 2>&1' _ "$1"
}

stamp="$(date -u -d "@$(($(date +%s) - OLD_SECONDS))" +'%F %T.123')"
summary() {
    printf '{"tenant":"%s","event.dataset":"ostyr.packages.summary","agent.id":"%s","@timestamp":"%s","ostyr.package.run_id":1,"ostyr.package.count":1,"ostyr.package.outcome":"ok","ostyr.package.truncated":0,"host.os.platform":"debian","host.os.version":"%s"}\n' "$1" "$2" "$stamp" "$3"
}
package() {
    printf '{"tenant":"%s","event.dataset":"ostyr.packages","agent.id":"%s","@timestamp":"%s","ostyr.package.run_id":1,"package.name":"curl","package.architecture":"amd64","package.version":"7.88.1-10","ostyr.package.source_name":"curl","ostyr.package.source_version":"7.88.1-10"}\n' "$1" "$2" "$stamp"
}

findings_json() {
    curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" "$BASE/vulnerabilities/findings?limit=100"
}

findings_count() {
    findings_json | grep -o '"record_id":"[^"]*"' | wc -l
}

printf 'vuln_user %s\n' "$(docker inspect --format '{{.Config.User}}' "$VULN_CONTAINER")"
printf 'vuln_feed_not_loaded_logged %s\n' "$(wait_for_log 'feed not loaded, keeping the previous set' && printf 1 || printf 0)"
printf 'vuln_nothing_scanned_logged %s\n' "$(wait_for_log 'a feed is not loaded or the clock is unset, nothing is scanned' && printf 1 || printf 0)"
printf 'vuln_feed_not_loaded_named %s\n' "$(clean_log | grep -c -E 'feed="?osv"?')"
printf 'vuln_health_output_before_feeds %s\n' "$(docker inspect --format '{{range .State.Health.Log}}{{.Output}}{{"\n"}}{{end}}' "$VULN_CONTAINER" | grep -v '^$' | tail -n 1)"
printf 'vuln_health_exit_before_feeds %s\n' "$(docker inspect --format '{{range .State.Health.Log}}{{.ExitCode}}{{"\n"}}{{end}}' "$VULN_CONTAINER" | grep -v '^$' | tail -n 1)"
printf 'vuln_health_status_before_feeds %s\n' "$(docker inspect --format '{{.State.Health.Status}}' "$VULN_CONTAINER")"
printf 'vuln_start_period %s\n' "$(docker inspect --format '{{.Config.Healthcheck.StartPeriod}}' "$VULN_CONTAINER")"
printf 'vuln_feeds_dir %s\n' "$(stat -c '%a %u:%g' "$FEEDS")"
printf 'vuln_migrated %s\n' "$(wait_for_value 1 psql_value "select count(*) from public.schema_migrations where namespace = 'vuln'")"
lab_login_header lab-analyst "$CA" "$BASE" "$WORK_DIR/analyst"
lab_login_header lab-reader "$CA" "$BASE" "$WORK_DIR/reader"
lab_login_header lab-responder "$CA" "$BASE" "$WORK_DIR/responder"
printf 'findings_status_no_feed %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/analyst" -o "$WORK_DIR/none.json" -w '%{http_code}' "$BASE/vulnerabilities/findings")"
printf 'findings_count_no_feed %s\n' "$(grep -o '"record_id":"[^"]*"' "$WORK_DIR/none.json" | wc -l)"
printf 'findings_status_no_token %s\n' "$(curl --silent --cacert "$CA" -o /dev/null -w '%{http_code}' "$BASE/vulnerabilities/findings")"
printf 'findings_status_responder %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/responder" -o /dev/null -w '%{http_code}' "$BASE/vulnerabilities/findings")"

rows="$(summary default dev-default 12)$(package default dev-default)$(summary default dev-trixie 13)$(package default dev-trixie)$(summary other dev-other 12)$(package other dev-other)"
printf 'seed_inventory_reply_bytes %s\n' "$(insert_events "$rows" | wc -c)"
printf 'seeded_default_devices %s\n' "$(docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
    'curl -sS --max-time 30 --cacert /s/ca.crt -u "events:$(cat /s/clickhouse_events_password)" --data-binary "SELECT count(DISTINCT \`agent.id\`) FROM events WHERE \`event.dataset\` = '"'"'ostyr.packages.summary'"'"'" "https://clickhouse:8443/?database=ostyr"' | tr -d '\n')"
printf 'events_user_sees_other_tenant %s\n' "$(docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
    'curl -sS --max-time 30 --cacert /s/ca.crt -u "events:$(cat /s/clickhouse_events_password)" --data-binary "SELECT count() FROM events WHERE tenant = '"'"'other'"'"'" "https://clickhouse:8443/?database=ostyr"' | tr -d '\n')"

mkdir -p "$FEEDS"
python3 -I - "$FEEDS" <<'PY'
import sys, zipfile
record = '{"id":"DSA-1","aliases":["CVE-2026-124194"],"affected":[{"package":{"ecosystem":"Debian:12","name":"curl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.88.1-11"}]}]}]}'
with zipfile.ZipFile(sys.argv[1] + "/osv-debian.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("DSA-1.json", record)
PY
cp "$FIXTURES/kev_sample.json" "$FEEDS/kev.json"
cp "$FIXTURES/epss_sample.csv" "$FEEDS/epss.csv"
chmod 0644 "$FEEDS"/osv-debian.zip "$FEEDS"/kev.json "$FEEDS"/epss.csv
archive_sha="$(sha256sum "$FEEDS/osv-debian.zip" | cut -d' ' -f1)"
printf '%s\n' "$archive_sha" >"$FEEDS/osv-debian.sha256"
chmod 0644 "$FEEDS/osv-debian.sha256"
before_rounds="$(count_logs 'round done')"
sed -i -e 's|^    ecosystems: \[Debian:11, Debian:12, Debian:13\]$|    ecosystems: [Debian:12]|' -e '/osv-ubuntu\.zip/,$d' "$SETTINGS"
printf 'vuln_pin_file_in_vm_copy %s\n' "$(grep -c 'sha256_file: /var/lib/ostyr-vuln-feeds/osv-debian.sha256' "$SETTINGS")"
LOG_SINCE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker kill -s HUP "$VULN_CONTAINER" >/dev/null
printf 'vuln_osv_archive_read %s\n' "$(wait_for_log 'OSV archive read' "$RETRY_ATTEMPTS" && printf 1 || printf 0)"
printf 'vuln_findings_for_default %s\n' "$(WAIT_ATTEMPTS="$RETRY_ATTEMPTS" wait_for_value 1 psql_value "select count(*) from vuln_findings where tenant = 'default' and asset = 'dev-default' and resolved_micros is null")"
printf 'vuln_round_incomplete_gap_named %s\n' "$(wait_for_log 'round incomplete.*release_not_in_feed=1 first="dev-trixie"' && printf 1 || printf 0)"
printf 'vuln_gap_line %s\n' "$(clean_log | grep 'round incomplete' | tail -n 1 | sed 's/^[^ ]* //' | cut -c1-400)"
printf 'vuln_rounds_after_pin %s\n' "$(($(count_logs 'round done') - before_rounds))"
printf 'vuln_findings_for_other %s\n' "$(psql_value "select count(*) from vuln_findings where tenant = 'other'")"
printf 'vuln_findings_for_trixie %s\n' "$(psql_value "select count(*) from vuln_findings where asset = 'dev-trixie'")"
printf 'vuln_findings_rows_all_tenants %s\n' "$(psql_value "select string_agg(distinct tenant, ',') from vuln_findings")"
printf 'vuln_health_after_feed %s\n' "$(wait_health)"
printf 'findings_route_count %s\n' "$(findings_count)"
printf 'findings_route_asset %s\n' "$(findings_json | grep -o '"asset":"[^"]*"' | sort -u | xargs)"
printf 'findings_route_package %s\n' "$(findings_json | grep -o '"package":"[^"]*","record_id":"[^"]*"' | head -n 1)"
printf 'findings_route_kev %s\n' "$(findings_json | grep -o '"kev":[a-z]*' | head -n 1)"
printf 'findings_route_reader_status %s\n' "$(curl --silent --cacert "$CA" -H "@$WORK_DIR/reader" -o /dev/null -w '%{http_code}' "$BASE/vulnerabilities/findings")"
printf 'vuln_kev_alert_default %s\n' "$(psql_value "select count(*) from alerts where tenant = 'default' and rule_id = 'vuln.kev'")"
printf 'vuln_kev_alert_other %s\n' "$(psql_value "select count(*) from alerts where tenant = 'other' and rule_id = 'vuln.kev'")"
first_line="$(docker logs -t "$VULN_CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep 'OSV archive read' | tail -n 1 | cut -d' ' -f1)"
last_line="$(docker logs -t "$VULN_CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep 'round done' | tail -n 1 | cut -d' ' -f1)"
printf 'vuln_round_seconds_with_proof_feed %s\n' "$(($(date -d "$last_line" +%s) - $(date -d "$first_line" +%s)))"
printf 'vuln_audit_has_feed_reload %s\n' "$(docker run --rm -v ostyr_vulnstate:/s:ro "$IMAGE" sh -c 'grep -c config.reload /s/audit.log')"

printf 'vuln_mounts %s\n' "$(docker inspect --format '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$VULN_CONTAINER" | sort | xargs)"
printf 'vuln_feeds_mount_rw %s\n' "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/ostyr-vuln-feeds"}}{{.RW}}{{end}}{{end}}' "$VULN_CONTAINER")"
printf 'vuln_restarts %s\n' "$(docker inspect --format '{{.RestartCount}}' "$VULN_CONTAINER")"
printf 'vuln_stop_timeout %s\n' "$(docker inspect --format '{{.Config.StopTimeout}}' "$VULN_CONTAINER")"
started="$(date +%s)"
docker stop "$VULN_CONTAINER" >/dev/null
printf 'vuln_stop_seconds %s\n' "$(($(date +%s) - started))"
printf 'vuln_exit_code %s\n' "$(docker inspect --format '{{.State.ExitCode}}' "$VULN_CONTAINER")"
printf 'vuln_stopped_by_signal %s\n' "$(docker inspect --format '{{.State.OOMKilled}} {{.State.Error}}' "$VULN_CONTAINER" | grep -c -x 'false ')"
leaks=0
for secret in vuln_pg_password vuln_clickhouse_password clickhouse_events_password pg_service_password; do
    leaks=$((leaks + $(docker logs "$VULN_CONTAINER" 2>&1 | grep -c -F "$(tr -d '\n' <"secrets/$secret")")))
done
printf 'vuln_log_secret_hits %s\n' "$leaks"
docker start "$VULN_CONTAINER" >/dev/null
printf 'vuln_health_after_restart %s\n' "$(wait_health)"
