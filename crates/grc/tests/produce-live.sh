#!/usr/bin/env bash
# Usage: [MUTANT=<name>] crates/grc/tests/produce-live.sh <lab-state-dir>
# Live check of the in-process KEV indicator of ostyr-grc on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the service runs on the client VM
# over TLS against a scratch database holding the vuln migrations (vuln_store migrate) and the grc migration (applied by the service); reports are read back by psql.
# Every line is a check; the script exits with the failure count.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: produce-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
target="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$target/ostyr-grc" && -x "$target/examples/vuln_store" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p grc --bin ostyr-grc -p vuln-match --example vuln_store" >&2; exit 2; }

datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
database="grc_prod_$$"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists '"$database"'" || true' EXIT

scp "${ssh_options[@]}" "$target/ostyr-grc" "$target/examples/vuln_store" "$client_user@$client_address:/tmp/"
scp "${ssh_options[@]}" "$here/crates/vuln-match/migrations/vuln_0006.sql" "$client_user@$client_address:/tmp/vuln_0006.sql"
ssh "${ssh_options[@]}" "$client_user@$client_address" "DB=$database bash -s" <<'REMOTE'
set -uo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
service_pid=""
trap '[[ -z "$service_pid" ]] || kill "$service_pid" 2>/dev/null; rm -rf "$work"' EXIT
printf '%s' "$POSTGRES_PASSWORD" >"$work/password"
chmod 600 "$work/password"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DB" "$@"; }
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
rounds() { grep -c "grc round done" "$work/err.log" || true; }
waitrounds() { local i; for i in $(seq 120); do if [[ "$(rounds)" -ge "$1" ]]; then return 0; fi; sleep 1; done; return 1; }
next_round() { local before; before="$(rounds)"; kill -HUP "$service_pid"; waitrounds $((before + 1)) || echo "FAIL no round after the hangup"; }
control() { P -c "SELECT c->>'$1' FROM grc_report, jsonb_array_elements(body::jsonb->'controls') c WHERE c->>'id' = 'art21-2-e' ORDER BY grc_report.id DESC LIMIT 1"; }
last_round_line() { grep "grc round done" "$work/err.log" | tail -1; }

cat >"$work/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DB
user: $POSTGRES_USER
password_file: $work/password
ca_file: /etc/ostyr-lab/ca.pem
statement_timeout_secs: 10
YAML
/tmp/vuln_store "$work/pg.yaml" migrate >/dev/null
NOW_SECONDS=$(date +%s)
NOW=$((NOW_SECONDS * 1000000))
DAY=86400000000
HOUR=3600000000
ins() { P -c "INSERT INTO vuln_findings (tenant, asset, ecosystem, package, record_id, installed_version, fixed_version, cvss, epss, kev, priority, first_seen_micros, last_seen_micros, resolved_micros, kev_since_micros) VALUES ('$1', '$2', 'e', 'p', 'R', '1', '2', 5, 0.5, true, 100, $3, $4, NULL, $3)"; }
ins acme a1 $((NOW - 10 * DAY)) $((NOW - HOUR))
ins globex g1 $((NOW - 80 * DAY)) $((NOW - 2 * HOUR))
mkdir "$work/indicators"
printf 'evidence:\n' >"$work/manual.yaml"
printf 'tenant: acme\npg_settings: %s/pg.yaml\naudit_file: %s/audit.log\nindicators_dir: %s/indicators\nmanual_file: %s/manual.yaml\nframeworks: [builtin:nis2]\ninterval_seconds: 300\nmax_reports: 1000\nproduce_indicators: [vuln_kev]\n' \
    "$work" "$work" "$work" "$work" >"$work/settings.yaml"
/tmp/ostyr-grc "$work/settings.yaml" 2>"$work/err.log" &
service_pid=$!
waitrounds 1 || echo "FAIL first round not seen"

echo "--- computed in process for tenant acme only"
check "art21-2-e is compliant from acme's 10 days (globex's 80 would be non compliant)" compliant "$(control status)"
check "the evidence time is acme's last_seen, not globex's older one" "$((NOW_SECONDS - 3600))" "$(control evidence_time)"
check "the evidence digest is a sha256" 64 "$(control evidence_digest | tr -d '\n' | wc -c)"
contains "the round line counts no failure" "produce=\"failed=0 none=0\"" "$(last_round_line)"

echo "ATTACK: a forged file value of the computed name is dropped and named"
printf '[{"tenant":"acme","name":"vuln.kev_mean_days_to_fix","value":0,"observed_at":"%s","source":"forged"}]' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$work/indicators/forged.json"
next_round
contains "the forged value is dropped and named" "a file gave an indicator the service computes" "$(cat "$work/err.log")"
contains "named by indicator" "vuln.kev_mean_days_to_fix" "$(grep 'a file gave an indicator' "$work/err.log" | tail -1)"
check "the computed value still stands" compliant "$(control status)"

echo "ATTACK: the function is missing (vuln migrations not run), the forged file is still there"
P -c "DROP FUNCTION vuln_kev_indicator(text, bigint)" >/dev/null
reports_before="$(P -c "SELECT count(*) FROM grc_report")"
next_round
contains "produce_failed=1 on the round line" "produce=\"failed=1 none=0\"" "$(last_round_line)"
check "the control reads not assessable although the file says 0" "not assessable" "$(control status)"
check "the round still stored its report" "$((reports_before + 1))" "$(P -c "SELECT count(*) FROM grc_report")"
absent "no store message or function name in the log" "does not exist" "$(cat "$work/err.log")"
absent "no function name in the log" "vuln_kev_indicator(" "$(cat "$work/err.log")"
contains "the failure is a fixed category" "server" "$(grep 'not produced' "$work/err.log" | tail -1)"

echo "ATTACK: no finding for the tenant, the forged file is still there"
P -f /tmp/vuln_0006.sql >/dev/null
P -c "DELETE FROM vuln_findings WHERE tenant = 'acme'" >/dev/null
next_round
contains "produce_none=1 on the round line" "produce=\"failed=0 none=1\"" "$(last_round_line)"
check "the control reads not assessable although the file says 0" "not assessable" "$(control status)"
contains "the counts line is logged" "no vulnerability indicator emitted" "$(cat "$work/err.log")"

kill "$service_pid"
wait "$service_pid" 2>/dev/null
service_pid=""
echo "failures=$failures"
exit "$failures"
REMOTE
