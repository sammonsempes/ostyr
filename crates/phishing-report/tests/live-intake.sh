#!/bin/bash
# Run as root on the datastore-pair client VM: the phishing intake route over real PostgreSQL (V5R1A).
# Usage: live-intake.sh <bin-dir with phishing_api and ostyr-auth> <migration sql> [MUTANT]
# MUTANT is one of no-lock, evict, no-reporter-cap: the function of the migration is replaced by a mutated copy and the matching check must fail.
set -uo pipefail
BIN=$1
MIGRATION=$2
MUTANT=${3:-}
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
RUN=/opt/ostyr-phishing-live
trap 'kill ${PIDS:-} 2>/dev/null; rm -rf "$WORK" "$RUN"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
install -d -m 755 "$RUN"
install -m 755 "$BIN/phishing_api" "$RUN/phishing_api"
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=$DATASTORE_CA
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" "$@"; }
PE() { psql -X -q -tA -v ON_ERROR_STOP=0 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" "$@" 2>&1; }
P -c "DROP TABLE IF EXISTS phishing_reports CASCADE; DROP FUNCTION IF EXISTS phishing_cap_enforce()" >/dev/null
P -c "DELETE FROM schema_migrations WHERE namespace = 'phishing'" >/dev/null 2>&1 || true
TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
BADTOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
DIGEST=$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
OTHERTOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
OTHERDIGEST=$(printf '%s' "$OTHERTOKEN" | sha256sum | cut -d' ' -f1)
cat >"$WORK/senders.yaml" <<EOT
senders:
  - name: mailbox
    token_sha256: $DIGEST
  - name: stranger
    token_sha256: $OTHERDIGEST
EOT
cat >"$WORK/phishing.yaml" <<EOT
collectors:
  - mailbox
internal_domains:
  - corp.test
trusted_authserv_ids:
  - mx.corp.test
EOT
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
$AUTH <<<"bootstrap admin Lab-Admin-Pass-1" >/dev/null
serve() {
    local tenant=$1 port=$2
    cat >"$WORK/module-$tenant.yaml" <<EOT
name: phishing
version: "1"
tenant: $tenant
listen: "127.0.0.1:$port"
settings:
  pg_settings: $WORK/pg.yaml
  phishing.settings_file: $WORK/phishing.yaml
  otlp.senders_file: $WORK/senders.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit-$tenant.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOT
    timeout 1h "$RUN/phishing_api" "$WORK/module-$tenant.yaml" >"$WORK/api-$tenant.log" 2>&1 &
    PIDS="${PIDS:-} $!"
    for _ in $(seq 1 60); do curl -s -o /dev/null "http://127.0.0.1:$port/health" && break; sleep 0.5; done
}
post() { curl -s -o "$WORK/reply" -w '%{http_code}' -X POST -H 'Content-Type: message/rfc822' -H "Authorization: Bearer ${3:-$TOKEN}" --data-binary @"$2" "http://127.0.0.1:$1/phishing/reports"; }
serve acme 7481
mail() {
    printf 'From: %s\nTo: soc@corp.test\nSubject: report %s\n\nsee http://evil.test/%s\n' "$1" "$2" "$2" >"$WORK/mail-$2.eml"
}
forward() {
    printf 'From: %s\nTo: soc@corp.test\nSubject: fwd %s\nAuthentication-Results: mx.corp.test; dmarc=pass header.from=corp.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b1"\n\n--b1\nContent-Type: text/plain\n\nsee attached\n--b1\nContent-Type: message/rfc822\n\nFrom: phisher@evil.test\nSubject: hi %s\n\nclick http://evil.test/%s\n--b1--\n' "$1" "$2" "$2" "$2" >"$WORK/mail-$2.eml"
}
echo "--- migration applied by the service"
check table-exists phishing_reports "$(P -c "SELECT to_regclass('public.phishing_reports')")"
check migrations-recorded 1 "$(P -c "SELECT count(*) FROM schema_migrations WHERE namespace = 'phishing'")"
echo "--- intake"
mail alice@corp.test 1
check first-201 201 "$(post 7481 "$WORK/mail-1.eml")"
ID=$(sed 's/.*"id":"\([0-9a-f]*\)".*/\1/' "$WORK/reply")
check id-64-hex 64 "${#ID}"
check row-read-back "acme|$ID|unverified" "$(P -c "SELECT tenant, id, reporter_key FROM phishing_reports" | tr '|' '|')"
RECORD=$(P -c "SELECT record::text FROM phishing_reports WHERE id = '$ID'")
absent no-body-in-record "see http://evil.test/1" "$RECORD"
absent no-raw-subject-header "Subject: report" "$RECORD"
check retry-200 200 "$(post 7481 "$WORK/mail-1.eml")"
check still-one-row 1 "$(P -c "SELECT count(*) FROM phishing_reports")"
check non-collector-403 403 "$(post 7481 "$WORK/mail-1.eml" "$OTHERTOKEN")"
echo "--- 25 MiB body"
head -c 26214400 /dev/zero | tr '\0' 'a' >"$WORK/big.eml"
check body-25mib "$(post 7481 "$WORK/big.eml")" "$(post 7481 "$WORK/big.eml")"
echo "25 MiB body answered: $(post 7481 "$WORK/big.eml") $(cat "$WORK/reply" | head -c 200)"
echo "--- bad token with a 100 MiB body"
head -c 104857600 /dev/zero | tr '\0' 'a' >"$WORK/huge.eml"
curl -s -o /dev/null -w 'code=%{http_code} uploaded=%{size_upload}\n' -X POST -H 'Content-Type: message/rfc822' -H "Authorization: Bearer $BADTOKEN" --data-binary @"$WORK/huge.eml" http://127.0.0.1:7481/phishing/reports
rm -f "$WORK/huge.eml" "$WORK/big.eml"
echo "--- the 23 MiB bomb"
python3 -I - "$WORK/bomb.eml" <<'PY'
import base64, sys
crlf = "\r\n"
small = f"From: a@b.test{crlf}Subject: s{crlf}{crlf}x"
children = (f"--S{crlf}Content-Type: message/rfc822{crlf}{crlf}{small}{crlf}") * 240
pad = ("A" * 76 + crlf) * ((17 * 1024 * 1024) // 78)
body = f"{children}--S{crlf}Content-Type: application/octet-stream{crlf}{crlf}{pad}--S--{crlf}"
head = crlf.join(["From: x@evil.test", "Subject: s", "MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="S"'])
inner = f"{head}{crlf}{crlf}{body}"
encoded = base64.encodebytes(inner.encode()).decode().replace("\n", crlf)
outer = crlf.join(["From: employee@corp.test", "Subject: Fwd", "MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="OUT"'])
text = f"{outer}{crlf}{crlf}--OUT{crlf}Content-Type: text/plain{crlf}{crlf}please check{crlf}--OUT{crlf}Content-Type: application/octet-stream (x){crlf}{crlf}X-Note: y--OUTContent-Type: message/rfc822{crlf}Content-Transfer-Encoding: base64{crlf}{crlf}{encoded}{crlf}--OUT--{crlf}"
open(sys.argv[1], "w").write(text)
PY
BOMB=$(post 7481 "$WORK/bomb.eml")
echo "bomb answered: $BOMB $(head -c 200 "$WORK/reply")"
mail alice@corp.test 2
check after-bomb-201 201 "$(post 7481 "$WORK/mail-2.eml")"
check no-child-left 0 "$(pgrep -c -f -- '--ostyr-phishing-parse-child' || true)"
echo "--- caps at small size: the function of the migration with 3 and 2"
python3 -I - "$MIGRATION" "$WORK/small.sql" "$MUTANT" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
start = text.index("CREATE FUNCTION phishing_cap_enforce")
end = text.index("$body$;", text.index("AS $body$")) + len("$body$;")
function = text[start:end].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION")
function = function.replace("tenant_cap CONSTANT bigint := 2000", "tenant_cap CONSTANT bigint := 8").replace("reporter_cap CONSTANT bigint := 200", "reporter_cap CONSTANT bigint := 2")
mutant = sys.argv[3]
if mutant == "no-lock":
    function = re.sub(r"    PERFORM pg_advisory_xact_lock\([^\n]*\n", "", function)
elif mutant == "evict":
    function = function.replace("RAISE EXCEPTION 'phishing tenant cap' USING ERRCODE = 'PH001';", "DELETE FROM phishing_reports WHERE tenant = NEW.tenant AND id = (SELECT id FROM phishing_reports WHERE tenant = NEW.tenant ORDER BY received_micros LIMIT 1);")
elif mutant == "no-reporter-cap":
    function = function.replace("IF held >= reporter_cap THEN", "IF false THEN")
open(sys.argv[2], "w").write(function + "\n")
PY
P -f "$WORK/small.sql" >/dev/null
P -c "DELETE FROM phishing_reports" >/dev/null
for number in 1 2; do mail "x$number@evil.test" $((10 + number)); done
check unverified-1 201 "$(post 7481 "$WORK/mail-11.eml")"
check unverified-2 201 "$(post 7481 "$WORK/mail-12.eml")"
mail x3@evil.test 13
check reporter-cap-429 429 "$(post 7481 "$WORK/mail-13.eml")"
contains reporter-full-code reporter_full "$(cat "$WORK/reply")"
forward alice@corp.test 14
check verified-still-201 201 "$(post 7481 "$WORK/mail-14.eml")"
check verified-key alice@corp.test "$(P -c "SELECT reporter_key FROM phishing_reports WHERE record::text LIKE '%fwd 14%'")"
for number in 15 16 17 18 19; do forward "r$number@corp.test" $number; post 7481 "$WORK/mail-$number.eml" >/dev/null; done
forward late@corp.test 20
check tenant-cap-429 429 "$(post 7481 "$WORK/mail-20.eml")"
contains tenant-full-code reports_full "$(cat "$WORK/reply")"
check retry-at-cap-200 200 "$(post 7481 "$WORK/mail-14.eml")"
check rows-at-cap 8 "$(P -c "SELECT count(*) FROM phishing_reports WHERE tenant = 'acme'")"
serve globex 7482
check second-tenant-201 201 "$(post 7482 "$WORK/mail-20.eml")"
post 7481 "$WORK/mail-14.eml" >/dev/null
IDA=$(sed 's/.*"id":"\([0-9a-f]*\)".*/\1/' "$WORK/reply")
check same-bytes-globex-201 201 "$(post 7482 "$WORK/mail-14.eml")"
IDB=$(sed 's/.*"id":"\([0-9a-f]*\)".*/\1/' "$WORK/reply")
check same-bytes-other-id different "$([[ -n "$IDA" && -n "$IDB" && "$IDA" != "$IDB" ]] && echo different || echo "$IDA $IDB")"
check both-tenants-rows 2 "$(P -c "SELECT count(*) FROM phishing_reports WHERE id IN ('$IDA', '$IDB')")"
echo "--- race: 12 concurrent inserts for a tenant at cap minus one"
P -c "DELETE FROM phishing_reports WHERE tenant = 'racer'" >/dev/null
for number in $(seq 1 7); do P -c "INSERT INTO phishing_reports VALUES ('racer', '$(printf '%064d' "$number")', 1, 'k$number', '{}')" >/dev/null; done
for number in $(seq 1 12); do
    (PE -c "INSERT INTO phishing_reports VALUES ('racer', '$(printf '%063dr' "$number" | tr r 1)', 1, 'q$number', '{}')" >/dev/null) &
    RACERS="${RACERS:-} $!"
done
wait $RACERS
check race-exactly-cap 8 "$(P -c "SELECT count(*) FROM phishing_reports WHERE tenant = 'racer'")"
echo "--- SQLSTATE of the refusals and of jsonb"
contains sqlstate-tenant-full PH001 "$(PE -c "\\set VERBOSITY verbose" -c "INSERT INTO phishing_reports VALUES ('racer', '$(printf '%064d' 99)', 1, 'z', '{}')")"
contains jsonb-nul 22P05 "$(PE -c "\\set VERBOSITY verbose" -c "SELECT '{\"a\":\"\\u0000\"}'::jsonb")"
echo "--- explain of the existence check and both counts on a new tenant, before any ANALYZE"
P -c "DELETE FROM phishing_reports WHERE tenant = 'fresh'" >/dev/null
P -c "PREPARE q1(text, text) AS SELECT 1 FROM phishing_reports WHERE tenant = \$1 AND id = \$2" >/dev/null 2>&1
PE -c "SET plan_cache_mode = force_generic_plan" -c "PREPARE e1(text, text) AS SELECT 1 FROM phishing_reports WHERE tenant = \$1 AND id = \$2" -c "EXPLAIN ANALYZE EXECUTE e1('fresh', 'x')" -c "PREPARE e2(text) AS SELECT count(*) FROM (SELECT 1 FROM phishing_reports WHERE tenant = \$1 LIMIT 8) AS counted" -c "EXPLAIN ANALYZE EXECUTE e2('fresh')" -c "PREPARE e3(text, text) AS SELECT count(*) FROM (SELECT 1 FROM phishing_reports WHERE tenant = \$1 AND reporter_key = \$2 LIMIT 2) AS counted" -c "EXPLAIN ANALYZE EXECUTE e3('fresh', 'k')" | grep -E "Scan|Execution Time"
echo "--- logs and audit hold no message text"
absent no-body-in-log "evil.test/1" "$(cat "$WORK"/api-*.log)"
absent no-token-in-log "$TOKEN" "$(cat "$WORK"/api-*.log "$WORK"/audit-*.log)"
absent no-digest-in-log "$DIGEST" "$(cat "$WORK"/api-*.log "$WORK"/audit-*.log)"
echo "--- service logs"
tail -n 20 "$WORK"/api-*.log | cut -c1-300
echo "failures=$failures"
exit "$failures"
