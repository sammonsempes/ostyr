#!/bin/bash
# Run as root on the datastore-pair client VM: the platform `phishing` module over real PostgreSQL (V5R1AW).
# Usage: live-phishing.sh <bin-dir with ostyr-platform and ostyr-auth>
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
RUN=/opt/ostyr-platform-live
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
install -m 755 "$BIN/ostyr-platform" "$RUN/ostyr-platform"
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
P -c "DROP TABLE IF EXISTS phishing_reports CASCADE; DROP FUNCTION IF EXISTS phishing_cap_enforce()" >/dev/null
P -c "DELETE FROM schema_migrations WHERE namespace = 'phishing'" >/dev/null 2>&1 || true
token() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
COLLECTOR_TOKEN=$(token)
TRACER_TOKEN=$(token)
BAD_TOKEN=$(token)
cat >"$WORK/senders.yaml" <<EOT
senders:
  - name: mailbox
    token_sha256: $(printf '%s' "$COLLECTOR_TOKEN" | sha256sum | cut -d' ' -f1)
  - name: tracer
    token_sha256: $(printf '%s' "$TRACER_TOKEN" | sha256sum | cut -d' ' -f1)
EOT
cat >"$WORK/phishing.yaml" <<EOT
collectors:
  - mailbox
internal_domains:
  - corp.test
trusted_authserv_ids:
  - mx.corp.test
EOT
cp "$WORK/phishing.yaml" "$WORK/phishing.good"
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
$AUTH <<<"bootstrap admin Lab-Admin-Pass-1" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" -keyout "$WORK/server.key" -out "$WORK/server.pem" 2>/dev/null
PORT=7491
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: tisoa
listen: "127.0.0.1:$PORT"
settings:
  modules: "alerts, phishing"
  pg_settings: $WORK/pg.yaml
  phishing.settings_file: $WORK/phishing.yaml
  otlp.senders_file: $WORK/senders.yaml
  tls_certificate: $WORK/server.pem
  tls_key: $WORK/server.key
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOT
timeout 1h "$RUN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform.log" 2>&1 &
PIDS=$!
URL=https://localhost:$PORT
C() { curl -s --cacert "$WORK/server.pem" --resolve "localhost:$PORT:127.0.0.1" "$@"; }
for _ in $(seq 1 80); do C -o /dev/null "$URL/health" && break; sleep 0.5; done
post() { C -o "$WORK/reply" -w '%{http_code}' -X POST -H 'Content-Type: message/rfc822' -H "Authorization: Bearer $1" --data-binary @"$2" "$URL${3:-/phishing/reports}"; }
printf 'From: alice@corp.test\nTo: soc@corp.test\nSubject: report 1\n\nsee http://evil.test/1\n' >"$WORK/mail-1.eml"
printf 'From: alice@corp.test\nTo: soc@corp.test\nSubject: report 2\n\nsee http://evil.test/2\n' >"$WORK/mail-2.eml"
echo "--- migration and a real report"
check table-exists phishing_reports "$(P -c "SELECT to_regclass('public.phishing_reports')")"
check migrations-recorded 1 "$(P -c "SELECT count(*) FROM schema_migrations WHERE namespace = 'phishing'")"
check collector-201 201 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
ID=$(sed 's/.*"id":"\([0-9a-f]*\)".*/\1/' "$WORK/reply")
check id-64-hex 64 "${#ID}"
check row-read-back "$ID|unverified" "$(P -c "SELECT id, reporter_key FROM phishing_reports")"
check retry-200 200 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
echo "--- refusals"
check tracer-on-reports-403 403 "$(post "$TRACER_TOKEN" "$WORK/mail-1.eml")"
contains tracer-code sender_not_allowed "$(cat "$WORK/reply")"
check no-token-401 401 "$(C -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: message/rfc822' --data-binary @"$WORK/mail-1.eml" "$URL/phishing/reports")"
check bad-token-401 401 "$(post "$BAD_TOKEN" "$WORK/mail-1.eml")"
check collector-on-unmounted-trace-route-refused 401 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml" /v1/traces)"
check still-one-row 1 "$(P -c "SELECT count(*) FROM phishing_reports")"
echo "--- F120B: an unlisted sender is refused before its body is read, both ways of a reload"
head -c 25000000 /dev/zero >"$WORK/big25.bin"
SERVER_PID=$(pgrep -x ostyr-platform | head -n 1)
read_bytes() { awk '/^rchar:/ {print $2}' "/proc/$SERVER_PID/io"; }
BEFORE=$(read_bytes)
check tracer-25mib-403 403 "$(post "$TRACER_TOKEN" "$WORK/big25.bin")"
AFTER=$(read_bytes)
echo "server read $((AFTER - BEFORE)) bytes for a 25 MB (25000000) POST refused with 403"
check refused-upload-read-under-1mib 1 "$(( AFTER - BEFORE < 1048576 ? 1 : 0 ))"
BEFORE=$(read_bytes)
check collector-25mib-reaches-handler-not-403 1 "$(code=$(post "$COLLECTOR_TOKEN" "$WORK/big25.bin"); [[ "$code" != 403 && "$code" != 401 ]] && echo 1 || echo "$code")"
AFTER=$(read_bytes)
echo "server read $((AFTER - BEFORE)) bytes for the same 25 MiB POST of the listed collector"
check listed-upload-read-over-20mib 1 "$(( AFTER - BEFORE > 20000000 ? 1 : 0 ))"
sed 's/  - mailbox/  - mailbox\n  - tracer/' "$WORK/phishing.good" >"$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
check tracer-added-to-collectors-201 201 "$(post "$TRACER_TOKEN" "$WORK/mail-2.eml")"
cp "$WORK/phishing.good" "$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
BEFORE=$(read_bytes)
check tracer-removed-again-403 403 "$(post "$TRACER_TOKEN" "$WORK/big25.bin")"
AFTER=$(read_bytes)
echo "server read $((AFTER - BEFORE)) bytes for a 25 MB POST of the removed sender"
check removed-again-upload-read-under-16kib 1 "$(( AFTER - BEFORE < 16384 ? 1 : 0 ))"
echo "--- 1 MiB and 20 MiB messages through the production child limit"
head -c 1000000 /dev/zero | tr '\0' 'a' | sed 's/\(.\{70\}\)/\1\n/g' >"$WORK/body.txt"
{ printf 'From: alice@corp.test\nTo: soc@corp.test\nSubject: big\n\n'; cat "$WORK/body.txt"; printf 'http://evil.test/big\n'; } >"$WORK/big1.eml"
echo "1 MiB answered: $(post "$COLLECTOR_TOKEN" "$WORK/big1.eml") $(head -c 200 "$WORK/reply")"
head -c 20000000 /dev/zero | tr '\0' 'a' | sed 's/\(.\{70\}\)/\1\n/g' >"$WORK/body.txt"
{ printf 'From: alice@corp.test\nTo: soc@corp.test\nSubject: big20\n\n'; cat "$WORK/body.txt"; printf 'http://evil.test/big20\n'; } >"$WORK/big20.eml"
echo "20 MiB answered: $(post "$COLLECTOR_TOKEN" "$WORK/big20.eml") $(head -c 200 "$WORK/reply")"
check no-child-left 0 "$(pgrep -c -f -- '--ostyr-phishing-parse-child' || true)"
echo "--- a bad phishing.yaml reload keeps the old file"
printf 'collectors: nope\n' >"$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
AUDIT=$(cat "$WORK/audit.log")
contains reload-denied-audited '"outcome":"denied"' "$AUDIT"
contains reload-names-file phishing.yaml "$AUDIT"
check old-file-kept 200 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
echo "--- an empty collector list reload keeps the old file too"
printf 'collectors:\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n' >"$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
check old-file-kept-empty 200 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
echo "--- a collector rename applies live"
sed 's/mailbox/other/' "$WORK/phishing.good" >"$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
check renamed-collector-403 403 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
cp "$WORK/phishing.good" "$WORK/phishing.yaml"
kill -HUP "$PIDS"
sleep 3
check restored-200 200 "$(post "$COLLECTOR_TOKEN" "$WORK/mail-1.eml")"
echo "--- no secret in the log or audit"
absent token-in-log "$COLLECTOR_TOKEN" "$(cat "$WORK/platform.log")"
absent token-in-audit "$COLLECTOR_TOKEN" "$(cat "$WORK/audit.log")"
absent body-in-log "see http://evil.test/1" "$(cat "$WORK/platform.log")"
echo "--- audit and api.request records"
grep -c 'api.request' "$WORK/audit.log"
grep 'sender:tracer' "$WORK/audit.log" | head -3
echo "failures=$failures"
exit "$failures"
