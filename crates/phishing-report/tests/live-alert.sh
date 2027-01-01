#!/bin/bash
# Run as root on the datastore-pair client VM: each stored phishing report raises one alert over real PostgreSQL (V5R1B).
# Usage: live-alert.sh <bin-dir with phishing_api and ostyr-auth>
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
RUN=/opt/ostyr-phishing-alert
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
P -c "DELETE FROM alerts WHERE tenant = 'acme' AND rule_id LIKE 'phishing.%'" >/dev/null 2>&1 || true
P -c "DELETE FROM alerts WHERE tenant = 'acme' AND rule_id = 'alerts.cap_reached'" >/dev/null 2>&1 || true
P -c "DELETE FROM alert_rule_budget WHERE tenant = 'acme'" >/dev/null 2>&1 || true
P -c "DROP TRIGGER IF EXISTS aaa_phishing_fail ON alerts; DROP FUNCTION IF EXISTS phishing_fail()" >/dev/null
TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
DIGEST=$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
cat >"$WORK/senders.yaml" <<EOT
senders:
  - name: mailbox
    token_sha256: $DIGEST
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
cat >"$WORK/module.yaml" <<EOT
name: phishing
version: "1"
tenant: acme
listen: "127.0.0.1:7491"
settings:
  pg_settings: $WORK/pg.yaml
  phishing.settings_file: $WORK/phishing.yaml
  otlp.senders_file: $WORK/senders.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
EOT
timeout 1h "$RUN/phishing_api" "$WORK/module.yaml" >"$WORK/api.log" 2>&1 &
PIDS="$!"
for _ in $(seq 1 60); do curl -s -o /dev/null "http://127.0.0.1:7491/health" && break; sleep 0.5; done
post() { curl -s -o "$WORK/reply" -w '%{http_code}' -X POST -H 'Content-Type: message/rfc822' -H "Authorization: Bearer $TOKEN" --data-binary @"$2" "http://127.0.0.1:$1/phishing/reports"; }
forward() {
    printf 'From: %s\nTo: soc@corp.test\nSubject: SECRETSUBJECT %s\nAuthentication-Results: mx.corp.test; dmarc=pass header.from=corp.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b1"\n\n--b1\nContent-Type: text/plain\n\nsee attached\n--b1\nContent-Type: message/rfc822\n\nFrom: phisher@evil.test\nSubject: SECRETSUBJECT hi %s\n\nclick http://evil.test/SECRETPATH%s\n--b1--\n' "$1" "$2" "$2" "$2" >"$WORK/mail-$2.eml"
}
mail() {
    printf 'From: %s\nTo: soc@corp.test\nSubject: SECRETSUBJECT %s\n\nsee http://evil.test/SECRETPATH%s\n' "$1" "$2" "$2" >"$WORK/mail-$2.eml"
}
ALERTS() { P -c "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = '$1'"; }
echo "--- the service role"
PE -c "\\du"
PE -c "SELECT current_user, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user), (SELECT tableowner FROM pg_tables WHERE tablename = 'alerts')"
echo "--- a verified forward"
forward alice@corp.test 1
check first-201 201 "$(post 7491 "$WORK/mail-1.eml")"
ID=$(sed 's/.*"id":"\([0-9a-f]*\)".*/\1/' "$WORK/reply")
P -c "SELECT rule_id, severity, tenant, user_name, event_time, event_ids::text, summary FROM alerts WHERE tenant = 'acme'"
check one-alert 1 "$(ALERTS phishing.reported)"
check rule-severity-tenant-user "phishing.reported|medium|acme|alice@corp.test" "$(P -c "SELECT rule_id, severity, tenant, user_name FROM alerts WHERE tenant = 'acme' AND rule_id = 'phishing.reported'")"
check event-id "[\"$ID\"]" "$(P -c "SELECT event_ids::text FROM alerts WHERE tenant = 'acme' AND rule_id = 'phishing.reported'" | tr -d ' ')"
SUMMARY=$(P -c "SELECT summary FROM alerts WHERE tenant = 'acme' AND rule_id = 'phishing.reported'")
contains summary-record "$ID" "$SUMMARY"
contains summary-domain evil.test "$SUMMARY"
absent summary-no-subject SECRETSUBJECT "$SUMMARY"
absent summary-no-url SECRETPATH "$SUMMARY"
check retry-200 200 "$(post 7491 "$WORK/mail-1.eml")"
check still-one-alert 1 "$(ALERTS phishing.reported)"
echo "--- an unverified report and a failing alert insert (a trigger, the role owns the table)"
mail x@evil.test 2
P -c "CREATE FUNCTION phishing_fail() RETURNS trigger LANGUAGE plpgsql AS \$f\$ BEGIN RAISE EXCEPTION 'lab refusal'; END \$f\$; CREATE TRIGGER aaa_phishing_fail BEFORE INSERT ON alerts FOR EACH ROW WHEN (NEW.rule_id = 'phishing.reported_unverified') EXECUTE FUNCTION phishing_fail()" >/dev/null
check alert-failed-500 500 "$(post 7491 "$WORK/mail-2.eml")"
contains alert-failed-code alert_failed "$(cat "$WORK/reply")"
check record-kept 1 "$(P -c "SELECT count(*) FROM phishing_reports WHERE record::text LIKE '%SECRETSUBJECT 2%'")"
check no-unverified-alert 0 "$(ALERTS phishing.reported_unverified)"
P -c "DROP TRIGGER aaa_phishing_fail ON alerts; DROP FUNCTION phishing_fail()" >/dev/null
check retry-200-after-restore 200 "$(post 7491 "$WORK/mail-2.eml")"
check unverified-alert-now 1 "$(ALERTS phishing.reported_unverified)"
check unverified-no-user "" "$(P -c "SELECT coalesce(user_name, '') FROM alerts WHERE tenant = 'acme' AND rule_id = 'phishing.reported_unverified'")"
check still-one-verified 1 "$(ALERTS phishing.reported)"
echo "--- the per-rule alert cap"
P -c "SELECT rule_id, window_start::text, admitted, refused FROM alert_rule_budget WHERE tenant = 'acme' ORDER BY rule_id"
BEFORE=$(P -c "SELECT admitted FROM alert_rule_budget WHERE tenant = 'acme' AND rule_id = 'phishing.reported'")
P -c "UPDATE alert_rule_budget SET admitted = 1000 WHERE tenant = 'acme' AND rule_id = 'phishing.reported_unverified'" >/dev/null
mail y@evil.test 3
check capped-report-201 201 "$(post 7491 "$WORK/mail-3.eml")"
check capped-record-stored 1 "$(P -c "SELECT count(*) FROM phishing_reports WHERE record::text LIKE '%SECRETSUBJECT 3%'")"
check capped-no-new-alert 1 "$(ALERTS phishing.reported_unverified)"
check cap-alert-row 1 "$(P -c "SELECT count(*) FROM alerts WHERE tenant = 'acme' AND rule_id = 'alerts.cap_reached'")"
check other-rule-untouched "$BEFORE" "$(P -c "SELECT admitted FROM alert_rule_budget WHERE tenant = 'acme' AND rule_id = 'phishing.reported'")"
mail z@evil.test 4
forward bob@corp.test 5
check other-rule-still-201 201 "$(post 7491 "$WORK/mail-5.eml")"
check other-rule-alert 2 "$(ALERTS phishing.reported)"
echo "--- logs and audit hold no message text"
absent no-subject-in-log SECRETSUBJECT "$(cat "$WORK/api.log" "$WORK/audit.log")"
absent no-path-in-log SECRETPATH "$(cat "$WORK/api.log" "$WORK/audit.log")"
echo "--- service logs"
tail -n 12 "$WORK/api.log" | cut -c1-300
echo "failures=$failures"
exit "$failures"
