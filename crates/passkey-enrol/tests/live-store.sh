#!/usr/bin/env bash
# Usage: crates/passkey-enrol/tests/live-store.sh <lab-state-dir>   (env: MUTANT=<name> mutates the crate sources and rebuilds, ROUNDS=100 claim races)
# Live check of the enrolment code store on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the real store functions run through the
# passkey_enrol_live example on the client VM over TLS against a scratch database of the datastore VM (PostgreSQL 16). Every line is a check.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-store.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
crate="$here/crates/passkey-enrol"
binary="$here/target/x86_64-unknown-linux-musl/release/examples/passkey_enrol_live"

backup="$(mktemp -d "$here/target/passkey-mutant.XXXXXX")"
cp -r "$crate/sql" "$crate/src" "$backup/"
restore() { rm -rf "$crate/sql" "$crate/src"; cp -r "$backup/sql" "$backup/src" "$crate/"; rm -rf "$backup"; }
trap restore EXIT
case "${MUTANT:-}" in
    "") ;;
    claim-spent) sed -i 's/ AND spent_at IS NULL//' "$crate/sql/claim.sql" ;;
    claim-inflight) sed -i 's/ AND (claimed_until IS NULL OR claimed_until < now())//' "$crate/sql/claim.sql" ;;
    claim-burn) sed -i 's/ AND claims < \$4::int/ AND $4::int = $4::int/' "$crate/sql/claim.sql" ;;
    claim-expiry) sed -i 's/ AND expires_at > now()//' "$crate/sql/claim.sql" ;;
    claim-cut-user) sed -i 's/left(user_id, 33)/user_id/' "$crate/sql/claim.sql" ;;
    claim-cut-mac) sed -i 's/substring(code_mac FROM 1 FOR 33)/code_mac/' "$crate/sql/claim.sql" ;;
    insert-expiry) sed -i 's/to_timestamp(\$4::bigint)/clock_timestamp() + interval '"'1 hour'"'/' "$crate/sql/insert.sql" ;;
    claim-tenant) sed -i 's/WHERE tenant = \$1 AND code_digest/WHERE $1::text IS NOT NULL AND code_digest/' "$crate/sql/claim.sql" ;;
    spend-generation) sed -i 's/claims = \$3::int/$3::int = $3::int/' "$crate/sql/spend.sql" ;;
    spend-window) sed -i 's/ AND claimed_until >= now()//' "$crate/sql/spend.sql" ;;
    spend-expiry) sed -i 's/ AND expires_at > now() RETURNING 1/ RETURNING 1/' "$crate/sql/spend.sql" ;;
    spend-spent) sed -i 's/ AND spent_at IS NULL//' "$crate/sql/spend.sql" ;;
    issue-no-revoke) sed -i '0,/REVOKE_USER_SQL, &\[&user_id\]/{/REVOKE_USER_SQL, &\[&user_id\]/d}' "$crate/src/store.rs" ;;
    issue-no-lock) sed -i '0,/LOCK_SQL, &\[\]/{/LOCK_SQL, &\[\]/d}' "$crate/src/store.rs" ;;
    purge-burnt) sed -i 's/ OR (claims >= \$2::int AND (claimed_until IS NULL OR claimed_until <= clock_timestamp()))/ OR ($2::int = $2::int AND false)/' "$crate/sql/purge.sql" ;;
    purge-running) sed -i 's/ AND (claimed_until IS NULL OR claimed_until <= clock_timestamp())//' "$crate/sql/purge.sql" ;;
    *) echo "unknown mutant ${MUTANT}"; exit 2 ;;
esac
(cd "$here" && PATH="$HOME/.cargo/bin:$PATH" cargo build --release --target x86_64-unknown-linux-musl -p passkey-enrol --example passkey_enrol_live)
[[ -x "$binary" ]] || { echo "the example did not build" >&2; exit 2; }

database="passkey_live_$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true; restore' EXIT

scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/passkey_enrol_live"
ssh "${ssh_options[@]}" "$client_user@$client_address" "rm -rf /tmp/passkey-sql && mkdir /tmp/passkey-sql"
scp "${ssh_options[@]}" "$crate"/sql/*.sql "$client_user@$client_address:/tmp/passkey-sql/"
ssh "${ssh_options[@]}" "$client_user@$client_address" "DATABASE=$database ROUNDS=${ROUNDS:-100} bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf '%s' "$POSTGRES_PASSWORD" >"$work/password"
chmod 600 "$work/password"
head -c 32 /dev/urandom >"$work/enrol.key"
cat >"$work/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $work/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
L() { timeout 60 /tmp/passkey_enrol_live "$work/pg.yaml" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
code_of() { sed 's/^code //' <<<"$1"; }
digest_of() { printf "sha256(convert_to('%s', 'UTF8'))" "$1"; }
past() { P -c "UPDATE passkey_enrolment_codes SET $1 = now() - interval '1 second' WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
row() { P -c "SELECT $1 FROM passkey_enrolment_codes WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
D=/tmp/passkey-sql
USERA=280000000000000001
USERB=280000000000000002
GUESS=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

OLD=OLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDO
check "00 the table before the signature" "migrated 1" "$(L migrate-first)"
P -c "INSERT INTO passkey_enrolment_codes (tenant, user_id, code_digest, created_at, expires_at) VALUES ('acme', '$USERA', $(digest_of "$OLD"), now(), now() + interval '1 hour')"
check "01 migrate a table that holds a code" "migrated 1" "$(L migrate)"
check "01b the code from before the upgrade" "code_unsigned $USERA" "$(L claim acme "$OLD" 60)"
P -c "DELETE FROM passkey_enrolment_codes"
check "02 migrate again" "migrated 0" "$(L migrate)"

line="$(L issue acme $USERA 300)"
A1="$(code_of "$line")"
check "03 issue returns a 43-character code" "43" "${#A1}"
check "04 only the digest is stored" "1" "$(P -c "SELECT count(*) FROM passkey_enrolment_codes WHERE tenant = 'acme' AND code_digest = $(digest_of "$A1")")"
check "05 the code text is nowhere in the table" "0" "$(P -c "SELECT count(*) FROM passkey_enrolment_codes WHERE tenant::text || user_id || encode(code_digest, 'escape') LIKE '%$A1%'")"
check "06 claim" "claimed $USERA 1" "$(L claim acme "$A1" 60)"
check "07 spend" "spent" "$(L spend acme "$A1" 60 1)"
check "08 a second claim of the spent code" "not_usable" "$(L claim acme "$A1" 60)"
check "09 a second spend" "claim_lost" "$(L spend acme "$A1" 60 1)"
past claimed_until acme "$A1"
check "09b a spent code whose claim lapsed" "not_usable" "$(L claim acme "$A1" 60)"

U1="$(code_of "$(L issue acme $USERA 300)")"
check "10 unknown code" "not_usable" "$(L claim acme "$GUESS" 60)"
past expires_at acme "$U1"
check "11 expired code" "not_usable" "$(L claim acme "$U1" 60)"

F1="$(code_of "$(L issue acme $USERA 300)")"
check "12 first claim of a fresh code" "claimed $USERA 1" "$(L claim acme "$F1" 60)"
check "13 a claim while another holds it" "not_usable" "$(L claim acme "$F1" 60)"
check "14 a spend of an unclaimed generation" "claim_lost" "$(L spend acme "$F1" 60 2)"
check "15 the holder still spends" "spent" "$(L spend acme "$F1" 60 1)"

B1="$(code_of "$(L issue acme $USERB 300)")"
burn=""
for round in 1 2 3 4 5; do
    burn+="$(L claim acme "$B1" 60) | "
    past claimed_until acme "$B1"
done
check "16 five abandoned ceremonies" "claimed $USERB 1 | claimed $USERB 2 | claimed $USERB 3 | claimed $USERB 4 | claimed $USERB 5 | " "$burn"
check "17 the sixth claim of a burnt code" "not_usable" "$(L claim acme "$B1" 60)"
check "18 claims counted" "5" "$(row claims acme "$B1")"

R1="$(code_of "$(L issue acme $USERA 300)")"
R2="$(code_of "$(L issue acme $USERA 300)")"
check "19 a code replaced by a newer one for the same user" "not_usable" "$(L claim acme "$R1" 60)"
check "20 the newer code" "claimed $USERA 1" "$(L claim acme "$R2" 60)"
check "21 revoke" "revoked" "$(L revoke acme $USERA)"
check "22 a revoked code" "not_usable" "$(L claim acme "$R2" 60)"

O1="$(code_of "$(L issue acme $USERA 300)")"
check "23 a code of another tenant" "not_usable" "$(L claim beta "$O1" 60)"
check "24 the code in its own tenant" "claimed $USERA 1" "$(L claim acme "$O1" 60)"

G1="$(code_of "$(L issue acme $USERA 300)")"
check "25 claim generation 1" "claimed $USERA 1" "$(L claim acme "$G1" 60)"
past claimed_until acme "$G1"
check "26 reclaim after the claim lapsed is generation 2" "claimed $USERA 2" "$(L claim acme "$G1" 60)"
check "27 the lapsed generation cannot spend" "claim_lost" "$(L spend acme "$G1" 60 1)"
past claimed_until acme "$G1"
check "28 a spend after the window ran out" "claim_lost" "$(L spend acme "$G1" 60 2)"
check "29 reclaim is generation 3" "claimed $USERA 3" "$(L claim acme "$G1" 60)"
check "30 the current generation spends" "spent" "$(L spend acme "$G1" 60 3)"
E1="$(code_of "$(L issue acme $USERA 300)")"
check "30b claim before expiry" "claimed $USERA 1" "$(L claim acme "$E1" 60)"
past expires_at acme "$E1"
check "30c a spend after the code expired" "claim_lost" "$(L spend acme "$E1" 60 1)"

set_row() { P -c "UPDATE passkey_enrolment_codes SET $1 WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
plant() { P -c "INSERT INTO passkey_enrolment_codes (tenant, user_id, code_digest, created_at, expires_at, expires_epoch, code_mac) VALUES ('forge', '$USERA', $(digest_of "$GUESS"), now(), now() + interval '1 hour', $1)"; }
unplant() { P -c "DELETE FROM passkey_enrolment_codes WHERE tenant = 'forge'"; }
LATER="extract(epoch FROM now())::bigint + 3600"
plant "NULL, NULL"
check "30d a planted row without a signature" "code_unsigned $USERA" "$(L claim forge "$GUESS" 60)"
unplant
plant "$LATER, sha256('anything')"
check "30e a planted row with 32 other bytes" "code_not_ours $USERA" "$(L claim forge "$GUESS" 60)"
unplant
V1="$(code_of "$(L issue forge $USERB 300)")"
set_row "user_id = '$USERA'" forge "$V1"
check "30f an own code given to another user" "code_not_ours $USERA" "$(L claim forge "$V1" 60)"
set_row "user_id = '$USERB', claimed_until = NULL" forge "$V1"
check "30g the same row put back" "claimed $USERB 2" "$(L claim forge "$V1" 60)"
set_row "tenant = 'forged', claimed_until = NULL" forge "$V1"
check "30h moved to another tenant" "code_not_ours $USERB" "$(L claim forged "$V1" 60)"
set_row "tenant = 'forge', claimed_until = NULL, code_digest = $(digest_of "$GUESS")" forged "$V1"
check "30i given another digest" "code_not_ours $USERB" "$(L claim forge "$GUESS" 60)"
unplant
V2="$(code_of "$(L issue forge $USERB 300)")"
set_row "expires_at = now() + interval '1 year', expires_epoch = extract(epoch FROM now())::bigint + 31536000" forge "$V2"
check "30j both expiries moved a year ahead" "code_not_ours $USERB" "$(L claim forge "$V2" 60)"
unplant
C1="$(code_of "$(L issue forge $USERA 300)")"
C2="$(code_of "$(L issue forge $USERB 300)")"
set_row "code_mac = (SELECT code_mac FROM passkey_enrolment_codes WHERE code_digest = $(digest_of "$C1"))" forge "$C2"
check "30k the signature of another good code" "code_not_ours $USERB" "$(L claim forge "$C2" 60)"
unplant
L issue forge $USERB 300 >/dev/null
check "30l the two expiries of a row are one time" "t" "$(P -c "SELECT expires_at = to_timestamp(expires_epoch) AND expires_epoch BETWEEN extract(epoch FROM now())::bigint + 290 AND extract(epoch FROM now())::bigint + 300 FROM passkey_enrolment_codes WHERE tenant = 'forge'")"
unplant
P -c "BEGIN; DROP INDEX passkey_enrolment_codes_user; ALTER TABLE passkey_enrolment_codes DROP CONSTRAINT passkey_enrolment_codes_code_mac_check; COMMIT"
P -c "INSERT INTO passkey_enrolment_codes (tenant, user_id, code_digest, created_at, expires_at, expires_epoch, code_mac) VALUES ('forge', repeat('9', 10000000), $(digest_of "$GUESS"), now(), now() + interval '1 hour', $LATER, convert_to(repeat('x', 10000000), 'UTF8'))"
check "30m a 10 MB user id and a 10 MB signature" "code_not_ours unreadable" "$(L claim forge "$GUESS" 60)"
check "30n the claim statement gives back at most 33 of each" "33 33" "$(P -c "PREPARE cut(text, bytea, int, int) AS $(cat "$D/claim.sql")" -c "UPDATE passkey_enrolment_codes SET claimed_until = NULL WHERE tenant = 'forge'" -c "EXECUTE cut('forge', $(digest_of "$GUESS"), 60, 5)" | awk -F'|' '{print length($1), (length($4) - 2) / 2}')"
unplant
P -c "CREATE INDEX passkey_enrolment_codes_user ON passkey_enrolment_codes (tenant, user_id); ALTER TABLE passkey_enrolment_codes ADD CONSTRAINT passkey_enrolment_codes_code_mac_check CHECK (octet_length(code_mac) = 32)"

first="$(L issue-many capt 1000 64)"
check "31 64 open codes of one tenant" "issued=64 full=0" "$first"
check "32 the 65th is refused" "tenant_full" "$(L issue capt 5000 300)"
check "33 another tenant still issues" "43" "$(code_of "$(L issue capu 1 300)" | awk '{print length($0)}')"
P -c "UPDATE passkey_enrolment_codes SET expires_at = now() - interval '1 second' WHERE tenant = 'capt' AND user_id IN ('1000', '1001')"
check "34 expired rows are freed by the next issue" "issued=2 full=1" "$(L issue-many capt 6000 3)"
P -c "UPDATE passkey_enrolment_codes SET spent_at = now() WHERE tenant = 'capt' AND user_id IN ('1002', '1003')"
check "35 spent rows are freed by the next issue" "issued=2 full=1" "$(L issue-many capt 7000 3)"
P -c "UPDATE passkey_enrolment_codes SET claims = 5, claimed_until = now() - interval '1 second' WHERE tenant = 'capt' AND user_id IN ('1004', '1005')"
check "36 burnt rows are freed by the next issue" "issued=2 full=1" "$(L issue-many capt 8000 3)"
P -c "UPDATE passkey_enrolment_codes SET claims = 5, claimed_until = now() + interval '5 minutes' WHERE tenant = 'capt' AND user_id IN ('1006')"
check "37 a burnt row whose claim still runs is kept" "1" "$(P -c "SELECT count(*) FROM passkey_enrolment_codes WHERE tenant = 'capt' AND user_id = '1006'")"
L issue-many capt 9000 1 >/dev/null
check "38 the running burnt row survived the purge" "1" "$(P -c "SELECT count(*) FROM passkey_enrolment_codes WHERE tenant = 'capt' AND user_id = '1006'")"

P -c "DELETE FROM passkey_enrolment_codes WHERE tenant = 'racecap'"
L issue-many racecap 10000 40 >"$work/race-a" &
pid_a=$!
L issue-many racecap 20000 40 >"$work/race-b" &
pid_b=$!
wait "$pid_a" "$pid_b"
rows="$(P -c "SELECT count(*) FROM passkey_enrolment_codes WHERE tenant = 'racecap'")"
refused=$(( $(sed 's/.*full=//' "$work/race-a") + $(sed 's/.*full=//' "$work/race-b") ))
check "39 two connections past the cap never hold more than 64" "64" "$rows"
check "40 and 16 of the 80 attempts were refused" "16" "$refused"

wins_bad=0
rounds_ok=0
for round in $(seq 1 "$ROUNDS"); do
    P -c "DELETE FROM passkey_enrolment_codes WHERE tenant = 'racecl'"
    C="$(code_of "$(L issue racecl "$((30000 + round))" 300)")"
    L claim racecl "$C" 60 >"$work/claim-a" &
    pid_a=$!
    L claim racecl "$C" 60 >"$work/claim-b" &
    pid_b=$!
    wait "$pid_a" "$pid_b"
    winners="$(cat "$work/claim-a" "$work/claim-b" | grep -c '^claimed ' || true)"
    if [[ "$winners" == "1" ]]; then rounds_ok=$((rounds_ok + 1)); else wins_bad=$((wins_bad + 1)); fi
done
check "41 $ROUNDS concurrent claim rounds, one winner each" "$ROUNDS 0" "$rounds_ok $wins_bad"

P -c "CREATE TABLE plan_codes (LIKE passkey_enrolment_codes INCLUDING ALL) WITH (autovacuum_enabled = false)"
P -c "INSERT INTO plan_codes (tenant, user_id, code_digest, created_at, expires_at) SELECT 't' || tenant_number, '1', sha256(convert_to(tenant_number || '-' || code_number, 'UTF8')), now(), now() + interval '1 hour' FROM generate_series(1, 2000) AS tenant_number, generate_series(1, 64) AS code_number"
P -c "INSERT INTO plan_codes (tenant, user_id, code_digest, created_at, expires_at) VALUES ('fresh', '7', sha256(convert_to('only', 'UTF8')), now(), now() + interval '1 hour')"
check "42 the 128 001 rows of 2 001 tenants have no statistics yet" "-1" "$(P -c "SELECT reltuples::int FROM pg_class WHERE relname = 'plan_codes'")"
q() { sed 's/passkey_enrolment_codes/plan_codes/g' "$D/$1"; }
plans() {
    local mode="$1"
    P <<SQL
SET plan_cache_mode = $mode;
PREPARE p_count(text) AS $(q count.sql);
PREPARE p_revoke(text, text) AS $(q revoke_user.sql);
PREPARE p_claim(text, bytea, int, int) AS $(q claim.sql);
PREPARE p_spend(text, bytea, int) AS $(q spend.sql);
BEGIN;
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_claim('fresh', sha256(convert_to('only', 'UTF8')), 60, 5);
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_spend('fresh', sha256(convert_to('only', 'UTF8')), 1);
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_count('fresh');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_revoke('fresh', '7');
ROLLBACK;
SQL
}
for mode in auto force_generic_plan force_custom_plan; do
    plan="$(plans "$mode")"
    echo "---- plans, plan_cache_mode = $mode"
    echo "$plan" | grep -E "Scan|Index|Execution|Rows Removed" | sed 's/^/    /'
    check "43 $mode: no sequential scan" "0" "$(echo "$plan" | grep -c 'Seq Scan' || true)"
    check "44 $mode: every statement uses an index" "yes" "$([[ "$(echo "$plan" | grep -c 'Index.*Scan' || true)" -ge 4 ]] && echo yes || echo no)"
done
echo "failures=$failures"
exit "$failures"
REMOTE
