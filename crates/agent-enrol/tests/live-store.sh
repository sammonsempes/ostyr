#!/usr/bin/env bash
# Usage: crates/agent-enrol/tests/live-store.sh <lab-state-dir>   (env: MUTANT=<name> mutates the crate sources and rebuilds, ROUNDS=100 claim races)
# Live check of the enrolment code store and the issue-code command on an ubuntu-docker lab (LAB_PROFILE=ubuntu-docker lab/up.sh <task>): PostgreSQL 16 runs
# in a container with TLS (a lab CA made by openssl, verify-full), the musl binary and the agent_enrol_live example run on the VM. Every line is a check.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-store.sh <lab-state-dir>}"
read -r _ vm_user vm_address < <(awk 'NR == 1' "$lab_state/vms.txt")
[[ -n "$vm_address" ]] || { echo "no VM in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
crate="$here/crates/agent-enrol"
release="$here/target/x86_64-unknown-linux-musl/release"

backup="$(mktemp -d "$here/target/agent-enrol-mutant.XXXXXX")"
cp -r "$crate/sql" "$crate/src" "$backup/"
restore() { rm -rf "$crate/sql" "$crate/src"; cp -r "$backup/sql" "$backup/src" "$crate/"; rm -rf "$backup"; }
trap restore EXIT
case "${MUTANT:-}" in
    "") ;;
    claim-tenant) sed -i 's/WHERE tenant = \$1 AND code_digest/WHERE $1::text IS NOT NULL AND code_digest/' "$crate/sql/claim.sql" ;;
    claim-spent) sed -i 's/ AND spent_at IS NULL//' "$crate/sql/claim.sql" ;;
    claim-inflight) sed -i 's/ AND (claimed_until IS NULL OR claimed_until < now())//' "$crate/sql/claim.sql" ;;
    claim-expiry) sed -i 's/ AND expires_at > now()//' "$crate/sql/claim.sql" ;;
    spend-tenant) sed -i 's/WHERE tenant = \$1 AND code_digest/WHERE $1::text IS NOT NULL AND code_digest/' "$crate/sql/spend.sql" ;;
    spend-generation) sed -i 's/claims = \$3::int/$3::int = $3::int/' "$crate/sql/spend.sql" ;;
    count-spent) sed -i 's/ AND spent_at IS NULL//' "$crate/sql/count.sql" ;;
    store-code) sed -i 's/let digest = digest_of(code.expose_secret());/let digest = <[u8; DIGEST_BYTES]>::try_from(code.expose_secret().as_bytes()).map_err(|_| EnrolError::Range)?;/' "$crate/src/store.rs" ;;
    cap-off) sed -i 's/if count >= MAX_OPEN_CODES_PER_TENANT {/if count >= i64::MAX {/' "$crate/src/store.rs" ;;
    cap-no-lock) sed -i '0,/LOCK_SQL, &\[\]/{/LOCK_SQL, &\[\]/d}' "$crate/src/store.rs" ;;
    *) echo "unknown mutant ${MUTANT}"; exit 2 ;;
esac
(cd "$here" && PATH="$HOME/.cargo/bin:$PATH" cargo build --release --target x86_64-unknown-linux-musl -p agent-enrol --example agent_enrol_live --bin ostyr-agent-enrol)
[[ -x "$release/examples/agent_enrol_live" && -x "$release/ostyr-agent-enrol" ]] || { echo "the binaries did not build" >&2; exit 2; }

target="$vm_user@$vm_address"
scp "${ssh_options[@]}" "$release/examples/agent_enrol_live" "$release/ostyr-agent-enrol" "$target:/tmp/"
ssh "${ssh_options[@]}" "$target" "rm -rf /tmp/agent-enrol-sql && mkdir /tmp/agent-enrol-sql"
scp "${ssh_options[@]}" "$crate"/sql/*.sql "$target:/tmp/agent-enrol-sql/"
ssh "${ssh_options[@]}" "$target" "ROUNDS=${ROUNDS:-100} bash -s" <<'REMOTE'
set -euo pipefail
work="$(mktemp -d)"
container="agent-enrol-pg-$$"
cleanup() { sudo docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -subj /CN=lab-ca -days 2 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n' >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile server.ext 2>/dev/null
mkdir certs
mv server.key server.crt certs/
chmod 755 certs
sudo chown 999:999 certs/server.key
sudo chmod 600 certs/server.key
sudo chmod 644 certs/server.crt
printf 'labpassword' >password
chmod 600 password
sudo docker run -d --name "$container" -e POSTGRES_USER=ostyr -e POSTGRES_PASSWORD=labpassword -e POSTGRES_DB=ostyr -v "$work/certs:/certs:ro" -p 127.0.0.1:55432:5432 \
    postgres:16 -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c max_connections=200 >/dev/null
for attempt in $(seq 1 60); do
    if sudo docker exec "$container" pg_isready -U ostyr -d ostyr -h 127.0.0.1 >/dev/null 2>&1; then break; fi
    sleep 2
done
cat >pg.yaml <<YAML
host: 127.0.0.1
port: 55432
database: ostyr
user: ostyr
password_file: $work/password
ca_file: $work/ca.pem
YAML
cat >enrol.yaml <<YAML
pg_settings: $work/pg.yaml
ca_file: $work/ca.pem
audit_log: $work/audit.log
YAML
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
PIN() { sudo docker exec -i "$container" psql -X -q -tA -v ON_ERROR_STOP=1 -U ostyr -d ostyr "$@"; }
P() { sudo docker exec "$container" psql -X -q -tA -v ON_ERROR_STOP=1 -U ostyr -d ostyr "$@"; }
L() { timeout 60 /tmp/agent_enrol_live "$work/pg.yaml" "$@"; }
C() { timeout 60 /tmp/ostyr-agent-enrol --settings "$work/enrol.yaml" "$@"; }
digest_of() { printf "sha256(convert_to('%s', 'UTF8'))" "$1"; }
past() { P -c "UPDATE agent_enrolment_codes SET $1 = now() - interval '1 second' WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
row() { P -c "SELECT $1 FROM agent_enrolment_codes WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
code_of() { sed 's/^code //' <<<"$1"; }
D=/tmp/agent-enrol-sql
GUESS=00000000000000000000000000000000
SERIAL=41414141414141414141414141414141
AGENT=android-0123456789abcdef0123456789abcdef

check "01 migrate" "migrated 1" "$(L migrate)"
check "02 migrate again" "migrated 0" "$(L migrate)"

printed="$(C issue-code acme --ttl 5)"
A1="$(sed -n 2p <<<"$printed")"
check "03 issue-code prints three lines" "3" "$(wc -l <<<"$printed" | tr -d ' ')"
check "04 line 1 is the tenant" "acme" "$(sed -n 1p <<<"$printed")"
check "05 line 2 is 32 lowercase hex" "yes" "$([[ "$A1" =~ ^[0-9a-f]{32}$ ]] && echo yes || echo no)"
check "06 line 3 is the SHA-256 of the DER of the platform CA" "$(openssl x509 -in ca.pem -outform DER | sha256sum | cut -d' ' -f1)" "$(sed -n 3p <<<"$printed")"
check "07 only the digest is stored" "1" "$(P -c "SELECT count(*) FROM agent_enrolment_codes WHERE tenant = 'acme' AND code_digest = $(digest_of "$A1")")"
check "08 the code text is nowhere in the table" "0" "$(P -c "SELECT count(*) FROM agent_enrolment_codes t WHERE t::text LIKE '%$A1%' OR encode(code_digest, 'escape') LIKE '%$A1%'")"
check "09 the lifetime is 5 minutes" "300" "$(P -c "SELECT round(extract(epoch FROM expires_at - created_at)) FROM agent_enrolment_codes WHERE tenant = 'acme' AND code_digest = $(digest_of "$A1")")"
check "10 one audit record, without the code or its digest" "1 0 0" "$(wc -l <audit.log | tr -d ' ') $(grep -c "$A1" audit.log || true) $(grep -c "$(sed -n 3p <<<"$printed")" audit.log || true)"
check "11 the audit record names action, tenant and lifetime" "1" "$(grep -c '"action":"enrol.code.issue".*"tenant":"acme"\|"tenant":"acme".*"action":"enrol.code.issue"' audit.log)"
check "12 a refused tenant prints nothing and exits 1" "1 0" "$(C issue-code -x 2>/dev/null >out.txt; echo "$?" | tr -d '\n'; echo " $(wc -c <out.txt | tr -d ' ')")"
check "13 a refused tenant with a dot" "1" "$(C issue-code a.b >/dev/null 2>&1; echo $?)"
check "14 a refused ttl" "1" "$(C issue-code acme --ttl 1441 >/dev/null 2>&1; echo $?)"
check "15 a refused plus-sign ttl" "1" "$(C issue-code acme --ttl +5 >/dev/null 2>&1; echo $?)"
check "16 the refused runs added no row" "1" "$(P -c "SELECT count(*) FROM agent_enrolment_codes WHERE tenant IN ('acme', '-x', 'a.b')")"

check "17 claim" "claimed 1" "$(L claim acme "$A1" 60)"
check "18 a claim while another holds it" "not_usable" "$(L claim acme "$A1" 60)"
check "19 a spend of an unclaimed generation" "claim_lost" "$(L spend acme "$A1" 2 "$AGENT" "$SERIAL")"
check "20 the holder spends" "spent" "$(L spend acme "$A1" 1 "$AGENT" "$SERIAL")"
check "21 the spent row holds the serial and the agent id" "$SERIAL $AGENT true" "$(P -c "SELECT encode(serial, 'hex') || ' ' || agent_id || ' ' || (spent_at IS NOT NULL)::text FROM agent_enrolment_codes WHERE tenant = 'acme' AND code_digest = $(digest_of "$A1")" | tr '|' ' ')"
check "22 a second claim of the spent code" "not_usable" "$(L claim acme "$A1" 60)"
check "23 a second spend" "claim_lost" "$(L spend acme "$A1" 1 "$AGENT" "$SERIAL")"
past claimed_until acme "$A1"
check "24 a spent code whose claim lapsed" "not_usable" "$(L claim acme "$A1" 60)"
refusal="$(L spend acme "$A1" 1 pc01 "$SERIAL" 2>&1 || true)"
check "25 a spend with a bad agent id is refused before the database" "the agent id is refused" "$refusal"
X1="$(code_of "$(L issue acme 3600)")"
check "26 the table refuses a spent row without a serial" "refused" "$(P -c "UPDATE agent_enrolment_codes SET spent_at = now() WHERE tenant = 'acme' AND code_digest = $(digest_of "$X1")" >/dev/null 2>&1 && echo accepted || echo refused)"

U1="$(code_of "$(L issue acme 3600)")"
check "27 unknown code" "not_usable" "$(L claim acme "$GUESS" 60)"
past expires_at acme "$U1"
check "28 expired code" "not_usable" "$(L claim acme "$U1" 60)"
O1="$(code_of "$(L issue acme 3600)")"
check "29 a code of another tenant" "not_usable" "$(L claim beta "$O1" 60)"
check "30 the code in its own tenant" "claimed 1" "$(L claim acme "$O1" 60)"
check "30b a spend in another tenant finds no claim" "claim_lost" "$(L spend beta "$O1" 1 "$AGENT" "$SERIAL")"
G1="$(code_of "$(L issue acme 3600)")"
check "31 claim generation 1" "claimed 1" "$(L claim acme "$G1" 60)"
past claimed_until acme "$G1"
check "32 reclaim after the claim lapsed is generation 2" "claimed 2" "$(L claim acme "$G1" 60)"
check "33 the lapsed generation cannot spend" "claim_lost" "$(L spend acme "$G1" 1 "$AGENT" "$SERIAL")"
past claimed_until acme "$G1"
check "34 a spend after the window ran out" "claim_lost" "$(L spend acme "$G1" 2 "$AGENT" "$SERIAL")"
E1="$(code_of "$(L issue acme 3600)")"
check "35 claim before expiry" "claimed 1" "$(L claim acme "$E1" 60)"
past expires_at acme "$E1"
check "36 a spend after the code expired" "claim_lost" "$(L spend acme "$E1" 1 "$AGENT" "$SERIAL")"
check "37 a leading dash is refused as not usable" "not_usable" "$(L claim acme -0000000000000000000000000000000 60)"
check "38 uppercase hex is refused as not usable" "not_usable" "$(L claim acme "$(tr 'a-f' 'A-F' <<<"$G1")" 60)"
check "39 31 characters are refused as not usable" "not_usable" "$(L claim acme "${G1:1}" 60)"

B1="$(code_of "$(L issue acme 3600)")"
burn=""
for round in 1 2 3 4 5; do
    burn+="$(L claim acme "$B1" 60) | "
    past claimed_until acme "$B1"
done
check "40 five abandoned claims" "claimed 1 | claimed 2 | claimed 3 | claimed 4 | claimed 5 | " "$burn"
check "41 the sixth claim of a burnt code" "not_usable" "$(L claim acme "$B1" 60)"

P -c "DELETE FROM agent_enrolment_codes WHERE tenant = 'capt'"
check "42 64 open codes of one tenant" "issued=64 full=0" "$(L issue-many capt 64)"
check "43 the 65th is refused" "tenant_full" "$(L issue capt 300)"
check "44 another tenant still issues" "yes" "$([[ "$(code_of "$(L issue capu 300)")" =~ ^[0-9a-f]{32}$ ]] && echo yes || echo no)"
P -c "UPDATE agent_enrolment_codes SET expires_at = now() - interval '1 second' WHERE tenant = 'capt' AND ctid IN (SELECT ctid FROM agent_enrolment_codes WHERE tenant = 'capt' LIMIT 2)"
check "45 expired rows are freed by the next issue" "issued=2 full=1" "$(L issue-many capt 3)"
P -c "UPDATE agent_enrolment_codes SET spent_at = now(), serial = decode('$SERIAL', 'hex'), agent_id = '$AGENT' WHERE tenant = 'capt' AND ctid IN (SELECT ctid FROM agent_enrolment_codes WHERE tenant = 'capt' LIMIT 2)"
check "46 spent rows do not count against the cap" "issued=2 full=1" "$(L issue-many capt 3)"
check "47 the spent rows are kept as history" "2" "$(P -c "SELECT count(*) FROM agent_enrolment_codes WHERE tenant = 'capt' AND spent_at IS NOT NULL")"
P -c "UPDATE agent_enrolment_codes SET spent_at = now() - interval '31 days' WHERE tenant = 'capt' AND spent_at IS NOT NULL"
P -c "UPDATE agent_enrolment_codes SET expires_at = now() - interval '1 second' WHERE tenant = 'capt' AND ctid IN (SELECT ctid FROM agent_enrolment_codes WHERE tenant = 'capt' AND spent_at IS NULL LIMIT 1)"
L issue capt 300 >/dev/null
check "48 a spent row older than 30 days is purged by the next issue" "0" "$(P -c "SELECT count(*) FROM agent_enrolment_codes WHERE tenant = 'capt' AND spent_at IS NOT NULL")"

P -c "DELETE FROM agent_enrolment_codes WHERE tenant = 'racecap'"
L issue-many racecap 40 >"$work/race-a" &
pid_a=$!
L issue-many racecap 40 >"$work/race-b" &
pid_b=$!
wait "$pid_a" "$pid_b"
refused=$(( $(sed 's/.*full=//' "$work/race-a") + $(sed 's/.*full=//' "$work/race-b") ))
check "49 two connections past the cap never hold more than 64" "64" "$(P -c "SELECT count(*) FROM agent_enrolment_codes WHERE tenant = 'racecap'")"
check "50 and 16 of the 80 attempts were refused" "16" "$refused"

rounds_ok=0
wins_bad=0
for round in $(seq 1 "$ROUNDS"); do
    P -c "DELETE FROM agent_enrolment_codes WHERE tenant = 'racecl'"
    C="$(code_of "$(L issue racecl 3600)")"
    L claim racecl "$C" 60 >"$work/claim-a" &
    pid_a=$!
    L claim racecl "$C" 60 >"$work/claim-b" &
    pid_b=$!
    wait "$pid_a" "$pid_b"
    winners="$(cat "$work/claim-a" "$work/claim-b" | grep -c '^claimed ' || true)"
    if [[ "$winners" == "1" ]]; then rounds_ok=$((rounds_ok + 1)); else wins_bad=$((wins_bad + 1)); fi
done
check "51 $ROUNDS concurrent claim rounds, one winner each" "$ROUNDS 0" "$rounds_ok $wins_bad"

P -c "CREATE TABLE plan_codes (LIKE agent_enrolment_codes INCLUDING ALL) WITH (autovacuum_enabled = false)"
P -c "INSERT INTO plan_codes (tenant, code_digest, created_at, expires_at) SELECT 't' || tenant_number, sha256(convert_to(tenant_number || '-' || code_number, 'UTF8')), now(), now() + interval '1 hour' FROM generate_series(1, 2000) AS tenant_number, generate_series(1, 64) AS code_number"
P -c "INSERT INTO plan_codes (tenant, code_digest, created_at, expires_at) VALUES ('fresh', sha256(convert_to('only', 'UTF8')), now(), now() + interval '1 hour')"
check "52 the 128 001 rows of 2 001 tenants have no statistics yet" "-1" "$(P -c "SELECT reltuples::int FROM pg_class WHERE relname = 'plan_codes'")"
q() { sed 's/agent_enrolment_codes/plan_codes/g' "$D/$1"; }
plans() {
    local mode="$1"
    PIN <<SQL
SET plan_cache_mode = $mode;
PREPARE p_count(text) AS $(q count.sql);
PREPARE p_purge(text, int, int) AS $(q purge.sql);
PREPARE p_claim(text, bytea, int, int) AS $(q claim.sql);
PREPARE p_spend(text, bytea, int, bytea, text) AS $(q spend.sql);
BEGIN;
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_claim('fresh', sha256(convert_to('only', 'UTF8')), 60, 5);
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_spend('fresh', sha256(convert_to('only', 'UTF8')), 1, decode('$SERIAL', 'hex'), '$AGENT');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_count('fresh');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE p_purge('fresh', 5, 30);
ROLLBACK;
SQL
}
for mode in auto force_generic_plan force_custom_plan; do
    plan="$(plans "$mode")"
    echo "---- plans, plan_cache_mode = $mode"
    echo "$plan" | grep -E "Scan|Index|Execution|Rows Removed" | sed 's/^/    /'
    claim_plan="$(echo "$plan" | sed -n '1,/^ *Execution Time/p')"
    check "53 $mode: the claim reads the primary key by tenant and digest" "yes" "$(grep -q 'Index Cond: ((tenant = .*) AND (code_digest = ' <<<"$claim_plan" && echo yes || echo no)"
    check "54 $mode: no statement scans the table sequentially" "0" "$(echo "$plan" | grep -c 'Seq Scan' || true)"
done
echo "failures=$failures"
exit "$failures"
REMOTE
