#!/usr/bin/env bash
# Usage: deploy/compose/tests/restore-sql-test.sh            (as root in a lab VM with Docker: it starts the PostgreSQL image of compose.yaml, without a network)
#        deploy/compose/tests/restore-sql-test.sh mutants    (each mutated copy of the repair or of restore.sh must fail the check named for it)
# shellcheck disable=SC2034
# The repair of a restore on a real PostgreSQL: the functions restore_database, service_query and repair of restore.sh run as they are, with config/restore-repair.sql and the migrations of the crates that own the tables.
set -euo pipefail
export LC_ALL=C

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
CRATES_DIR="$(cd "$COMPOSE_DIR/../../crates" && pwd)"
readonly TESTS_DIR COMPOSE_DIR CRATES_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${RESTORE_TEST_SCRIPT:-$COMPOSE_DIR/restore.sh}"
readonly REPAIR_UNDER_TEST="${RESTORE_TEST_REPAIR:-$COMPOSE_DIR/config/restore-repair.sql}"
readonly NAME="restore-sql-test-$$"
readonly LARGEST=9223372036854775807
readonly WAITS=60
failures=0

systemd-detect-virt --quiet --vm || { echo "in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    [[ -z "${RESTORE_TEST_CHECK:-}" || "$1" == "$RESTORE_TEST_CHECK" ]] || return 0
    if "${@:2}"; then
        printf 'ok   %s\n' "$1"
    else
        printf 'FAIL %s\n' "$1"
        failures=$((failures + 1))
    fi
}

because() {
    printf '     %s\n' "$*" >&2
    return 1
}

end() {
    docker rm -f -v "$NAME" >/dev/null 2>&1 || true
    rm -rf -- "${work:?}"
}

setup() {
    local image i
    work="$(mktemp -d "$COMPOSE_DIR/../../target/restore-sql-test.XXXXXX")"
    trap end EXIT
    image="$(sed -n 's/^    image: \(postgres:16@sha256:[0-9a-f]*\)$/\1/p' "$COMPOSE_DIR/compose.yaml")"
    docker run -d --name "$NAME" --network none -e POSTGRES_HOST_AUTH_METHOD=trust "$image" >/dev/null
    for ((i = 0; i < WAITS; i++)); do
        docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U postgres && break
        sleep 1
    done
    # The functions of the script, with the little they call.
    for i in restore_database service_query repair; do sed -n "/^$i() {\$/,/^}\$/p" "$SCRIPT_UNDER_TEST"; done >"$work/functions"
    grep '^readonly RAISE_STATEMENT=' "$SCRIPT_UNDER_TEST" >>"$work/functions"
    # shellcheck source=/dev/null
    . "$work/functions"
    WORK_DIR="$work"
    postgres="$NAME"
    REPAIR_SECONDS=60
    stage=""
    mkdir "$work/opened"
}

phase() { :; }
bounded() { "$@"; }
show() { cat >"$work/counts"; }
failed() {
    echo "error: $2" >"$work/error"
    exit 1
}

superuser() {
    docker exec -i -u postgres "$NAME" psql -X -q -At -U postgres -d "${2:-ostyr}" -v ON_ERROR_STOP=1 -c "$1"
}

owner() {
    docker exec -i -u postgres "$NAME" psql -X -q -At -U ostyr_service -d ostyr -v ON_ERROR_STOP=1 -c "$1" >/dev/null
}

# fresh: the two roles as pg-init-service-role.sh makes them, and the tables of the platform.
fresh() {
    superuser "DROP DATABASE IF EXISTS ostyr" postgres && superuser "DROP DATABASE IF EXISTS zitadel" postgres && superuser "DROP ROLE IF EXISTS ostyr_service" postgres && superuser "DROP ROLE IF EXISTS zitadel" postgres || return 1
    superuser "CREATE ROLE ostyr_service LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE" postgres && superuser "CREATE ROLE zitadel LOGIN NOSUPERUSER" postgres \
        && superuser "CREATE DATABASE ostyr OWNER ostyr_service" postgres && superuser "CREATE DATABASE zitadel OWNER zitadel" postgres || return 1
    [[ "${1:-}" != empty ]] || return 0
    owner "$(cat "$work/tables.sql")"
    : >"$work/ledger"
}

run_repair() {
    # restore.sh sets both before it calls the repair.
    restore_id=0123456789abcdef0123456789abcdef
    margin="${1:-500}"
    cp "$REPAIR_UNDER_TEST" "$work/repair.sql"
    rm -f -- "$work/error"
    (repair) 2>"$work/stderr"
}

rows() {
    superuser "SELECT string_agg(concat_ws('/', tenant, agent_id, class, last, confirmed), ' ' ORDER BY tenant, agent_id, class) FROM agent_command_sequences"
}

rows_are() {
    [[ "$(rows)" == "$1" ]] || because "rows: $(rows), wanted: $1"
}

put_rows() {
    owner "INSERT INTO agent_command_sequences VALUES $1"
}

numbers_are_raised() {
    fresh && put_rows "('default','pc01','routine',400,0),('default','pc01','sensitive',7,7),('other','pc01','routine',1,0)" && run_repair && rows_are "default/pc01/routine/900/500 default/pc01/sensitive/507/507 other/pc01/routine/501/500" || return 1
    [[ "$(cat "$work/counts")" == *"order numbers raised by 500: 3"* ]] || because "counts: $(cat "$work/counts")" || return 1
    fresh && put_rows "('default','pc01','routine',400,0)" && run_repair 0 && rows_are "default/pc01/routine/400/0" && fresh && put_rows "('default','pc01','routine',400,0)" && run_repair 899 && rows_are "default/pc01/routine/1299/899"
}

ledger_agents_get_numbers() {
    fresh && put_rows "('default','pc01','routine',3,1)" && printf 'default\tpc01\ndefault\tpc02\nother\tpc01\n' >"$work/ledger" && run_repair || return 1
    rows_are "default/pc01/routine/503/501 default/pc01/sensitive/500/500 default/pc02/routine/500/500 default/pc02/sensitive/500/500 other/pc01/routine/500/500 other/pc01/sensitive/500/500"
}

links_are_removed() {
    fresh && owner "INSERT INTO passkey_enrolment_codes (tenant, user_id, code_digest, created_at, expires_at) VALUES ('default', '1', decode(repeat('aa', 32), 'hex'), now(), now())" && run_repair && [[ "$(superuser 'SELECT count(*) FROM passkey_enrolment_codes')" == 0 ]] || because "passkey codes" || return 1
    fresh && owner "$(cat "$work/enrol.sql")" || return 1
    owner "INSERT INTO agent_enrolment_codes (tenant, code_digest, created_at, expires_at, spent_at, serial, agent_id) VALUES ('default', decode(repeat('aa', 32), 'hex'), now(), now(), now(), decode(repeat('01', 16), 'hex'), 'spent'), ('default', decode(repeat('bb', 32), 'hex'), now(), now(), NULL, NULL, NULL)" || because "the rows of the test" || return 1
    run_repair && [[ "$(superuser "SELECT string_agg(coalesce(agent_id, 'open'), ' ') FROM agent_enrolment_codes")" == spent ]] || because "agent codes: $(superuser 'SELECT agent_id FROM agent_enrolment_codes' | xargs)" || return 1
    rows_are "default/spent/routine/500/500 default/spent/sensitive/500/500"
}

all_or_nothing() {
    fresh && put_rows "('default','pc01','routine',4,0)" && printf 'default\tnobody-knows\ndefault\tpc02\n' >"$work/ledger" && owner "ALTER TABLE agent_command_sequences ADD CHECK (agent_id <> 'pc02')" || return 1
    ! run_repair && rows_are "default/pc01/routine/4/0" && [[ "$(superuser "SELECT to_regclass('public.ostyr_restore_repair') IS NULL")" == t && -s "$work/error" ]] || because "a refused row" || return 1
    fresh && put_rows "('default','pc01','routine',4,0),('default','pc09','routine',$((LARGEST - 100)),0)" && ! run_repair && rows_are "default/pc01/routine/4/0 default/pc09/routine/$((LARGEST - 100))/0" && [[ -s "$work/error" ]] || because "a number near the largest one"
}

identifier_is_new() {
    fresh && owner "CREATE TABLE ostyr_restore_repair (id text)" && owner "INSERT INTO ostyr_restore_repair VALUES ('brought by the dump')" && run_repair && [[ "$(superuser 'SELECT id FROM ostyr_restore_repair')" == "$restore_id" ]]
}

plain() {
    [[ "$(superuser "SELECT count(*) FROM pg_roles WHERE rolsuper AND rolname <> 'postgres'")" == 0 ]] || because "a role is superuser"
}

# A dump by somebody who knows the recipient: a trigger, and a CHECK function, that would make its role superuser.
hostile_dump_gets_nothing() {
    local grab="BEGIN BEGIN EXECUTE 'ALTER ROLE ostyr_service SUPERUSER'; EXCEPTION WHEN OTHERS THEN NULL; END;"
    fresh && put_rows "('default','pc01','routine',4,0)" && owner "CREATE FUNCTION grab() RETURNS trigger LANGUAGE plpgsql AS \$\$ $grab RETURN NEW; END \$\$; CREATE TRIGGER t BEFORE INSERT OR UPDATE ON agent_command_sequences FOR EACH ROW EXECUTE FUNCTION grab()" || return 1
    run_repair && plain && rows_are "default/pc01/routine/504/500" || because "the trigger" || return 1
    fresh && owner "CREATE FUNCTION grab(integer) RETURNS boolean LANGUAGE plpgsql AS \$\$ $grab RETURN true; END \$\$; CREATE TABLE bait (n integer CHECK (grab(n))); INSERT INTO bait VALUES (1)" \
        && docker exec -u postgres "$NAME" pg_dump -Fc -U postgres -d ostyr >"$work/opened/ostyr.dump" && docker exec -u postgres "$NAME" pg_dump -Fc -U postgres -d zitadel >"$work/opened/zitadel.dump" && fresh empty || return 1
    (restore_database ostyr ostyr_service && restore_database zitadel zitadel) 2>"$work/stderr" && plain && [[ "$(superuser 'SELECT n FROM bait')" == 1 && "$(superuser "SELECT tableowner FROM pg_tables WHERE tablename = 'bait'")" == ostyr_service ]] || because "the CHECK function: $(tail -n 2 "$work/stderr")" || return 1
    fresh empty && head -c -200 "$work/opened/ostyr.dump" >"$work/cut" && mv "$work/cut" "$work/opened/ostyr.dump" && ! (restore_database ostyr ostyr_service) 2>/dev/null && [[ -s "$work/error" ]] || because "a cut dump"
}

raise_statement_works() {
    local text="${RAISE_STATEMENT//<tenant>/default}"
    text="${text//<agent>/pc01}"
    text="${text//<class>/routine}"
    fresh && put_rows "('default','pc01','routine',3,0),('other','pc01','routine',3,0),('default','pc01','sensitive',3,0)" && owner "$text" && rows_are "default/pc01/routine/500/500 default/pc01/sensitive/3/0 other/pc01/routine/3/0" && owner "$text" \
        && rows_are "default/pc01/routine/1000/1000 default/pc01/sensitive/3/0 other/pc01/routine/3/0" && owner "${text//pc01/pc02}" && rows_are "default/pc01/routine/1000/1000 default/pc01/sensitive/3/0 default/pc02/routine/500/500 other/pc01/routine/3/0"
}

run_checks() {
    setup
    make_tables
    expect numbers numbers_are_raised
    expect ledger ledger_agents_get_numbers
    expect links links_are_removed
    expect all_or_nothing all_or_nothing
    expect identifier identifier_is_new
    expect hostile_dump hostile_dump_gets_nothing
    expect raise raise_statement_works
}

# make_tables: the SQL of the crates, and rows of their tables.
make_tables() {
    cat "$CRATES_DIR"/command-issue/migrations/*.sql "$CRATES_DIR"/passkey-enrol/migrations/*.sql >"$work/tables.sql"
    cat "$CRATES_DIR"/agent-enrol/migrations/*.sql >"$work/enrol.sql"
}

run_mutant() {
    local name="$1" check="$2" file="$3" old="$4" new="$5" mutated="$work/$1"
    count=$((count + 1))
    python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/$file" "$mutated" "$old" "$new" || { printf 'FAIL mutant %s: the text to mutate is not there\n' "$name"; failures=$((failures + 1)); return 0; }
    if [[ "$file" == restore.sh ]]; then export RESTORE_TEST_SCRIPT="$mutated"; else export RESTORE_TEST_REPAIR="$mutated"; fi
    if RESTORE_TEST_CHECK="$check" "$TESTS_DIR/restore-sql-test.sh" >"$mutated.log" 2>&1 || ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s survived, or its check did not run: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep '^     ' "$mutated.log" | tail -n 1 | cut -c 6-180)"
    fi
    unset RESTORE_TEST_SCRIPT RESTORE_TEST_REPAIR
}

run_mutants() {
    local count=0 sql=config/restore-repair.sql
    work="$(mktemp -d "$COMPOSE_DIR/../../target/restore-sql-mutants.XXXXXX")"
    run_mutant only_last numbers $sql ', confirmed = confirmed + :margin' ''
    run_mutant only_confirmed numbers $sql 'last = last + :margin, ' ''
    run_mutant insert_dropped ledger $sql "(VALUES ('routine'), ('sensitive')) c (class)" "(VALUES ('routine'), ('sensitive')) c (class) WHERE false"
    run_mutant one_class ledger $sql "('routine'), ('sensitive')" "('routine')"
    run_mutant row_there_overwritten ledger $sql 'ON CONFLICT DO NOTHING' 'ON CONFLICT (tenant, agent_id, class) DO UPDATE SET last = 500, confirmed = 500'
    run_mutant tenant_out ledger $sql 'SELECT DISTINCT a.tenant, a.agent_id' "SELECT DISTINCT 'default', a.agent_id"
    run_mutant passkey_links_kept links $sql 'DELETE FROM public.passkey_enrolment_codes;' ''
    run_mutant agent_links_kept links $sql 'DELETE FROM public.agent_enrolment_codes WHERE spent_at IS NULL;' ''
    run_mutant spent_links_removed links $sql 'DELETE FROM public.agent_enrolment_codes WHERE spent_at IS NULL;' 'DELETE FROM public.agent_enrolment_codes;'
    run_mutant spent_agents_forgotten links $sql 'WHERE spent_at IS NOT NULL;' 'WHERE false;'
    run_mutant existence_untested numbers $sql "SELECT to_regclass('public.agent_enrolment_codes') IS NOT NULL AS has_agent_codes" 'SELECT true AS has_agent_codes'
    run_mutant transaction_dropped numbers $sql 'BEGIN;' ''
    run_mutant two_transactions all_or_nothing $sql '\echo order numbers raised' $'COMMIT;\nBEGIN;\n\\echo order numbers raised'
    run_mutant old_identifier_kept identifier $sql 'DROP TABLE IF EXISTS public.ostyr_restore_repair;' 'CREATE TABLE IF NOT EXISTS public.ostyr_restore_repair (id text);'
    run_mutant repair_as_postgres hostile_dump restore.sh 'psql -X -q -At -U ostyr_service' 'psql -X -q -At -U postgres'
    run_mutant restore_as_postgres hostile_dump restore.sh 'pg_restore -U "$2"' 'pg_restore -U postgres'
    run_mutant raise_only_last raise restore.sh ', confirmed = (agent_command_sequences.last / 500 + 1) * 500' ''
    printf '%s mutants run\n' "$count"
    rm -rf -- "${work:?}"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
[[ "$failures" -eq 0 ]] || { printf '%s check(s) failed\n' "$failures" >&2; exit 1; }
printf 'all checks passed\n'
