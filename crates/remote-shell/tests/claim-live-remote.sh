#!/usr/bin/env bash
# Runs on the client VM, driven by claim-live.sh: state in $WORK, scratch database $DATABASE.
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

printf '%s' "$POSTGRES_PASSWORD" >"$WORK/password"
chmod 600 "$WORK/password"
cat >"$WORK/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
chmod +x "$WORK/rshell_claim"
report="$("$WORK/rshell_claim" "$WORK/pg.yaml" 2>&1)"
echo "$report"
line() { grep -c "^$1\$" <<<"$report"; }
check "the populated table migrates to rshell_0011" "1" "$(grep -c '^migrated_populated applied=\["rshell_0011"\]$' <<<"$report")"
check "seven rows before, none claimed" "1" "$(line 'populated rows=7 claimed=0')"
check "two parallel claims: exactly one wins" "1" "$( (grep -c '^race first=rows=1 second=rows=0$\|^race first=rows=0 second=rows=1$' <<<"$report") )"
check "a replay is refused" "1" "$(line 'replay rows=0')"
check "a closed session is refused" "1" "$(line 'closed rows=0')"
check "an expired order is refused" "1" "$(line 'expired rows=0')"
check "an order at its expiry second is refused" "1" "$(line 'at_expiry rows=0')"
check "another agent's session is refused" "1" "$(line 'other_agent rows=0')"
check "another tenant is refused" "1" "$(line 'other_tenant rows=0')"
check "a session not yet open is refused" "1" "$(line 'not_yet_open rows=0')"
check "an unknown session is refused" "1" "$(line 'unknown rows=0')"
check "the same id of another tenant is claimed by its own tenant" "1" "$(line 'globex_own rows=1')"
check "the next live session is claimed" "1" "$(line 'next rows=1')"
check "claimed_at cannot go back to NULL" "1" "$(grep -c '^reset_to_null refused remote_shell_sessions: a row is closed once' <<<"$report")"
check "claimed_at cannot change once set" "1" "$(grep -c '^change_value refused remote_shell_sessions: a row is closed once' <<<"$report")"
check "claimed_at before opened_at is refused" "1" "$(grep -c '^claim_before_open refused new row' <<<"$report")"
check "a claimed row closes claim_failed" "1" "$(line 'close_claim_failed accepted changed=1')"
check "a claimed row closes secret_expired" "1" "$(line 'close_secret_expired accepted changed=1')"
exit "$failures"
