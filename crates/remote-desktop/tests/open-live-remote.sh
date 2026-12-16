#!/usr/bin/env bash
# Runs on the client VM, driven by open-live.sh: state in $WORK, scratch database $DATABASE.
set -uo pipefail

set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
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
chmod +x "$WORK/rd_open" "$WORK/command_tool"
mkdir -m 700 "$WORK/out" "$WORK/out0"
"$WORK/rd_open" "$WORK/pg.yaml" "$WORK/out0" keys-only
mkfifo -m 600 "$WORK/pipe"
"$WORK/command_tool" verify "$WORK/out0/keys.yaml" "$WORK/state" "$WORK/audit" agent1 lab <"$WORK/pipe" >"$WORK/verdicts" 2>"$WORK/verify.err" &
verifier=$!
exec 3>"$WORK/pipe"
sleep 35
report="$("$WORK/rd_open" "$WORK/pg.yaml" "$WORK/out" 2>&1)"
echo "$report"
check "refused request publishes nothing" "1" "$(grep -c '^refused status=403 .*mfa_missing.* published_before=0 published_after=0' <<<"$report")"
check "valid request is created" "1" "$(grep -c '^opened status=201 .* published_after=1' <<<"$report")"
check "reopening is a 404 and publishes nothing" "1" "$(grep -c '^again status=404 published_after=1' <<<"$report")"
check "the claim statement issues the row" "1" "$(grep -c '^claim issued=true' <<<"$report")"
check "another user gets the absent answer" "1" "$(grep -c '^other_user status=404 .*not_found' <<<"$report")"
check "an absent id gets the same answer" "1" "$(grep -c '^absent status=404 .*not_found' <<<"$report")"
check "the requester reads the password once" "1" "$(grep -c '^first_read status=200 headers=\[.*cache-control: no-store.*\] body={"password":"0123456789abcdef0123456789abcdef","peer":"labpeer1","expires_at":"[^"]*"}$' <<<"$report")"
check "the first read carries no-store and no-cache" "2" "$(grep '^first_read' <<<"$report" | grep -o 'cache-control: no-store\|pragma: no-cache' | wc -l)"
check "the second read is a 409" "1" "$(grep -c '^second_read status=409 .*credentials_unavailable' <<<"$report")"
check "the device token never leaves" "0" "$(grep -c 'device-token-never-returned' <<<"$report")"
check "the password appears once in the whole output" "1" "$(grep -c '0123456789abcdef0123456789abcdef' <<<"$report")"
cat "$WORK/out/orders.hex" >&3
exec 3>&-
wait "$verifier"
verdicts="$(cat "$WORK/verdicts")"
check "the agent verifier accepts the order" "accepted open_desktop" "$verdicts"
sed "s/^/verify stderr: /" "$WORK/verify.err"
exit "$failures"
