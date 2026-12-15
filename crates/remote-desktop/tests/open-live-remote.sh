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
cat "$WORK/out/orders.hex" >&3
exec 3>&-
wait "$verifier"
verdicts="$(cat "$WORK/verdicts")"
check "the agent verifier accepts the order" "accepted open_desktop" "$verdicts"
sed "s/^/verify stderr: /" "$WORK/verify.err"
exit "$failures"
