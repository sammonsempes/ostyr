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
chmod +x "$WORK/rshell_open" "$WORK/command_tool"
mkdir -m 700 "$WORK/out" "$WORK/out0"
"$WORK/rshell_open" "$WORK/pg.yaml" "$WORK/out0" keys-only
mkfifo -m 600 "$WORK/pipe"
"$WORK/command_tool" verify "$WORK/out0/keys.yaml" "$WORK/state" "$WORK/audit" agent1 lab <"$WORK/pipe" >"$WORK/verdicts" 2>"$WORK/verify.err" &
verifier=$!
exec 3>"$WORK/pipe"
sleep 35
report="$("$WORK/rshell_open" "$WORK/pg.yaml" "$WORK/out" 2>&1)"
echo "$report"
check "refused request publishes nothing and stays pending" "1" "$(grep -c '^refused status=403 .*mfa_missing.* published_before=0 published_after=0' <<<"$report")"
check "refused and stale requests have no register row" "2" "$(grep -c 'rows=0 request_state=pending signed=None' <<<"$report")"
check "another user is refused and publishes nothing" "1" "$(grep -c '^other_user status=403 .*not_requester.* published_after=0' <<<"$report")"
check "the requester opens a session" "1" "$(grep -c '^opened status=201 .*"max_seconds".* published_after=1' <<<"$report")"
check "the opened rows are open, used and signed" "2" "$(grep -c '^register id=.* requester=alice asset=host-1 ticket=INC-1 closed=false reason=None request_state=used signed=Some(("agent1", "shell-lab", Some(' <<<"$report")"
check "a replayed POST is a 409 and publishes nothing more" "1" "$(grep -c '^again status=409 .*already_used.* published_after=1' <<<"$report")"
check "a critical asset without an approval is refused, nothing more published" "1" "$(grep -c '^critical status=403 code=approval_required published_after=1' <<<"$report")"
check "an absent id is a 404" "1" "$(grep -c '^absent status=404' <<<"$report")"
check "an expired step-up is refused" "1" "$(grep -c '^stale_step_up status=403 .* published_after=1' <<<"$report")"
check "another tenant request is a 404 and stays pending" "1" "$(grep -c '^other_tenant status=404 .*request_state=pending published_after=1' <<<"$report")"
check "100 racers: one 201, one order, losers 409 or the edge busy 503 only" "1" "$(grep -c '^race n=100 created=1 conflict=[0-9]* others={"busy"} published=1' <<<"$report")"
check "an issue failure closes the row issue_failed" "1" "$(grep -c '^issue_failed status=503' <<<"$report")"
check "the failed row is closed with its reason" "1" "$(grep -c 'closed=true reason=Some("issue_failed")' <<<"$report")"
check "the open answers a 43 character ticket and one live slot" "1" "$(grep -c '^ticket_chars=43 live=1$' <<<"$report")"
check "the ticket redeems once for its requester" "1" "$(grep -c '^ticket_first=accepted$' <<<"$report")"
check "the second redeem is refused" "1" "$(grep -c '^ticket_second=refused$' <<<"$report")"
check "another user is refused and burns the ticket" "2" "$(grep -c -E '^ticket_(other_user|owner_after_burn)=refused$' <<<"$report")"
check "no principal is refused" "1" "$(grep -c '^ticket_no_principal=refused$' <<<"$report")"
check "a 31 second old ticket is refused" "1" "$(grep -c '^ticket_31s_old=refused$' <<<"$report")"
check "no ticket text is in the report beyond its length" "0" "$(grep -c -E '[A-Za-z0-9_-]{43}' <<<"$report")"
cat "$WORK/out/orders.hex" >&3
exec 3>&-
wait "$verifier"
verdicts="$(cat "$WORK/verdicts")"
check "the agent verifier accepts both orders" "$(printf 'accepted open_shell\naccepted open_shell')" "$verdicts"
sed "s/^/verify stderr: /" "$WORK/verify.err"
exit "$failures"
