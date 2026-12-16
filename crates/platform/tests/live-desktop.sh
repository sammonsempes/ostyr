#!/bin/bash
# Run as root-capable user on the datastore-pair client VM: the platform `remote_desktop` module over real PostgreSQL (RD6D).
# Usage: live-desktop.sh <bin-dir with ostyr-platform, ostyr-auth, rshell_request> <database>
set -uo pipefail
BIN=$1
DATABASE=$2
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: /etc/ostyr-lab/ca.pem
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
printf 'passwordpassword\n' >"$WORK/compromised.txt"
head -c 32 /dev/urandom >"$WORK/store.key"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]},
{"name":"shell-approver","permissions":["remote_shell.approve"]}
]
JSON
printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
PASS="lab-quartz-harbor-77-ok"
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
bootstrap=$(tool <<<"bootstrap admin $PASS")
secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
code=$(tool <<<"totp $secret")
coproc AUTH { tool; }
printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code" >&"${AUTH[1]}"
read -r -u "${AUTH[0]}" login_line
admin_token="${login_line##* }"
for spec in "alice desktop-requester" "bob desktop-approver" "anna analyst"; do
    set -- $spec
    printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASS" "$2" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" create_line
done
auth_input="${AUTH[1]}"
exec {auth_input}>&-
wait "$AUTH_PID" || true
PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
seed >"$WORK/routine.seed"
seed >"$WORK/desktop.seed"
cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $(pub "$(cat "$WORK/routine.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [ping, collect_status]
  - id: desktop-1
    class: sensitive
    public_key: $(pub "$(cat "$WORK/desktop.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [open_desktop]
EOT
printf 'url: nats://127.0.0.1:1\n' >"$WORK/nats.yaml"
printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: host-1\n' >"$WORK/agents.yaml"
printf 'tenant: lab\nentries:\n  - asset: host-1\n    agent_id: agent1\n    peer: peerone01\n    consent: required\n' >"$WORK/peers.yaml"
printf 'dual_approval_from: critical\n' >"$WORK/policy.yaml"
module() {
    cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "$1"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  rate_max_requests: 1000
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.desktop_seed_file: $WORK/desktop.seed
  commands.desktop_key_id: desktop-1
  remote_desktop.peer_map_file: $WORK/peers.yaml
  remote_desktop.policy_file: $WORK/policy.yaml
  remote_desktop.agents_file: $WORK/agents.yaml
EOT
}
start() {
    module "$1"
    [[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null
    sleep 1
    setsid timeout 1500 "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform-$2.log" 2>&1 </dev/null &
    API_PID=$!
    for _ in $(seq 1 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
}
refuse() {
    module "$2"
    [[ -n "$3" ]] && sed -i "/$3/d" "$WORK/module.yaml"
    out=$(timeout 30 "$BIN/ostyr-platform" "$WORK/module.yaml" 2>&1 </dev/null)
    code=$?
    check "$1-exit" 1 "$code"
    contains "$1-names" "$4" "$out"
}
token_of() { curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$PASS\"}" | jq -r '.token // empty'; }
http() { curl -s -o "$WORK/body" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
echo "--- start refusals"
refuse needs-shell "commands, remote_desktop" "" "needs the remote_shell module"
refuse needs-commands "remote_shell, remote_desktop" "" "needs the commands module"
refuse missing-peer-map "remote_shell, commands, remote_desktop" "remote_desktop.peer_map_file" "remote_desktop.peer_map_file"
refuse missing-policy "remote_shell, commands, remote_desktop" "remote_desktop.policy_file" "remote_desktop.policy_file"
refuse missing-agents "remote_shell, commands, remote_desktop" "remote_desktop.agents_file" "remote_desktop.agents_file"
refuse missing-seed "remote_shell, commands, remote_desktop" "commands.desktop_seed_file" "commands.desktop_seed_file"
refuse missing-key-id "remote_shell, commands, remote_desktop" "commands.desktop_key_id" "commands.desktop_key_id"
echo "--- first start"
start "remote_shell, commands, remote_desktop" first
check desktop-namespace-applied-once 1 "$(grep -c 'migrations checked.*remote_desktop\|remote_desktop.*migrations checked' "$WORK/platform-first.log")"
contains desktop-migration-applied 'remote_desktop' "$(grep '"migration applied"' "$WORK/platform-first.log")"
first_applied=$(grep -c '"migration applied"' "$WORK/platform-first.log")
check first-start-applied-something 1 "$([[ "$first_applied" -gt 0 ]] && echo 1 || echo 0)"
NOW=$(date +%s)
desktop=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create alice desktop host-1 INC-1 "$NOW")
other=$("$BIN/rshell_request" "$WORK/pg.yaml" other create alice desktop host-1 INC-2 "$NOW")
desktop_id=$(grep -o '[0-9a-f]\{32\}' <<<"$desktop" | head -1)
other_id=$(grep -o '[0-9a-f]\{32\}' <<<"$other" | head -1)
ALICE=$(token_of alice)
BOB=$(token_of bob)
ANNA=$(token_of anna)
OPEN=/remote-desktop/sessions
echo "--- roles and methods"
check no-token-401 401 "$(http POST $OPEN "" "{\"request_id\":\"$desktop_id\"}")"
check analyst-403 403 "$(http POST $OPEN "$ANNA" "{\"request_id\":\"$desktop_id\"}")"
check approver-403 403 "$(http POST $OPEN "$BOB" "{\"request_id\":\"$desktop_id\"}")"
for method in HEAD PUT DELETE; do
    check "alice-$method" 403 "$(http $method $OPEN "$ALICE" '')"
    check "anonymous-$method" 401 "$(http $method $OPEN "" '')"
done
check bad-body-400 400 "$(http POST $OPEN "$ALICE" '{"request_id":"x","extra":1}')"
echo "--- the refusal word without MFA"
check approve-desktop 200 "$(http POST "/access-requests/desktop/$desktop_id/approve" "$BOB" '')"
check open-without-mfa-403 403 "$(http POST $OPEN "$ALICE" "{\"request_id\":\"$desktop_id\"}")"
contains open-without-mfa-word mfa_missing "$(cat "$WORK/body")"
check open-refused-audited 1 "$(grep -c 'remote_desktop.open' "$WORK/audit.log" | awk '{print ($1 > 0) ? 1 : 0}')"
check nothing-issued-in-register 0 "$(sql "SELECT count(*) FROM remote_desktop_sessions")"
echo "--- tenant isolation"
check other-tenant-request-404 404 "$(http POST $OPEN "$ALICE" "{\"request_id\":\"$other_id\"}")"
check unknown-request-404 404 "$(http POST $OPEN "$ALICE" '{"request_id":"00000000000000000000000000000000"}')"
echo "--- restarted without remote_desktop"
start "remote_shell, commands" second
ALICE=$(token_of alice)
check unselected-alice-403 403 "$(http POST $OPEN "$ALICE" "{\"request_id\":\"$desktop_id\"}")"
check unselected-anonymous-401 401 "$(http POST $OPEN "" '{}')"
echo "--- restarted with remote_desktop: migrations 0"
start "remote_shell, commands, remote_desktop" third
check applied-third-start 0 "$(grep -c '"migration applied"' "$WORK/platform-third.log")"
ALICE=$(token_of alice)
check third-start-serves-the-route 403 "$(http POST $OPEN "$ALICE" "{\"request_id\":\"$desktop_id\"}")"
echo "failures: $failures"
exit "$failures"
