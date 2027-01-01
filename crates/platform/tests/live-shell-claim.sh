#!/bin/bash
# Run on the e2e-linux client VM: the platform shell open route end to end over real PostgreSQL and the real NATS with JetStream (R04T3).
# Usage: live-shell.sh <bin-dir with ostyr-platform, rd_serve, ostyr-auth, rshell_request, command_tool> <database> <nats-password-file>
set -uo pipefail
BIN=$1
DATABASE=$2
NATS_PASSWORD_FILE=$3
WORK=$(mktemp -d)
PLATFORM_PID=
VERIFIER_PID=
trap '[[ -n "$PLATFORM_PID" ]] && kill "$PLATFORM_PID" 2>/dev/null; [[ -n "$VERIFIER_PID" ]] && kill "$VERIFIER_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
install -m 600 "$NATS_PASSWORD_FILE" "$WORK/nats.pass"
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: /etc/ostyr-lab/ca.pem
EOT
cat >"$WORK/nats.yaml" <<EOT
url: nats://$DATASTORE_DOMAIN:$NATS_PORT
tls_first: true
ca_file: /etc/ostyr-lab/ca.pem
user: admin
password_file: $WORK/nats.pass
connect_timeout_ms: 5000
publish_timeout_ms: 12000
backoff_initial_ms: 500
backoff_max_ms: 2000
EOT
nats_cli() { nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca /etc/ostyr-lab/ca.pem --user admin --password "$(cat "$WORK/nats.pass")" "$@"; }
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
echo "--- the orders stream"
nats_cli stream rm orders -f >/dev/null 2>&1
nats_cli stream add orders --subjects 'orders.>' --storage file --retention limits --discard new --max-msgs-per-subject 100 --replicas 1 --defaults >"$WORK/stream.log" 2>&1
check stream-created 0 "$?"
echo "--- accounts and keys"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
head -c 32 /dev/urandom >"$WORK/store.key"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"shell-requester","permissions":["remote_shell.open"]},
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
for spec in "alice shell-requester" "bob shell-approver" "carol shell-requester"; do
    set -- $spec
    printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASS" "$2" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" create_line
done
auth_input="${AUTH[1]}"
exec {auth_input}>&-
wait "$AUTH_PID" || true
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
seed >"$WORK/routine.seed"
seed >"$WORK/shell.seed"
seed >"$WORK/other.seed"
cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $(pub "$(cat "$WORK/routine.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [ping, collect_status]
  - id: shell-1
    class: sensitive
    public_key: $(pub "$(cat "$WORK/shell.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [open_shell]
EOT
printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: host-1\n  - agent_id: agent2\n    asset: host-2\n' >"$WORK/shell-agents.yaml"
printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: host-1\n' >"$WORK/agents.yaml"
printf 'dual_approval_from: critical\n' >"$WORK/policy.yaml"
printf 'revoked_serials: []\n' >"$WORK/revoked.yaml"
pki() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/$1-ca.key"
    openssl req -x509 -new -key "$WORK/$1-ca.key" -days 2 -subj "/CN=$1-ca" -out "$WORK/$1-ca.pem" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/$1-leaf.key"
    openssl req -new -key "$WORK/$1-leaf.key" -subj "/CN=agent1" -out "$WORK/$1-leaf.csr"
    printf 'subjectAltName=URI:urn:ostyr:agent:lab:agent1\nextendedKeyUsage=clientAuth\n' >"$WORK/$1-ext.cnf"
    openssl x509 -req -in "$WORK/$1-leaf.csr" -CA "$WORK/$1-ca.pem" -CAkey "$WORK/$1-ca.key" -CAcreateserial -days 1 -extfile "$WORK/$1-ext.cnf" -out "$WORK/$1-leaf.pem"
    openssl pkcs8 -topk8 -nocrypt -in "$WORK/$1-leaf.key" -out "$WORK/$1-leaf.pk8.pem"
}
pki agent >/dev/null 2>&1
pki rogue >/dev/null 2>&1
cp "$WORK/agent-ca.pem" "$WORK/agent-ca.pem.keep"

PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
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
$2
EOT
}
mkdir -m 700 "$WORK/recordings"
SHELL_SETTINGS="  commands.shell_seed_file: $WORK/shell.seed
  commands.shell_key_id: shell-1
  remote_shell.agents_file: $WORK/shell-agents.yaml
  remote_shell.recordings_dir: $WORK/recordings
  remote_shell.policy_file: $WORK/policy.yaml
  remote_shell.agent_ca_file: $WORK/agent-ca.pem
  remote_shell.revocation_file: $WORK/revoked.yaml"
refusal() {
    module "$2" "$3"
    timeout 60 "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/refusal.log" 2>&1
    local status=$?
    check "refusal-$1-exits-nonzero" 1 "$([[ $status -ne 0 && $status -ne 124 ]] && echo 1 || echo 0)"
    contains "refusal-$1-names-cause" "$4" "$(cat "$WORK/refusal.log")"
}
echo "--- start refusals"
refusal pair-without-commands "remote_shell" "$SHELL_SETTINGS" "needs the commands module"
refusal seed-without-key-id "remote_shell, commands" "  commands.shell_seed_file: $WORK/shell.seed" "commands.shell_key_id"
refusal key-id-without-seed "remote_shell, commands" "  commands.shell_key_id: shell-1" "commands.shell_seed_file"
refusal no-agents-file "remote_shell, commands" "$(grep -v agents_file <<<"$SHELL_SETTINGS")" "remote_shell.agents_file"
refusal no-policy-file "remote_shell, commands" "$(grep -v policy_file <<<"$SHELL_SETTINGS")" "remote_shell.policy_file"
refusal no-recordings-dir "remote_shell, commands" "$(grep -v recordings_dir <<<"$SHELL_SETTINGS")" "remote_shell.recordings_dir"
refusal routine-seed-in-the-shell-slot "remote_shell, commands" "$(sed "s#$WORK/shell.seed#$WORK/routine.seed#; s#shell-1#routine-1#" <<<"$SHELL_SETTINGS")" "commands.shell_seed_file"
refusal other-seed-for-the-shell-key "remote_shell, commands" "$(sed "s#$WORK/shell.seed#$WORK/other.seed#" <<<"$SHELL_SETTINGS")" "commands.shell_seed_file"
refusal no-agent-ca "remote_shell, commands" "$(grep -v agent_ca_file <<<"$SHELL_SETTINGS")" "remote_shell.agent_ca_file"
refusal no-revocation-file "remote_shell, commands" "$(grep -v revocation_file <<<"$SHELL_SETTINGS")" "remote_shell.revocation_file"
echo "--- start without the pair: remote_shell and commands start and the open route is not routed"
module "remote_shell, commands" ""
setsid timeout 120 "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform-nopair.log" 2>&1 &
PLATFORM_PID=$!
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
http() { curl -s -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
token_of() { curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$PASS\"}" | jq -r '.token // empty'; }
ALICE=$(token_of alice)
check nopair-open-403 403 "$(http POST /remote-shell/sessions "$ALICE" '{"request_id":"00000000000000000000000000000000"}')"
kill "$PLATFORM_PID" 2>/dev/null
wait "$PLATFORM_PID" 2>/dev/null
PLATFORM_PID=
sleep 2
echo "--- start with the pair"
module "remote_shell, commands" "$SHELL_SETTINGS"
mkfifo "$WORK/proofs"
exec 7<>"$WORK/proofs"
setsid timeout 1500 "$BIN/rd_serve" "$WORK/module.yaml" <&7 >"$WORK/platform.log" 2>&1 &
PLATFORM_PID=$!
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
ALICE=$(token_of alice)
BOB=$(token_of bob)
CAROL=$(token_of carol)
check open-without-proof-or-request-404 404 "$(http POST /remote-shell/sessions "$ALICE" '{"request_id":"00000000000000000000000000000000"}')"
check open-bad-body-400 400 "$(http POST /remote-shell/sessions "$ALICE" '{"request_id":"x","tenant":"b"}')"
check open-bob-403 403 "$(http POST /remote-shell/sessions "$BOB" '{"request_id":"00000000000000000000000000000000"}')"
check open-anonymous-401 401 "$(http POST /remote-shell/sessions "" '{"request_id":"00000000000000000000000000000000"}')"
echo "--- the agent verifier starts first: its absent-state floor is its start plus 31 s"
mkfifo "$WORK/pipe"
"$BIN/command_tool" verify "$WORK/keys.yaml" "$WORK/verifier-state" "$WORK/verifier-audit" agent1 lab <"$WORK/pipe" >"$WORK/verdicts" 2>"$WORK/verify.err" &
VERIFIER_PID=$!
exec 8>"$WORK/pipe"
new_request() {
    local created
    created=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create alice shell host-1 INC-"$1" "$(date +%s)")
    grep -o '[0-9a-f]\{32\}' <<<"$created" | head -1
}
id=$(new_request 1)
check approve-by-bob 200 "$(http POST "/access-requests/shell/$id/approve" "$BOB" '')"
check approve-by-requester-403 403 "$(http POST "/access-requests/shell/$id/approve" "$ALICE" '')"
sleep 35
echo "proof lab alice $id" >&7
for _ in $(seq 1 60); do grep -q "seeded lab alice $id" "$WORK/platform.log" && break; sleep 0.5; done
contains proof-seeded "seeded lab alice $id" "$(cat "$WORK/platform.log")"
check other-user-open-403-not-requester 403 "$(http POST /remote-shell/sessions "$CAROL" "{\"request_id\":\"$id\"}")"
echo "--- the open: 201, the order on the stream, the verifier, the audit before the publish"
check open-201 201 "$(http POST /remote-shell/sessions "$ALICE" "{\"request_id\":\"$id\"}")"
contains open-body-session "\"session_id\":\"$id\"" "$(cat "$WORK/body")"
check second-open-409 409 "$(http POST /remote-shell/sessions "$ALICE" "{\"request_id\":\"$id\"}")"
check stream-messages 1 "$(nats_cli stream info orders -j | jq -r '.state.messages')"
nats_cli stream get orders --last-for "orders.lab.agent1" -j >"$WORK/message.json"
check stream-subject orders.lab.agent1 "$(jq -r '.subject' "$WORK/message.json")"
jq -r '.data' "$WORK/message.json" | base64 -d | xxd -p -c 1000000 >&8
exec 8>&-
wait "$VERIFIER_PID"
VERIFIER_PID=
check verifier-accepts "accepted open_shell" "$(cat "$WORK/verdicts")"
check issue-audit-count 1 "$(grep -c '"command.issue"' "$WORK/audit.log")"
contains issue-audit-names-the-session "\"shell_id\":\"$id\"" "$(grep '"command.issue"' "$WORK/audit.log")"
contains issue-audit-names-the-agent "\"agent\":\"agent1\"" "$(grep '"command.issue"' "$WORK/audit.log")"
contains issue-audit-names-the-approver "\"approved_by\":\"bob\"" "$(grep '"command.issue"' "$WORK/audit.log")"
check register-row 1 "$(sql "SELECT count(*) FROM remote_shell_sessions WHERE session_id = '$id'")"
check signed-key-id shell-1 "$(sql "SELECT key_id FROM remote_shell_signed WHERE session_id = '$id'")"
check signed-agent agent1 "$(sql "SELECT agent_id FROM remote_shell_signed WHERE session_id = '$id'")"
check request-used used "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$id'")"
echo "--- attack: the platform restarts between the open and the claim"
kill "$PLATFORM_PID" 2>/dev/null
wait "$PLATFORM_PID" 2>/dev/null
sleep 2
setsid timeout 900 "$BIN/rd_serve" "$WORK/module.yaml" <&7 >"$WORK/platform2.log" 2>&1 &
PLATFORM_PID=$!
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
sleep 3
check restart-row-still-unclaimed "" "$(sql "SELECT claimed_at FROM remote_shell_sessions WHERE session_id = '$id'")"
cat "$WORK/platform2.log" >>"$WORK/platform.log"
echo "--- the claim"
check row-unclaimed "" "$(sql "SELECT claimed_at FROM remote_shell_sessions WHERE session_id = '$id'")"
forged=$("$BIN/shell_claim_client" claim "$WORK/nats.yaml" "$WORK/rogue-leaf.pem" "$WORK/rogue-leaf.pk8.pem" "$WORK/keys.yaml" shell-1 lab agent1 "$id" "$WORK/forged.bin" 2>&1)
check forged-gets-no-reply "no reply" "$forged"
check forged-row-still-unclaimed "" "$(sql "SELECT claimed_at FROM remote_shell_sessions WHERE session_id = '$id'")"
other=$("$BIN/shell_claim_client" claim "$WORK/nats.yaml" "$WORK/agent-leaf.pem" "$WORK/agent-leaf.pk8.pem" "$WORK/keys.yaml" shell-1 lab agent2 "$id" "$WORK/other.bin" 2>&1)
check other-agent-subject-no-reply "no reply" "$other"
check other-row-still-unclaimed "" "$(sql "SELECT claimed_at FROM remote_shell_sessions WHERE session_id = '$id'")"
claim=$("$BIN/shell_claim_client" claim "$WORK/nats.yaml" "$WORK/agent-leaf.pem" "$WORK/agent-leaf.pk8.pem" "$WORK/keys.yaml" shell-1 lab agent1 "$id" "$WORK/claim.bin" 2>&1)
echo "$claim"
contains reply-verified "reply verified" "$claim"
check row-claimed 1 "$([[ -n "$(sql "SELECT claimed_at FROM remote_shell_sessions WHERE session_id = '$id'")" ]] && echo 1 || echo 0)"
second=$("$BIN/shell_claim_client" claim "$WORK/nats.yaml" "$WORK/agent-leaf.pem" "$WORK/agent-leaf.pk8.pem" "$WORK/keys.yaml" shell-1 lab agent1 "$id" "$WORK/second.bin" 2>&1)
check second-claim-no-reply "no reply" "$second"
check replay-no-reply "no reply" "$("$BIN/shell_claim_client" replay "$WORK/nats.yaml" lab agent1 "$WORK/claim.bin" 2>&1)"
echo "--- audit and log lines about claims"
grep -i 'shell.claim\|shell_claim' "$WORK/audit.log" | cut -c1-300 | head -5
grep -i 'shell_claims' "$WORK/platform.log" | cut -c1-200 | head -8
echo "--- no secret in the audit or the log"
proof=$(sed -n 's/.*secret_proof=//p' <<<"$claim")
leaks=$(grep -c -e "$proof" -e "$(cat "$WORK/shell.seed")" "$WORK/audit.log" "$WORK/platform.log" | awk -F: '{sum += $2} END {print sum + 0}')
check no-secret-in-audit-or-log 0 "$leaks"
nats_cli stream rm orders -f >/dev/null 2>&1
echo "failures: $failures"
exit "$failures"
