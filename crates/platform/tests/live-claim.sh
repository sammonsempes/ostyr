#!/bin/bash
# Run on the datastore-pair client VM: the platform remote_desktop module end to end over real PostgreSQL and the real NATS with JetStream (RD6G8).
# Usage: live-claim.sh <bin-dir with ostyr-platform, rd_serve, rd_claim_client, ostyr-auth, rshell_request, command_tool> <database> <nats-password-file>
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
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]}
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
for spec in "alice desktop-requester" "bob desktop-approver" "carol desktop-requester"; do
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
seed >"$WORK/desktop.seed"
seed >"$WORK/relay.seed"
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
cat >"$WORK/relay-keys.yaml" <<EOT
keys:
  - id: relay-1
    class: relay
    public_key: $(pub "$(cat "$WORK/relay.seed")")
    not_before: 0
    not_after: 4000000000
EOT
printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: host-1\n  - agent_id: agent2\n    asset: host-2\n' >"$WORK/agents.yaml"
printf 'tenant: lab\nentries:\n  - asset: host-1\n    agent_id: agent1\n    peer: peerone01\n    consent: required\n  - asset: host-2\n    agent_id: agent2\n    peer: peertwo01\n    consent: required\n' >"$WORK/peers.yaml"
printf 'dual_approval_from: critical\n' >"$WORK/policy.yaml"
printf 'revoked_serials: []\n' >"$WORK/revoked.yaml"
echo "--- the agent authority, a leaf, and a rogue authority with its leaf"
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
PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "remote_shell, commands, remote_desktop"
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
  remote_desktop.agent_ca_file: $WORK/agent-ca.pem
  remote_desktop.revocation_file: $WORK/revoked.yaml
  remote_desktop.relay_seed_file: $WORK/relay.seed
  remote_desktop.relay_key_id: relay-1
  remote_desktop.relay_keys_file: $WORK/relay-keys.yaml
EOT
mkfifo "$WORK/proofs"
exec 7<>"$WORK/proofs"
setsid timeout 1500 "$BIN/rd_serve" "$WORK/module.yaml" <&7 >"$WORK/platform.log" 2>&1 &
PLATFORM_PID=$!
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
http() { curl -s -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
token_of() { curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$PASS\"}" | jq -r '.token // empty'; }
echo "--- the agent verifier starts first: its absent-state floor is its start plus 31 s"
mkfifo "$WORK/pipe"
"$BIN/command_tool" verify "$WORK/keys.yaml" "$WORK/verifier-state" "$WORK/verifier-audit" agent1 lab <"$WORK/pipe" >"$WORK/verdicts" 2>"$WORK/verify.err" &
VERIFIER_PID=$!
exec 8>"$WORK/pipe"
NOW=$(date +%s)
created=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create alice desktop host-1 INC-1 "$NOW")
id=$(grep -o '[0-9a-f]\{32\}' <<<"$created" | head -1)
ALICE=$(token_of alice)
BOB=$(token_of bob)
CAROL=$(token_of carol)
check approve-desktop 200 "$(http POST "/access-requests/desktop/$id/approve" "$BOB" '')"
sleep 35
echo "proof lab alice $id" >&7
for _ in $(seq 1 60); do grep -q "seeded lab alice $id" "$WORK/platform.log" && break; sleep 0.5; done
contains proof-seeded "seeded lab alice $id" "$(cat "$WORK/platform.log")"
echo "--- the open: 201, the order on the stream, the verifier, the audit before the publish"
check open-201 201 "$(http POST /remote-desktop/sessions "$ALICE" "{\"request_id\":\"$id\"}")"
contains open-body-requested '"state":"requested"' "$(cat "$WORK/body")"
check stream-messages 1 "$(nats_cli stream info orders -j | jq -r '.state.messages')"
nats_cli stream get orders --last-for "orders.lab.agent1" -j >"$WORK/message.json"
check stream-subject orders.lab.agent1 "$(jq -r '.subject' "$WORK/message.json")"
jq -r '.data' "$WORK/message.json" | base64 -d | xxd -p -c 1000000 >&8
exec 8>&-
wait "$VERIFIER_PID"
VERIFIER_PID=
check verifier-accepts "accepted open_desktop" "$(cat "$WORK/verdicts")"
check issue-audit-count 1 "$(grep -c '"command.issue"' "$WORK/audit.log")"
echo "--- the claim"
check row-requested requested "$(sql "SELECT state FROM remote_desktop_sessions WHERE session_id = '$id'")"
echo "--- a raw publish with no reply subject leaves the row requested"
sed 's/^url: .*/url: nats:\/\/127.0.0.1:1/' "$WORK/nats.yaml" >"$WORK/dead.yaml"
"$BIN/rd_claim_client" claim "$WORK/dead.yaml" "$WORK/agent-leaf.pem" "$WORK/agent-leaf.pk8.pem" "$WORK/keys.yaml" desktop-1 lab agent1 "$id" "$WORK/noreply.bin" >/dev/null 2>&1
check noreply-payload-written yes "$([[ -s "$WORK/noreply.bin" ]] && echo yes || echo no)"
nats_cli pub desktop.claim.lab.agent1 --force-stdin <"$WORK/noreply.bin" >/dev/null 2>&1 || nats_cli pub desktop.claim.lab.agent1 "$(cat "$WORK/noreply.bin")" >/dev/null 2>&1
for _ in $(seq 1 40); do grep -q '"reason":"no_reply"' "$WORK/audit.log" 2>/dev/null && break; sleep 0.25; done
check noreply-audited 1 "$(grep -c '"reason":"no_reply"' "$WORK/audit.log")"
check noreply-row-still-requested requested "$(sql "SELECT state FROM remote_desktop_sessions WHERE session_id = '$id'")"
claim=$("$BIN/rd_claim_client" claim "$WORK/nats.yaml" "$WORK/agent-leaf.pem" "$WORK/agent-leaf.pk8.pem" "$WORK/keys.yaml" desktop-1 lab agent1 "$id" "$WORK/claim.bin" 2>&1)
echo "$claim"
contains reply-verified "reply verified" "$claim"
check row-issued issued "$(sql "SELECT state FROM remote_desktop_sessions WHERE session_id = '$id'")"
echo "--- a forged claim and a replayed claim"
check replay-gets-no-reply "no reply" "$("$BIN/rd_claim_client" replay "$WORK/nats.yaml" lab agent1 "$WORK/claim.bin" 2>&1)"
forged=$("$BIN/rd_claim_client" claim "$WORK/nats.yaml" "$WORK/rogue-leaf.pem" "$WORK/rogue-leaf.pk8.pem" "$WORK/keys.yaml" desktop-1 lab agent1 "$id" "$WORK/forged.bin" 2>&1)
check forged-gets-no-reply "no reply" "$forged"
check refusal-chain 1 "$(grep -c '"reason":"chain"' "$WORK/audit.log")"
check refusal-not-claimable 1 "$(grep -c '"reason":"not_claimable"' "$WORK/audit.log")"
echo "--- the credentials, read only after issued"
status=$(http GET "/remote-desktop/sessions/$id/credentials" "$ALICE" '')
check first-read-200 200 "$status"
contains no-store "cache-control: no-store" "$(tr 'A-Z' 'a-z' <"$WORK/headers")"
password=$(jq -r '.password' "$WORK/body")
expected=$(sed -n 's/.*password_sha256=//p' <<<"$claim")
check password-equals-the-sealed-grant "$expected" "$(printf '%s' "$password" | sha256sum | cut -d' ' -f1)"
check second-read-409 409 "$(http GET "/remote-desktop/sessions/$id/credentials" "$ALICE" '')"
check other-user-404 404 "$(http GET "/remote-desktop/sessions/$id/credentials" "$CAROL" '')"
check claim-audit 1 "$(grep -c '"action":"remote_desktop.claim"' "$WORK/audit.log")"
[[ -n "$password" ]] || failures=$((failures + 1))
leaks=$(grep -c "$password" "$WORK/audit.log" "$WORK/platform.log" | awk -F: '{sum += $2} END {print sum + 0}')
check no-password-in-audit-or-log 0 "$leaks"
echo "--- the audit record is written before the publish: with the stream gone the order is refused and the record stays"
nats_cli stream rm orders -f >/dev/null 2>&1
created2=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create alice desktop host-2 INC-2 "$(date +%s)")
id2=$(grep -o '[0-9a-f]\{32\}' <<<"$created2" | head -1)
check approve-second 200 "$(http POST "/access-requests/desktop/$id2/approve" "$BOB" '')"
sleep 7
echo "proof lab alice $id2" >&7
for _ in $(seq 1 60); do grep -q "seeded lab alice $id2" "$WORK/platform.log" && break; sleep 0.5; done
check open-without-stream-503 503 "$(http POST /remote-desktop/sessions "$ALICE" "{\"request_id\":\"$id2\"}")"
cat "$WORK/body"; echo
check issue-audit-count-after 2 "$(grep -c '"command.issue"' "$WORK/audit.log")"
check publish-failed-audit 1 "$(grep -c '"command.publish_failed"' "$WORK/audit.log")"
check second-row-refused refused "$(sql "SELECT state FROM remote_desktop_sessions WHERE session_id = '$id2'")"
echo "failures: $failures"
exit "$failures"
