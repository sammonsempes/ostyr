#!/bin/bash
# Run as root on the e2e-linux client VM, once the gateway relays the `orders` stream: the outcomes of real deployments of the real agent, read back
# from the real ClickHouse by the advance and the refresh of the platform (R02D8A), then the attacks on that reading.
# Usage: NATS_PASSWORD=<admin password> live-deploy-outcome.sh <bin-dir with ostyr-platform and the deploy_serve example> <fresh database>
set -uo pipefail
BIN=$1
DATABASE=$2
NATS=$(command -v nats || echo /usr/local/share/ostyr-lab/client/nats)
ORDERS_PASSWORD=$NATS_PASSWORD
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. /etc/ostyr-lab/datastore.env
set +a
umask 077
trap '' PIPE
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [${3:0:1500}]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$ORDERS_PASSWORD" >"$WORK/nats.password"
printf '%s' reader-password-lab >"$WORK/reader.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
cat >"$WORK/nats.yaml" <<EOT
url: tls://$DATASTORE_DOMAIN:$NATS_PORT
tls_first: true
ca_file: $DATASTORE_CA
user: $NATS_USER
password_file: $WORK/nats.password
EOT
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
events_settings() {
    printf 'url: %s\nuser: outcome_reader\npassword_file: %s/reader.password\nca_file: %s\ndatabase: ostyr\ntimeout_ms: 11000\n' "$1" "$WORK" "$DATASTORE_CA" >"$WORK/events.new"
    mv "$WORK/events.new" "$WORK/events.yaml"
}
events_settings "$CH_URL"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA"
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
ch() { curl -sS --fail-with-body --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$CH_URL/" --data-binary "$1"; }
N() { NATS_PASSWORD="$ORDERS_PASSWORD" "$NATS" --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$DATASTORE_CA" --user "$NATS_USER" "$@"; }
orders() { N stream info orders --json | jq .state.last_seq; }
ch "CREATE USER IF NOT EXISTS outcome_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
ch "GRANT SELECT ON ostyr.events TO outcome_reader" >/dev/null
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
for name in routine deploy; do seed >"$WORK/$name.seed"; done
cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $(pub "$(cat "$WORK/routine.seed")")
    not_before: $(($(date +%s) - 3600))
    not_after: $(($(date +%s) + 600000))
    actions: [ping, collect_status]
  - id: deploy-1
    class: sensitive
    public_key: $(pub "$(cat "$WORK/deploy.seed")")
    not_before: $(($(date +%s) - 3600))
    not_after: $(($(date +%s) + 600000))
    actions: [deploy_package]
EOT
install -m 644 "$WORK/keys.yaml" /etc/ostyr/command-keys.yaml
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"deployer","permissions":["deployment.run","deployment.read"]},
{"name":"viewer","permissions":["deployment.read"]}
]
JSON
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
printf 'client-secret' >"$WORK/oidc.secret"
printf 'login-client-token' >"$WORK/login.token"
cat >"$WORK/oidc.yaml" <<'EOT'
issuer: https://idp.lab.invalid
client_id: lab
client_secret: vault://kv/oidc
redirect_url: https://ostyr.lab.invalid/auth/oidc/callback
groups_claim: urn:zitadel:iam:org:project:roles
organisation_id: "123"
mfa_amr: [mfa]
role_map:
  soc-analysts: [analyst]
EOT
cat >"$WORK/zitadel.yaml" <<EOT
base_url: https://idp.lab.invalid
login_base_uri: https://login.lab.invalid/login
organisation_id: "123"
tenant: lab
decoy_user: decoy
login_client_token_file: $WORK/login.token
rp_id: lab.invalid
rp_origin: https://ostyr.lab.invalid
EOT
# The packages: one that installs, one whose install script fails, both in a local repository of this VM.
REPO=/srv/outcome-repo
mkdir -p $REPO
chmod 755 /srv $REPO
: >$REPO/Packages
package() {
    dir=$(mktemp -d "$REPO/build.XXXX")
    mkdir -p "$dir/DEBIAN" "$dir/usr/share/$1"
    echo "$1" >"$dir/usr/share/$1/installed"
    printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@lab.test>\nDescription: lab\n' "$1" "$2" >"$dir/DEBIAN/control"
    printf '#!/bin/sh\n%s\n' "$3" >"$dir/DEBIAN/postinst"
    chmod -R u=rwX,go=rX "$dir"
    chmod 755 "$dir/DEBIAN/postinst"
    dpkg-deb -b --root-owner-group "$dir" "$REPO/$1_$2_all.deb" >/dev/null
    rm -rf "$dir"
    { dpkg-deb -f "$REPO/$1_$2_all.deb"; echo "Filename: ./$1_$2_all.deb"; echo "Size: $(stat -c %s "$REPO/$1_$2_all.deb")"; echo "SHA256: $(sha256sum "$REPO/$1_$2_all.deb" | cut -d' ' -f1)"; echo; } >>$REPO/Packages
}
package oslab-good 1.0 'exit 0'
package oslab-bad 1.0 'exit 1'
package oslab-slow 1.0 'sleep 75'
chmod -R a+rX $REPO
echo "deb [trusted=yes] file:$REPO ./" >/etc/apt/sources.list.d/oslab-outcome.list
chmod 644 /etc/apt/sources.list.d/oslab-outcome.list
apt-get update -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/oslab-outcome.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 2>&1 | tail -1
crowd=$(for i in $(seq 1 64); do printf '          - crowd-%03d\n' "$i"; done)
RACE=1.0
LATE=1.0
file_with() {
    cat >"$WORK/deployments.yaml.new" <<EOT
tenant: lab
deployments:
  - name: good
    manager: apt
    package: oslab-good
    version: "$1"
    stop_after_failures: 0
    waves:
      - devices:
          - agent1
      - devices:
          - absent-1
  - name: bad
    manager: apt
    package: oslab-bad
    version: "1.0"
    stop_after_failures: 0
    waves:
      - devices:
          - agent1
      - devices:
          - absent-2
  - name: slow
    manager: apt
    package: oslab-slow
    version: "1.0"
    stop_after_failures: 0
    waves:
      - devices:
          - agent1
  - name: attacks
    manager: apt
    package: jq
    version: 1.7.1
    stop_after_failures: 0
    waves:
      - devices:
          - atk-1
          - atk-2
          - atk-3
          - atk-4
          - atk-5
          - atk-6
          - atk-token
      - devices:
          - absent-3
  - name: race
    manager: apt
    package: jq
    version: "$RACE"
    stop_after_failures: 1
    waves:
      - devices:
          - race-1
          - race-2
          - race-3
          - race-4
          - race-5
  - name: late
    manager: apt
    package: jq
    version: "$LATE"
    stop_after_failures: 9
    waves:
      - devices:
          - late-1
          - late-2
          - late-3
          - late-4
          - late-5
          - late-6
  - name: crowd
    manager: apt
    package: jq
    version: 1.7.1
    stop_after_failures: 0
    waves:
      - devices:
$crowd
EOT
    mv "$WORK/deployments.yaml.new" "$WORK/deployments.yaml"
}
file_with 1.0
for spec in "oidc:9 deployer" "oidc:10 viewer"; do
    set -- $spec
    "$BIN/deploy_serve" account "$WORK/accounts.json" "$1" "$2" || failures=$((failures + 1))
done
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
  oidc: $WORK/oidc.yaml
  oidc_secret_file: $WORK/oidc.secret
  zitadel_login: $WORK/zitadel.yaml
  rate_max_requests: 100000
  events.settings_file: $WORK/events.yaml
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.deploy_seed_file: $WORK/deploy.seed
  commands.deploy_key_id: deploy-1
  deployments.file: $WORK/deployments.yaml
EOT
}
D9=$(printf '%064x' 9)
V10=$(printf '%064x' 10)
echo "--- start refusals"
module "commands, remote_shell, deployments"
contains needs-events "needs the events module" "$(timeout 30 "$BIN/ostyr-platform" "$WORK/module.yaml" 2>&1 </dev/null)"
module "commands, remote_shell, events, deployments"
sed -i '/events.settings_file/d' "$WORK/module.yaml"
contains needs-events-settings "events.settings_file" "$(timeout 30 "$BIN/ostyr-platform" "$WORK/module.yaml" 2>&1 </dev/null)"
module "commands, remote_shell, events, deployments"
mkfifo "$WORK/feed"
LOG="$WORK/platform.log"
setsid timeout 3000 "$BIN/deploy_serve" "$WORK/module.yaml" >"$LOG" 2>&1 <"$WORK/feed" &
API_PID=$!
exec 7>"$WORK/feed"
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
curl -s -o /dev/null "$U/health" || { echo "FAIL start: not serving"; tail -n 3 "$LOG"; exit 1; }
# A session is checked again with its provider once it is 5 seconds old, and the lab has none: every call plants fresh ones.
login() {
    held=$(grep -c '^session oidc:10' "$LOG")
    printf 'session oidc:9 %s\nsession oidc:10 %s\n' "$D9" "$V10" >&7
    for _ in $(seq 1 100); do [[ $(grep -c '^session oidc:10' "$LOG") -gt $held ]] && break; sleep 0.1; done
}
http() { login; curl -s -o "$WORK/body" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
word() { jq -r '.error.code // empty' "$WORK/body"; }
digest_of() { http GET "/deployments/$1" "$D9" >/dev/null; jq -r .digest "$WORK/body"; }
request() {
    http POST /access-requests/deployment "$D9" "{\"deployment\":\"$1\",\"digest\":\"$2\"}" >/dev/null
    ID=$(jq -r '.request_id // empty' "$WORK/body")
    printf 'proof oidc:9 %s 0\n' "$ID" >&7
    for _ in $(seq 1 100); do grep -q "^proof oidc:9 $ID" "$LOG" && break; sleep 0.1; done
}
advance() {
    DIGEST=$(digest_of "$1")
    request "$1" "$DIGEST"
    CODE=$(http POST "/deployments/$1/advance" "$D9" "{\"digest\":\"$DIGEST\",\"request_id\":\"$ID\"}")
    echo "advance $1: $CODE $(cat "$WORK/body")"
}
refresh() { CODE=$(http POST "/deployments/$1/refresh" "$D9"); echo "refresh $1: $CODE $(cat "$WORK/body")"; }
field() { jq -c ".$1" "$WORK/body"; }
row() { sql -c "SELECT state || coalesce(':' || reason, '') FROM deployment_runs WHERE tenant = 'lab' AND deployment = '$1' AND device = '$2' ORDER BY started_at DESC LIMIT 1"; }
numbers() { sql -c "SELECT sequence || ' ' || issued_at FROM deployment_runs WHERE tenant = 'lab' AND deployment = '$1' AND device = '$2' ORDER BY started_at DESC LIMIT 1"; }
lines() { ch "SELECT toString(\`@timestamp\`), \`agent.id\`, \`agent.command.kind\`, \`agent.command.sequence\`, \`agent.command.issued_at\`, \`event.outcome\`, \`agent.command.reason\` FROM ostyr.events WHERE \`event.dataset\` = 'ostyr.agent.command' AND \`agent.command.kind\` = 'deploy_package' AND \`agent.command.sequence\` = $1 AND \`agent.command.issued_at\` = $2 FORMAT TSV"; }
# arrived <sequence> <issued_at> <seconds>: waits for the line of the real agent, through the gateway, NATS and the ingest
arrived() { for _ in $(seq 1 $(($3 * 2))); do [[ -n "$(lines "$1" "$2")" ]] && break; sleep 0.5; done; echo "the line: $(lines "$1" "$2")"; }
settle_agent() { systemctl restart ostyr-linux-agent; sleep 4; check agent-active active "$(systemctl is-active ostyr-linux-agent)"; }

echo "=== 1 a real install: issued, then succeeded from the line of the agent, then the next wave"
# A fresh database counts its orders from 1 again: the agent forgets what it saw, and then refuses what was issued in its first minute.
systemctl stop ostyr-linux-agent
rm -f /var/lib/ostyr-agent/command-state /var/lib/ostyr-agent/deploy-state
settle_agent
sleep 65
dpkg --purge oslab-good oslab-bad oslab-slow >/dev/null 2>&1
advance good
check good-ordered '["agent1"]' "$(field issued)"
check good-issued issued "$(row good agent1)"
read -r SEQ ISSUED <<<"$(numbers good agent1)"
arrived "$SEQ" "$ISSUED" 120
dpkg-query -W -f='${db:Status-Abbrev}|${Version}\n' oslab-good
before=$(orders)
http GET /deployments/good "$V10" >/dev/null
contains reading-a-page-settles-nothing '"state":"issued"' "$(cat "$WORK/body")"
refresh good
check refresh-settles '["agent1"]' "$(field settled_succeeded)"
check good-succeeded succeeded "$(row good agent1)"
check refresh-orders-nothing "$before" "$(orders)"
grep '"deployment.refresh"' "$WORK/audit.log" | tail -1
advance good
check wave-two-opens '["absent-1"]' "$(field issued)"
echo "=== 2 a real failure: failed with its reason, in the very call that reads it, and no wave 2"
advance bad
read -r SEQ ISSUED <<<"$(numbers bad agent1)"
arrived "$SEQ" "$ISSUED" 120
REASON=$(lines "$SEQ" "$ISSUED" | cut -f7)
before=$(orders)
advance bad
check bad-stops "409 deployment_stopped" "$CODE $(word)"
check bad-row "failed:$REASON" "$(row bad agent1)"
check bad-orders-nothing "$before" "$(orders)"
check bad-no-second-wave "" "$(row bad absent-2)"
check bad-confirmation-kept pending "$(sql -c "SELECT state FROM remote_shell_requests WHERE request_id = '$ID'")"
grep '"deployment.advance"' "$WORK/audit.log" | tail -1
http GET /deployments/bad "$V10" >/dev/null
echo "detail: $(cat "$WORK/body")"
echo "=== 3 an install that ends after its order expired"
dpkg --purge oslab-bad >/dev/null 2>&1
advance slow
read -r SEQ ISSUED <<<"$(numbers slow agent1)"
sleep 3
refresh slow
check slow-waits 1 "$(field waiting)"
arrived "$SEQ" "$ISSUED" 150
echo "ended $(($(date +%s) - ISSUED)) s after the order (it lived 60 s)"
refresh slow
check slow-succeeded succeeded "$(row slow agent1)"
echo "=== 4 the agent is stopped: no answer is never a success"
file_with 1.1
for _ in $(seq 1 100); do NEW=$(digest_of good); [[ "$NEW" != "$DIGEST" && "$(jq -r .version "$WORK/body")" == 1.1 ]] && break; sleep 0.2; done
systemctl stop ostyr-linux-agent
sleep 1
advance good
check stopped-agent-ordered '["agent1"]' "$(field issued)"
refresh good
check silence-waits "1 []" "$(field waiting) $(field settled_succeeded)"
later() { sql -c "ALTER TABLE deployment_runs DISABLE TRIGGER USER" -c "UPDATE deployment_runs SET started_at = started_at - $1, issued_at = issued_at - $1, expires_at = expires_at - $1 WHERE deployment = '$2' AND finished_at IS NULL" -c "ALTER TABLE deployment_runs ENABLE TRIGGER USER"; }
later 8100 good
refresh good
check silence-before-the-patience 1 "$(field waiting)"
later 120 good
refresh good
check silence-is-a-failure '[{"device":"agent1","reason":"no_outcome"}]' "$(field settled_failed)"
before=$(orders)
advance good
check silence-stops "409 deployment_stopped" "$CODE $(word)"
check silence-orders-nothing "$before" "$(orders)"
sleep 65
settle_agent
echo "=== 5 attacks on the reading, lines written straight into ClickHouse"
advance attacks
cols='tenant, `@timestamp`, `event.dataset`, `event.outcome`, `agent.id`, `agent.command.kind`, `agent.command.sequence`, `agent.command.issued_at`, `agent.command.reason`'
# line <tenant> <agent> <kind> <sequence> <issued_at> <outcome> <reason>
line() { ch "INSERT INTO ostyr.events ($cols) VALUES ('$1', now64(3), 'ostyr.agent.command', '$6', '$2', '$3', $4, $5, '$7')"; }
read -r S1 I1 <<<"$(numbers attacks atk-1)"
read -r S2 I2 <<<"$(numbers attacks atk-2)"
read -r S3 I3 <<<"$(numbers attacks atk-3)"
read -r S4 I4 <<<"$(numbers attacks atk-4)"
read -r S5 I5 <<<"$(numbers attacks atk-5)"
line other atk-1 deploy_package "$S1" "$I1" success ok
line lab agent1 deploy_package "$S1" "$I1" success ok
line lab ATK-1 deploy_package "$S1" "$I1" success ok
line lab atk-1 ping "$S1" "$I1" success ok
line lab atk-1 deploy_package "$((S1 + 1))" "$I1" success ok
line lab atk-1 deploy_package "$S1" "$((I1 + 1))" success ok
refresh attacks
check foreign-lines-settle-nothing "[] 7" "$(field settled_succeeded) $(field waiting)"
line lab atk-1 deploy_package "$S1" "$I1" success already_installed
line lab atk-2 deploy_package "$S2" "$I2" failure "install_failed\\x1b[2J"
line lab atk-3 deploy_package "$S3" "$I3" success "$(head -c 200 /dev/zero | tr '\0' a)"
line lab atk-4 deploy_package "$S4" "$I4" failure 'nice_word'
refresh attacks
check bad-words-are-unreadable "4 [] []" "$(field outcome_unreadable) $(field settled_succeeded) $(field settled_failed)"
absent no-agent-text-in-the-answer nice_word "$(cat "$WORK/body")"
line lab atk-5 deploy_package "$S5" "$I5" success ok
line lab atk-5 deploy_package "$S5" "$I5" failure busy
refresh attacks
check two-answers-are-a-conflict '[{"device":"atk-5","reason":"outcome_conflict"}]' "$(field settled_failed)"
absent no-agent-text-in-the-log nice_word "$(cat "$LOG")"
http GET /deployments/attacks "$V10" >/dev/null
check a-conflict-stops-the-detail '"interrupted" "atk-5"' "$(field stopped) $(field stopped_by)"
http GET /deployments "$V10" >/dev/null
check a-conflict-stops-the-list interrupted "$(jq -r '.deployments[] | select(.name == "attacks") | .stopped' "$WORK/body")"
before=$(orders)
advance attacks
contains a-conflict-stops-the-advance "(atk-5: interrupted)" "$CODE $(cat "$WORK/body")"
check a-conflict-orders-nothing "$before" "$(orders)"
echo "=== 6 two advances at once on one row"
read -r S6 I6 <<<"$(numbers attacks atk-6)"
line lab atk-6 deploy_package "$S6" "$I6" failure busy
login
for i in 1 2 3 4; do curl -s -o "$WORK/par-$i" -X POST -H "authorization: Bearer $D9" "$U/deployments/attacks/refresh" & pids[i]=$!; done
wait "${pids[@]}"
cat "$WORK"/par-[1-4]
echo
check one-settles-it 1 "$(cat "$WORK"/par-[1-4] | jq -s '[.[] | select(.settled_failed == [{"device":"atk-6","reason":"busy"}])] | length')"
check raced-row failed:busy "$(row attacks atk-6)"
echo "=== 7 a device named like a credential"
read -r S7 I7 <<<"$(numbers attacks atk-token)"
line lab atk-token deploy_package "$S7" "$I7" failure busy
refresh attacks
contains token-device-in-the-record '"settled_failed":"busy:atk-token"' "$(grep '"deployment.refresh"' "$WORK/audit.log" | tail -1)"
echo "=== 7b what happens while an advance is under way: its first row waits in the database until the change is made"
sql <<'Q'
CREATE TABLE lab_release (go int);
CREATE FUNCTION lab_hold() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE turn int := 0;
BEGIN
    WHILE turn < 60 AND NOT EXISTS (SELECT 1 FROM lab_release) LOOP
        PERFORM pg_sleep(0.2);
        turn := turn + 1;
    END LOOP;
    RETURN NEW;
END $$;
CREATE TRIGGER lab_hold BEFORE INSERT ON deployment_runs FOR EACH ROW WHEN (NEW.device = 'race-1') EXECUTE FUNCTION lab_hold();
Q
# plant <device> <state> <reason or empty>: a row of the run of $DIGEST, with numbers nobody else has
PLANTED=900
plant() {
    PLANTED=$((PLANTED + 1))
    sql -c "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason, sequence, issued_at, expires_at, finished_at) SELECT 'lab', 'race', '$DIGEST', '$1', t, '$2', nullif('$3', ''), $PLANTED, t, t + 60, CASE WHEN '$2' = 'failed' THEN t END FROM (SELECT $(date +%s)::bigint AS t) n"
}
# race <change>: an advance of `race`, held in its first start while <change> runs
race() {
    sql -c "DELETE FROM lab_release" -c "DELETE FROM deployment_runs WHERE deployment = 'race'"
    [[ -n "${2:-}" ]] && DIGEST=$(digest_of race) && plant race-5 "$2" "${3:-}"
    DIGEST=$(digest_of race)
    request race "$DIGEST"
    login
    before=$(orders)
    curl -s -o "$WORK/race.body" -X POST -H "authorization: Bearer $D9" -H 'content-type: application/json' --data-binary "{\"digest\":\"$DIGEST\",\"request_id\":\"$ID\"}" "$U/deployments/race/advance" &
    flight=$!
    for _ in $(seq 1 50); do [[ $(sql -c "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") -gt 0 ]] && break; sleep 0.1; done
    "$1"
    sql -c "INSERT INTO lab_release VALUES (1)"
    wait "$flight"
    cp "$WORK/race.body" "$WORK/body"
    echo "advance race, $1: $(cat "$WORK/body")"
    AFTER=$(($(orders) - before))
}
nothing() { :; }
rolled_back_badly() {
    read -r S I <<<"$(numbers race race-5)"
    line lab race-5 deploy_package "$S" "$I" failure "$REPORT"
    http POST /deployments/race/refresh "$D9" >/dev/null
    echo "the refresh beside it: $(cat "$WORK/body")"
}
race nothing issued
check race-nothing-changes '["race-1","race-2","race-3","race-4"] [] null null 4' "$(field issued) $(field already_taken) $(field stopped) $(field stopped_by) $AFTER"
for REPORT in rollback_failed interrupted protected_package_lost; do
    race rolled_back_badly issued
    check "race-$REPORT-stops-the-wave" "[\"race-1\"] \"$REPORT\" \"race-5\" 1" "$(field issued) $(field stopped) $(field stopped_by) $AFTER"
    check "race-$REPORT-no-row" "" "$(row race race-2)"
done
REPORT=install_failed
race rolled_back_badly issued
check race-one-common-failure-is-allowed '["race-1","race-2","race-3","race-4"] null 4' "$(field issued) $(field stopped) $AFTER"
second_failure() { plant race-4 failed busy; }
race second_failure failed install_failed
check race-two-common-failures-stop '["race-1"] "too_many_failures" "race-5" 1' "$(field issued) $(field stopped) $(field stopped_by) $AFTER"
unknown_order() { plant race-4 failed interrupted_issue; }
race unknown_order
check race-an-unknown-order-stops '["race-1"] "interrupted" "race-4" 1' "$(field issued) $(field stopped) $(field stopped_by) $AFTER"
grep '"deployment.advance"' "$WORK/audit.log" | tail -1
echo "the records of the order: $(grep '"command.issue"' "$WORK/audit.log" | tail -1)"
contains an-order-names-its-deployment '"deployment":"race"' "$(grep '"command.issue"' "$WORK/audit.log" | tail -1)"
contains an-order-names-its-confirmation "\"deployment_request\":\"$ID\"" "$(grep '"command.issue"' "$WORK/audit.log" | tail -1)"
contains an-order-names-its-digest "\"entry_digest\":\"${DIGEST:0:12}\"" "$(grep '"command.issue"' "$WORK/audit.log" | tail -1)"
seen_digest() { for _ in $(seq 1 60); do [[ "$(digest_of race)" != "$DIGEST" ]] && break; sleep 0.1; done; }
new_version() { RACE=1.1; file_with 1.1; seen_digest; }
race new_version
check race-a-new-version-in-git-stops '["race-1"] ["race-2","race-3","race-4","race-5"] "digest_changed" 1' "$(field issued) $(field deferred) $(field stopped) $AFTER"
other_entry() { LATE=1.1; OLD_LATE=$(digest_of late); file_with 1.1; for _ in $(seq 1 60); do [[ "$(digest_of late)" != "$OLD_LATE" ]] && break; sleep 0.1; done; }
race other_entry
check race-another-entry-changes-nothing '5 null 5' "$(jq '.issued | length' "$WORK/body") $(field stopped) $AFTER"
removed() { sed '/^  - name: race$/,/race-5$/d' "$WORK/deployments.yaml" >"$WORK/deployments.yaml.new"; mv "$WORK/deployments.yaml.new" "$WORK/deployments.yaml"; seen_digest; }
race removed
check race-an-entry-removed-from-git-stops '["race-1"] "digest_changed" 1' "$(field issued) $(field stopped) $AFTER"
file_with 1.1
for _ in $(seq 1 100); do [[ "$(digest_of race)" != null ]] && break; sleep 0.1; done
hup() { kill -HUP "$(pgrep -P "$API_PID" -x deploy_serve || echo "$API_PID")"; }
right_removed() {
    cp "$WORK/roles.json" "$WORK/roles.kept"
    sed -i 's/"deployment.run",//' "$WORK/roles.json"
    hup
    for _ in $(seq 1 60); do [[ "$(http POST /deployments/late/refresh "$D9")" == 403 ]] && break; sleep 0.1; done
    echo "a refresh of the same person: $(cat "$WORK/body")"
}
race right_removed
check race-a-right-removed-stops '["race-1"] "permission_removed" 1' "$(field issued) $(field stopped) $AFTER"
cat "$WORK/roles.kept" >"$WORK/roles.json"
hup
for _ in $(seq 1 60); do [[ "$(http POST /deployments/late/refresh "$D9")" == 200 ]] && break; sleep 0.1; done
later 9000 race
RACE=1.2
file_with 1.1
seen_digest
refresh race
contains the-orders-of-the-run-before-are-named "no_outcome:race/${DIGEST:0:12}/race-1" "$(grep '"deployment.refresh"' "$WORK/audit.log" | tail -1)"
echo "=== 7c a line that comes after the silence"
advance late
later 9000 late
refresh late
check late-all-silent 6 "$(jq '[.settled_failed[] | select(.reason == "no_outcome")] | length' "$WORK/body")"
sql -c "UPDATE deployment_runs SET reason = 'publish_unconfirmed' WHERE deployment = 'late' AND device = 'late-5'"
refresh late
check late-silence-goes-on "[] 0 0" "$(field settled_failed) $(field waiting) $(field unread)"
# late_line <device> <outcome> <reason>: the line an agent wrote ten seconds after its order, stored only now
late_line() {
    read -r S I <<<"$(numbers late "$1")"
    ch "INSERT INTO ostyr.events ($cols) VALUES ('lab', toDateTime64($I + 10, 3), 'ostyr.agent.command', '$2', '$1', 'deploy_package', $S, $I, '$3')"
}
late_line late-2 success ok
late_line late-3 failure install_failed
refresh late
check late-common-words-change-nothing "[] [] failed:no_outcome failed:no_outcome" "$(field settled_failed) $(field settled_succeeded) $(row late late-2) $(row late late-3)"
http GET /deployments/late "$V10" >/dev/null
check late-not-stopped-yet '"waiting_on_failure"' "$(field stopped)"
late_line late-1 failure rollback_failed
late_line late-4 success ok
late_line late-4 failure busy
late_line late-5 failure protected_package_lost
late_line late-6 success ok
late_line late-6 failure interrupted
before=$(orders)
advance late
contains late-stop-word-stops "(late-1: rollback_failed)" "$CODE $(cat "$WORK/body")"
check late-orders-nothing "$before" "$(orders)"
check late-rows "failed:rollback_failed failed:outcome_conflict failed:protected_package_lost failed:interrupted" "$(row late late-1) $(row late late-4) $(row late late-5) $(row late late-6)"
echo "=== 8 more devices than one call reads"
advance crowd
sql -c "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, sequence, issued_at, expires_at) SELECT 'lab', 'crowd', '$DIGEST', 'crowd-' || lpad(g::text, 3, '0'), $(date +%s), 'issued', 1, $(date +%s), $(date +%s) + 60 FROM generate_series(1, 64) g ON CONFLICT DO NOTHING"
rows=$(sql -c "SELECT count(*) FROM deployment_runs WHERE deployment = 'crowd' AND state = 'issued'")
echo "rows issued: $rows"
start=$(date +%s%N)
refresh crowd
echo "32 reads: $((($(date +%s%N) - start) / 1000000)) ms"
check crowd-read-at-most-32 "32 $((rows - 32))" "$(field waiting) $(field unread)"
echo "=== 9 a reader that fails: a body without end, a malformed line, then, with every order past its patience, a closed port and a silent server"
check_down() {
    kill -HUP "$(pgrep -P "$API_PID" -x deploy_serve || echo "$API_PID")" 2>/dev/null
    sleep 2
    start=$(date +%s)
    refresh crowd
    echo "$1: $(($(date +%s) - start)) s, resident $(grep VmHWM "/proc/$(pgrep -P "$API_PID" -x deploy_serve || echo "$API_PID")/status")"
    check "$1-settles-nothing" "[] [] $2" "$(field settled_succeeded) $(field settled_failed) $(field outcome_unreadable)"
}
helpers=()
cat >"$WORK/huge.py" <<'PY'
import http.server, ssl, sys, time, urllib.request
class Handler(http.server.BaseHTTPRequestHandler):
    mode = sys.argv[2]
    def log_message(self, *_args): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        if self.mode != "silent" and b"`settings` WHERE `changed`" in body:
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length")}
            real = urllib.request.urlopen(urllib.request.Request(sys.argv[3] + self.path, body, headers), context=ssl.create_default_context(cafile=sys.argv[4]))
            self.send_response(200); self.end_headers(); self.wfile.write(real.read()); return
        if self.mode == "silent": time.sleep(120)
        self.send_response(200); self.end_headers()
        if self.mode == "malformed": self.wfile.write(b'{"out_outcome":["success"]}\n'); return
        block = b"a" * 1048576
        try:
            for _ in range(1024): self.wfile.write(block)
        except OSError: pass
    do_GET = do_POST
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
for mode in huge malformed silent; do
    unreadable=32
    if [[ $mode == silent ]]; then
        later 9000 crowd
        events_settings "https://$DATASTORE_DOMAIN:1"
        check_down closed-port 32
        unreadable=2
    fi
    port=$((PORT + 100 + ${#mode}))
    timeout 200 python3 -I "$WORK/huge.py" "$port" "$mode" "$CH_URL" "$DATASTORE_CA" &
    helpers+=($!)
    printf 'url: http://127.0.0.1:%s\nuser: outcome_reader\npassword_file: %s/reader.password\ndatabase: ostyr\ntimeout_ms: 11000\n' "$port" "$WORK" >"$WORK/events.new"
    mv "$WORK/events.new" "$WORK/events.yaml"
    sleep 1
    check_down "$mode" "$unreadable"
done
kill "${helpers[@]}" 2>/dev/null
events_settings "$CH_URL"
sleep 2
echo "=== 10 the reader is back: the late rows end as no_outcome, 32 a call"
refresh crowd
check late-rows 32 "$(jq '.settled_failed | length' "$WORK/body")"
echo "--- the platform log, warnings and errors by text"
jq -rR 'fromjson? | select(.level == "WARN" or .level == "ERROR") | "\(.level) \(.message) \(.category // "")"' "$LOG" | sort | uniq -c | sort -rn | head -20
echo "failures=$failures"
exit "$((failures > 0))"
