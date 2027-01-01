#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by deployment-live.sh: phases setup | migration | serve | routes | attacks | caps | store | plans, state in $WORK.
set -euo pipefail

phase="${1:?phase}"
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
psql_args=(-X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE")
sql() { psql "${psql_args[@]}" -c "$1"; }
deployment() { "$WORK/rshell_deployment" "$WORK/pg.yaml" "$@"; }
shell_row() { "$WORK/rshell_request" "$WORK/pg.yaml" "$@"; }
command_row() { "$WORK/rshell_command" "$WORK/pg.yaml" "$@"; }
approval_row() { "$WORK/rshell_approval" "$WORK/pg.yaml" "$@"; }
PORT_A=${PORT_BASE}
PORT_B=$((PORT_BASE + 1))
LAB_PASSWORD="lab-quartz-harbor-77-ok"
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
plain_token_of() { curl -s -X POST "http://127.0.0.1:$1/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$2\",\"password\":\"$LAB_PASSWORD\"}" | jq -r '.token // empty'; }
tool() { "$WORK/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
totp_token_of() {
    local code token
    for _ in $(seq 3); do
        code="$(tool <<<"totp $(cat "$WORK/secret-$2")")"
        token="$(curl -s -X POST "http://127.0.0.1:$1/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$2\",\"password\":\"$LAB_PASSWORD\",\"totp_code\":\"$code\"}" | jq -r '.token // empty')"
        [[ -n "$token" ]] && break
        sleep 31
    done
    echo "$token"
}
token_of() { if [[ -f "$WORK/secret-$2" ]]; then totp_token_of "$1" "$2"; else plain_token_of "$1" "$2"; fi; }
post() { curl -s -w '\n%{http_code}' -X POST -H "authorization: Bearer $3" -H 'content-type: application/json' --data-binary "$4" "http://127.0.0.1:$1$2"; }
get() { curl -s -w '\n%{http_code}' -H "authorization: Bearer $3" "http://127.0.0.1:$1$2"; }
status_of() { tail -n 1 <<<"$1"; }
body_of() { sed '$d' <<<"$1"; }
code_of() { body_of "$1" | jq -r '.error.code // empty'; }
answer_of() { echo "$(status_of "$1") $(code_of "$1")"; }
id_of() { body_of "$1" | jq -r '.request_id'; }
rows_of() { sql "SELECT count(*) FROM remote_shell_requests WHERE $1"; }
DIGEST="$(printf 'one' | sha256sum | cut -d' ' -f1)"
OTHER="$(printf 'two' | sha256sum | cut -d' ' -f1)"
ROUTE=/access-requests/deployment
GOOD="{\"deployment\":\"firefox-esr\",\"digest\":\"$DIGEST\"}"
SHELL_GOOD='{"asset":"host-1","ticket":"INC-1"}'
UNKNOWN=00000000000000000000000000000000
REFUSED="the request is not available"
start_api() {
    setsid timeout 1500 "$WORK/rshell_api" "$WORK/$1.yaml" >"$WORK/api-$1.log" 2>&1 </dev/null &
    for _ in $(seq 60); do
        [[ -n "$(token_of "$2" nobody)" ]] && break
        sleep 1
    done
}

case "$phase" in
setup)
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
    printf 'passwordpassword\n' >"$WORK/compromised.txt"
    head -c 32 /dev/urandom >"$WORK/store.key"
    chmod 600 "$WORK/store.key"
    cat >"$WORK/roles.json" <<'JSON'
[
{"name":"runner","permissions":["deployment.run"]},
{"name":"deployment-reader","permissions":["deployment.read"]},
{"name":"shell-requester","permissions":["remote_shell.open"]},
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"shell-approver","permissions":["remote_shell.approve"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]},
{"name":"command-approver","permissions":["command.approve"]}
]
JSON
    printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
    secret="$(tool <<<"bootstrap admin $LAB_PASSWORD" | awk '$1 == "secret" {print $2}')"
    code="$(tool <<<"totp $secret")"
    coproc AUTH { tool; }
    printf 'login admin %s 127.0.0.1 %s\n' "$LAB_PASSWORD" "$code" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" login_line
    admin_token="${login_line##* }"
    for spec in "rita runner" "rob runner" "flood runner" "tess runner" "dora runner,shell-requester,desktop-requester" "read deployment-reader" "sam shell-requester" "ana analyst" "bob shell-approver,desktop-approver" "capp command-approver" "nobody reader"; do
        set -- $spec
        printf 'create %s %s %s %s\n' "$admin_token" "$1" "$LAB_PASSWORD" "$2" >&"${AUTH[1]}"
        read -r -u "${AUTH[0]}" create_line
        echo "account $1 ($2): $create_line"
    done
    for user in capp rita rob flood tess dora; do
        printf 'enrol %s %s\n' "$admin_token" "$user" >&"${AUTH[1]}"
        read -r -u "${AUTH[0]}" secret_line
        read -r -u "${AUTH[0]}" _
        printf '%s' "${secret_line#secret }" >"$WORK/secret-$user"
    done
    auth_input="${AUTH[1]}"
    exec {auth_input}>&-
    wait "$AUTH_PID" || true
    for tenant in a b; do
        port=$PORT_A
        [[ "$tenant" == b ]] && port=$PORT_B
        cat >"$WORK/$tenant.yaml" <<YAML
name: remote-shell
version: "1"
tenant: $tenant
listen: "127.0.0.1:$port"
settings:
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/api-audit-$tenant.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  pg_settings: $WORK/pg.yaml
  rate_max_requests: 100000
YAML
    done
    ;;
migration)
    now="$(date +%s)"
    echo "to the version before: $(deployment a migrate 14)"
    sql "ALTER TABLE remote_shell_requests SET (autovacuum_enabled = false)"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) SELECT 'old', md5('o' || n), CASE WHEN n % 2 = 0 THEN 'shell' ELSE 'desktop' END, 'user' || n, 'host-1', 'INC-1', $now - n FROM generate_series(1, 200) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, command_action, command_digest, command_summary) SELECT 'old', md5('oc' || n), 'command', 'user' || n, 'host-1', 'INC-1', $now - n, 'update', '$DIGEST', 'old' FROM generate_series(1, 50) AS n"
    before="$(sql "SELECT md5(string_agg(tenant || request_id || kind || requester || asset || ticket || created_at || state || coalesce(command_digest, '-'), ',' ORDER BY request_id)) FROM remote_shell_requests")"
    echo "$before" >"$WORK/before"
    echo "kind check before: $(sql "SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'remote_shell_requests'::regclass AND conname = 'remote_shell_requests_kind_check'")"
    check "the constraint is named as PostgreSQL names it" 1 "$(sql "SELECT count(*) FROM pg_constraint WHERE conrelid = 'remote_shell_requests'::regclass AND conname = 'remote_shell_requests_kind_check'")"
    ;;
serve)
    start_api a "$PORT_A"
    start_api b "$PORT_B"
    check "the first start applies the migration once" 1 "$(grep -c 'migrations checked.*applied=1\|applied=1.*migrations checked\|"applied":1' "$WORK/api-a.log")"
    check "the second start applies nothing" 1 "$(grep -c 'migrations checked.*applied=0\|applied=0.*migrations checked\|"applied":0' "$WORK/api-b.log")"
    check "one more run applies nothing" "applied 0 []" "$(deployment a migrate all)"
    check "the rows written before are unchanged" "$(cat "$WORK/before")" "$(sql "SELECT md5(string_agg(tenant || request_id || kind || requester || asset || ticket || created_at || state || coalesce(command_digest, '-'), ',' ORDER BY request_id)) FROM remote_shell_requests")"
    check "no old row holds a deployment digest" 0 "$(rows_of "deployment_digest IS NOT NULL")"
    psql "${psql_args[@]}" -P format=aligned -P tuples_only=off -c '\d remote_shell_requests'
    ;;
routes)
    rita="$(token_of "$PORT_A" rita)"; dora="$(token_of "$PORT_A" dora)"
    created="$(post "$PORT_A" $ROUTE "$rita" "$GOOD")"
    echo "created: $(body_of "$created")"
    check "rita creates a deployment request" 201 "$(status_of "$created")"
    check "the reply holds the id and the time only" "created_at request_id" "$(body_of "$created" | jq -r 'keys | join(" ")')"
    id="$(id_of "$created")"
    echo "$id" >"$WORK/rita-id"
    check "the row in PostgreSQL" "a|deployment|rita|firefox-esr|deployment|pending|$DIGEST||" "$(sql "SELECT tenant || '|' || kind || '|' || requester || '|' || asset || '|' || ticket || '|' || state || '|' || deployment_digest || '|' || coalesce(command_action, '') || '|' || coalesce(command_digest, '') FROM remote_shell_requests WHERE request_id = '$id'")"
    check "read back by the store" 1 "$(deployment a read "$id" | grep -c "kind: Deployment, requester: \"rita\", asset: \"firefox-esr\".*digest: \"$DIGEST\"")"
    check "no-store on the 201" 1 "$(curl -s -D - -o /dev/null -X POST -H "authorization: Bearer $dora" -H 'content-type: application/json' --data-binary "$GOOD" "http://127.0.0.1:$PORT_A$ROUTE" | grep -ic '^cache-control: no-store')"
    record="$(grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -c "select(.target == \"$id\") | [.actor_id, .outcome, .target, .parameters]")"
    echo "audit: $record"
    check "the audit record" "[\"rita\",\"success\",\"$id\",{\"kind\":\"deployment\",\"op\":\"create\",\"reason\":\"ok\"}]" "$record"
    check "no audit line holds the name or the digest" 0 "$(grep -c "firefox-esr\|$DIGEST" "$WORK/api-audit-a.log" || true)"
    check "no log line holds the name or the digest" 0 "$(grep -c "firefox-esr\|$DIGEST" "$WORK/api-a.log" || true)"
    for step in begin complete; do
        check "$step with a good id and no passkey login" "503 step_up_unavailable" "$(answer_of "$(post "$PORT_A" "$ROUTE/$id/step-up/$step" "$rita" '')")"
        check "$step with an unknown id is the 404 first" "404 not_found" "$(answer_of "$(post "$PORT_A" "$ROUTE/$UNKNOWN/step-up/$step" "$rita" '')")"
    done
    ;;
attacks)
    rita="$(token_of "$PORT_A" rita)"; rob="$(token_of "$PORT_A" rob)"; dora="$(token_of "$PORT_A" dora)"; bob="$(token_of "$PORT_A" bob)"; rita_b="$(token_of "$PORT_B" rita)"; bob_b="$(token_of "$PORT_B" bob)"
    capp="$(token_of "$PORT_A" capp)"
    now="$(date +%s)"
    id="$(cat "$WORK/rita-id")"
    missing="$(body_of "$(post "$PORT_A" "$ROUTE/$UNKNOWN/step-up/begin" "$rita" '')")"
    before="$(rows_of true)"
    echo "== permissions"
    check "no token is 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary "$GOOD" "http://127.0.0.1:$PORT_A$ROUTE")"
    for user in ana read sam bob nobody; do
        token="$(token_of "$PORT_A" "$user")"
        check "$user cannot create" "403 forbidden" "$(answer_of "$(post "$PORT_A" $ROUTE "$token" "$GOOD")")"
        check "$user cannot begin" "403 forbidden" "$(answer_of "$(post "$PORT_A" "$ROUTE/$id/step-up/begin" "$token" '')")"
    done
    echo "== another tenant's id, another requester's id, malformed ids"
    for step in begin complete; do
        check "$step through tenant b" "404 $missing" "$(status_of "$(post "$PORT_B" "$ROUTE/$id/step-up/$step" "$rita_b" '')") $(body_of "$(post "$PORT_B" "$ROUTE/$id/step-up/$step" "$rita_b" '')")"
        check "$step by another runner" "404 $missing" "$(status_of "$(post "$PORT_A" "$ROUTE/$id/step-up/$step" "$rob" '')") $(body_of "$(post "$PORT_A" "$ROUTE/$id/step-up/$step" "$rob" '')")"
        check "$step with a malformed id" "404 $missing" "$(status_of "$(post "$PORT_A" "$ROUTE/ZZ%0A/step-up/$step" "$rita" '')") $(body_of "$(post "$PORT_A" "$ROUTE/ZZ%0A/step-up/$step" "$rita" '')")"
    done
    check "tenant b's store reads nothing" None "$(deployment b read "$id")"
    echo "== a deployment id replayed on the shell and desktop paths, and the reverse"
    own="$(id_of "$(post "$PORT_A" $ROUTE "$dora" "$GOOD")")"
    shell_id="$(id_of "$(post "$PORT_A" /access-requests/shell "$dora" "$SHELL_GOOD")")"
    desktop_id="$(id_of "$(post "$PORT_A" /access-requests/desktop "$dora" "$SHELL_GOOD")")"
    for step in begin complete; do
        check "a deployment id on the shell $step" "404 $missing" "$(status_of "$(post "$PORT_A" "/access-requests/shell/$own/step-up/$step" "$dora" '')") $(body_of "$(post "$PORT_A" "/access-requests/shell/$own/step-up/$step" "$dora" '')")"
        check "a deployment id on the desktop $step" "404 not_found" "$(answer_of "$(post "$PORT_A" "/access-requests/desktop/$own/step-up/$step" "$dora" '')")"
        check "a shell id on the deployment $step" "404 not_found" "$(answer_of "$(post "$PORT_A" "$ROUTE/$shell_id/step-up/$step" "$dora" '')")"
        check "a desktop id on the deployment $step" "404 not_found" "$(answer_of "$(post "$PORT_A" "$ROUTE/$desktop_id/step-up/$step" "$dora" '')")"
    done
    check "the shell open's own consume refuses the id" "$REFUSED" "$(shell_row a consume "$own" dora shell "$now" 2>&1 || true)"
    check "the desktop consume refuses the id" "$REFUSED" "$(shell_row a consume "$own" dora desktop "$now" 2>&1 || true)"
    check "the command consume refuses the id" "$REFUSED" "$(command_row a consume "$own" dora firefox-esr update "$DIGEST" "$now" 2>&1 || true)"
    check "the generic consume refuses the kind" "field \`kind\` is outside its grammar" "$(deployment a plain "$own" dora "$now" 2>&1 || true)"
    check "the generic create refuses the kind" "field \`kind\` is outside its grammar" "$(shell_row a create dora deployment host-1 INC-1 "$now" 2>&1 || true)"
    check "the generic list refuses the kind" "field \`kind\` is outside its grammar" "$(shell_row a pending bob deployment "$now" 2>&1 || true)"
    check "the deployment consume refuses a shell id" "$REFUSED" "$(deployment a consume "$shell_id" dora host-1 "$DIGEST" "$now" 2>&1 || true)"
    check "the row is still pending" pending "$(sql "SELECT state FROM remote_shell_requests WHERE request_id = '$own'")"
    echo "== nobody approves or lists it"
    check "the shell approve route" "404 not_found" "$(answer_of "$(post "$PORT_A" "/access-requests/shell/$own/approve" "$bob" '')")"
    check "the desktop approve route" "404 not_found" "$(answer_of "$(post "$PORT_A" "/access-requests/desktop/$own/approve" "$bob" '')")"
    check "the command approve route" "404 not_found" "$(answer_of "$(post "$PORT_A" "/access-requests/command/$own/approve" "$capp" '')")"
    check "the shell approve route of tenant b" "404 not_found" "$(answer_of "$(post "$PORT_B" "/access-requests/shell/$own/approve" "$bob_b" '')")"
    check "a deployment approve route does not exist" "$(status_of "$(post "$PORT_A" /access-requests/no-such-route "$bob" '')")" "$(status_of "$(post "$PORT_A" "$ROUTE/$own/approve" "$bob" '')")"
    for kind in shell desktop command deployment; do
        check "record_approval as $kind" "$REFUSED" "$(approval_row a record "$own" "$kind" bob "$now" 2>&1 || true)"
    done
    check "no approval row" 0 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE request_id = '$own'")"
    for list in shell desktop; do
        check "the $list list holds no deployment" 0 "$(body_of "$(get "$PORT_A" "/access-requests/$list/pending" "$bob")" | jq -r "[.items[] | select(.request_id == \"$own\" or .request_id == \"$id\")] | length")"
    done
    check "the command list holds no deployment" 0 "$(body_of "$(get "$PORT_A" /access-requests/command/pending "$capp")" | jq -r '.items | length')"
    echo "== bodies"
    for body in "{\"deployment\":\"../x\",\"digest\":\"$DIGEST\"}" "{\"deployment\":\"-x\",\"digest\":\"$DIGEST\"}" "{\"deployment\":\"a\",\"digest\":\"${DIGEST:1}\"}" "{\"deployment\":\"a\",\"digest\":\"${DIGEST}0\"}" "{\"deployment\":\"a\",\"digest\":\"${OTHER^^}\"}" "{\"deployment\":\"a\",\"digest\":\"$DIGEST\",\"requester\":\"rob\"}" "{\"deployment\":\"a\",\"digest\":\"$DIGEST\",\"tenant\":\"b\"}" "{\"deployment\":\"$(printf 'a%.0s' $(seq 129))\",\"digest\":\"$DIGEST\"}" '' '[]'; do
        check "body ${body:0:60}" "400 bad_request" "$(answer_of "$(post "$PORT_A" $ROUTE "$rob" "$body")")"
    done
    check "a query string" "400 bad_request" "$(answer_of "$(post "$PORT_A" "$ROUTE?tenant=b" "$rob" "$GOOD")")"
    check "a 2000 byte body" 413 "$(status_of "$(post "$PORT_A" $ROUTE "$rob" "$(head -c 2000 /dev/zero | tr '\0' x)")")"
    check "the refusals stored nothing (three rows are dora's)" "$((before + 3))" "$(rows_of true)"
    for name in A "$(printf 'a%.0s' $(seq 65))"; do
        check "the asset grammar admits ${name:0:10} (${#name} characters)" 201 "$(status_of "$(post "$PORT_A" $ROUTE "$rob" "{\"deployment\":\"$name\",\"digest\":\"$DIGEST\"}")")"
    done
    echo "== an expired and a used row"
    old="$(deployment a create rita firefox-esr "$DIGEST" "$((now - 901))")"; old="${old#created }"
    for step in begin complete; do check "$step with an expired id" "404 not_found" "$(answer_of "$(post "$PORT_A" "$ROUTE/$old/step-up/$step" "$rita" '')")"; done
    check "consume of an expired id" "$REFUSED" "$(deployment a consume "$old" rita firefox-esr "$DIGEST" "$now" 2>&1 || true)"
    ;;
caps)
    flood="$(token_of "$PORT_A" flood)"
    echo "== 1000 requests from one account, 16 at a time"
    printf 'authorization: Bearer %s' "$flood" >"$WORK/flood-header"
    printf '%s' "$GOOD" >"$WORK/flood-body"
    seq 1000 | xargs -P 16 -I{} curl -s -o /dev/null -w '%{http_code}\n' -X POST -H @"$WORK/flood-header" -H 'content-type: application/json' --data-binary @"$WORK/flood-body" "http://127.0.0.1:$PORT_A$ROUTE" >"$WORK/flood.out"
    echo "answers: $(sort "$WORK/flood.out" | uniq -c | tr '\n' ' ')"
    grep -v '"action":"remote_shell.access"' "$WORK/api-a.log" | grep -i 'warn\|error' | sed 's/^[^ ]* *//' | cut -c1-200 | sort | uniq -c | sort -rn | head -5 || true
    check "exactly eight are created" 8 "$(grep -c '^201$' "$WORK/flood.out")"
    check "eight rows of the account" 8 "$(rows_of "tenant = 'a' AND requester = 'flood'")"
    check "the next is too_many" "429 too_many" "$(answer_of "$(post "$PORT_A" $ROUTE "$flood" "$GOOD")")"
    now="$(date +%s)"
    echo "== eight pending deployment rows fill the requester's cap of every create function"
    for n in $(seq 8); do deployment cap create carl app "$DIGEST" "$now" >/dev/null; done
    full="the requester holds too many pending requests"
    check "deployment" "$full" "$(deployment cap create carl app "$DIGEST" "$now" 2>&1 || true)"
    check "shell" "$full" "$(shell_row cap create carl shell host-1 INC-1 "$now" 2>&1 || true)"
    check "command" "$full" "$(command_row cap create carl host-1 INC-1 update "$DIGEST" s "$now" 2>&1 || true)"
    echo "== 256 pending deployment rows fill the tenant's cap of every create function, through tenant b's route"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, deployment_digest) SELECT 'b', md5('t' || n), 'deployment', 'user' || n, 'app', 'deployment', $now, '$DIGEST' FROM generate_series(1, 255) AS n"
    tess="$(token_of "$PORT_B" tess)"
    check "the 256th is created" 201 "$(status_of "$(post "$PORT_B" $ROUTE "$tess" "$GOOD")")"
    check "the 257th is too_many" "429 too_many" "$(answer_of "$(post "$PORT_B" $ROUTE "$tess" "$GOOD")")"
    full="the tenant holds too many pending requests"
    check "deployment" "$full" "$(deployment b create late app "$DIGEST" "$now" 2>&1 || true)"
    check "shell" "$full" "$(shell_row b create late shell host-1 INC-1 "$now" 2>&1 || true)"
    check "command" "$full" "$(command_row b create late host-1 INC-1 update "$DIGEST" s "$now" 2>&1 || true)"
    echo "== 2048 deployment rows in a day, all used, fill the day's cap"
    sql "UPDATE remote_shell_requests SET state = 'used' WHERE tenant = 'b' AND state = 'pending'"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, state, deployment_digest) SELECT 'b', md5('y' || n), 'deployment', 'user' || n, 'app', 'deployment', $now - 3600, 'used', '$DIGEST' FROM generate_series(1, 2047 - (SELECT count(*) FROM remote_shell_requests WHERE tenant = 'b')) AS n"
    check "the 2048th is created" 201 "$(status_of "$(post "$PORT_B" $ROUTE "$tess" "$GOOD")")"
    check "the 2049th is too_many" "429 too_many" "$(answer_of "$(post "$PORT_B" $ROUTE "$tess" "$GOOD")")"
    full="the tenant created too many requests today"
    check "deployment" "$full" "$(deployment b create late app "$DIGEST" "$now" 2>&1 || true)"
    check "shell" "$full" "$(shell_row b create late shell host-1 INC-1 "$now" 2>&1 || true)"
    check "command" "$full" "$(command_row b create late host-1 INC-1 update "$DIGEST" s "$now" 2>&1 || true)"
    ;;
store)
    now="$(date +%s)"
    id="$(deployment s create alice app "$DIGEST" "$now")"; id="${id#created }"
    echo "== a consume that differs in one value"
    check "another name" "$REFUSED" "$(deployment s consume "$id" alice other "$DIGEST" "$now" 2>&1 || true)"
    check "another digest" "$REFUSED" "$(deployment s consume "$id" alice app "$OTHER" "$now" 2>&1 || true)"
    check "another requester" "$REFUSED" "$(deployment s consume "$id" mallory app "$DIGEST" "$now" 2>&1 || true)"
    check "another tenant" "$REFUSED" "$(deployment t consume "$id" alice app "$DIGEST" "$now" 2>&1 || true)"
    check "expired" "$REFUSED" "$(deployment s consume "$id" alice app "$DIGEST" "$((now + 900))" 2>&1 || true)"
    check "from the future" "$REFUSED" "$(deployment s consume "$id" alice app "$DIGEST" "$((now - 6))" 2>&1 || true)"
    echo "== the row is written once"
    for column in "deployment_digest = '$OTHER'" "deployment_digest = NULL" "asset = 'other'" "requester = 'mallory'" "created_at = created_at + 1" "tenant = 't'" "state = 'used', deployment_digest = '$OTHER'"; do
        answer="$(sql "UPDATE remote_shell_requests SET $column WHERE request_id = '$id'" 2>&1 || true)"
        [[ "$column" == "state = 'used', deployment_digest"* ]] && echo "$answer" | head -1
        check "update of ${column:0:50} refused" 1 "$(grep -c 'written once' <<<"$answer")"
    done
    check "the row is unchanged" "s|alice|app|pending|$DIGEST" "$(sql "SELECT tenant || '|' || requester || '|' || asset || '|' || state || '|' || deployment_digest FROM remote_shell_requests WHERE request_id = '$id'")"
    check "delete refused" 1 "$(sql "DELETE FROM remote_shell_requests WHERE request_id = '$id'" 2>&1 | grep -c 'never deleted')"
    echo "== the CHECKs"
    insert() { sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, $1) VALUES ('s', '$(printf 'c%.0s' $(seq 32))', $2)" 2>&1 | grep -c "violates check constraint \"$3\"" || true; }
    check "a deployment without a digest" 1 "$(insert command_action "'deployment', 'u', 'h', 't', 1, NULL" remote_shell_requests_deployment_columns)"
    check "a deployment with a short digest" 1 "$(insert deployment_digest "'deployment', 'u', 'h', 't', 1, 'abc'" remote_shell_requests_deployment_columns)"
    check "a deployment with a digest in capitals" 1 "$(insert deployment_digest "'deployment', 'u', 'h', 't', 1, '${DIGEST^^}'" remote_shell_requests_deployment_columns)"
    check "a shell row with a digest" 1 "$(insert deployment_digest "'shell', 'u', 'h', 't', 1, '$DIGEST'" remote_shell_requests_deployment_columns)"
    check "a kind outside the list" 1 "$(insert deployment_digest "'other', 'u', 'h', 't', 1, NULL" remote_shell_requests_kind_check)"
    check "the generic function cannot insert a deployment" 1 "$(sql "SELECT out_status FROM remote_shell_request_create('s', md5('g'), 'deployment', 'u', 'h', 't', $now, 900, 100, 100, 100, 86400)" 2>&1 | grep -c 'violates check constraint')"
    echo "== 20 concurrent consumes, one winner"
    for i in $(seq 20); do deployment s consume "$id" alice app "$DIGEST" "$now" >"$WORK/consume-$i.out" 2>&1 & done
    wait
    check "one winner" 1 "$(cat "$WORK"/consume-*.out | grep -c "^consumed $id deployment=app digest=$DIGEST")"
    check "nineteen refused" 19 "$(cat "$WORK"/consume-*.out | grep -c "^$REFUSED")"
    check "a second use later" "$REFUSED" "$(deployment s consume "$id" alice app "$DIGEST" "$now" 2>&1 || true)"
    echo "== 20 concurrent creates, eight pass"
    for i in $(seq 20); do deployment s create dave app "$DIGEST" "$now" >"$WORK/create-$i.out" 2>&1 & done
    wait
    check "eight created" 8 "$(cat "$WORK"/create-*.out | grep -c '^created')"
    ;;
plans)
    now="$(date +%s)"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, deployment_digest) SELECT 'big', md5('old' || n), 'deployment', 'user' || (n % 5000), 'app', 'deployment', $now - 100000 - n, '$DIGEST' FROM generate_series(1, 150000) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) SELECT 'noise' || (n % 40), md5('n' || n), CASE WHEN n % 2 = 0 THEN 'shell' ELSE 'desktop' END, 'user' || (n % 300), 'host-1', 'INC-1', $now - (n % 800) FROM generate_series(1, 20000) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, deployment_digest) SELECT 'big', md5('live' || n), 'deployment', 'pat' || (n % 30), 'app', 'deployment', $now - n, '$DIGEST' FROM generate_series(1, 200) AS n"
    echo "rows $(rows_of true), last analyze: $(sql "SELECT coalesce(last_analyze::text, 'never') || ' / auto ' || coalesce(last_autoanalyze::text, 'never') FROM pg_stat_user_tables WHERE relname = 'remote_shell_requests'")"
    arms() { for kind in shell desktop command deployment; do [[ $kind == shell ]] || printf ' UNION ALL '; printf "SELECT 1 FROM remote_shell_requests r WHERE r.tenant = \$1 %s AND r.kind = '%s' AND r.state = 'pending' AND r.created_at > \$2 - \$3" "$1" "$kind"; done; }
    target="SELECT md5('live7')"
    live="$(sql "$target")"
    for mode in force_generic_plan force_custom_plan; do
        plans="$(psql "${psql_args[@]}" <<SQL
SET plan_cache_mode = $mode;
PREPARE read_one (text, text) AS SELECT request_id, kind, requester, asset, ticket, created_at, state, deployment_digest FROM remote_shell_requests WHERE (tenant || '') = \$1 AND request_id = \$2 AND kind = 'deployment';
PREPARE consume (text, text, text, text, text, bigint, bigint, bigint) AS UPDATE remote_shell_requests SET state = 'used' WHERE tenant = \$1 AND request_id = \$2 AND state = 'pending' AND requester = \$3 AND kind = 'deployment' AND asset = \$4 AND deployment_digest = \$5 AND created_at > \$6::bigint - \$7::bigint AND created_at <= \$6::bigint + \$8::bigint RETURNING request_id;
PREPARE requester_count (text, bigint, bigint, text) AS SELECT count(*) FROM ($(arms 'AND r.requester = $4')) live;
PREPARE tenant_count (text, bigint, bigint) AS SELECT count(*) FROM ($(arms '')) live;
PREPARE day_count (text, bigint, bigint) AS SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = \$1 AND r.created_at > \$2 - \$3;
BEGIN;
\echo -- read
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE read_one('big', '$live');
\echo -- consume
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE consume('big', '$live', 'pat7', 'app', '$DIGEST', $now, 900, 5);
\echo -- requester count
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE requester_count('big', $now, 900, 'pat7');
\echo -- tenant count
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE tenant_count('big', $now, 900);
\echo -- day count
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) EXECUTE day_count('big', $now, 86400);
ROLLBACK;
SQL
)"
        echo "== $mode"
        echo "$plans"
        check "$mode: no sequential scan" 0 "$(grep -c 'Seq Scan' <<<"$plans" || true)"
        check "$mode: every statement reads under 400 buffers" 5 "$(awk '/^-- / {name = $0; seen = 0} /Buffers: shared hit=/ && !seen {seen = 1; match($0, /hit=[0-9]+/); if (substr($0, RSTART + 4, RLENGTH - 4) + 0 < 400) small++} END {print small + 0}' <<<"$plans")"
        check "$mode: the read rides its own index" 1 "$(sed -n '/^-- read/,/^-- consume/p' <<<"$plans" | grep -c 'remote_shell_requests_deployment')"
        check "$mode: the tenant count ranges on created_at in all four arms" 4 "$(sed -n '/^-- tenant count/,/^-- day count/p' <<<"$plans" | grep -c 'Index Cond: .*kind = .*created_at > ')"
    done
    check "still never analysed" 0 "$(sql "SELECT count(*) FROM pg_stat_user_tables WHERE relname = 'remote_shell_requests' AND (last_analyze IS NOT NULL OR last_autoanalyze IS NOT NULL)")"
    ;;
esac
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
