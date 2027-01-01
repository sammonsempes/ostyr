#!/usr/bin/env bash
# Runs on the client VM of a datastore-pair lab, driven by access-live.sh: phases setup | routes | attacks | command | seed | plans, state in $WORK.
set -euo pipefail

phase="${1:?phase}"
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
request() { "$WORK/rshell_request" "$WORK/pg.yaml" "$@"; }
PORT_A=${PORT_BASE}
PORT_B=$((PORT_BASE + 1))
PASSWORD_USER="lab-quartz-harbor-77-ok"
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
token_of() { curl -s -X POST "http://127.0.0.1:$1/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$2\",\"password\":\"$PASSWORD_USER\"}" | jq -r '.token // empty'; }
post() { curl -s -w '\n%{http_code}' -X POST -H "authorization: Bearer $3" -H 'content-type: application/json' --data-binary "$4" "http://127.0.0.1:$1$2"; }
get() { curl -s -w '\n%{http_code}' -H "authorization: Bearer $3" "http://127.0.0.1:$1$2"; }
status_of() { tail -n 1 <<<"$1"; }
body_of() { sed '$d' <<<"$1"; }
code_of() { body_of "$1" | jq -r '.error.code // empty'; }
GOOD='{"asset":"host-1","ticket":"INC-1"}'
tool() { "$WORK/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
totp_token_of() {
    local code
    code="$(tool <<<"totp $(cat "$WORK/secret-$2")")"
    curl -s -X POST "http://127.0.0.1:$1/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$2\",\"password\":\"$PASSWORD_USER\",\"totp_code\":\"$code\"}" | jq -r '.token // empty'
}
command_row() { "$WORK/rshell_command" "$WORK/pg.yaml" "$@"; }
DIGEST_ONE="$(printf 'one' | sha256sum | cut -d' ' -f1)"
DIGEST_TWO="$(printf 'two' | sha256sum | cut -d' ' -f1)"

case "$phase" in
setup)
    mkdir -p "$WORK"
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
{"name":"shell-requester","permissions":["remote_shell.open"]},
{"name":"shell-approver","permissions":["remote_shell.approve"]},
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]},
{"name":"command-approver","permissions":["command.approve"]},
{"name":"command-requester","permissions":["command.request"]},
{"name":"both","permissions":["remote_shell.open","remote_shell.approve","remote_desktop.open","remote_desktop.approve"]}
]
JSON
    printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
    tool() { $WORK/ostyr-auth "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
    bootstrap_output="$(tool <<<"bootstrap admin $PASSWORD_USER")"
    secret="$(awk '$1 == "secret" {print $2}' <<<"$bootstrap_output")"
    code="$(tool <<<"totp $secret")"
    coproc AUTH { tool; }
    printf 'login admin %s 127.0.0.1 %s\n' "$PASSWORD_USER" "$code" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" login_line
    admin_token="${login_line##* }"
    for spec in "alice shell-requester,desktop-requester" "erin shell-requester" "bob shell-approver,desktop-approver" "carol shell-approver" "dual both" "nobody reader" "creq command-requester" "capp1 command-approver" "capp2 command-approver" "cappb command-approver"; do
        set -- $spec
        printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASSWORD_USER" "$2" >&"${AUTH[1]}"
        read -r -u "${AUTH[0]}" create_line
        echo "account $1: $create_line"
    done
    for approver in capp1 capp2 cappb; do
        printf 'enrol %s %s\n' "$admin_token" "$approver" >&"${AUTH[1]}"
        read -r -u "${AUTH[0]}" secret_line
        read -r -u "${AUTH[0]}" _
        printf '%s' "${secret_line#secret }" >"$WORK/secret-$approver"
        echo "enrolled $approver: ${secret_line%% *}"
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
  rate_max_requests: 1000
YAML
        setsid timeout 1500 $WORK/rshell_api "$WORK/$tenant.yaml" >"$WORK/api-$tenant.log" 2>&1 </dev/null &
    done
    for i in $(seq 60); do
        [[ -n "$(token_of $PORT_A nobody)" && -n "$(token_of $PORT_B nobody)" ]] && break
        sleep 1
    done
    echo "migrations applied: $(sql "SELECT count(*) FROM remote_shell_migrations_dummy" 2>/dev/null || sql "SELECT string_agg(indexname, ',') FROM pg_indexes WHERE tablename = 'remote_shell_requests'")"
    ;;
routes)
    alice="$(token_of $PORT_A alice)"; bob="$(token_of $PORT_A bob)"; carol="$(token_of $PORT_A carol)"; dual="$(token_of $PORT_A dual)"; nobody="$(token_of $PORT_A nobody)"
    bob_b="$(token_of $PORT_B bob)"
    created="$(post $PORT_A /access-requests/shell "$alice" "$GOOD")"
    check "alice creates a shell request" 201 "$(status_of "$created")"
    id="$(body_of "$created" | jq -r '.request_id')"
    echo "created: $(body_of "$created")"
    check "the id is 32 hex" 32 "${#id}"
    check "the row's requester is the session subject" "alice|shell|host-1|INC-1" "$(sql "SELECT requester || '|' || kind || '|' || asset || '|' || ticket FROM remote_shell_requests WHERE tenant = 'a' AND request_id = '$id'")"
    listed="$(get $PORT_A /access-requests/shell/pending "$bob")"
    echo "bob lists: $(body_of "$listed")"
    check "bob lists the request" 200 "$(status_of "$listed")"
    check "bob sees asset requester ticket" "$id|host-1|alice|INC-1" "$(body_of "$listed" | jq -r '.items[0] | [.request_id, .asset, .requester, .ticket] | join("|")')"
    check "alice cannot list (no approve permission)" 403 "$(status_of "$(get $PORT_A /access-requests/shell/pending "$alice")")"
    check "bob cannot create (no open permission)" 403 "$(status_of "$(post $PORT_A /access-requests/shell "$bob" "$GOOD")")"
    check "nobody cannot create" 403 "$(status_of "$(post $PORT_A /access-requests/shell "$nobody" "$GOOD")")"
    check "alice cannot approve her own request without the permission" 403 "$(status_of "$(post $PORT_A "/access-requests/shell/$id/approve" "$alice" '')")"
    own="$(post $PORT_A /access-requests/shell "$dual" "$GOOD")"
    own_id="$(body_of "$own" | jq -r '.request_id')"
    check "dual's own pending list is empty" "0" "$(body_of "$(get $PORT_A /access-requests/shell/pending "$dual")" | jq -r '[.items[] | select(.request_id == "'"$own_id"'")] | length')"
    self="$(post $PORT_A "/access-requests/shell/$own_id/approve" "$dual" '')"
    check "self approval is refused" "403 self_approval" "$(status_of "$self") $(code_of "$self")"
    approved="$(post $PORT_A "/access-requests/shell/$id/approve" "$bob" '')"
    echo "approved: $(body_of "$approved")"
    check "bob approves" 200 "$(status_of "$approved")"
    again="$(post $PORT_A "/access-requests/shell/$id/approve" "$bob" '{}')"
    check "bob again is refused" "409 already_approved" "$(status_of "$again") $(code_of "$again")"
    check "carol approves too" 200 "$(status_of "$(post $PORT_A "/access-requests/shell/$id/approve" "$carol" '')")"
    check "two approval rows" 2 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'a' AND request_id = '$id'")"
    check "dual's own request holds no approval" 0 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE request_id = '$own_id'")"
    foreign="$(post $PORT_B "/access-requests/shell/$id/approve" "$bob_b" '')"
    unknown="$(post $PORT_A "/access-requests/shell/00000000000000000000000000000000/approve" "$bob" '')"
    check "another tenant's id is 404" 404 "$(status_of "$foreign")"
    check "foreign and unknown bodies are identical" "$(body_of "$unknown")" "$(body_of "$foreign")"
    kind="$(post $PORT_A "/access-requests/desktop/$own_id/approve" "$bob" '')"
    check "a shell id on the desktop route is the same 404" "$(body_of "$unknown")" "$(body_of "$kind")"
    check "tenant b lists none of a's rows" 0 "$(body_of "$(get $PORT_B /access-requests/shell/pending "$bob_b")" | jq -r '.items | length')"
    desktop="$(post $PORT_A /access-requests/desktop "$alice" "$GOOD")"
    check "alice creates a desktop request" 201 "$(status_of "$desktop")"
    check "bob lists the desktop request" 1 "$(body_of "$(get $PORT_A /access-requests/desktop/pending "$bob")" | jq -r '.items | length')"
    check "the shell list does not hold it" 0 "$(body_of "$(get $PORT_A /access-requests/shell/pending "$bob")" | jq -r '[.items[] | select(.request_id == "'"$(body_of "$desktop" | jq -r '.request_id')"'")] | length')"
    for path in "/access-requests/shell" ; do
        headers="$(curl -s -D - -o /dev/null -X POST -H "authorization: Bearer $alice" -H 'content-type: application/json' --data-binary "$GOOD" "http://127.0.0.1:$PORT_A$path")"
        check "no-store on the 201" 1 "$(grep -ic '^cache-control: no-store' <<<"$headers")"
    done
    headers="$(curl -s -D - -o /dev/null -X POST -H "authorization: Bearer $bob" -H 'content-type: application/json' --data-binary '' "http://127.0.0.1:$PORT_A/access-requests/shell/zz/approve")"
    check "no-store on the 404" 1 "$(grep -ic '^cache-control: no-store' <<<"$headers")"
    echo "audit records (tenant a, remote_shell.access):"
    grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -c '[.actor_id, .outcome, .target, .parameters.op, .parameters.kind, .parameters.reason]' | head -12
    check "self_approval is audited denied" 1 "$(grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -r 'select(.parameters.reason == "self_approval") | .outcome' | sort -u | grep -c '^denied$')"
    check "the permission denial is audited by core-api" 1 "$(grep '"action":"api.request"' "$WORK/api-audit-a.log" | jq -r 'select(.outcome == "denied" and (.target | test("POST /access-requests/shell$"))) | .outcome' | sort -u | grep -c denied)"
    ;;
attacks)
    erin="$(token_of $PORT_A erin)"; bob="$(token_of $PORT_A bob)"; alice="$(token_of $PORT_A alice)"
    before="$(sql "SELECT count(*) FROM remote_shell_requests")"
    for key in tenant requester approver subject; do
        check "a body $key is 400" 400 "$(status_of "$(post $PORT_A /access-requests/shell "$alice" "{\"asset\":\"host-1\",\"ticket\":\"INC-1\",\"$key\":\"b\"}")")"
    done
    check "a bad asset is 400" 400 "$(status_of "$(post $PORT_A /access-requests/shell "$alice" '{"asset":"-x","ticket":"INC-1"}')")"
    big="$(head -c 2000 /dev/zero | tr '\0' 'x')"
    check "a 2000 byte body is 413" 413 "$(status_of "$(post $PORT_A /access-requests/shell "$alice" "$big")")"
    head -c 10000000 /dev/zero | tr '\0' 'x' >"$WORK/huge.txt"
    check "a 10 MB body is 413" 413 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $alice" -H 'content-type: application/json' --data-binary @"$WORK/huge.txt" "http://127.0.0.1:$PORT_A/access-requests/shell")"
    check "an approve body with a key is 400" 400 "$(status_of "$(post $PORT_A /access-requests/shell/00000000000000000000000000000000/approve "$bob" '{"approver":"x"}')")"
    check "a pending query string is 400" 400 "$(status_of "$(get $PORT_A '/access-requests/shell/pending?tenant=b' "$bob")")"
    check "no token is 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary "$GOOD" "http://127.0.0.1:$PORT_A/access-requests/shell")"
    check "nothing was stored by the refusals" "$before" "$(sql "SELECT count(*) FROM remote_shell_requests")"
    statuses=""
    for i in $(seq 9); do
        statuses="$statuses $(status_of "$(post $PORT_A /access-requests/shell "$erin" "$GOOD")")"
    done
    check "eight created then the ninth is 429" "201 201 201 201 201 201 201 201 429" "$(sed 's/^ //' <<<"$statuses")"
    last="$(post $PORT_A /access-requests/shell "$erin" "$GOOD")"
    check "the cap answer is too_many" "429 too_many" "$(status_of "$last") $(code_of "$last")"
    check "erin holds eight pending rows" 8 "$(sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'a' AND requester = 'erin'")"
    check "another account is not blocked" 201 "$(status_of "$(post $PORT_A /access-requests/shell "$alice" "$GOOD")")"
    echo "api log lines holding a body, a token or a request id: $(cat "$WORK/api-a.log" | grep -c -E 'Bearer|xxxxxxxx' || true)"
    check "audit holds the too_many denial" 1 "$(grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -r 'select(.parameters.reason == "too_many") | .outcome' | sort -u | grep -c '^denied$')"
    ;;
command)
    creq="$(token_of $PORT_A creq)"; carol="$(token_of $PORT_A carol)"; bob="$(token_of $PORT_A bob)"
    capp1="$(totp_token_of $PORT_A capp1)"; capp2="$(totp_token_of $PORT_A capp2)"; cappb="$(totp_token_of $PORT_B cappb)"
    check "the command approvers logged in with a TOTP code" 3 "$(printf '%s\n%s\n%s\n' "$capp1" "$capp2" "$cappb" | grep -c .)"
    now="$(date +%s)"
    created_one="$(command_row a create creq host-1 INC-1 update "$DIGEST_ONE" 'update version=2.4.1 <b>&amp;</b>' "$now")"
    cmd_one="${created_one#created }"
    echo "command request one: $created_one"
    check "the command request was created through the store" 32 "${#cmd_one}"
    cmd_self="$(command_row a create capp1 host-1 INC-2 update "$DIGEST_TWO" 'own request' "$now")"; cmd_self="${cmd_self#created }"
    cmd_old="$(command_row a create creq host-1 INC-3 update "$DIGEST_ONE" 'expired request' "$((now - 1000))")"; cmd_old="${cmd_old#created }"
    listed="$(get $PORT_A /access-requests/command/pending "$capp2")"
    echo "capp2 lists: $(body_of "$listed")"
    check "capp2 lists the command requests" 200 "$(status_of "$listed")"
    check "the list holds one and two, not the expired one" "$cmd_one $cmd_self" "$(body_of "$listed" | jq -r '[.items[].request_id] | sort_by(. != "'"$cmd_one"'") | join(" ")')"
    check "item fields" "host-1|creq|INC-1|update|${DIGEST_ONE:0:12}" "$(body_of "$listed" | jq -r '.items[] | select(.request_id == "'"$cmd_one"'") | [.asset, .requester, .ticket, .action, .digest12] | join("|")')"
    check "the summary is served as stored" 'update version=2.4.1 <b>&amp;</b>' "$(body_of "$listed" | jq -r '.items[] | select(.request_id == "'"$cmd_one"'") | .summary')"
    check "the full digest is never listed" 0 "$(body_of "$listed" | grep -c "$DIGEST_ONE" || true)"
    check "no digest, signature or policy key" 0 "$(body_of "$listed" | jq -r '[.items[] | keys[] | select(. == "digest" or . == "signature" or . == "policy")] | length')"
    check "capp1 does not list its own request" 0 "$(body_of "$(get $PORT_A /access-requests/command/pending "$capp1")" | jq -r '[.items[] | select(.request_id == "'"$cmd_self"'")] | length')"
    check "a command requester (open only) cannot list" 403 "$(status_of "$(get $PORT_A /access-requests/command/pending "$creq")")"
    check "a shell approver cannot list" 403 "$(status_of "$(get $PORT_A /access-requests/command/pending "$carol")")"
    check "a command requester cannot approve" 403 "$(status_of "$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$creq" '')")"
    check "a shell approver cannot approve a command request" 403 "$(status_of "$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$carol" '')")"
    check "a query string is 400" 400 "$(status_of "$(get $PORT_A '/access-requests/command/pending?tenant=b' "$capp2")")"
    self="$(post $PORT_A "/access-requests/command/$cmd_self/approve" "$capp1" '')"
    check "the requester's own approval is refused" "403 self_approval" "$(status_of "$self") $(code_of "$self")"
    unknown="$(post $PORT_A "/access-requests/command/00000000000000000000000000000000/approve" "$capp2" '')"
    check "an expired id is the one 404" "404 $(body_of "$unknown")" "$(status_of "$(post $PORT_A "/access-requests/command/$cmd_old/approve" "$capp2" '')") $(body_of "$(post $PORT_A "/access-requests/command/$cmd_old/approve" "$capp2" '')")"
    shell_id="$(body_of "$(post $PORT_A /access-requests/shell "$(token_of $PORT_A alice)" "$GOOD")" | jq -r '.request_id')"
    check "a shell id on the command route is the same 404" "404 $(body_of "$unknown")" "$(status_of "$(post $PORT_A "/access-requests/command/$shell_id/approve" "$capp2" '')") $(body_of "$(post $PORT_A "/access-requests/command/$shell_id/approve" "$capp2" '')")"
    check "a command id on the shell route is the same 404" "404 $(body_of "$unknown")" "$(status_of "$(post $PORT_A "/access-requests/shell/$cmd_one/approve" "$bob" '')") $(body_of "$(post $PORT_A "/access-requests/shell/$cmd_one/approve" "$bob" '')")"
    foreign="$(post $PORT_B "/access-requests/command/$cmd_one/approve" "$cappb" '')"
    check "tenant b gets the same 404 for a's request" "404 $(body_of "$unknown")" "$(status_of "$foreign") $(body_of "$foreign")"
    check "tenant b lists none of a's command requests" 0 "$(body_of "$(get $PORT_B /access-requests/command/pending "$cappb")" | jq -r '.items | length')"
    approved="$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$capp2" '')"
    echo "approved: $(body_of "$approved")"
    check "capp2 approves over HTTP" 200 "$(status_of "$approved")"
    again="$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$capp2" '{}')"
    check "a second approval by the same account is refused" "409 already_approved" "$(status_of "$again") $(code_of "$again")"
    check "the approval row is for kind command" "command|capp2" "$(sql "SELECT r.kind || '|' || a.approver FROM remote_shell_approvals a JOIN remote_shell_requests r USING (tenant, request_id) WHERE a.tenant = 'a' AND a.request_id = '$cmd_one'")"
    check "the self approval left no row" 0 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE request_id = '$cmd_self'")"
    check "the approval is audited with kind command" 1 "$(grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -r 'select(.parameters.kind == "command" and .parameters.op == "approve" and .parameters.reason == "ok") | .outcome' | sort -u | grep -c '^success$')"
    check "the self refusal is audited denied" 1 "$(grep '"action":"remote_shell.access"' "$WORK/api-audit-a.log" | jq -r 'select(.parameters.kind == "command" and .parameters.reason == "self_approval") | .outcome' | sort -u | grep -c '^denied$')"
    cmd_cap="$(command_row a create creq host-1 INC-4 update "$DIGEST_TWO" 'cap request' "$now")"; cmd_cap="${cmd_cap#created }"
    for n in $(seq 16); do "$WORK/rshell_approval" "$WORK/pg.yaml" a record "$cmd_cap" command "filler$n" "$now" >/dev/null; done
    check "sixteen approvals are stored" 16 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE request_id = '$cmd_cap'")"
    seventeenth="$(post $PORT_A "/access-requests/command/$cmd_cap/approve" "$capp2" '')"
    check "the seventeenth approval is 429 too_many" "429 too_many" "$(status_of "$seventeenth") $(code_of "$seventeenth")"
    check "still sixteen approvals" 16 "$(sql "SELECT count(*) FROM remote_shell_approvals WHERE request_id = '$cmd_cap'")"
    check "the CHECK refuses a control byte in the summary" 1 "$(sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, command_action, command_digest, command_summary) VALUES ('a', md5('ctl'), 'command', 'creq', 'host-1', 'INC-5', $now, 'update', '$DIGEST_ONE', E'a\\x01b')" 2>&1 | grep -c 'violates check constraint' || true)"
    check "the store function refuses a control byte too" 1 "$(command_row a create creq host-1 INC-5 update "$DIGEST_ONE" "$(printf 'a\001b')" "$now" 2>&1 | grep -c 'summary' || true)"
    check "no control row was stored" 0 "$(sql "SELECT count(*) FROM remote_shell_requests WHERE request_id = md5('ctl')")"
    check "pending as the store sees it before the consume" "rows=3 skipped=0 truncated=false" "$(command_row a pending capp2 "$now")"
    consumed="$(command_row a consume "$cmd_one" creq host-1 update "$DIGEST_ONE" "$now")"
    echo "consume: ${consumed:0:60}"
    check "the request is consumed once" 1 "$(grep -c '^consumed' <<<"$consumed")"
    check "the list no longer holds the consumed request" 0 "$(body_of "$(get $PORT_A /access-requests/command/pending "$capp2")" | jq -r '[.items[] | select(.request_id == "'"$cmd_one"'")] | length')"
    check "a consumed id is the one 404" "404 $(body_of "$unknown")" "$(status_of "$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$capp1" '')") $(body_of "$(post $PORT_A "/access-requests/command/$cmd_one/approve" "$capp1" '')")"
    ;;
seed)
    sql "ALTER TABLE remote_shell_requests SET (autovacuum_enabled = false)"
    now="$(date +%s)"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) SELECT 'big', md5('s' || n) , 'shell', 'user' || (n % 5000), 'host-1', 'INC-1', $now - 100000 - n FROM generate_series(1, 150000) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) SELECT 'noise' || (n % 40), md5('n' || n), CASE WHEN n % 2 = 0 THEN 'shell' ELSE 'desktop' END, 'user' || (n % 300), 'host-1', 'INC-1', $now - (n % 800) FROM generate_series(1, 20000) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, command_action, command_digest, command_summary) SELECT 'big', md5('c' || n), 'command', 'user' || (n % 5000), 'host-1', 'INC-1', $now - 100000 - n, 'update', repeat('a', 64), 'old command' FROM generate_series(1, 150000) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at, command_action, command_digest, command_summary) SELECT 'big', md5('lc' || n), 'command', 'livec' || n, 'host-1', 'INC-1', $now - n, 'update', repeat('b', 64), 'live command' FROM generate_series(1, 30) AS n"
    sql "INSERT INTO remote_shell_requests (tenant, request_id, kind, requester, asset, ticket, created_at) SELECT 'big', md5('f' || n), 'shell', 'live' || n, 'host-1', 'INC-1', $now - n FROM generate_series(1, 30) AS n"
    echo "rows: $(sql "SELECT count(*) FROM remote_shell_requests"); analysed: $(sql "SELECT coalesce(last_analyze::text, 'never') || '/' || coalesce(last_autoanalyze::text, 'never') FROM pg_stat_user_tables WHERE relname = 'remote_shell_requests'")"
    ;;
plans)
    now="$(date +%s)"
    echo "-- old tenant count shape (no kind predicate), before this slice's index"
    sql "EXPLAIN (ANALYZE, BUFFERS) SELECT count(*) FROM remote_shell_requests r WHERE r.tenant = 'big' AND r.state = 'pending' AND r.created_at > $now - 900" | cut -c1-200
    echo "-- production statements"
    request big pending bob shell "$now"
    request big create carol shell host-9 INC-9 "$now"
    request noise7 pending bob desktop "$now"
    command_row big pending bob "$now"
    ;;
esac
[[ "$phase" == setup || "$phase" == seed || "$phase" == plans || "$failures" -eq 0 ]] || exit 1
