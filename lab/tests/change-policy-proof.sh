#!/usr/bin/env bash
# Usage: LAB_PROFILE=v0-pair lab/up.sh <task-id> && lab/tests/change-policy-proof.sh <task-id> <section>...
# Live proof of a setting of a running Linux agent changed by an order (POST /commands/change_policy): confirmed, refused, or put back by the agent itself.
# Sections, in this order: setup, (reset, to run the others again), change (poll_millis 750, confirmed without a restart), refusals (every wrong order, each with its word), unconfirmed (a reload that
# cannot confirm goes back), start (a refused overlay at start), roles (a responder, another tenant), mutant (agents
# that lost a refusal must fail the checks).
# Inputs built on the host, by the environment:
#   UPDATE_PROOF_STAGE  agent stage of the tree as it is (deploy/agent-linux/build.sh <dir>), for setup
#   POLICY_MUTANT_SECTIONS  an agent built without the section check of the overlay, for mutant
#   POLICY_MUTANT           an agent built without that check and without the unknown-field refusal of the overlay, for mutant
# The helpers are those of update-linux-proof.sh, sourced as they are. Every wait is a capped poll on a read-back state.
set -euo pipefail

PROOF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly PROOF_DIR
proof_task="${1:?usage: change-policy-proof.sh <task-id> <section>...}"
shift
proof_sections=("$@")
set --
# shellcheck source=lab/tests/update-linux-proof.sh
source "$PROOF_DIR/update-linux-proof.sh" "$proof_task"

readonly OVERLAY=/etc/ostyr/policy.yaml
readonly REFUSED_OVERLAY=/etc/ostyr/policy.yaml.refused
readonly SETTINGS_FILE=/etc/ostyr/linux.yaml
readonly SETTINGS_KEPT=/root/linux.yaml.kept
readonly POLICY_DIR=$COMPOSE_DIR/config/policies
readonly FAST_MILLIS=750
readonly SLOW_MILLIS=900
readonly RESPONDER=lab-responder
readonly RESPONDER_DIR=/home/ubuntu/v0-responder
readonly USERS_SCRIPT=/tmp/ac5a3-users.sh
readonly PROGRAM_KEPT=/root/ostyr-agent-linux.kept
readonly OUTCOME_POLLS=30
readonly NO_SETTING="overlay none, version none, poll_millis 500"

agent_pid() { client "systemctl show -p MainPID --value $UNIT"; }

agent_restarts() { client "systemctl show -p NRestarts --value $UNIT"; }

overlay_digest() { client "if sudo test -e $OVERLAY; then sudo sha256sum $OVERLAY | cut -c1-64; else echo none; fi"; }

applied_version() { client "if sudo test -e $STATE/policy/version; then sudo cat $STATE/policy/version; else echo none; fi"; }

agent_audit_file() { client "sudo sed -n 's/^audit_file: *//p' $SETTINGS_FILE"; }

# The lines of the agent's audit file that carry a change of its settings.
audit_reloads() { client "sudo grep -h -F '\"config.reload\"' \$(sudo sed -n 's/^audit_file: *//p' $SETTINGS_FILE) || test \$? = 1"; }

agent_started() { client "date -u -d \"\$(systemctl show -p ActiveEnterTimestamp --value $UNIT)\" +%FT%T"; }

# The value of poll_millis in force: the last applied reload of the audit file, since this process started, that changed it, else the built-in default (the settings file has no line for it).
live_poll_millis() {
    audit_reloads | python3 -I -c '
import json, sys

value = "500"
for line in sys.stdin:
    record = json.loads(line)
    if record["timestamp"] < sys.argv[1]:
        continue
    parameters = record["parameters"]
    hunk = parameters.get("diff", "").partition("b/agent_linux.poll_millis\n")[2].partition("\n--- ")[0]
    added = [text[1:] for text in hunk.split("\n") if text.startswith("+")]
    if parameters.get("result") == "applied" and added:
        value = added[0]
print(value)
' "$(agent_started)"
}

# What must not move when an order is refused: the overlay, the last version applied, the value in force.
setting_state() { printf 'overlay %s, version %s, poll_millis %s\n' "$(overlay_digest)" "$(applied_version)" "$(live_poll_millis)"; }

policy_audit() { client "sudo grep -h -F '\"command.change_policy\"' \$(sudo sed -n 's/^audit_file: *//p' $SETTINGS_FILE) | tail -n 1" | grep -o -E '"(result|reason|version|sha256)":"?[a-z0-9_]*"?' | tr '\n' ' '; echo; }

platform_audit_line() {
    server "sudo grep -h -F '\"command.issue\"' \$(sudo docker volume inspect ostyr_state -f '{{.Mountpoint}}')/audit.log | tail -n 1"
}

put_policy() { server_stdin "sudo install -m 0644 -o root -g root /dev/stdin $POLICY_DIR/$1.yaml"; }

orders_last() {
    nats_run "nats stream info orders --json | jq -r .state.last_seq" | tail -n 1
}

# change_order <version> <policy name> [agent]: the request, the passkey, then the order. CHANGE_ANSWER is the answer that decided.
change_order() {
    local version="$1" name="$2" agent="${3:-$AGENT}" body answer request_id proof
    api_login
    body="{\"agent\":\"$agent\",\"version\":$version,\"policy_name\":\"$name\""
    answer="$(gate post /commands/change_policy/requests <<<"$body,\"ticket\":\"CHG-AC5A3\"}")"
    request_id="$(cut -d' ' -f3 <<<"$answer")"
    CHANGE_STAGE=request
    CHANGE_ANSWER="$answer"
    CHANGE_SEQUENCE=""
    CHANGE_ISSUED=""
    if [[ -n "$request_id" ]]; then
        proof="$(gate passkey change_policy "$request_id" </dev/null)"
        CHANGE_STAGE=order
        CHANGE_ANSWER="$(gate post /commands/change_policy <<<"$body,\"request_id\":\"$request_id\"}")"
        read -r CHANGE_SEQUENCE CHANGE_ISSUED <<<"$(cut -d' ' -f4,5 <<<"$CHANGE_ANSWER")" || true
    fi
    say "change_policy $agent v$version $name: request ${answer%% *}, passkey ${proof:-not asked}, $CHANGE_STAGE answer: $CHANGE_ANSWER"
}

outcome_of() {
    OUTCOME="$(clickhouse_query "SELECT DISTINCT \`event.outcome\`, \`agent.command.reason\` FROM ostyr.events WHERE \`tenant\` = '$TENANT' AND \`agent.id\` = '$AGENT' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.command.kind\` = 'change_policy' AND \`agent.command.sequence\` = $1 AND \`agent.command.issued_at\` = $2 FORMAT CSV")"
    [[ "$OUTCOME" == \"* ]]
}

# The agent.policy events of this section only.
policy_events() {
    clickhouse_query "SELECT \`agent.policy.state\`, \`agent.policy.version\`, \`agent.policy.reason\`, \`agent.policy.sha256\` FROM ostyr.events WHERE \`tenant\` = '$TENANT' AND \`agent.id\` = '$AGENT' AND \`agent.policy.state\` != '' AND \`@timestamp\` >= toDateTime64('$EVENTS_SINCE', 3, 'UTC') ORDER BY \`@timestamp\` FORMAT TSV"
}

has_policy_event() { policy_events | grep -q -x -F "$(printf '%s\t%s\t%s\t%s' "$1" "$2" "$3" "$4")"; }

# settled_as <word, or empty for a success>: the order left, the platform stored the agent's own word for it.
settled_as() {
    local word="$1" wanted
    wanted="\"failure\",\"$word\""
    [[ -n "$word" ]] || wanted='"success","ok"'
    expect "the order answered 201" grep -q '^201 ' <<<"$CHANGE_ANSWER"
    poll "the platform stored the outcome of sequence $CHANGE_SEQUENCE" "$OUTCOME_POLLS" outcome_of "$CHANGE_SEQUENCE" "$CHANGE_ISSUED"
    expect "the outcome is $wanted (ClickHouse says $OUTCOME)" test "$OUTCOME" = "$wanted"
    inverted "the order answered 400" grep -q '^400 ' <<<"$CHANGE_ANSWER"
    inverted "the outcome is \"failure\",\"no_such_word\"" test "$OUTCOME" = '"failure","no_such_word"'
}

# refused_by_agent <version> <name> <word>: the policy file is already in place.
refused_by_agent() {
    local version="$1" name="$2" word="$3" before after
    before="$(setting_state)"
    change_order "$version" "$name"
    settled_as "$word"
    after="$(setting_state)"
    say "agent audit: $(policy_audit)"
    say "before: $before"
    say "after:  $after"
    expect "$name v$version: overlay, version and poll_millis are those of before" test "$after" = "$before"
    inverted "$name v$version: the agent is back to no setting at all" test "$after" = "$NO_SETTING"
}

# refused_by_platform <version> <name> <status> <code>: no order leaves.
refused_by_platform() {
    local version="$1" name="$2" status="$3" code="$4" before after first last
    before="$(setting_state)"
    first="$(orders_last)"
    change_order "$version" "$name"
    last="$(orders_last)"
    after="$(setting_state)"
    expect "$name v$version: the platform answers $status $code" grep -q "^$status $code " <<<"$CHANGE_ANSWER"
    inverted "$name v$version: the platform answers 201" grep -q '^201 ' <<<"$CHANGE_ANSWER"
    say "orders stream last sequence: $first then $last"
    expect "$name v$version: no order was published" test "$first" = "$last"
    expect "$name v$version: overlay, version and poll_millis are those of before" test "$after" = "$before"
    inverted "$name v$version: the agent is back to no setting at all" test "$after" = "$NO_SETTING"
}

restart_agent() {
    local old
    old="$(agent_pid)"
    client "sudo systemctl kill --kill-who=main --signal=SIGTERM $UNIT"
    poll "the agent runs again, another process than $old" "$POLL_ATTEMPTS" agent_runs_anew "$old"
}

agent_runs_anew() {
    local now
    now="$(agent_pid)"
    [[ "$now" != 0 && "$now" != "$1" ]] && client "systemctl is-active --quiet $UNIT"
}

section_setup() {
    local output link ca bundle digest
    server 'sudo timeout 600 cloud-init status --wait; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades'
    client 'sudo timeout 600 cloud-init status --wait; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades'
    V0_HOST_STAGE="${UPDATE_PROOF_STAGE:?}" V0_FLOW_ONLY='^prep_' "$PROOF_DIR/v0-flow.sh" "$proof_task"
    say "install.sh $HOST --from-source on server"
    output="$(timeout "$INSTALL_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "cd $COMPOSE_DIR && sudo ./install.sh $HOST --from-source" 2>&1)" || { say "FAIL install.sh"; printf '%s\n' "$output" | sed -E 's|(enrol#[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]{43}|\1<code>|' | tail -n 30; exit 1; }
    link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$output")"
    say "$(grep -x 'install: done' <<<"$output")"
    helpers
    ca="$(server "sudo cat $COMPOSE_DIR/secrets/ca.crt")"
    client_stdin "cat >$CLIENT_DIR/ca.crt" <<<"$ca"
    client_stdin "cat >$CLIENT_DIR/v0-web-client.sh" <"$PROOF_DIR/v0-web-client.sh"
    client_stdin "cat >$CLIENT_DIR/lab-passkey.py" <"$COMPOSE_TESTS_DIR/lab-passkey.py"
    client_stdin "cat >$CLIENT_DIR/softauth.py" <"$COMPOSE_TESTS_DIR/softauth.py"
    printf '%s\n' "$link" | client_stdin "bash $CLIENT_DIR/v0-web-client.sh $CLIENT_DIR enrol $server_ip" | grep -c enrolled
    expect "the passkey was registered" client "test -s $CLIENT_DIR/admin.json"
    bundle="$(server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $TENANT $AGENT /root/bundle-$AGENT $server_ip")"
    digest="$(sed -n 's/^manifest_digest: //p' <<<"$bundle")"
    server "sudo tar -C /root/bundle-$AGENT -cf - . | ssh endpoint 'sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf -' && sudo rm -rf /root/bundle-$AGENT"
    V0_HOST_STAGE="$UPDATE_PROOF_STAGE" V0_FLOW_ONLY='^3 copy' "$PROOF_DIR/v0-flow.sh" "$proof_task" >/dev/null
    client "cd /srv/ostyr-agent && sudo /bin/bash -p install.sh /srv/ostyr-stage /root/ostyr-bundle $digest 2>&1; echo exit=\$?" | tail -n 8
    expect "the agent service is active" client "systemctl is-active --quiet $UNIT"
    printf 'tenant: %s\nagents:\n  - agent_id: %s\n    asset: %s\n    criticality: high\n' "$TENANT" "$AGENT" "$AGENT" | server_stdin "sudo tee $COMPOSE_DIR/config/command-agents.yaml >/dev/null"
    sleep 60
    api_login
    poll "the platform lists $AGENT on /agents" "$POLL_ATTEMPTS" heard_since 2000
    server 'touch /tmp/la4c3b-envelope'
}

section_change() {
    local pid restarts digest
    say "== step 2: the value in force, from the agent's audit file $(agent_audit_file)"
    audit_reloads | cut -c1-600 | tail -n 2
    say "poll_millis in force: $(live_poll_millis)"
    say "overlay $(overlay_digest), version $(applied_version)"
    say "== step 3: fast.yaml into config/policies, then the order, version 1"
    printf 'settings:\n  poll_millis: %s\n' "$FAST_MILLIS" | put_policy fast
    server "sudo stat -c '%n %U %a' $POLICY_DIR/fast.yaml"
    pid="$(agent_pid)"
    restarts="$(agent_restarts)"
    expect "the check can fail: poll_millis is not yet $FAST_MILLIS" test "$(live_poll_millis)" != "$FAST_MILLIS"
    change_order 1 fast
    settled_as ""
    say "platform audit: $(platform_audit_line)"
    digest="$(server "sudo sha256sum $POLICY_DIR/fast.yaml | cut -c1-12")"
    expect "the platform audit holds the name fast and the digest $digest" grep -q -e "$digest" <<<"$(platform_audit_line)"
    expect "the platform audit holds the name" grep -q -e '"fast"' <<<"$(platform_audit_line)"
    expect "the platform audit never holds the text" absent grep -q -e 'poll_millis' <<<"$(platform_audit_line)"
    inverted "the platform audit holds the digest 000000000000" grep -q -e 000000000000 <<<"$(platform_audit_line)"
    inverted "the platform audit never holds the name" absent grep -q -e '"fast"' <<<"$(platform_audit_line)"
    say "== step 4: the event, the file, the value, the process"
    digest="$(overlay_digest)"
    poll "ClickHouse holds policy_applied, version 1, sha256 $digest" "$OUTCOME_POLLS" has_policy_event policy_applied 1 "" "$digest"
    inverted "ClickHouse holds policy_applied for version 7" has_policy_event policy_applied 7 "" "$digest"
    policy_events
    say "sha256sum $OVERLAY: $(client "sudo sha256sum $OVERLAY")"
    client "sudo cat $OVERLAY; sudo stat -c '%n %U %a' $OVERLAY"
    expect "the overlay is the pushed file" test "$digest" = "$(server "sudo sha256sum $POLICY_DIR/fast.yaml | cut -c1-64")"
    inverted "the overlay is the settings file" test "$digest" = "$(client "sudo sha256sum $SETTINGS_FILE | cut -c1-64")"
    expect "the value in force is $FAST_MILLIS (audit: $(live_poll_millis))" test "$(live_poll_millis)" = "$FAST_MILLIS"
    inverted "the value in force is $SLOW_MILLIS" test "$(live_poll_millis)" = "$SLOW_MILLIS"
    audit_reloads | cut -c1-600 | tail -n 1
    say "agent audit: $(policy_audit)"
    expect "version 1 is recorded" test "$(applied_version)" = 1
    inverted "version 2 is recorded" test "$(applied_version)" = 2
    say "pid $pid then $(agent_pid), restarts $restarts then $(agent_restarts)"
    expect "no restart of the agent" test "$pid $restarts" = "$(agent_pid) $(agent_restarts)"
    inverted "the agent is process 1, never restarted" test "1 0" = "$(agent_pid) $(agent_restarts)"
}

section_refusals() {
    say "== step 5, version 1 again"
    refused_by_agent 1 fast stale_version
    say "== step 5, a path"
    printf 'credentials_path: /tmp/x\n' | put_policy path
    refused_by_agent 2 path section_not_allowed
    say "== step 5, poll_millis 0"
    printf 'settings:\n  poll_millis: 0\n' | put_policy zero
    refused_by_agent 3 zero invalid
    say "== step 5, a backslash"
    printf 'settings:\n  poll_millis: "7\\x350"\n' | put_policy backslash
    server "sudo cat $POLICY_DIR/backslash.yaml"
    refused_by_platform 4 backslash 422 policy_unusable
    say "== step 5, the listed mounts"
    printf 'metrics:\n  mounts: [/]\n' | put_policy mounts
    refused_by_agent 5 mounts section_not_allowed
    say "== step 5, a name that leaves the directory"
    refused_by_platform 6 ../x 400 invalid_policy_name
    say "== control: the check of the orders stream can fail"
    local first
    first="$(orders_last)"
    change_order 6 fast
    settled_as ""
    inverted "no order was published by a good order" test "$first" = "$(orders_last)"
    expect "version 6 is recorded" test "$(applied_version)" = 6
}

section_unconfirmed() {
    local before after since pid
    say "== AC5A2S binding: a reload that cannot confirm. $SETTINGS_FILE gets an unknown key on the machine, so the agent keeps the settings it runs and refuses every reload"
    printf 'settings:\n  poll_millis: %s\n' "$SLOW_MILLIS" | put_policy slow
    before="$(setting_state)"
    pid="$(agent_pid)"
    client "sudo cp -a $SETTINGS_FILE $SETTINGS_KEPT && echo 'ac5a3_unknown_key: 1' | sudo tee -a $SETTINGS_FILE >/dev/null"
    since="$(client_now)"
    change_order 7 slow
    inverted "there is no overlay while the agent waits" overlay_is none
    poll "the new overlay is on disk while the agent waits for the reload" "$OUTCOME_POLLS" overlay_is "$(server "sudo sha256sum $POLICY_DIR/slow.yaml | cut -c1-64")"
    say "while waiting: overlay $(overlay_digest), version $(applied_version), poll_millis $(live_poll_millis)"
    settled_as unconfirmed
    after="$(setting_state)"
    say "agent audit: $(policy_audit)"
    say "before: $before"
    say "after:  $after"
    expect "unconfirmed: the overlay is put back, version and poll_millis are those of before" test "$after" = "$before"
    inverted "unconfirmed: the agent is back to no setting at all" test "$after" = "$NO_SETTING"
    poll "ClickHouse holds policy_refused unconfirmed (a refused event carries no version)" "$OUTCOME_POLLS" has_policy_event policy_refused 0 unconfirmed ""
    journal "$since" | grep -i -e reload -e policy | tail -n 4 || true
    client "sudo cp -a $SETTINGS_KEPT $SETTINGS_FILE && sudo rm $SETTINGS_KEPT"
    expect "no restart of the agent" test "$pid" = "$(agent_pid)"
    inverted "the agent is process 1" test 1 = "$(agent_pid)"
    say "== the same policy with the settings file whole again: it is confirmed, so the refusal above came from the reload"
    change_order 8 slow
    settled_as ""
    expect "the value in force is $SLOW_MILLIS" test "$(live_poll_millis)" = "$SLOW_MILLIS"
    inverted "the value in force is still $FAST_MILLIS" test "$(live_poll_millis)" = "$FAST_MILLIS"
}

overlay_is() { [[ "$(overlay_digest)" == "$1" ]]; }

section_start() {
    local digest
    say "== step 5b: a bad overlay planted by hand, then the agent restarted (RefuseManualStop: SIGTERM, Restart=always)"
    client "sudo cp -a $OVERLAY /root/policy.yaml.before; echo 'credentials_path: /tmp/x' | sudo tee $OVERLAY >/dev/null; sudo stat -c '%n %U %a' $OVERLAY"
    digest="$(overlay_digest)"
    inverted "the planted overlay is already set aside" client "sudo test -e $REFUSED_OVERLAY"
    restart_agent
    expect "the unit is active" client "systemctl is-active --quiet $UNIT"
    inverted "the unit is failed" client "systemctl is-failed --quiet $UNIT"
    expect "there is no overlay any more" test "$(overlay_digest)" = none
    inverted "the planted overlay is still in place" test "$(overlay_digest)" = "$digest"
    expect "it is $REFUSED_OVERLAY, unchanged" test "$(client "sudo sha256sum $REFUSED_OVERLAY | cut -c1-64")" = "$digest"
    inverted "$REFUSED_OVERLAY is the fast policy" test "$(client "sudo sha256sum $REFUSED_OVERLAY | cut -c1-64")" = "$(server "sudo sha256sum $POLICY_DIR/fast.yaml | cut -c1-64")"
    client "sudo cat $REFUSED_OVERLAY; sudo grep -h -F 'refused at start' \$(sudo sed -n 's/^audit_file: *//p' $SETTINGS_FILE) | tail -n 1 | cut -c1-400"
    poll "ClickHouse holds policy_refused section_not_allowed" "$OUTCOME_POLLS" has_policy_event policy_refused 0 section_not_allowed ""
    inverted "ClickHouse holds policy_refused stale_version since the start" has_policy_event policy_refused 0 stale_version ""
    policy_events
    say "== base settings in force after the start: the next order's audit record shows the value it replaced"
    client "sudo grep -c poll_millis $SETTINGS_FILE || true"
    change_order 10 fast
    settled_as ""
    say "$(audit_reloads | tail -n 1 | cut -c1-700)"
    expect "the value replaced was the default 500, not $SLOW_MILLIS" grep -q -F -e 'b/agent_linux.poll_millis\n@@ -1 +1 @@\n-500\n' <<<"$(audit_reloads | tail -n 1)"
    inverted "the value replaced was $SLOW_MILLIS" grep -q -F -e "b/agent_linux.poll_millis\\n@@ -1 +1 @@\\n-$SLOW_MILLIS\\n" <<<"$(audit_reloads | tail -n 1)"
}

responder_gate() { client_stdin "bash $RESPONDER_DIR/orders-client.sh $RESPONDER_DIR $HOST $server_ip $*"; }

section_roles() {
    local user_id link first answer before
    say "== step 6: a responder"
    before="$(setting_state)"
    if ! client "test -s $RESPONDER_DIR/admin.json"; then
        server "sed \"s/^readonly USERS=.*/readonly USERS='$RESPONDER:responder'/\" $COMPOSE_DIR/tests/zitadel-users.sh >$USERS_SCRIPT && chmod 0644 $USERS_SCRIPT"
        server "cd $COMPOSE_DIR && sudo install -d -m 0700 -o 65532 -g 65532 secrets/admin-work && sudo rm -f secrets/admin-work/lab-users && sudo docker compose --profile passkey run --rm -T --no-deps -v $USERS_SCRIPT:/etc/ostyr-zitadel-init/users.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/users.sh </dev/null 2>&1 | tail -n 1"
    fi
    user_id="$(server "sudo awk '\$1 == \"$RESPONDER\" { print \$2 }' $COMPOSE_DIR/secrets/admin-work/lab-users")"
    [[ "$user_id" =~ ^[0-9]+$ ]] || { say "FAIL no user id of $RESPONDER"; failures=$((failures + 1)); return 1; }
    if ! client "test -s $RESPONDER_DIR/admin.json"; then
        link="$(server "cd $COMPOSE_DIR && sudo docker compose --profile passkey exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml $TENANT $user_id </dev/null")"
        client "install -d -m 0700 $RESPONDER_DIR && cp $CLIENT_DIR/ca.crt $CLIENT_DIR/softauth.py $CLIENT_DIR/lab-passkey.py $CLIENT_DIR/step-up.py $CLIENT_DIR/v0-web-client.sh $RESPONDER_DIR/ && sed 's/\"username\":\"admin\"/\"username\":\"$RESPONDER\"/' $CLIENT_DIR/orders-client.sh >$RESPONDER_DIR/orders-client.sh"
        printf '%s\n' "$link" | client_stdin "bash $RESPONDER_DIR/v0-web-client.sh $RESPONDER_DIR enrol $server_ip" | grep -c enrolled
    fi
    expect "$RESPONDER signs in" test "$(responder_gate login </dev/null)" = 1
    inverted "$RESPONDER does not sign in" test "$(responder_gate login </dev/null)" = 0
    first="$(orders_last)"
    answer="$(responder_gate post /commands/change_policy/requests <<<"{\"agent\":\"$AGENT\",\"version\":9,\"policy_name\":\"fast\",\"ticket\":\"CHG-AC5A3\"}")"
    say "responder, request: $answer"
    expect "the responder gets 403 on the request" grep -q '^403 ' <<<"$answer"
    answer="$(responder_gate post /commands/change_policy <<<"{\"agent\":\"$AGENT\",\"version\":9,\"policy_name\":\"fast\",\"request_id\":\"00000000000000000000000000000000\"}")"
    say "responder, order: $answer"
    expect "the responder gets 403 on the order" grep -q '^403 ' <<<"$answer"
    expect "no order was published" test "$first" = "$(orders_last)"
    api_login
    answer="$(gate post /commands/change_policy/requests <<<"{\"agent\":\"$AGENT\",\"version\":9,\"policy_name\":\"fast\",\"ticket\":\"CHG-AC5A3\"}")"
    say "control, the administrator, same request: $answer"
    inverted "the administrator gets 403 on the request" grep -q '^403 ' <<<"$answer"
    inverted "the same body without a tenant is refused" grep -q -E '^4[0-9][0-9] ' <<<"$answer"
    say "== step 6: another tenant. The stack serves one tenant: no second administrator can be enrolled, and a request cannot name another tenant"
    server "grep -n '^tenant:' $COMPOSE_DIR/config/module.yaml $COMPOSE_DIR/config/zitadel.yaml"
    first="$(orders_last)"
    answer="$(gate post /commands/change_policy/requests <<<"{\"tenant\":\"$OTHER_TENANT\",\"agent\":\"$AGENT\",\"version\":9,\"policy_name\":\"fast\",\"ticket\":\"CHG-AC5A3\"}")"
    say "administrator, a body that names tenant $OTHER_TENANT: $answer"
    expect "a body that names a tenant is refused" grep -q -E '^4[0-9][0-9] ' <<<"$answer"
    server "cd $COMPOSE_DIR && sudo docker compose --profile passkey exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml $OTHER_TENANT $user_id </dev/null 2>&1 | sed -E 's|(enrol#[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]{43}|\1<code>|'; echo exit=\${PIPESTATUS[0]}"
    expect "no order was published" test "$first" = "$(orders_last)"
    nats_run "nats stream subjects orders"
    say "before: $before"
    say "after:  $(setting_state)"
    expect "the overlay, the version and the value of $AGENT are those of before" test "$(setting_state)" = "$before"
    inverted "$AGENT is back to no setting at all" test "$(setting_state)" = "$NO_SETTING"
}

# with_mutant <program> <version>: the program in place of the agent, then the order of the path policy. MUTANT_BEFORE and MUTANT_AFTER are the overlay's digests.
with_mutant() {
    client_stdin 'sudo install -m 0755 -o root -g root /dev/stdin /root/ostyr-agent-linux.mutant' <"$1"
    client "sudo test -e $PROGRAM_KEPT || sudo cp -a $BINARY $PROGRAM_KEPT; sudo install -m 0755 /root/ostyr-agent-linux.mutant $BINARY"
    restart_agent
    expect "the mutant is the program that runs" runs "$(digest_of "$1")"
    inverted "the real program is the one that runs" runs "$(digest_of "${UPDATE_PROOF_STAGE:?}/usr/local/bin/ostyr-agent-linux")"
    sleep 40
    MUTANT_BEFORE="$(overlay_digest)"
    change_order "$2" path
    poll "the platform stored the outcome of sequence $CHANGE_SEQUENCE" "$OUTCOME_POLLS" outcome_of "$CHANGE_SEQUENCE" "$CHANGE_ISSUED"
    MUTANT_AFTER="$(overlay_digest)"
    say "outcome $OUTCOME, overlay $MUTANT_BEFORE then $MUTANT_AFTER"
    inverted "the outcome is \"failure\",\"section_not_allowed\"" test "$OUTCOME" = '"failure","section_not_allowed"'
}

section_mutant() {
    local version
    version=$(($(applied_version) + 1))
    printf 'credentials_path: /tmp/x\n' | put_policy path
    say "== mutant 1: an agent without the section check only; the typed parse still refuses the unknown field"
    with_mutant "${POLICY_MUTANT_SECTIONS:?}" "$version"
    expect "nothing was applied: the second refusal holds" test "$MUTANT_AFTER" = "$MUTANT_BEFORE"
    say "== mutant 2: without the section check and without the unknown-field refusal of the overlay"
    with_mutant "${POLICY_MUTANT:?}" "$version"
    client "sudo cat $OVERLAY"
    inverted "the overlay is that of before" test "$MUTANT_AFTER" = "$MUTANT_BEFORE"
    expect "the mutant applied the path" test "$MUTANT_AFTER" = "$(server "sudo sha256sum $POLICY_DIR/path.yaml | cut -c1-64")"
    say "== the real agent back"
    client "sudo install -m 0755 $PROGRAM_KEPT $BINARY && sudo rm -f $PROGRAM_KEPT /root/ostyr-agent-linux.mutant"
    restart_agent
    expect "the real program runs" runs "$(digest_of "${UPDATE_PROOF_STAGE:?}/usr/local/bin/ostyr-agent-linux")"
    expect "the real agent refuses the overlay the mutant wrote, at start" test "$(overlay_digest)" = none
}

# The lab back to an agent with no overlay and no version applied, so that the sections can run again.
section_reset() {
    client "sudo rm -f $OVERLAY $REFUSED_OVERLAY $STATE/policy/version"
    restart_agent
    expect "no overlay and no version" test "$(overlay_digest) $(applied_version)" = "none none"
    inverted "version 1 is still recorded" test "$(applied_version)" = 1
}

for section in "${proof_sections[@]}"; do
    EVENTS_SINCE="$(client 'date -u "+%F %T"')"
    case "$section" in
    setup | reset | change | refusals | unconfirmed | start | roles | mutant) "section_$section" ;;
    *)
        echo "change-policy-proof: unknown section $section" >&2
        exit 2
        ;;
    esac
    say "section $section ended, failures so far: $failures"
done
((failures == 0))
