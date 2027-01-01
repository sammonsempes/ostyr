#!/usr/bin/env bash
# Usage: deploy/compose/tests/server-agent-test.sh            (as root in a lab VM only: refused elsewhere; runs server-agent.sh in a scratch clone under target/ against stubs)
#        deploy/compose/tests/server-agent-test.sh mutants    (each mutated copy of server-agent.sh must fail the check named for it, run alone; SERVER_AGENT_TEST_ONLY=<regex on the mutant name> runs some)
# Stubs: install.sh, issue-agent.sh, docker-logs.sh, docker (it runs the script it gets with a stub wget and a stub sleep). openssl is the real one, against openssl s_server and three plain ports.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${SERVER_AGENT_TEST_SCRIPT:-$COMPOSE_DIR/server-agent.sh}"
readonly GOOD_PORT=17441 OTHER_CA_PORT=17442 OTHER_NAME_PORT=17443 TEXT_PORT=17444 SILENT_PORT=17445 CLOSING_PORT=17446 EMPTY_PORT=17447
readonly SERIAL=1aaaabbbbccccddddeeeeffff0000111
readonly DIGEST=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
readonly OLD_LINE='1f00000000000000000000000000000f default pc01 2026-01-02T03:04:05Z cafe'
readonly STAGE=/srv/stage
readonly STEPS='install.sh 1;issue-agent.sh default srv 127.0.0.1;install.sh 3;docker-logs.sh 0;docker;'
readonly GUARD_SECONDS=60
failures=0
servers=()

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${SERVER_AGENT_TEST_CHECK:-}" || "$description" == "$SERVER_AGENT_TEST_CHECK" ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

because() {
    printf '     %s\n' "$*" >&2
    return 1
}

stop_servers() {
    local pid
    for pid in "${servers[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    servers=()
}

write_stubs() {
    cat >"$agent_dir/install.sh" <<'STUB'
#!/bin/bash
echo "install.sh $#" >>"$HERE/order.log"
mode="$(cat "$HERE/state/mode" 2>/dev/null || true)"
[ "$#" -eq 1 ] || [ "$#" -eq 3 ] || exit 9
[ "$1" = /srv/stage ] || exit 9
if [ "$#" -eq 1 ]; then
    [ "$mode" != stage ] || { echo "agent-linux-install: the stage does not match its SHA256SUMS" >&2; exit 1; }
    exit 0
fi
echo "$2 $3" >"$HERE/state/given"
[ "$(cat "$2/enrol.yaml")" = "bundle of $(tail -n 1 "$HERE/clone/deploy/compose/secrets/issued-agents" | cut -d' ' -f3)" ] || exit 9
[ "$(stat -c %u:%a "$2")" = 0:700 ] || exit 9
[ "$mode" != install ] || { echo "ostyr-agent-linux did not start: the agent's files are in place, the same command can be run again (see journalctl -u ostyr-agent-linux)" >&2; exit 1; }
echo installed >"$HERE/etc/agent.yaml"
case "$mode" in installterm | installcut) "$HERE/signal" ;; esac
[ "$mode" != installcut ] || exit 1
STUB
    cat >"$clone/issue-agent.sh" <<'STUB'
#!/bin/bash
echo "issue-agent.sh $1 $2 $4" >>"$HERE/order.log"
mode="$(cat "$HERE/state/mode" 2>/dev/null || true)"
[ "$#" -eq 4 ] || exit 9
mkdir -m 0700 -- "$3" || exit 1
[ "$mode" != issue ] || { rmdir "$3"; echo "issue-agent: the agent CA key cannot be read" >&2; exit 1; }
echo "bundle of $2" >"$3/enrol.yaml"
echo "the private key" >"$3/agent.key"
[ "$mode" != issueterm ] || "$HERE/signal"
[ "$mode" != unlisted ] || exit 1
printf '%s %s %s 2026-12-26T00:00:00Z cafe\n' "$SERIAL" "$1" "$2" >>"$HERE/clone/deploy/compose/secrets/issued-agents"
[ "$mode" != listedterm ] || { "$HERE/signal"; exit 1; }
digest="$DIGEST"
case "$mode" in
short) digest="${digest%?}" ;;
capital) digest="A${digest#?}" ;;
esac
printf 'bundle: %s\nmanifest_digest: %s\nserial: %s\nfingerprint_sha256: %s\n' "$3" "$digest" "$SERIAL" "$FINGERPRINT"
[ "$mode" != twice ] || echo "manifest_digest: $digest"
STUB
    cat >"$agent_dir/docker-logs.sh" <<'STUB'
#!/bin/bash
echo "docker-logs.sh $#" >>"$HERE/order.log"
[ "$(cat "$HERE/state/mode" 2>/dev/null || true)" != logs ] || { echo "agent-linux-docker-logs: /var/lib/docker/containers does not exist" >&2; exit 1; }
STUB
    cat >"$work/docker-stub" <<'STUB'
#!/bin/bash
echo "docker $*" >>"$HERE/order.log"
env >"$HERE/state/docker.env"
[ "$PWD" = "$HERE/clone/deploy/compose" ] || exit 9
sed -e "s|/run/secrets/|$HERE/container/|g" -e "s|/tmp/wgetrc|$HERE/container/wgetrc|g" >"$HERE/container/script"
PATH="$HERE/container/bin:/usr/bin:/bin" timeout "$GUARD_SECONDS" /bin/bash "$HERE/container/script"
STUB
    cat >"$work/container/bin/wget" <<'STUB'
#!/bin/bash
for argument in "$@"; do case "$argument" in --post-data=*) printf '%s\n' "${argument#--post-data=}" ;; esac; done >>"$HERE/state/queries.log"
printf '%s\n' "$*" >"$HERE/state/wget.args"
tries="$(wc -l <"$HERE/state/queries.log")"
case "$(cat "$HERE/state/mode" 2>/dev/null || true)" in
zero) echo 0 ;;
broken) echo "Code: 60. DB::Exception: 7 tables" ;;
down) exit 4 ;;
late) if [ "$tries" -ge 24 ]; then echo 3; else echo 0; fi ;;
*) echo 12 ;;
esac
STUB
    cat >"$work/container/bin/sleep" <<'STUB'
#!/bin/bash
echo "$1" >>"$HERE/state/sleeps.log"
STUB
    cat >"$work/openssl-stub" <<'STUB'
#!/bin/bash
echo "openssl" >>"$HERE/state/probe.log"
case "$(cat "$HERE/state/mode" 2>/dev/null || true)" in
nopeer) printf 'CONNECTED(00000003)\nVerify return code: 0 (ok)\n' ;;
nocode) printf 'CONNECTED(00000003)\nVerified peername: gateway\nVerify return code: 62 (hostname mismatch)\n' ;;
*) /usr/bin/openssl "$@" ;;
esac
exit 1
STUB
    cat >"$work/signal" <<'STUB'
#!/bin/bash
parent="$PPID"
script=""
for _ in 1 2 3 4 5 6; do
    if [ "$parent" -gt 1 ] && tr '\0' ' ' <"/proc/$parent/cmdline" | grep -q '^/bin/bash -p .*server-agent\.sh'; then script="$parent"; fi
    parent="$(awk '/^PPid:/ {print $2}' "/proc/$parent/status")"
done
kill -TERM "$script"
STUB
    local stub
    for stub in "$agent_dir/install.sh" "$clone/issue-agent.sh" "$agent_dir/docker-logs.sh" "$work/docker-stub" "$work/container/bin/wget" "$work/container/bin/sleep" "$work/openssl-stub" "$work/signal"; do
        sed -i "1a HERE='$work' SERIAL='$SERIAL' DIGEST='$DIGEST' FINGERPRINT='$(printf 'f%.0s' {1..64})' GUARD_SECONDS='$GUARD_SECONDS'" "$stub"
        chmod 0755 "$stub"
    done
}

write_certificates() {
    local authority leaf name line
    for authority in good other; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$tls/$authority-ca.key" -out "$tls/$authority-ca.crt" -days 5 -subj "/CN=$authority" 2>/dev/null
    done
    for line in 'sound good gateway' 'stranger other gateway' 'misnamed good relay'; do
        read -r leaf authority name <<<"$line"
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$tls/$leaf.key" -out "$tls/$leaf.csr" -subj /CN=x 2>/dev/null
        openssl x509 -req -in "$tls/$leaf.csr" -CA "$tls/$authority-ca.crt" -CAkey "$tls/$authority-ca.key" -CAcreateserial -days 5 -extfile <(printf 'subjectAltName=DNS:%s' "$name") -out "$tls/$leaf.crt" 2>/dev/null
    done
}

port_is_open() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

start_servers() {
    local port
    openssl s_server -accept "$GOOD_PORT" -cert "$tls/sound.crt" -key "$tls/sound.key" -CAfile "$tls/good-ca.crt" -Verify 1 -verify_return_error -quiet >/dev/null 2>&1 </dev/null &
    servers+=($!)
    openssl s_server -accept "$OTHER_CA_PORT" -cert "$tls/stranger.crt" -key "$tls/stranger.key" -quiet >/dev/null 2>&1 </dev/null &
    servers+=($!)
    openssl s_server -accept "$OTHER_NAME_PORT" -cert "$tls/misnamed.crt" -key "$tls/misnamed.key" -quiet >/dev/null 2>&1 </dev/null &
    servers+=($!)
    python3 -I - "$TEXT_PORT" "$SILENT_PORT" "$CLOSING_PORT" >/dev/null 2>&1 <<'SERVER' &
import socket, sys, threading
held = []
def serve(port, kind):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen()
    for _ in range(10000):
        peer, _ = listener.accept()
        if kind == "text":
            peer.sendall(b"Verified peername: gateway\r\nVerify return code: 0 (ok)\r\n")
            peer.close()
        elif kind == "closing":
            peer.close()
        else:
            held.append(peer)
threads = [threading.Thread(target=serve, args=(int(port), kind)) for port, kind in zip(sys.argv[1:], ("text", "silent", "closing"))]
[thread.start() for thread in threads]
SERVER
    servers+=($!)
    for port in "$GOOD_PORT" "$OTHER_CA_PORT" "$OTHER_NAME_PORT" "$TEXT_PORT" "$SILENT_PORT" "$CLOSING_PORT"; do
        for _ in {1..200}; do
            if port_is_open "$port"; then break; fi
            sleep 0.1
        done
        port_is_open "$port" || because "the test server on $port did not start" || return 1
    done
}

render() {
    sed -e "s|^readonly AGENT_SETTINGS=/etc/ostyr/agent.yaml\$|readonly AGENT_SETTINGS=$work/etc/agent.yaml|" -e "s|^readonly HOST_NAME_FILE=/proc/sys/kernel/hostname\$|readonly HOST_NAME_FILE=$work/hostname|" \
        -e "s|^readonly RUN_DIR=/run/ostyr-server-agent\$|readonly RUN_DIR=$work/run|" -e "s|^readonly DOCKER=/usr/bin/docker\$|readonly DOCKER=$work/docker-stub|" \
        -e "s|^readonly OPENSSL=/usr/bin/openssl\$|readonly OPENSSL=$work/openssl-stub|" -e "s|^readonly RELAY_PORT=7443\$|readonly RELAY_PORT=${1:-$GOOD_PORT}|" "$SCRIPT_UNDER_TEST" >"$clone/server-agent.sh"
    chmod 0755 "$clone/server-agent.sh"
    [[ "$(grep -c "$work" "$clone/server-agent.sh")" -eq 5 ]] || because "the script was not rendered"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/serveragent.XXXXXX")"
    chmod 0755 "$work"
    clone="$work/clone/deploy/compose"
    agent_dir="$work/clone/deploy/agent-linux"
    tls="$work/tls"
    mkdir -p "$clone/config" "$agent_dir" "$work/container/bin" "$tls"
    install -d -m 0700 "$clone/secrets"
    write_stubs
    write_certificates
    refill
}

# Everything a run changes, as before the first run.
refill() {
    rm -rf -- "${work:?}/run"
    rm -rf -- "${work:?}/state"
    rm -rf -- "${work:?}/etc"
    rm -f -- "${work:?}/order.log"
    mkdir "$work/state" "$work/etc"
    echo srv >"$work/hostname"
    printf 'host: ostyr.lab\ndate: 2026-12-26T00:00:00Z\n' >"$clone/secrets/install-done"
    (umask 077 && printf '%s\n' "$OLD_LINE" >"$clone/secrets/issued-agents")
    cp "$tls/good-ca.crt" "$clone/secrets/ca.crt"
    echo not-the-password >"$work/container/clickhouse_schema_password"
    render "$@"
}

run_agent() {
    log="$(timeout "$GUARD_SECONDS" "$clone/server-agent.sh" "$@" 2>&1)"
}

calls() {
    [[ ! -e "$work/order.log" ]] || sed 's/^docker compose run .*/docker/' "$work/order.log" | tr '\n' ';'
}

nothing_is_left() {
    [[ "$(find "$work/run" -mindepth 1 | tr '\n' ' ')" == "$work/run/lock " ]] || because "left in the run directory: $(find "$work/run" -mindepth 1 | tr '\n' ' ')"
}

no_step_ran() {
    [[ -z "$(calls)" ]] || because "a program was called: $(calls)" || return 1
    [[ "$(cat "$clone/secrets/issued-agents" 2>/dev/null)" == "${1-$OLD_LINE}" ]] || because "the ledger changed"
}

first_run() {
    refill && run_agent "$STAGE" || because "failed: $log" || return 1
    [[ "$(calls)" == "$STEPS" ]] || because "steps: $(calls)" || return 1
    [[ "$(tail -n 2 <<<"$log")" == $'server_agent: srv\nThe agent of this server is connected: https://ostyr.lab:9443/hosts' ]] || because "said: $(tail -n 2 <<<"$log")" || return 1
    [[ "$(cat "$work/state/given")" == "$work"/run/work.????????"/bundle $DIGEST" ]] || because "given to install.sh: $(cat "$work/state/given")" || return 1
    [[ "$(grep -n 'The logs of all its containers are read' <<<"$log" | cut -d: -f1)" == 1 ]] && grep -qF 'docker_logs.enabled: false in /etc/ostyr/linux.yaml' <<<"$log" || because "the logs are not announced first" || return 1
    nothing_is_left
}

names_are_chosen() {
    local name long
    long="$(printf 'a%.0s' {1..64})"
    for name in srv srv.lan srv_1 "$long.lan"; do
        refill && printf '%s\n' "$name" >"$work/hostname"
        run_agent "$STAGE" || because "refused: $name: $log" || return 1
        grep -qxF "server_agent: ${name%.lan}" <<<"$log" || because "$name gives $(grep '^server_agent' <<<"$log")" || return 1
    done
    for name in -srv "a$long" '' localhost LocalHost $'srv\nx' "s'v" 'srv x' $'s\xc3\xa9rv' "$(printf 'b%.0s' {1..4096})"; do
        refill && printf '%s\n' "$name" >"$work/hostname"
        ! run_agent "$STAGE" || because "accepted: ${name:0:70}" || return 1
        grep -qF 'give one with --id <name>' <<<"$log" && no_step_ran || because "not named: ${name:0:70}: $log" || return 1
        refill
        ! run_agent "$STAGE" --id "$name" || because "accepted as --id: ${name:0:70}" || return 1
        grep -qF 'give one with --id <name>' <<<"$log" && no_step_ran || because "not named as --id: ${name:0:70}: $log" || return 1
    done
    refill
    ! run_agent "$STAGE" --id srv. && no_step_ran || because "srv. is accepted as --id" || return 1
    refill && echo localhost >"$work/hostname"
    run_agent "$STAGE" --id srv-2 && grep -qxF 'server_agent: srv-2' <<<"$log" || because "--id is not used: $log"
}

arguments_are_checked() {
    local given
    local -a words
    for given in "" "stage" "$STAGE;--id" "$STAGE;--name;x" "$STAGE;x" "/srv/a b" "/srv/\$(id)" "--id;x;$STAGE"; do
        refill && IFS=';' read -r -a words <<<"$given"
        ! run_agent "${words[@]}" || because "accepted: $given" || return 1
        grep -qF 'usage: server-agent.sh' <<<"$log" && no_step_ran || because "not named: $given: $log" || return 1
    done
    refill
    ! log="$(setpriv --reuid 65534 --regid 65534 --clear-groups "$clone/server-agent.sh" "$STAGE" 2>&1)" && grep -qF 'refused: run as root' <<<"$log" && no_step_ran || because "another user: $log"
}

# refused_with <text> [the ledger afterwards]
refused_with() {
    ! run_agent "$STAGE" || because "accepted, not: $1" || return 1
    grep -qF -- "$1" <<<"$log" && grep -qF 'Nothing was changed.' <<<"$log" || because "not named: $1: $log" || return 1
    no_step_ran "${@:2}"
}

machine_is_checked() {
    refill && rm "$clone/secrets/install-done" && refused_with 'run install.sh first' || return 1
    refill && echo x >"$work/etc/agent.yaml" && refused_with 'this machine already has an agent' && grep -qF "sudo /bin/bash -p $agent_dir/docker-logs.sh" <<<"$log" || return 1
    refill && ln -s /nowhere "$work/etc/agent.yaml" && refused_with 'this machine already has an agent' || return 1
    [[ ! -s "$work/state/probe.log" ]] || because "the gateway was asked first"
}

scripts_are_checked() {
    local name path
    for name in "deploy/agent-linux 0775" "deploy/agent-linux/install.sh 0775" "deploy/agent-linux/docker-logs.sh 0777" "deploy/compose/issue-agent.sh 0757" "deploy 0777" "deploy/compose 0775"; do
        path="$work/clone/${name% *}"
        refill && chmod "${name#* }" "$path"
        refused_with "$path must be" && grep -qF 'another user could change what root runs here' <<<"$log" || { chmod 0755 "$path"; return 1; }
        chmod 0755 "$path"
        chown 65534 "$path"
        refused_with "$path must be" || { chown 0 "$path"; return 1; }
        chown 0 "$path"
    done
    mv "$agent_dir/docker-logs.sh" "$agent_dir/moved"
    ln -s moved "$agent_dir/docker-logs.sh"
    refused_with 'docker-logs.sh exists and is not a regular file' || return 1
    rm "$agent_dir/docker-logs.sh"
    refused_with 'docker-logs.sh is missing' || return 1
    mv "$agent_dir/moved" "$agent_dir/docker-logs.sh"
}

ledger_is_read() {
    local line
    refill && line="$SERIAL default srv 2026-01-02T03:04:05Z cafe" && echo "$line" >>"$clone/secrets/issued-agents"
    refused_with "with the serial \"$SERIAL\"" "$OLD_LINE"$'\n'"$line" || return 1
    grep -qF -- "server-agent.sh $STAGE --id <new name>" <<<"$log" && grep -qF "revoked_serials: [\"$SERIAL\"]" <<<"$log" && grep -qF "$clone/config/revoked.yaml" <<<"$log" || because "the two ways are not said: $log" || return 1
    echo "2$line" >>"$clone/secrets/issued-agents"
    ! run_agent "$STAGE" && grep -qF "revoked_serials: [\"$SERIAL\", \"2$SERIAL\"]" <<<"$log" || because "two serials: $log" || return 1
    for line in "$SERIAL other srv 2026 cafe" "$SERIAL default srv2 2026 cafe" "$SERIAL default sr 2026 cafe" "srv default pc02 2026 cafe" "$SERIAL default Srv 2026 cafe"; do
        refill && echo "$line" >>"$clone/secrets/issued-agents"
        run_agent "$STAGE" || because "refused beside: $line: $log" || return 1
    done
    refill && echo "$SERIAL default 1000 2026 cafe" >>"$clone/secrets/issued-agents"
    run_agent "$STAGE" --id 1e3 || because "1e3 is taken for 1000: $log" || return 1
    refill && rm "$clone/secrets/issued-agents"
    run_agent "$STAGE" || because "refused without a ledger: $log" || return 1
    refill && printf 'cut line' >>"$clone/secrets/issued-agents" && refused_with 'is cut' "$OLD_LINE"$'\ncut line' || return 1
    refill && mv "$clone/secrets/issued-agents" "$clone/secrets/other" && ln -s other "$clone/secrets/issued-agents"
    refused_with 'cannot be trusted' || return 1
    rm -f -- "${clone:?}/secrets/other" "${clone:?}/secrets/issued-agents"
}

gateway_is_checked() {
    local port
    start_servers || return 1
    for port in "$OTHER_CA_PORT" "$OTHER_NAME_PORT" "$TEXT_PORT" "$SILENT_PORT" "$CLOSING_PORT" "$EMPTY_PORT"; do
        refill "$port" && refused_with "does not answer on 127.0.0.1:$port" || return 1
    done
    for port in nopeer nocode; do
        refill && echo "$port" >"$work/state/mode" && refused_with 'does not answer on' || return 1
    done
    refill && run_agent "$STAGE" || because "the good gateway is refused: $log"
}

stage_is_judged_first() {
    refill && echo stage >"$work/state/mode"
    ! run_agent "$STAGE" || return 1
    [[ "$(calls)" == 'install.sh 1;' && "$(cat "$clone/secrets/issued-agents")" == "$OLD_LINE" ]] || because "a bad stage cost: $(calls)" || return 1
    grep -qF 'No identity was issued: correct the cause named above, then run the same command again.' <<<"$log" && ! grep -qF revoked_serials <<<"$log" || because "said: $log" || return 1
    nothing_is_left
}

# says_revoke <step>: the serial of the ledger, the file, the section and --id, once the words of the step that failed are printed.
says_revoke() {
    grep -qxF "server-agent: stopped at the step $1" <<<"$log" && grep -qxF "     revoked_serials: [\"$SERIAL\"]" <<<"$log" && grep -qF "$clone/config/revoked.yaml" <<<"$log" \
        && grep -qF 'docs/quickstart.md, section 6, "The agent of the server itself"' <<<"$log" && [[ "$(tail -n 1 <<<"$log")" == "     sudo $clone/server-agent.sh $STAGE --id <new name>" ]] || because "said: $log"
}

keeps_the_agent() {
    ! grep -qE 'revoked_serials|--id <new name>' <<<"$log" && grep -qF 'There is nothing to revoke.' <<<"$log" && [[ -e "$work/etc/agent.yaml" ]] || because "said: $log"
}

failures_say_what_to_do() {
    local mode
    for mode in issue unlisted; do
        refill && echo "$mode" >"$work/state/mode"
        ! run_agent "$STAGE" && nothing_is_left || because "accepted: $mode" || return 1
        grep -qF 'No identity was issued' <<<"$log" && ! grep -qF revoked_serials <<<"$log" || because "$mode: $log" || return 1
    done
    for mode in short capital twice listedterm issueterm; do
        refill && echo "$mode" >"$work/state/mode"
        ! run_agent "$STAGE" && says_revoke issue && nothing_is_left || because "$mode" || return 1
        [[ ! -e "$work/state/given" ]] || because "install.sh was called: $mode" || return 1
    done
    for mode in install installcut; do
        refill && echo "$mode" >"$work/state/mode"
        ! run_agent "$STAGE" && says_revoke install && nothing_is_left && [[ "$(calls)" == "${STEPS%docker-logs*}" ]] || because "$mode: $(calls)" || return 1
    done
    for mode in logs installterm; do
        refill && echo "$mode" >"$work/state/mode"
        ! run_agent "$STAGE" && keeps_the_agent && grep -qxF "  sudo /bin/bash -p $agent_dir/docker-logs.sh" <<<"$log" && nothing_is_left || because "$mode: $log" || return 1
        [[ "$(calls)" != *';docker;' ]] || because "the store was read: $mode" || return 1
    done
    refill && echo zero >"$work/state/mode"
    ! run_agent "$STAGE" && keeps_the_agent && grep -qF 'journalctl -u ostyr-agent-linux' <<<"$log" && grep -qF 'https://ostyr.lab:9443/hosts' <<<"$log" && grep -qF 'logs --tail 50 gateway' <<<"$log" && nothing_is_left || because "store: $log"
}

store_is_read() {
    local mode query
    query="SELECT count() FROM events WHERE tenant = 'default' AND \`agent.id\` = 'srv' AND \`@timestamp\` > now() - INTERVAL 15 MINUTE"
    for mode in zero broken down; do
        refill && echo "$mode" >"$work/state/mode"
        ! run_agent "$STAGE" || because "accepted: $mode" || return 1
        [[ "$(wc -l <"$work/state/queries.log")" -eq 24 && "$(sort -u "$work/state/queries.log")" == "$query" && "$(sort "$work/state/sleeps.log" | uniq -c | xargs)" == '24 5' ]] \
            || because "$mode: $(wc -l <"$work/state/queries.log") tries, $(sort -u "$work/state/queries.log")" || return 1
        ! grep -qF 'server_agent:' <<<"$log" || because "success was said: $mode" || return 1
    done
    refill && echo late >"$work/state/mode"
    run_agent "$STAGE" && [[ "$(wc -l <"$work/state/queries.log")" -eq 24 ]] || because "the last try is not read: $log" || return 1
    grep -qxF 'docker compose run --rm --no-deps -T --entrypoint /bin/bash chschema -s' "$work/order.log" || because "container: $(tail -n 1 "$work/order.log")" || return 1
    [[ "$(cat "$work/container/wgetrc")" == *$'\nhttp_password=not-the-password\n'* && "$(cat "$work/container/wgetrc")" == *"ca_certificate="* ]] || because "the password file is not written" || return 1
    ! grep -qF not-the-password "$work/state/wget.args" "$work/order.log" || because "the password is in an argument"
}

caller_is_kept_out() {
    refill
    printf 'touch %s/state/hostile\n' "$work" >"$work/bash-env"
    log="$(env PATH=/hostile BASH_ENV="$work/bash-env" DOCKER_HOST=tcp://192.0.2.1:1 COMPOSE_FILE=/hostile TMPDIR=/hostile "$clone/server-agent.sh" "$STAGE" 2>&1)" || because "failed: $log" || return 1
    [[ ! -e "$work/state/hostile" ]] || because "BASH_ENV was read" || return 1
    ! grep -qE 'hostile|DOCKER_HOST|COMPOSE_FILE|BASH_ENV' "$work/state/docker.env" || because "kept: $(grep -E 'hostile|DOCKER_HOST' "$work/state/docker.env" | head -n 1)" || return 1
    log="$(cd / && "$clone/server-agent.sh" "$STAGE" 2>&1)" || true
    grep -qF 'already has an agent' <<<"$log" || because "from another directory: $log"
}

one_run_at_a_time() {
    local held status=0
    refill && mkdir -m 0700 "$work/run" && (umask 077 && : >"$work/run/lock")
    exec {held}>>"$work/run/lock"
    flock -n "$held" && refused_with 'another server-agent.sh is running' || status=1
    exec {held}>&-
    [[ "$status" -eq 0 ]] || return 1
    mkdir -m 0700 "$work/run/work.dead" && echo key >"$work/run/work.dead/agent.key"
    run_agent "$STAGE" && nothing_is_left || because "after a dead run: $log" || return 1
    refill && ln -s "$work/etc" "$work/run" && refused_with 'is not a directory of root with mode 700' || return 1
    refill && mkdir -m 0755 "$work/run" && refused_with 'is not a directory of root with mode 700' || return 1
    refill && mkdir -m 0700 "$work/run" && chown 65534 "$work/run" && refused_with 'is not a directory of root with mode 700' || return 1
    refill && mkdir -m 0700 "$work/run" && ln -s "$work/etc/planted" "$work/run/lock" && refused_with 'is not a file of root with mode 600' && [[ ! -e "$work/etc/planted" ]] || because "a link at the place of the lock"
}

production_values_are_pinned() {
    local line
    for line in '#!/bin/bash -p' 'readonly AGENT_SETTINGS=/etc/ostyr/agent.yaml' 'readonly HOST_NAME_FILE=/proc/sys/kernel/hostname' 'readonly RUN_DIR=/run/ostyr-server-agent' 'readonly DOCKER=/usr/bin/docker' \
        'readonly OPENSSL=/usr/bin/openssl' 'readonly RELAY_PORT=7443' 'readonly STORE_SECONDS=300' 'readonly GATEWAY_SECONDS=5' '    refuse_unsafe_directory / || return 1' \
        '        -verify_hostname "$GATEWAY_NAME" -CAfile "$CA_FILE" -verify_return_error </dev/null 2>&1 | head -c "$GATEWAY_BYTES" | tr '"'\\0' '?')\" || true"; do
        [[ "$(grep -cxF -- "$line" "$SCRIPT_UNDER_TEST")" -eq 1 ]] || because "changed: $line" || return 1
    done
}

# The stubs answer as the real scripts do: the four lines, the line of the ledger, the words of an agent that does not start.
stubs_are_the_real_ones() {
    grep -qF "printf 'bundle: %s\\nmanifest_digest: %s\\nserial: %s\\nfingerprint_sha256: %s\\n' " "$COMPOSE_DIR/issue-agent.sh" && grep -qF "printf '%s %s %s %s %s\\n' \"\$serial\" \"\$TENANT\" \"\$AGENT_ID\" " "$COMPOSE_DIR/issue-agent.sh" \
        && grep -qF 'did not start: the agent'"'"'s files are in place, the same command can be run again (see journalctl -u ostyr-agent-linux)' "$COMPOSE_DIR/../agent-linux/install.sh" \
        && [[ "$(tail -n 1 "$COMPOSE_DIR/issue-agent.sh")" == "printf 'bundle: "* ]] || because "issue-agent.sh or install.sh speaks otherwise"
}

run_checks() {
    setup
    trap 'stop_servers; rm -rf -- "${work:?}"' EXIT
    if [[ "${SERVER_AGENT_TEST_CHECK:-}" != gateway ]]; then start_servers; fi
    expect first first_run
    expect names names_are_chosen
    expect arguments arguments_are_checked
    expect machine machine_is_checked
    expect scripts scripts_are_checked
    expect ledger ledger_is_read
    expect stage stage_is_judged_first
    expect failures failures_say_what_to_do
    expect store store_is_read
    expect caller caller_is_kept_out
    expect lock one_run_at_a_time
    expect pinned production_values_are_pinned
    expect stubs stubs_are_the_real_ones
    stop_servers
    expect gateway gateway_is_checked
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${SERVER_AGENT_TEST_ONLY:-}" || "$name" =~ $SERVER_AGENT_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$(mktemp "$COMPOSE_DIR/../../target/serveragent-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/server-agent.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif SERVER_AGENT_TEST_CHECK="$check" SERVER_AGENT_TEST_SCRIPT="$mutated" "$TESTS_DIR/server-agent-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep -m 1 '^     ' "$mutated.log" | cut -c 6-150)"
    fi
    rm -f -- "$mutated" "$mutated.log"
}

run_mutants() {
    local count=0
    local judge='"$SHELL_PROGRAM" -p "$INSTALLER" "$stage" || exit 1' logs='"$SHELL_PROGRAM" -p "$LOGS_SCRIPT" || exit 1' files='"$INSTALLER" "$LOGS_SCRIPT" "$ISSUER"; do'
    local code="grep -qxF 'Verify return code: 0 (ok)' <<<\"\$answer\"" peer='grep -qxF "Verified peername: $GATEWAY_NAME" <<<"$answer"'
    run_mutant name_unchecked names 'if [[ ! $agent_id =~ $NAME_RE ]] ||' 'if false ||'
    run_mutant localhost_taken names '|| [ "${agent_id,,}" = localhost ]' ''
    run_mutant whole_name_kept names '"${host_name%%.*}"' '"$host_name"'
    run_mutant id_ignored names 'if [ -n "$id_given" ]; then' 'if false; then'
    run_mutant arguments_unchecked arguments 'elif [ $# -ne 1 ]; then' 'elif false; then'
    run_mutant stage_text_unchecked arguments '[[ $stage =~ $PATH_RE ]] ||' 'true ||'
    run_mutant no_root arguments '[ "$(id -u)" -eq 0 ] ||' 'true ||'
    run_mutant not_installed machine 'if [ -L "$DONE_FILE" ] || [ ! -f "$DONE_FILE" ]; then' 'if false; then'
    run_mutant agent_present machine 'if is_present "$AGENT_SETTINGS"; then' 'if false; then'
    run_mutant scripts_unchecked scripts 'check_scripts ||' 'true ||'
    run_mutant installer_unchecked scripts "$files" '"$LOGS_SCRIPT" "$ISSUER"; do'
    run_mutant logs_script_unchecked scripts "$files" '"$INSTALLER" "$ISSUER"; do'
    run_mutant issuer_unchecked scripts "$files" '"$INSTALLER" "$LOGS_SCRIPT"; do'
    run_mutant agent_dir_unchecked scripts '&& refuse_unsafe_directory "$AGENT_DIR" || return 1' '|| return 1'
    run_mutant parents_unchecked scripts $'        refuse_unsafe_directory "$path" || return 1\n' ''
    run_mutant ledger_unread ledger $'choose_id\ncheck_ledger\n' $'choose_id\n'
    run_mutant ledger_by_its_beginning ledger '($3 "") == (id "")' 'index($3, id) == 1'
    run_mutant ledger_as_numbers ledger '($3 "") == (id "")' '$3 == id'
    run_mutant ledger_any_tenant ledger '($2 "") == (tenant "") && ' ''
    run_mutant ledger_link_followed ledger 'refuse_unsafe_destination "$LEDGER" ||' 'true ||'
    run_mutant ledger_cut_accepted ledger 'if [ -s "$LEDGER" ] && [ -n "$(tail -c 1 "$LEDGER")" ]; then' 'if false; then'
    run_mutant gateway_unchecked gateway 'gateway_answers || refuse' 'true || refuse'
    run_mutant gateway_open_port gateway "$code && $peer" 'grep -q "^CONNECTED" <<<"$answer"'
    run_mutant gateway_code_dropped gateway "$code && " ''
    run_mutant gateway_peer_dropped gateway " && $peer" ''
    run_mutant gateway_by_exit_code gateway "| tr '\\0' '?')\" || true" "| tr '\\0' '?')\" || return 1"
    run_mutant gateway_name_unasked gateway '-verify_hostname "$GATEWAY_NAME" ' ''
    run_mutant gateway_return_error_dropped pinned ' -verify_return_error </dev/null' ' </dev/null'
    run_mutant gateway_for_ever pinned 'readonly GATEWAY_SECONDS=5' 'readonly GATEWAY_SECONDS=5000'
    run_mutant stage_not_judged stage "$judge" 'true'
    run_mutant stage_judged_after stage "$judge" $'work="$(mktemp -d "$RUN_DIR/work.XXXXXXXX")"\nissue_identity || exit 1\n'"$judge"
    run_mutant logs_before_the_agent first $'phase=install\n' $'phase=install\n"$SHELL_PROGRAM" -p "$LOGS_SCRIPT"\n'
    run_mutant bundle_is_the_directory first '"$agent_id" "$work/bundle" "$RELAY_ADDRESS"' '"$agent_id" "$work" "$RELAY_ADDRESS"'
    run_mutant logs_forgotten first "$logs" 'true'
    run_mutant logs_unannounced first 'say "this server becomes' 'true "this server becomes'
    run_mutant digest_unchecked failures 'if [[ ! $digest =~ $DIGEST_RE ]]; then' 'if false; then'
    run_mutant issue_failure_ignored failures 'issue_identity || exit 1' 'issue_identity || true'
    run_mutant install_failure_ignored failures 'install_agent || exit 1' 'install_agent || true'
    run_mutant logs_failure_ignored failures "$logs" "${logs% exit 1} true"
    run_mutant trap_dropped failures $'trap finish EXIT\n' $'\n'
    run_mutant signals_ignored failures "trap 'exit 1' INT" "trap '' INT"
    run_mutant bundle_left failures '&& ! rm -rf --one-file-system -- "$work"; then' '&& false; then'
    run_mutant fingerprint_said failures 'serials="$(issued_serials)" || say' 'serials="\"$(printf "f%.0s" {1..64})\"" || say'
    run_mutant revoked_after_the_logs failures 'stage | issue | install)' 'stage | issue | install | logs)'
    run_mutant revoked_after_the_store failures $'phase=store\n' $'phase=issue\n'
    run_mutant good_install_revoked failures ' && : >"$work/installed")' ')'
    run_mutant cut_install_kept failures ' && : >"$work/installed")' '; : >"$work/installed")'
    run_mutant store_unread store 'store_has_events || exit 1' 'true'
    run_mutant store_failure_ignored store 'store_has_events || exit 1' 'store_has_events || true'
    run_mutant store_for_ever store 'readonly STORE_TRIES=24' 'readonly STORE_TRIES=24000'
    run_mutant store_text_believed store '=~ ^[1-9][0-9]*$ ]]' '=~ [1-9] ]]'
    run_mutant store_zero_believed store '=~ ^[1-9][0-9]*$ ]]' '=~ ^[0-9]+$ ]]'
    run_mutant store_other_column store '\`@timestamp\` > now()' '\`event.ingested\` > now()'
    run_mutant store_any_agent store "AND \\\`agent.id\\\` = '\$agent_id' " ''
    run_mutant environment_kept caller 'exec /usr/bin/env -i ' 'exec /usr/bin/env '
    run_mutant lock_dropped lock '"$FLOCK_PROGRAM" -n "$lock_fd" ||' 'true ||'
    run_mutant lock_link_followed lock 'if [ -L "$LOCK_FILE" ] || [ ! -f "$LOCK_FILE" ] ||' 'if false &&'
    run_mutant lock_directory_unchecked lock 'if [ -L "$RUN_DIR" ] || [ ! -d "$RUN_DIR" ] ||' 'if false &&'
    run_mutant dead_run_left lock '-exec rm -rf --one-file-system -- {} + ||' '-exec true {} + ||'
    run_mutant root_unchecked pinned $'    refuse_unsafe_directory / || return 1\n' ''
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
