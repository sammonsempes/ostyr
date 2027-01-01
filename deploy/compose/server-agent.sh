#!/bin/bash -p
# Usage: sudo deploy/compose/server-agent.sh <stage> [--id <name>]      (root, on the server that runs Ostyr, once install.sh has ended; <stage> is what deploy/agent-linux/build.sh made)
# Gives this server an agent of its own, like the other machines: judges the stage, issues an identity of the tenant default, installs the agent, collects the logs of every container and
# waits until the store holds an event of it. The name is the first label of the host name unless --id gives one; a name that was already issued is refused.
# A failure names its step and what to do next. Nothing that was installed is removed, and no identity is left without its serial (it is read in secrets/issued-agents).
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_SERVER_AGENT_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_SERVER_AGENT_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 077
ulimit -c 0

readonly USAGE="usage: server-agent.sh <absolute path of the stage> [--id <name>]"
readonly TENANT=default
readonly REPO_DIR="${COMPOSE_DIR%/*/*}"
readonly AGENT_DIR="$REPO_DIR/deploy/agent-linux"
readonly INSTALLER="$AGENT_DIR/install.sh"
readonly LOGS_SCRIPT="$AGENT_DIR/docker-logs.sh"
readonly ISSUER="$COMPOSE_DIR/issue-agent.sh"
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly DONE_FILE="$SECRETS_DIR/install-done"
readonly LEDGER="$SECRETS_DIR/issued-agents"
readonly CA_FILE="$SECRETS_DIR/ca.crt"
readonly REVOKED_FILE="$COMPOSE_DIR/config/revoked.yaml"
readonly REMOVAL="docs/quickstart.md, section 6, \"The agent of the server itself\""
readonly AGENT_SETTINGS=/etc/ostyr/agent.yaml
readonly HOST_NAME_FILE=/proc/sys/kernel/hostname
readonly RUN_DIR=/run/ostyr-server-agent
readonly LOCK_FILE="$RUN_DIR/lock"
readonly SHELL_PROGRAM=/bin/bash
readonly DOCKER=/usr/bin/docker
readonly OPENSSL=/usr/bin/openssl
readonly TIMEOUT_BIN=/usr/bin/timeout
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly RELAY_ADDRESS=127.0.0.1
readonly RELAY_PORT=7443
readonly GATEWAY_NAME=gateway
readonly GATEWAY_SECONDS=5
readonly GATEWAY_BYTES=65536
readonly STORE_TRIES=24
readonly STORE_PAUSE_SECONDS=5
readonly STORE_SECONDS=300
readonly KILL_SECONDS=10
readonly HOST_NAME_BYTES=256
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly DIGEST_RE='^[0-9a-f]{64}$'
readonly HOST_LINE_RE='^host: ([A-Za-z0-9][A-Za-z0-9.-]{0,252})$'
phase=refusals
work=""
agent_id=""

say() {
    echo "server-agent: $1" >&2
}

fail() {
    say "$1"
    exit 1
}

refuse() {
    fail "refused: $1. Nothing was changed."
}

# The serials that the ledger holds for this name, whole fields compared as text (awk reads 1e3 and 1000 as one number).
issued_serials() {
    if [ -e "$LEDGER" ]; then
        awk -v tenant="$TENANT" -v id="$agent_id" '($2 "") == (tenant "") && ($3 "") == (id "") { printf "%s\"%s\"", separator, $1; separator = ", " }' "$LEDGER"
    fi
}

tell_revocation() {
    cat >&2 <<TEXT
server-agent: the identity $agent_id was issued, and its private key is gone from $RUN_DIR: the same command cannot be run again, whatever a line above says. Do this:
  1. Add its serial to the list of $REVOKED_FILE, and keep those already there:
     revoked_serials: [$1]
  2. Remove the files of the agent: $REMOVAL.
  3. Correct the cause named above, then run the command with another name:
     sudo $COMPOSE_DIR/server-agent.sh $stage --id <new name>
TEXT
}

tell_what_to_do() {
    local serials=""
    case "$phase" in
    stage | issue | install)
        serials="$(issued_serials)" || say "$LEDGER cannot be read: look there for the name $agent_id before you go on"
        if [ -n "$serials" ]; then
            say "stopped at the step $phase"
            tell_revocation "$serials"
        else
            say "stopped at the step $phase. No identity was issued: correct the cause named above, then run the same command again."
        fi
        ;;
    logs)
        say "stopped at the step logs. The agent $agent_id works and stays, only the logs of the containers are missing. There is nothing to revoke. Run this, again if needed:"
        echo "  sudo /bin/bash -p $LOGS_SCRIPT" >&2
        ;;
    store)
        say "the agent $agent_id is installed and stays, but none of its events was read in the store. There is nothing to revoke. Look at $hosts_page in some minutes, then at:"
        echo "  sudo journalctl -u ostyr-agent-linux -n 50" >&2
        echo "  cd $COMPOSE_DIR && sudo docker compose logs --tail 50 gateway" >&2
        ;;
    esac
}

# A signal is served once the running step has ended: the mark tells an installation that ended well from one that was cut.
finish() {
    local status=$?
    trap '' INT TERM HUP PIPE QUIT
    set +e
    if [ "$phase" = install ] && [ -e "$work/installed" ]; then phase=logs; fi
    if [ -n "$work" ] && ! rm -rf --one-file-system -- "$work"; then say "$work could not be removed and holds a private key: remove it"; fi
    if [ "$status" -ne 0 ]; then tell_what_to_do; fi
}
trap finish EXIT
trap 'exit 1' INT TERM HUP PIPE QUIT

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "server-agent: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "server-agent: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "server-agent: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "server-agent: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

require_present() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        say "$1 is missing"
        return 1
    fi
}

is_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

check_scripts() {
    local path="" part
    local -a parts
    if [[ ! $COMPOSE_DIR =~ $PATH_RE ]]; then
        say "the path of this directory must hold only letters, digits, '.', '_', '-' and '/': it is printed in commands to paste"
        return 1
    fi
    refuse_unsafe_directory / || return 1
    IFS=/ read -r -a parts <<<"${COMPOSE_DIR#/}"
    for part in "${parts[@]}"; do
        path="$path/$part"
        refuse_unsafe_directory "$path" || return 1
    done
    require_present "$AGENT_DIR" && refuse_unsafe_directory "$AGENT_DIR" || return 1
    for path in "$INSTALLER" "$LOGS_SCRIPT" "$ISSUER"; do
        require_present "$path" && refuse_unsafe_destination "$path" || return 1
    done
}

take_lock() {
    if ! is_present "$RUN_DIR"; then mkdir -m 0700 -- "$RUN_DIR" 2>/dev/null || true; fi
    if [ -L "$RUN_DIR" ] || [ ! -d "$RUN_DIR" ] || [ "$(stat -c %u:%a "$RUN_DIR")" != 0:700 ]; then
        refuse "$RUN_DIR is not a directory of root with mode 700"
    fi
    if ! is_present "$LOCK_FILE"; then : >>"$LOCK_FILE"; fi
    if [ -L "$LOCK_FILE" ] || [ ! -f "$LOCK_FILE" ] || [ "$(stat -c %u:%a:%h "$LOCK_FILE")" != 0:600:1 ]; then
        refuse "$LOCK_FILE is not a file of root with mode 600 and one link"
    fi
    exec {lock_fd}>>"$LOCK_FILE"
    "$FLOCK_PROGRAM" -n "$lock_fd" || refuse "another server-agent.sh is running"
    find "$RUN_DIR" -mindepth 1 -maxdepth 1 ! -name lock -exec rm -rf --one-file-system -- {} + || refuse "what an interrupted run left in $RUN_DIR cannot be removed"
}

choose_id() {
    local host_name
    if [ -n "$id_given" ]; then
        agent_id="$id_argument"
    else
        host_name="$(head -c "$HOST_NAME_BYTES" "$HOST_NAME_FILE" | tr '\0' '?')" || refuse "the name of this machine cannot be read: give one with --id <name>"
        agent_id="${host_name%%.*}"
    fi
    if [[ ! $agent_id =~ $NAME_RE ]] || [ "${agent_id,,}" = localhost ]; then
        agent_id=""
        refuse "the name must be 1 to 64 letters, digits, '_' and '-', begin with a letter or a digit and not be localhost: give one with --id <name>"
    fi
}

check_ledger() {
    local serials
    is_present "$LEDGER" || return 0
    refuse_unsafe_destination "$LEDGER" || refuse "the list of the issued identities cannot be trusted"
    if [ -s "$LEDGER" ] && [ -n "$(tail -c 1 "$LEDGER")" ]; then refuse "the last line of $LEDGER is cut: end it with a line break, or the next serial is lost"; fi
    serials="$(issued_serials)" || refuse "$LEDGER cannot be read"
    if [ -n "$serials" ]; then
        cat >&2 <<TEXT
server-agent: refused: the name $agent_id was already issued, with the serial $serials. Nothing was changed.
  If it is another machine, choose another name:
     sudo $COMPOSE_DIR/server-agent.sh $stage --id <new name>
  If it was this machine (a restored server too), first add the serial to the list of $REVOKED_FILE, and keep those already there:
     revoked_serials: [$serials]
  then run the command above.
TEXT
        exit 1
    fi
}

# The gateway refuses a client without a certificate, so the exit code says nothing. An open port proves only Docker's proxy, and the first line alone is also printed when no certificate came.
gateway_answers() {
    local answer
    answer="$("$TIMEOUT_BIN" --kill-after="$GATEWAY_SECONDS" "$GATEWAY_SECONDS" "$OPENSSL" s_client -connect "$RELAY_ADDRESS:$RELAY_PORT" -tls1_3 -servername "$GATEWAY_NAME" \
        -verify_hostname "$GATEWAY_NAME" -CAfile "$CA_FILE" -verify_return_error </dev/null 2>&1 | head -c "$GATEWAY_BYTES" | tr '\0' '?')" || true
    grep -qxF 'Verify return code: 0 (ok)' <<<"$answer" && grep -qxF "Verified peername: $GATEWAY_NAME" <<<"$answer"
}

issue_identity() {
    local output
    output="$("$SHELL_PROGRAM" -p "$ISSUER" "$TENANT" "$agent_id" "$work/bundle" "$RELAY_ADDRESS")" || return 1
    digest="$(sed -n 's/^manifest_digest: //p' <<<"$output")"
    if [[ ! $digest =~ $DIGEST_RE ]]; then
        say "issue-agent.sh printed no manifest digest, or more than one"
        return 1
    fi
}

install_agent() {
    ("$SHELL_PROGRAM" -p "$INSTALLER" "$stage" "$work/bundle" "$digest" && : >"$work/installed")
}

# The statement travels on the standard input: no file has to be readable by the user of the container.
store_script() {
    printf 'query=%q\ntries=%q\npause=%q\n' "SELECT count() FROM events WHERE tenant = '$TENANT' AND \`agent.id\` = '$agent_id' AND \`@timestamp\` > now() - INTERVAL 15 MINUTE" \
        "$STORE_TRIES" "$STORE_PAUSE_SECONDS"
    cat <<'SCRIPT'
set -euo pipefail
umask 077
printf 'http_user=schema\nhttp_password=%s\nauth_no_challenge=on\nca_certificate=/run/secrets/pg_ca\n' "$(cat /run/secrets/clickhouse_schema_password)" >/tmp/wgetrc
export WGETRC=/tmp/wgetrc
for ((i = 0; i < tries; i++)); do
    answer="$(timeout 5 wget --no-proxy --quiet --tries=1 --output-document=- --post-data="$query" 'https://clickhouse:8443/?database=ostyr')" || answer=""
    if [[ $answer =~ ^[1-9][0-9]*$ ]]; then
        exit 0
    fi
    sleep "$pause"
done
exit 1
SCRIPT
}

store_has_events() {
    store_script | "$TIMEOUT_BIN" --foreground --kill-after="$KILL_SECONDS" "$STORE_SECONDS" "$DOCKER" compose run --rm --no-deps -T --entrypoint /bin/bash chschema -s
}

[ "$(id -u)" -eq 0 ] || refuse "run as root"
id_given=""
id_argument=""
if [ $# -eq 3 ] && [ "$2" = --id ]; then
    id_given=1
    id_argument="$3"
elif [ $# -ne 1 ]; then
    refuse "$USAGE"
fi
stage="${1:-}"
readonly id_given id_argument stage
[[ $stage =~ $PATH_RE ]] || refuse "$USAGE (letters, digits, '.', '_', '-' and '/')"

check_scripts || refuse "another user could change what root runs here"
take_lock
if [ -L "$DONE_FILE" ] || [ ! -f "$DONE_FILE" ]; then refuse "Ostyr is not installed here ($DONE_FILE is missing): run install.sh first"; fi
if is_present "$AGENT_SETTINGS"; then
    refuse "this machine already has an agent ($AGENT_SETTINGS). If only the logs of the containers are missing: sudo /bin/bash -p $LOGS_SCRIPT. If its installation was cut: $REMOVAL, then this command with --id <new name>"
fi
choose_id
check_ledger
gateway_answers || refuse "the gateway of this installation does not answer on $RELAY_ADDRESS:$RELAY_PORT (in deploy/compose: sudo docker compose ps gateway relay)"
hosts_page="https://<server-name>:9443/hosts"
if [[ "$(head -n 1 "$DONE_FILE")" =~ $HOST_LINE_RE ]]; then hosts_page="https://${BASH_REMATCH[1]}:9443/hosts"; fi
readonly agent_id hosts_page

say "this server becomes the machine $agent_id. The logs of all its containers are read and kept 90 days, those of your own applications too."
say "To switch the logs off later: docker_logs.enabled: false in /etc/ostyr/linux.yaml."

phase=stage
"$SHELL_PROGRAM" -p "$INSTALLER" "$stage" || exit 1
phase=issue
work="$(mktemp -d "$RUN_DIR/work.XXXXXXXX")"
readonly work
digest=""
issue_identity || exit 1
phase=install
install_agent || exit 1
phase=logs
"$SHELL_PROGRAM" -p "$LOGS_SCRIPT" || exit 1
phase=store
say "the agent runs. Waiting for its first events in the store, 5 minutes at most."
store_has_events || exit 1
phase=connected
echo "server_agent: $agent_id"
echo "The agent of this server is connected: $hosts_page"
