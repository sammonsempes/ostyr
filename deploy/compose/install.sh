#!/bin/bash -p
# Usage: sudo deploy/compose/install.sh <public-host> [--show-credentials]      (root, on a fresh Ubuntu 24.04 host with Docker)
# One first run: init.sh, build.sh, docker compose up -d, wait until every service is running (healthy where it has a check) or completed, bootstrap the first
# administrator and print the web URL, the CA file to trust and where the credentials were written (secrets/admin-credentials, root 0600).
# The passphrase and the TOTP secret reach the terminal only with --show-credentials. A rerun on an installed stack changes nothing and says so.
set -euo pipefail
PATH=/usr/bin:/bin
source_path="${BASH_SOURCE[0]}"
SELF="$(cd "${source_path%/*}/" && pwd -P)/${source_path##*/}"
readonly SELF
if [ "${OSTYR_INSTALL_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_INSTALL_CLEAN=1 /bin/bash -p "$SELF" "$@"
fi
export LC_ALL=C
umask 077
ulimit -c 0

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly COMPOSE_DIR
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly CREDENTIALS_FILE="$SECRETS_DIR/admin-credentials"
readonly DONE_FILE="$SECRETS_DIR/install-done"
readonly BASH_BIN=/bin/bash
readonly DOCKER=/usr/bin/docker
readonly CURL=/usr/bin/curl
readonly ENV_BIN=/usr/bin/env
readonly HOST_RE='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
readonly WEB_PORT=9443
readonly API_PORT=8443
readonly ADMIN_USER=admin
readonly PASSPHRASE_BYTES=24
readonly READY_ATTEMPTS=150
readonly READY_PAUSE_SECONDS=2
readonly STABLE_PAUSE_SECONDS=5
readonly COMPLETED_SERVICES=(natsinit chschema)
readonly RUNNING_SERVICES=(postgres platform web playbooks nats gateway relay clickhouse siem metrics metricalerts detection)
readonly SHOW_FLAG=--show-credentials
readonly BOOTSTRAP_OUTPUT_RE=$'^secret [A-Z2-7]{32}\nbackup ([A-Z2-7]{16} ){9}[A-Z2-7]{16}$'
readonly ERROR_TEXT_BYTES=200

fail() {
    echo "install: $1" >&2
    exit 1
}

readonly ALLOWED_ENVIRONMENT=" PATH HOME LC_ALL OSTYR_INSTALL_CLEAN PWD OLDPWD SHLVL _ "
for exported_name in $(compgen -e); do
    [[ $ALLOWED_ENVIRONMENT == *" $exported_name "* ]] || fail "the environment holds $exported_name after the clean restart: refusing to go on"
done

[ $# -ge 1 ] && [ $# -le 2 ] || fail "usage: install.sh <public-host> [$SHOW_FLAG]"
readonly PUBLIC_HOST="$1"
show_credentials=0
if [ $# -eq 2 ]; then
    [ "$2" = "$SHOW_FLAG" ] || fail "usage: install.sh <public-host> [$SHOW_FLAG]"
    show_credentials=1
fi
readonly show_credentials
[ "$(id -u)" -eq 0 ] || fail "run as root"
if [[ ! $PUBLIC_HOST =~ $HOST_RE ]]; then
    fail "the public host must be a DNS name or an IPv4 address of letters, digits, '.' and '-', not starting or ending with '-' (253 characters at most)"
fi

clean() {
    "$ENV_BIN" -i PATH=/usr/bin:/bin HOME="$ROOT_HOME" "$@"
}

compose() {
    (cd "$COMPOSE_DIR" && clean "$DOCKER" compose "$@")
}

step() {
    local name="$1"
    shift
    echo "install: step $name"
    "$@" || fail "step $name failed"
}

show_summary() {
    echo "web: https://$PUBLIC_HOST:$WEB_PORT/login"
    echo "ca_file_to_trust: $SECRETS_DIR/ca.crt"
    echo "admin_user: $ADMIN_USER"
    echo "credentials_file: $CREDENTIALS_FILE (root 0600: passphrase, TOTP secret and ten backup codes)"
    if [ "$show_credentials" -eq 1 ]; then
        cat "$CREDENTIALS_FILE"
    fi
}

if [ -e "$DONE_FILE" ] || [ -L "$DONE_FILE" ]; then
    if [ -L "$DONE_FILE" ] || [ ! -f "$DONE_FILE" ] || [ "$(stat -c %u:%a:%h "$DONE_FILE")" != 0:600:1 ]; then
        fail "$DONE_FILE must be a regular file owned by root, mode 600, with one link"
    fi
    [ "$(head -n 1 "$DONE_FILE")" = "host: $PUBLIC_HOST" ] || fail "this stack was installed for another public host ($(head -n 1 "$DONE_FILE")): nothing was changed"
    echo "install: already installed for $PUBLIC_HOST, nothing changed"
    show_summary
    exit 0
fi

[ -x "$DOCKER" ] && [ -x "$CURL" ] || fail "docker and curl must be installed (apt install docker.io docker-compose-v2 curl)"

ROOT_HOME="$(getent passwd 0 | cut -d: -f6)"
readonly ROOT_HOME
[ -n "$ROOT_HOME" ] && [ -d "$ROOT_HOME" ] || fail "root has no home directory"
clean "$DOCKER" compose version >/dev/null 2>&1 || fail "the docker compose plugin is missing (apt install docker-compose-v2)"

run_init() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/init.sh" "$PUBLIC_HOST"
}

run_build() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/build.sh" >/dev/null
}

service_line() {
    local service="$1" states="$2"
    grep -m 1 "^$service " <<<"$states" || echo "$service missing"
}

all_ready() {
    local states service name state code health
    states="$(compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}} {{.Health}}')" || return 1
    for service in "${RUNNING_SERVICES[@]}"; do
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
        [ -z "${health:-}" ] || [ "${health:-}" = healthy ] || return 1
    done
    for service in "${COMPLETED_SERVICES[@]}"; do
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = exited ] && [ "$code" = 0 ] || return 1
    done
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$API_PORT:127.0.0.1" "https://$PUBLIC_HOST:$API_PORT/health" >/dev/null
}

wait_ready() {
    local _attempt stable=0
    for _attempt in $(seq 1 "$READY_ATTEMPTS"); do
        if all_ready; then
            if [ "$stable" -eq 1 ]; then
                return 0
            fi
            stable=1
            sleep "$STABLE_PAUSE_SECONDS"
        else
            stable=0
            sleep "$READY_PAUSE_SECONDS"
        fi
    done
    compose ps -a >&2 || true
    return 1
}

print_tool_error() {
    local line
    line="$(grep -m 1 '^error ' <<<"$1" || true)"
    line="${line//[^[:print:]]/}"
    if [ -n "$line" ] && [[ $line != *"$2"* ]]; then
        echo "install: ostyr-auth said: ${line:0:$ERROR_TEXT_BYTES}" >&2
    fi
}

bootstrap_admin() {
    local passphrase output
    if [ -e "$CREDENTIALS_FILE" ] || [ -L "$CREDENTIALS_FILE" ]; then
        if grep -qx 'secret .*' "$CREDENTIALS_FILE" 2>/dev/null && grep -q '^passphrase: ' "$CREDENTIALS_FILE" 2>/dev/null; then
            fail "$CREDENTIALS_FILE exists but the install did not finish: it holds a complete credential set, so the account exists: keep the file, check that you can sign in with it, then see the README (recovery)"
        fi
        fail "$CREDENTIALS_FILE exists but the install did not finish: it is partial, the account may not exist: see the README (recovery) before removing anything"
    fi
    passphrase="$(head -c "$PASSPHRASE_BYTES" /dev/urandom | od -An -tx1 | tr -d ' \n')"
    [ "${#passphrase}" -eq $((PASSPHRASE_BYTES * 2)) ] || fail "the passphrase could not be generated"
    output="$(printf 'bootstrap %s %s\n' "$ADMIN_USER" "$passphrase" | compose run --rm -T --no-deps platform /usr/local/bin/ostyr-auth \
        /var/lib/ostyr/accounts.json /var/lib/ostyr/audit-cli.log /run/secrets/store_key /etc/ostyr/compromised.txt)" || return 1
    if [[ $output == error\ *the\ store\ already\ holds\ accounts* ]]; then
        echo "install: the store already holds accounts: nothing was written, see the README (recovery)" >&2
        return 1
    fi
    if [[ ! $output =~ $BOOTSTRAP_OUTPUT_RE ]]; then
        print_tool_error "$output" "$passphrase"
        echo "install: ostyr-auth did not answer with a secret line then a backup line: nothing was written, see the README (recovery)" >&2
        return 1
    fi
    printf 'user: %s\npassphrase: %s\n%s\n' "$ADMIN_USER" "$passphrase" "$output" >"$CREDENTIALS_FILE" || return 1
    chmod 0600 "$CREDENTIALS_FILE"
}

step init run_init
step build run_build
step up compose up -d
step wait-healthy wait_ready
step bootstrap-admin bootstrap_admin
printf 'host: %s\ndate: %s\n' "$PUBLIC_HOST" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$DONE_FILE"
chmod 0600 "$DONE_FILE"
echo "install: done"
show_summary
