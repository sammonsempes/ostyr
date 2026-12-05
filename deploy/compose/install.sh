#!/bin/bash -p
# Usage: sudo deploy/compose/install.sh <public-host> [--show-credentials]      (root, on a fresh Ubuntu 24.04 host with Docker)
# One first run: init.sh, build.sh, docker compose up -d, wait until every service is running (healthy where it has a check) or completed, create the first
# administrator in Zitadel through the instance machine key (a one-shot container) and print the web URL, the CA file to trust and where the credentials were written
# (secrets/admin-credentials, root 0600).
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
readonly PASSKEY_PORT=9445
readonly PASSKEY_PROFILE=passkey
readonly PASSKEY_SERVICE=passkeyenrol
readonly PASSKEY_RP_FILE="$SECRETS_DIR/passkey-rp/passkey-rp.yaml"
readonly ADMIN_USER=admin
readonly ADMIN_SERVICE=zitadeladmin
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly ADMIN_WORK_DIR="$SECRETS_DIR/admin-work"
readonly ADMIN_WORK_FILE="$ADMIN_WORK_DIR/credentials"
readonly ADMIN_WORK_UID=65532
readonly STAGED_CREDENTIALS="$SECRETS_DIR/.admin-credentials.new"
readonly READY_ATTEMPTS=150
readonly READY_PAUSE_SECONDS=2
readonly STABLE_PAUSE_SECONDS=5
readonly COMPLETED_SERVICES=(natsinit chschema)
readonly RUNNING_SERVICES=(postgres platform web playbooks nats gateway relay clickhouse siem metrics metricalerts detection certs)
readonly SHOW_FLAG=--show-credentials
readonly WORK_FINISHED_RE=$'^state: finished\nuser: admin\npassphrase: Aa1![0-9a-f]{48}\nsecret [A-Z2-7]{32}$'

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

profile_arguments=()
extra_services=()

compose() {
    (cd "$COMPOSE_DIR" && clean "$DOCKER" compose "${profile_arguments[@]}" "$@")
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
    echo "credentials_file: $CREDENTIALS_FILE (root 0600: passphrase and TOTP secret)"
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

check_admin_files() {
    if [ -e "$CREDENTIALS_FILE" ] || [ -L "$CREDENTIALS_FILE" ]; then
        if grep -qx 'secret .*' "$CREDENTIALS_FILE" 2>/dev/null && grep -q '^passphrase: ' "$CREDENTIALS_FILE" 2>/dev/null; then
            fail "$CREDENTIALS_FILE exists but the install did not finish: it holds a complete credential set, so the account exists: keep the file, check that you can sign in with it, then see the README (recovery)"
        fi
        fail "$CREDENTIALS_FILE exists but the install did not finish: it is partial, the account may not exist: see the README (recovery) before removing anything"
    fi
    if [ -e "$ADMIN_WORK_FILE" ] || [ -L "$ADMIN_WORK_FILE" ]; then
        if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then
            fail "$ADMIN_WORK_FILE shows an administrator creation that did not finish: the account may exist in Zitadel: see the README (recovery) before removing anything"
        fi
    fi
}

check_admin_files

[ -x "$DOCKER" ] && [ -x "$CURL" ] || fail "docker and curl must be installed (apt install docker.io docker-compose-v2 curl)"

ROOT_HOME="$(getent passwd 0 | cut -d: -f6)"
readonly ROOT_HOME
[ -n "$ROOT_HOME" ] && [ -d "$ROOT_HOME" ] || fail "root has no home directory"
clean "$DOCKER" compose version >/dev/null 2>&1 || fail "the docker compose plugin is missing (apt install docker-compose-v2)"

run_init() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/init.sh" "$PUBLIC_HOST"
}

detect_passkey() {
    if [ -f "$PASSKEY_RP_FILE" ] && [ ! -L "$PASSKEY_RP_FILE" ]; then
        profile_arguments=(--profile "$PASSKEY_PROFILE")
        extra_services=("$PASSKEY_SERVICE")
    else
        echo "install: the passkey enrolment service is off: an IPv4 address has no WebAuthn relying party id, use a DNS name to turn it on"
    fi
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
    for service in "${RUNNING_SERVICES[@]}" "${extra_services[@]}"; do
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
        [ -z "${health:-}" ] || [ "${health:-}" = healthy ] || return 1
    done
    for service in "${COMPLETED_SERVICES[@]}"; do
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = exited ] && [ "$code" = 0 ] || return 1
    done
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$API_PORT:127.0.0.1" "https://$PUBLIC_HOST:$API_PORT/health" >/dev/null || return 1
    [ "${#extra_services[@]}" -eq 0 ] || clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$PASSKEY_PORT:127.0.0.1" "https://$PUBLIC_HOST:$PASSKEY_PORT/enrol" >/dev/null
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

finalize_credentials() {
    local content
    if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(stat -c %a:%h "$ADMIN_WORK_FILE")" != 600:1 ]; then
        echo "install: $ADMIN_WORK_FILE is not a regular file of mode 600 with one link" >&2
        return 1
    fi
    content="$(cat "$ADMIN_WORK_FILE")"
    if [[ ! $content =~ $WORK_FINISHED_RE ]]; then
        echo "install: $ADMIN_WORK_FILE does not hold a finished credential set: see the README (recovery)" >&2
        return 1
    fi
    rm -f "$STAGED_CREDENTIALS" && printf '%s\n' "$content" | grep -v '^state: ' >"$STAGED_CREDENTIALS" && chmod 0600 "$STAGED_CREDENTIALS" \
        && mv -f "$STAGED_CREDENTIALS" "$CREDENTIALS_FILE" || return 1
    rm -rf "$ADMIN_WORK_DIR"
}

bootstrap_admin() {
    if [ ! -f "$ADMIN_WORK_FILE" ]; then
        rm -rf "$ADMIN_WORK_DIR"
        install -d -m 0700 -o "$ADMIN_WORK_UID" -g "$ADMIN_WORK_UID" "$ADMIN_WORK_DIR" || return 1
        compose run --rm -T --no-deps "$ADMIN_SERVICE" /bin/sh "$ADMIN_SCRIPT" create || return 1
    fi
    finalize_credentials
}

step init run_init
detect_passkey
step build run_build
step up compose up -d
step wait-healthy wait_ready
step bootstrap-admin bootstrap_admin
printf 'host: %s\ndate: %s\n' "$PUBLIC_HOST" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$DONE_FILE"
chmod 0600 "$DONE_FILE"
echo "install: done"
show_summary
