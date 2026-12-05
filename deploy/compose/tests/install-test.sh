#!/usr/bin/env bash
# Usage: deploy/compose/tests/install-test.sh            (as root: runs install.sh in a scratch directory under target/ against stub docker, curl, init.sh and build.sh)
#        deploy/compose/tests/install-test.sh mutants    (each mutated copy of install.sh must fail the check named for it)
# Checks the host grammar, the step order and names, the admin bootstrap (secret never on the terminal, never in an argument), the rerun and a failure in each step.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${INSTALL_TEST_SCRIPT:-$COMPOSE_DIR/install.sh}"
readonly GOOD_HOST=pc01.example
readonly TOTP_SECRET=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
readonly LONG_HOST_LENGTH=300
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/install.XXXXXX")"
    chmod 0755 "$work"
    work="$(cd "$work" && pwd -P)"
    mkdir "$work/compose"
    cat >"$work/docker-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
env >"$here/docker.env"
echo "docker $* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
fail="$(cat "$here/fail" 2>/dev/null || true)"
subcommand="$2"
[ "$2" != --profile ] || subcommand="$4"
case "$subcommand" in
    version) exit 0 ;;
    up)
        [ "$fail" != up ] || exit 1
        ;;
    ps)
        for service in postgres platform web playbooks nats gateway relay clickhouse siem metrics metricalerts detection certs; do
            state=running
            [ "$fail:$service" != wait:siem ] || state=restarting
            health=""
            [ "$service" != postgres ] || health=healthy
            echo "$service $state 0 $health"
        done
        echo "natsinit exited 0 "
        echo "chschema exited 0 "
        case "$*" in
            *"--profile passkey"*)
                pstate=running
                [ "$fail" != passkeywait ] || pstate=restarting
                echo "passkeyenrol $pstate 0 "
                ;;
        esac
        ;;
    run)
        work_dir="$here/compose/secrets/admin-work"
        [ "$fail" != bootstrap ] || exit 1
        [ "$fail" != exists ] || { echo "error: the user admin already exists in the tenant organisation but the credentials were not kept"; exit 1; }
        stat -c %a:%u "$work_dir" >"$here/workdir.stat" 2>/dev/null || true
        passphrase="Aa1!$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        mkdir -p "$work_dir"
        [ "$fail" != pending ] || { printf 'state: pending\nuser: admin\npassphrase: %s\n' "$passphrase" >"$work_dir/credentials"; exit 1; }
        [ "$fail" != badpass ] || { printf 'state: finished\nuser: admin\npassphrase: short\nsecret JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n' >"$work_dir/credentials"; exit 0; }
        [ "$fail" != latefail ] || { printf 'state: finished\nuser: admin\npassphrase: %s\nsecret JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n' "$passphrase" >"$work_dir/credentials"; exit 1; }
        [ "$fail" != badsecret ] || { printf 'state: finished\nuser: admin\npassphrase: %s\nsecret jbswy3dpehpk3pxp\n' "$passphrase" >"$work_dir/credentials"; exit 0; }
        [ "$fail" != shortfile ] || { printf 'state: finished\nuser: admin\n' >"$work_dir/credentials"; exit 0; }
        [ "$fail" != writecred ] || mkdir "$here/compose/secrets/.admin-credentials.new"
        printf 'state: finished\nuser: admin\npassphrase: %s\nsecret %s\n' "$passphrase" "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" >"$work_dir/credentials"
        echo "admin: created admin in the tenant organisation, with the administrator grant and a verified TOTP"
        ;;
esac
STUB
    cat >"$work/curl-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
{
    printf 'arg:%s\n' "$@"
    env
} >"$here/curl.log"
printf 'call:%s\n' "$*" >>"$here/curl-calls.log"
STUB
    cat >"$work/compose/init.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
env >"$here/init.env"
echo "init.sh $* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != init ] || exit 1
mkdir -p "$(dirname "$0")/secrets"
chmod 0700 "$(dirname "$0")/secrets"
touch "$(dirname "$0")/secrets/ca.crt"
if [ -e "$here/passkey" ]; then
    mkdir -p "$(dirname "$0")/secrets/passkey-rp"
    if [ "$(cat "$here/passkey")" = link ]; then
        ln -s /etc/hostname "$(dirname "$0")/secrets/passkey-rp/passkey-rp.yaml"
    else
        printf 'rp_id: pc01.example\n' >"$(dirname "$0")/secrets/passkey-rp/passkey-rp.yaml"
    fi
fi
STUB
    cat >"$work/compose/build.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "build.sh COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != build ] || exit 1
STUB
    chmod 0755 "$work/docker-stub" "$work/curl-stub" "$work/compose/init.sh" "$work/compose/build.sh"
    sed -e "s|^readonly DOCKER=/usr/bin/docker\$|readonly DOCKER=$work/docker-stub|" -e "s|^readonly CURL=/usr/bin/curl\$|readonly CURL=$work/curl-stub|" \
        -e 's|^readonly READY_ATTEMPTS=150$|readonly READY_ATTEMPTS=3|' -e 's|^readonly READY_PAUSE_SECONDS=2$|readonly READY_PAUSE_SECONDS=0|' \
        -e 's|^readonly STABLE_PAUSE_SECONDS=5$|readonly STABLE_PAUSE_SECONDS=0|' "$SCRIPT_UNDER_TEST" >"$work/compose/install.sh"
    chmod 0755 "$work/compose/install.sh"
    install="$work/compose/install.sh"
    secrets="$work/compose/secrets"
}

run_install() {
    COMPOSE_FILE=/hostile/compose.yaml http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 CURL_HOME=/hostile "$install" "$@" 2>&1
}

nothing_ran() {
    [[ ! -e "$work/calls.log" && ! -e "$secrets" ]]
}

refuses_hostile_hosts() {
    local ok=0 host long_host log
    long_host="$(head -c "$LONG_HOST_LENGTH" /dev/zero | tr '\0' a)"
    for host in -x --show-credentials 'a;b' $'a\nb' "$long_host" .a a. a- -a 'a b' 'a$(id)' ''; do
        log="$(run_install "$host")" && ok=1
        grep -qF 'the public host must be' <<<"$log" || ok=1
        nothing_ran || ok=1
    done
    log="$(run_install "$GOOD_HOST" a b)" && ok=1
    grep -qF 'usage: install.sh' <<<"$log" || ok=1
    log="$(run_install "$GOOD_HOST" --other)" && ok=1
    grep -qF 'usage: install.sh' <<<"$log" || ok=1
    nothing_ran || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_non_root() {
    local log
    log="$(setpriv --reuid 65534 --regid 65534 --clear-groups "$install" "$GOOD_HOST" 2>&1)" && return 1
    grep -qF 'install: run as root' <<<"$log"
}

happy_path() {
    local ok=0 log passphrase steps
    log="$(run_install "$GOOD_HOST")" || ok=1
    steps="$(grep '^install: step' <<<"$log" | tr '\n' ' ')"
    [[ "$steps" == "install: step init install: step build install: step up install: step wait-healthy install: step bootstrap-admin " ]] || ok=1
    grep -qx "web: https://$GOOD_HOST:9443/login" <<<"$log" || ok=1
    grep -qx "ca_file_to_trust: $secrets/ca.crt" <<<"$log" || ok=1
    grep -qx "credentials_file: $secrets/admin-credentials (root 0600: passphrase and TOTP secret)" <<<"$log" || ok=1
    passphrase="$(sed -n 's/^passphrase: //p' "$secrets/admin-credentials")"
    [[ "$passphrase" =~ ^Aa1![0-9a-f]{48}$ ]] || ok=1
    ! grep -qF "$passphrase" <<<"$log" || ok=1
    ! grep -qF "$TOTP_SECRET" <<<"$log" || ok=1
    ! grep -qF "$passphrase" "$work/calls.log" || ok=1
    grep -qF -- 'run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh create' "$work/calls.log" || ok=1
    ! grep -qF 'ostyr-auth' "$work/calls.log" || ok=1
    grep -qF "init.sh $GOOD_HOST" "$work/calls.log" || ok=1
    grep -qF 'build.sh' "$work/calls.log" || ok=1
    ! grep -v 'COMPOSE_FILE=unset$' "$work/calls.log" || ok=1
    ! grep -qE '^(OSTYR_INSTALL_CLEAN|LC_ALL)=' "$work/curl.log" "$work/init.env" "$work/docker.env" || ok=1
    [[ "$(stat -c %u:%a:%h "$secrets/admin-credentials")" == 0:600:1 ]] || ok=1
    [[ "$(wc -l <"$secrets/admin-credentials")" -eq 3 ]] || ok=1
    grep -qxF 'user: admin' "$secrets/admin-credentials" || ok=1
    ! grep -q '^state' "$secrets/admin-credentials" || ok=1
    grep -qxF "secret $TOTP_SECRET" "$secrets/admin-credentials" || ok=1
    [[ ! -e "$secrets/admin-work" && ! -e "$secrets/.admin-credentials.new" ]] || ok=1
    [[ "$(cat "$work/workdir.stat")" == 700:65532 ]] || ok=1
    [[ "$(stat -c %u:%a:%h "$secrets/install-done")" == 0:600:1 ]] || ok=1
    [[ "$(head -n 1 "$secrets/install-done")" == "host: $GOOD_HOST" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

rerun_changes_nothing() {
    local ok=0 before log
    run_install "$GOOD_HOST" >/dev/null || return 1
    before="$(cksum "$work/calls.log" "$secrets/admin-credentials" "$secrets/install-done" "$secrets/ca.crt")"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qF "install: already installed for $GOOD_HOST, nothing changed" <<<"$log" || ok=1
    grep -qx "web: https://$GOOD_HOST:9443/login" <<<"$log" || ok=1
    [[ "$(cksum "$work/calls.log" "$secrets/admin-credentials" "$secrets/install-done" "$secrets/ca.crt")" == "$before" ]] || ok=1
    log="$(run_install other.example)" && ok=1
    grep -qF 'installed for another public host (host: pc01.example)' <<<"$log" || ok=1
    [[ "$(cksum "$work/calls.log" "$secrets/admin-credentials" "$secrets/install-done" "$secrets/ca.crt")" == "$before" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

shows_credentials_on_request() {
    local ok=0 log
    log="$(run_install "$GOOD_HOST" --show-credentials)" || ok=1
    grep -qxF "passphrase: $(sed -n 's/^passphrase: //p' "$secrets/admin-credentials")" <<<"$log" || ok=1
    grep -qxF "secret $TOTP_SECRET" <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

failed_step_is_named() {
    local ok=0 step name log later
    for entry in init:init build:build up:up wait:wait-healthy bootstrap:bootstrap-admin; do
        step="${entry%%:*}"
        name="${entry#*:}"
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail"
        printf '%s' "$step" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF "install: step $name failed" <<<"$log" || ok=1
        later="$(grep -A9 "^install: step $name\$" <<<"$log" | grep -c '^install: step [a-z-]*$' || true)"
        [[ "$later" -eq 1 ]] || ok=1
        [[ ! -e "$secrets/install-done" && ! -e "$secrets/admin-credentials" ]] || ok=1
        rm -f "$work/fail"
        if [[ "$step" != init ]]; then
            log="$(run_install "$GOOD_HOST")" || ok=1
            [[ -e "$secrets/install-done" ]] || ok=1
        fi
    done
    [[ "$ok" -eq 0 ]]
}

probe_and_programs_are_clean() {
    local ok=0 calls
    run_install "$GOOD_HOST" >/dev/null || ok=1
    [[ "$(head -n 1 "$work/curl.log")" == arg:-q ]] || ok=1
    grep -qxF 'arg:--noproxy' "$work/curl.log" || ok=1
    grep -qxF 'arg:*' "$work/curl.log" || ok=1
    grep -qxF 'arg:--cacert' "$work/curl.log" || ok=1
    ! grep -E '^(http_proxy|https_proxy|CURL_HOME|COMPOSE_FILE)=' "$work/curl.log" || ok=1
    grep -qx 'HOME=.*' "$work/curl.log" || ok=1
    calls="$(grep -E '"\$(DOCKER|CURL|BASH_BIN)"' "$SCRIPT_UNDER_TEST" | grep -v -e '^readonly' -e '\[ -x' || true)"
    [[ "$(wc -l <<<"$calls")" -ge 4 ]] || ok=1
    ! grep -v 'clean "' <<<"$calls" || ok=1
    [[ "$ok" -eq 0 ]]
}

credentials_come_from_the_checked_read() {
    local body
    body="$(sed -n '/^finalize_credentials() {$/,/^}$/p' "$SCRIPT_UNDER_TEST")"
    grep -qF "printf '%s\n' \"\$content\" | grep -v '^state: ' >\"\$STAGED_CREDENTIALS\"" <<<"$body" && [[ "$(grep -c 'cat "\$ADMIN_WORK_FILE"' <<<"$body")" -eq 1 ]] \
        && ! grep -q 'grep.*ADMIN_WORK_FILE' <<<"$body"
}

hostile_environment() {
    /usr/bin/env POSIXLY_CORRECT=1 FUNCNEST=1 BASH_ENV=/hostile/env CURL_HOME=/hostile SHELLOPTS=xtrace PS4=hostile HTTPS_PROXY=http://127.0.0.1:9 \
        TMPDIR=/hostile DOCKER_HOST=tcp://127.0.0.1:9 SSL_CERT_FILE=/hostile COMPOSE_FILE=/hostile/compose.yaml "$@"
}

reexec_clears_the_environment() {
    local ok=0 log name
    log="$(hostile_environment "$install" "$GOOD_HOST" 2>&1)" || ok=1
    grep -qxF 'install: done' <<<"$log" || ok=1
    for name in POSIXLY_CORRECT FUNCNEST BASH_ENV CURL_HOME SHELLOPTS PS4 HTTPS_PROXY TMPDIR DOCKER_HOST SSL_CERT_FILE COMPOSE_FILE; do
        ! grep -q "^$name=" "$work/curl.log" "$work/init.env" "$work/docker.env" || ok=1
    done
    grep -qx 'HOME=/root' "$work/init.env" || ok=1
    ! grep -q '^+' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

marker_with_a_hostile_variable_is_refused() {
    local ok=0 log
    log="$(/usr/bin/env -i PATH=/usr/bin:/bin OSTYR_INSTALL_CLEAN=1 POSIXLY_CORRECT=1 /bin/bash -p "$install" "$GOOD_HOST" 2>&1)" && ok=1
    grep -qF 'the environment holds POSIXLY_CORRECT' <<<"$log" || ok=1
    nothing_ran || ok=1
    [[ "$ok" -eq 0 ]]
}

fails_when_the_credentials_cannot_be_written() {
    local ok=0 log
    printf 'writecred' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
    [[ ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_a_bad_container_result() {
    local ok=0 log mode
    for mode in exists badsecret shortfile badpass latefail; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" && ! -e "$secrets/admin-credentials" ]] || ok=1
        [[ $mode != exists ]] || grep -qF 'error: the user admin already exists in the tenant organisation but the credentials were not kept' <<<"$log" || ok=1
        [[ $mode == exists || $mode == latefail ]] || grep -qF 'does not hold a finished credential set: see the README (recovery)' <<<"$log" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

refuses_a_stale_credentials_file() {
    local ok=0 log
    mkdir -p "$secrets"
    chmod 0700 "$secrets"
    printf 'old\n' >"$secrets/admin-credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'exists but the install did not finish' <<<"$log" || ok=1
    grep -qF 'it is partial' <<<"$log" || ok=1
    [[ "$(cat "$secrets/admin-credentials")" == old && ! -e "$secrets/install-done" && ! -e "$work/calls.log" ]] || ok=1
    printf 'user: admin\npassphrase: x\nsecret ABC\n' >"$secrets/admin-credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'it holds a complete credential set' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_an_unfinished_admin_before_any_step() {
    local ok=0 log
    printf 'pending' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
    [[ "$(head -n 1 "$secrets/admin-work/credentials")" == 'state: pending' && ! -e "$secrets/admin-credentials" ]] || ok=1
    rm -f "$work/fail" "$work/calls.log"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'shows an administrator creation that did not finish' <<<"$log" || ok=1
    grep -qF 'see the README (recovery)' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" && ! -e "$secrets/install-done" && "$(head -n 1 "$secrets/admin-work/credentials")" == 'state: pending' ]] || ok=1
    rm -rf "$secrets/admin-work" "$work/calls.log"
    mkdir "$secrets/admin-work"
    printf 'state: finished\nuser: admin\n' >"$work/outside"
    ln -s "$work/outside" "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'shows an administrator creation that did not finish' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" && ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

finishes_a_finished_work_file_without_the_container() {
    local ok=0 log
    mkdir -p "$secrets/admin-work"
    chmod 0700 "$secrets/admin-work"
    printf 'state: finished\nuser: admin\npassphrase: Aa1!%s\nsecret %s\n' "$(printf '0%.0s' $(seq 1 48))" "$TOTP_SECRET" >"$secrets/admin-work/credentials"
    chmod 0600 "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" || ok=1
    ! grep -qF 'zitadeladmin' "$work/calls.log" || ok=1
    grep -qxF "secret $TOTP_SECRET" "$secrets/admin-credentials" || ok=1
    [[ ! -e "$secrets/admin-work" && -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

passkey_profile_follows_the_relying_party_file() {
    local ok=0 log
    printf 'file' >"$work/passkey"
    log="$(run_install "$GOOD_HOST")" || ok=1
    ! grep -qF 'passkey enrolment service is off' <<<"$log" || ok=1
    grep -qF 'docker compose --profile passkey up -d' "$work/calls.log" || ok=1
    grep -qF 'docker compose --profile passkey ps -a' "$work/calls.log" || ok=1
    [[ "$(grep '^docker compose ' "$work/calls.log" | grep -vc '^docker compose version')" -eq "$(grep -c '^docker compose --profile passkey ' "$work/calls.log")" ]] || ok=1
    grep -qxF "call:-q --noproxy * --silent --fail --max-time 5 --cacert $secrets/ca.crt --resolve $GOOD_HOST:9445:127.0.0.1 https://$GOOD_HOST:9445/enrol" "$work/curl-calls.log" || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log"
    printf 'passkeywait' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step wait-healthy failed' <<<"$log" || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    printf 'link' >"$work/passkey"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qF 'passkey enrolment service is off' <<<"$log" || ok=1
    ! grep -qF 'profile' "$work/calls.log" || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/passkey"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qxF 'install: the passkey enrolment service is off: an IPv4 address has no WebAuthn relying party id, use a DNS name to turn it on' <<<"$log" || ok=1
    ! grep -qF 'profile' "$work/calls.log" || ok=1
    ! grep -qF ':9445' "$work/curl-calls.log" || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_a_work_file_that_is_not_private() {
    local ok=0 log
    mkdir -p "$secrets/admin-work"
    printf 'state: finished\nuser: admin\npassphrase: Aa1!%s\nsecret %s\n' "$(printf '0%.0s' $(seq 1 48))" "$TOTP_SECRET" >"$secrets/admin-work/credentials"
    chmod 0644 "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'is not a regular file of mode 600 with one link' <<<"$log" || ok=1
    [[ ! -e "$secrets/admin-credentials" && ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

run_checks() {
    setup
    expect "a hostile public host (dash, flag, semicolon, newline, 300 characters, dot or dash at an end, space, substitution, empty) is refused before any step" refuses_hostile_hosts
    expect "a non-root caller is refused" refuses_non_root
    rm -rf "$work"
    setup
    expect "the happy path runs the five steps in order, prints the URL, CA file and credentials path, keeps the secrets off the terminal and out of every argument, and cleans the environment" happy_path
    rm -rf "$work"
    setup
    expect "a rerun on an installed stack changes nothing, says so, and another host is refused" rerun_changes_nothing
    rm -rf "$work"
    setup
    expect "--show-credentials prints the passphrase and the TOTP secret" shows_credentials_on_request
    rm -rf "$work"
    setup
    expect "a failed step is named, stops the run and leaves no marker, and a rerun finishes" failed_step_is_named
    rm -rf "$work"
    setup
    expect "a stale credentials file is refused and kept" refuses_a_stale_credentials_file
    rm -rf "$work"
    setup
    expect "the curl probe and every docker, curl and bash call run through clean, ignoring the caller's proxy and curl variables" probe_and_programs_are_clean
    rm -rf "$work"
    setup
    expect "the clean restart keeps POSIXLY_CORRECT, FUNCNEST, BASH_ENV, CURL_HOME, SHELLOPTS and the rest of a hostile environment from the script and every child" reexec_clears_the_environment
    rm -rf "$work"
    setup
    expect "a pre-set restart marker with a hostile variable is refused before any step" marker_with_a_hostile_variable_is_refused
    rm -rf "$work"
    setup
    expect "an error or a malformed result from the one-shot fails the bootstrap step, writes no credentials file and no install-done, and names the case" refuses_a_bad_container_result
    rm -rf "$work"
    setup
    expect "an unfinished administrator (pending work file, or a symlink in its place) is refused by name before any step, and nothing changes" refuses_an_unfinished_admin_before_any_step
    rm -rf "$work"
    setup
    expect "a finished work file left by a killed run is moved into place without running the container again" finishes_a_finished_work_file_without_the_container
    rm -rf "$work"
    setup
    expect "a work file that is not mode 600 with one link is refused and nothing is written" refuses_a_work_file_that_is_not_private
    rm -rf "$work"
    setup
    expect "the passkey profile, the passkeyenrol wait and the 9445 probe follow the relying party file, and an IP host gets one named line and no profile" passkey_profile_follows_the_relying_party_file
    rm -rf "$work"
    setup
    expect "a failed credentials write fails the bootstrap step and leaves no install-done" fails_when_the_credentials_cannot_be_written
    expect "the credentials file is written from the text that was checked, never from a second read of the work file" credentials_come_from_the_checked_read
    rm -rf "$work"
}

run_mutants() {
    local entry name check old new mutated count=0
    local -a mutants=(
        'host_leading_dash@@a hostile public host@@readonly HOST_RE='"'"'^[A-Za-z0-9]@@readonly HOST_RE='"'"'^[-A-Za-z0-9]'
        'host_semicolon@@a hostile public host@@[A-Za-z0-9.-]{0,251}@@[A-Za-z0-9.;-]{0,251}'
        'host_unbounded@@a hostile public host@@{0,251}@@{0,2510}'
        'no_root@@a non-root caller is refused@@[ "$(id -u)" -eq 0 ] || fail "run as root"@@true'
        'done_check_removed@@a rerun on an installed stack@@if [ -e "$DONE_FILE" ] || [ -L "$DONE_FILE" ]; then@@if false; then'
        'other_host_allowed@@a rerun on an installed stack@@= "host: $PUBLIC_HOST" ]@@!= "" ]'
        'step_name_lost@@a failed step is named@@fail "step $name failed"@@fail "failed"'
        'wait_skipped@@a failed step is named@@step wait-healthy wait_ready@@step wait-healthy true'
        'bootstrap_skipped@@a failed step is named@@step bootstrap-admin bootstrap_admin@@step bootstrap-admin true'
        'init_skipped@@the happy path@@step init run_init@@step init true'
        'container_run_loses_no_deps@@the happy path@@ --no-deps "$ADMIN_SERVICE"@@ "$ADMIN_SERVICE"'
        'passphrase_in_argv@@the happy path@@run --rm -T --no-deps@@run --rm -T -e "P=$(cat "$ADMIN_WORK_FILE")" --no-deps'
        'work_dir_public@@the happy path@@install -d -m 0700 -o@@install -d -m 0755 -o'
        'credentials_mode@@the happy path@@chmod 0600 "$STAGED_CREDENTIALS"@@chmod 0644 "$STAGED_CREDENTIALS"'
        'done_mode@@the happy path@@chmod 0600 "$DONE_FILE"@@chmod 0644 "$DONE_FILE"'
        'show_by_default@@the happy path@@show_credentials=0@@show_credentials=1'
        'environment_kept@@the happy path@@"$ENV_BIN" -i PATH=/usr/bin:/bin HOME="$ROOT_HOME" "$@"@@"$@"'
        'probe_outside_clean@@the curl probe and every@@clean "$CURL" -q --noproxy@@"$CURL" -q --noproxy'
        'probe_proxy_allowed@@the curl probe and every@@-q --noproxy '"'*'"' --silent@@--silent'
        'credentials_write_unchecked@@a failed credentials write@@&& mv -f "$STAGED_CREDENTIALS" "$CREDENTIALS_FILE" || return 1@@&& mv -f "$STAGED_CREDENTIALS" "$CREDENTIALS_FILE" || true'
        'reexec_removed@@the clean restart keeps@@exec /usr/bin/env -i@@true /usr/bin/env -i'
        'environment_audit_removed@@a pre-set restart marker@@[[ $ALLOWED_ENVIRONMENT == *" $exported_name "* ]] ||@@true ||'
        'finished_check_removed@@an error or a malformed result@@if [[ ! $content =~ $WORK_FINISHED_RE ]]; then@@if false; then'
        'secret_regex_loose@@an error or a malformed result@@secret [A-Z2-7]{32}$@@secret .+$'
        'passphrase_regex_loose@@an error or a malformed result@@passphrase: Aa1![0-9a-f]{48}@@passphrase: .+'
        'exit_ignored@@an error or a malformed result@@"$ADMIN_SCRIPT" create || return 1@@"$ADMIN_SCRIPT" create || true'
        'work_mode_unchecked@@a work file that is not mode 600@@ || [ "$(stat -c %a:%h "$ADMIN_WORK_FILE")" != 600:1 ]@@'
        'work_symlink_followed@@an unfinished administrator@@if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then@@if [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then'
        'pending_allowed@@an unfinished administrator@@!= "state: finished" ]; then@@!= "state: pending" ]; then'
        'unfinished_check_removed@@an unfinished administrator@@    if [ -e "$ADMIN_WORK_FILE" ] || [ -L "$ADMIN_WORK_FILE" ]; then@@    if false; then'
        'finished_reruns_container@@a finished work file left by a killed run@@if [ ! -f "$ADMIN_WORK_FILE" ]; then@@if true; then'
        'state_line_kept@@the happy path@@grep -v '"'"'^state: '"'"' >"$STAGED_CREDENTIALS"@@cat >"$STAGED_CREDENTIALS"'
        'credentials_reread@@the credentials file is written from the text that was checked@@printf '"'"'%s\n'"'"' "$content" | grep -v '"'"'^state: '"'"' >"$STAGED_CREDENTIALS"@@grep -v '"'"'^state: '"'"' "$ADMIN_WORK_FILE" >"$STAGED_CREDENTIALS"'
        'staged_copy_kept@@the happy path@@mv -f "$STAGED_CREDENTIALS" "$CREDENTIALS_FILE" || return 1@@cp "$STAGED_CREDENTIALS" "$CREDENTIALS_FILE" || return 1'
        'show_flag_ignored@@--show-credentials prints@@if [ "$show_credentials" -eq 1 ]; then@@if false; then'
        'passkey_profile_dropped@@the passkey profile, the passkeyenrol wait@@profile_arguments=(--profile "$PASSKEY_PROFILE")@@profile_arguments=()'
        'passkey_wait_dropped@@the passkey profile, the passkeyenrol wait@@extra_services=("$PASSKEY_SERVICE")@@extra_services=()'
        'passkey_probe_dropped@@the passkey profile, the passkeyenrol wait@@[ "${#extra_services[@]}" -eq 0 ] ||@@true ||'
        'passkey_always_on@@the passkey profile, the passkeyenrol wait@@if [ -f "$PASSKEY_RP_FILE" ] && [ ! -L "$PASSKEY_RP_FILE" ]; then@@if true; then'
        'passkey_link_followed@@the passkey profile, the passkeyenrol wait@@if [ -f "$PASSKEY_RP_FILE" ] && [ ! -L "$PASSKEY_RP_FILE" ]; then@@if [ -e "$PASSKEY_RP_FILE" ] || [ -L "$PASSKEY_RP_FILE" ]; then'
        'stale_credentials_overwritten@@a stale credentials file@@if [ -e "$CREDENTIALS_FILE" ] || [ -L "$CREDENTIALS_FILE" ]; then@@if false; then'
    )
    for entry in "${mutants[@]}"; do
        name="${entry%%@@*}"
        entry="${entry#*@@}"
        check="${entry%%@@*}"
        entry="${entry#*@@}"
        old="${entry%%@@*}"
        new="${entry#*@@}"
        mkdir -p "$COMPOSE_DIR/../../target"
        mutated="$(mktemp "$COMPOSE_DIR/../../target/install-mutant.XXXXXX")"
        if ! python3 -I "$TESTS_DIR/replace-once.py" "$SCRIPT_UNDER_TEST" "$mutated" "$old" "$new"; then
            printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
            failures=$((failures + 1))
            rm -f "$mutated"
            continue
        fi
        if INSTALL_TEST_SCRIPT="$mutated" "$TESTS_DIR/install-test.sh" >"$mutated.log" 2>&1; then
            printf 'FAIL mutant %s survived\n' "$name"
            failures=$((failures + 1))
        elif ! grep '^FAIL' "$mutated.log" | grep -qF -- "$check"; then
            printf 'FAIL mutant %s was not refused by its own check (%s): %s\n' "$name" "$check" "$(grep -m1 '^FAIL' "$mutated.log" | cut -c1-90)"
            failures=$((failures + 1))
        else
            printf 'ok   mutant %s refused by: %s\n' "$name" "$check"
        fi
        rm -f "$mutated" "$mutated.log"
        count=$((count + 1))
    done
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
